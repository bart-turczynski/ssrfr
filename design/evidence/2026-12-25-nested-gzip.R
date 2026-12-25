# What libcurl does with a small body that is gzip in gzip in gzip around
# hundreds of megabytes of deflate blocks that hold nothing, behind ADR 0010
# (ssrfr-v1.md §5.3, §14; r-binding.md §5; #36). Each body is fetched four
# ways: its layers named in Content-Encoding or in Transfer-Encoding, with
# libcurl decoding content or with http_content_decoding = 0.
#
# Needs the curl, callr and httpuv packages and
# tests/testthat/fixtures/nested-gzip.bin. The server is on loopback; nothing
# else is contacted. Run it from the repository root:
#
#   Rscript --vanilla design/evidence/2026-12-25-nested-gzip.R
#
# Captured output, on libcurl 7.81.0, 7.88.1 and 8.14.1 and on macOS:
# 2026-12-25-nested-gzip.txt.

cat(sprintf(
  "%s | %s | curl %s | libcurl %s | zlib %s\n",
  R.version.string,
  R.version$platform,
  utils::packageVersion("curl"),
  curl::curl_version()$version,
  curl::curl_version()$libz_version
))

path <- "tests/testthat/fixtures/nested-gzip.bin"
small <- readBin(path, "raw", file.size(path))
# The first 34 bytes open the three layers. The rest is one block of the
# outermost, which may follow itself any number of times.
large <- c(small[1:34], rep(small[-(1:34)], 4L))

port <- as.integer(httpuv::randomPort())
ready <- tempfile()
server <- callr::r_bg(
  function(port, bodies, ready) {
    listener <- serverSocket(port)
    file.create(ready)
    on.exit(close(listener))
    repeat {
      con <- socketAccept(listener, blocking = TRUE, open = "r+b", timeout = 600)
      request <- readLines(con, 1L)
      while (nzchar(readLines(con, 1L))) {}
      # /<field>/<body>
      asked <- strsplit(strsplit(request, " ")[[1L]][[2L]], "/")[[1L]]
      body <- bodies[[asked[[3L]]]]
      if (asked[[2L]] == "content") {
        field <- "Content-Encoding: gzip, gzip, gzip"
        framed <- body
        field <- c(field, paste("Content-Length:", length(body)))
      } else {
        field <- "Transfer-Encoding: gzip, gzip, gzip, chunked"
        framed <- c(
          charToRaw(sprintf("%x\r\n", length(body))),
          body,
          charToRaw("\r\n0\r\n\r\n")
        )
      }
      head <- c("HTTP/1.1 200 OK", field, "Connection: close", "", "")
      writeBin(c(charToRaw(paste(head, collapse = "\r\n")), framed), con)
      flush(con)
      close(con)
    }
  },
  list(port, list(small = small, large = large), ready)
)
while (!file.exists(ready) && server$is_alive()) {
  Sys.sleep(0.1)
}

fetch <- function(what, target, decode) {
  got <- 0
  handle <- curl::new_handle(
    url = sprintf("http://127.0.0.1:%d%s", port, target),
    accept_encoding = "gzip",
    http_content_decoding = as.integer(decode),
    timeout = 600L,
    noproxy = "*"
  )
  error <- ""
  pool <- curl::new_pool()
  curl::multi_add(
    handle,
    data = function(x, final) got <<- got + length(x),
    fail = function(message) error <<- message,
    pool = pool
  )
  # Processor time: the wall clock of a busy machine says little.
  seconds <- sum(system.time(curl::multi_run(pool = pool))[1:2])
  cat(sprintf(
    "  %-36s %5.1f s of processor time, %4.0f bytes delivered%s\n",
    what,
    seconds,
    got,
    if (nzchar(error)) paste0(", error: ", gsub("\n", " ", error)) else ""
  ))
}

for (name in c("small", "large")) {
  size <- length(get(name))
  cat(sprintf("\nA body of %d bytes, gzip in gzip in gzip\n", size))
  content <- paste0("/content/", name)
  fetch("Content-Encoding, libcurl decoding", content, TRUE)
  fetch("Content-Encoding, decoding off", content, FALSE)
  transfer <- paste0("/transfer/", name)
  fetch("Transfer-Encoding, libcurl decoding", transfer, TRUE)
  fetch("Transfer-Encoding, decoding off", transfer, FALSE)
}
invisible(server$kill())

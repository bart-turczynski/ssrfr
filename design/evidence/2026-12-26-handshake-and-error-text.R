# Two things that libcurl does differently by version, and that ssrfr judges the
# same (#51, #54).
#
# 1. A peer accepts the TCP connection and never answers the TLS handshake. Which
#    of libcurl's timers are set when it gives up at the connect timeout, and
#    what does its trace say was sent? ssrfr may try the next address only when
#    no byte of the request has left.
# 2. A response has a `Transfer-Encoding` that is not text. Does the transfer end
#    in curl's `fail` callback, or does curl::multi_run() raise an error of its
#    own, and is the transfer still in the pool then?
#
# This drives curl alone (no ssrfr), against listeners on 127.0.0.1.
#
#   Rscript --vanilla design/evidence/2026-12-26-handshake-and-error-text.R
#
# Captured output: 2026-12-26-handshake-and-error-text.txt.

suppressPackageStartupMessages(library(curl))
v <- curl::curl_version()
cat(
  "R ", as.character(getRversion()), ", curl ",
  as.character(packageVersion("curl")), ", libcurl ", v$version, ", ",
  v$ssl_version, ", ", utils::sessionInfo()$running, ", ", R.version$arch, "\n",
  sep = ""
)

listener <- NULL
for (port in sample(20000:40000, 50)) {
  listener <- tryCatch(serverSocket(port), error = function(e) NULL)
  if (!is.null(listener)) break
}

# Runs one transfer to its end. `serve` is called once libcurl has connected.
run <- function(url, serve = function() NULL, connect_ms = 700L) {
  pool <- new_pool(total_con = 1L, host_con = 1L, multiplex = FALSE)
  h <- new_handle()
  seen <- new.env()
  seen$types <- integer()
  seen$text <- character()
  handle_setopt(
    h,
    url = url,
    connecttimeout_ms = connect_ms,
    timeout_ms = 3000L,
    verbose = TRUE,
    debugfunction = function(type, msg) {
      seen$types <- c(seen$types, type)
      if (type == 0L) {
        seen$text <- c(seen$text, trimws(rawToChar(msg[msg < 0x80])))
      }
      NULL
    }
  )
  multi_add(h, fail = function(msg) seen$fail <- msg, pool = pool)
  served <- FALSE
  start <- Sys.time()
  while (length(multi_list(pool)) && difftime(Sys.time(), start) < 5) {
    raised <- tryCatch(
      {
        multi_run(timeout = 0.05, pool = pool)
        NULL
      },
      error = function(e) e
    )
    if (!is.null(raised)) {
      seen$raised <- raised
      break
    }
    if (!served) {
      serve()
      served <- TRUE
    }
  }
  times <- handle_data(h)$times[c("connect", "pretransfer")]
  sent <- c(`request header` = 2L, `request body` = 4L, `TLS bytes` = 6L)
  cat("  fail callback: ", class(seen$fail)[[1L]], "\n", sep = "")
  cat("  raised by multi_run(): ", !is.null(seen$raised), "\n", sep = "")
  cat("  still in the pool: ", length(multi_list(pool)) > 0L, "\n", sep = "")
  cat("  timers: ", toString(paste(
    names(times),
    ifelse(times == 0, "0", "above 0")
  )), "\n", sep = "")
  cat("  traced as sent: ", toString(names(sent)[sent %in% seen$types]), "\n",
    sep = ""
  )
  named <- grep("^(Trying|Connected to|Established)", seen$text, value = TRUE)
  cat(paste0("  trace: ", gsub("[0-9]{5}", "PORT", named), "\n"), sep = "")
}

cat("\nhttps, and the listener never answers the handshake\n")
run(paste0("https://127.0.0.1:", port, "/"))

while (socketSelect(list(listener), timeout = 0)) {
  close(socketAccept(listener, open = "r+b"))
}
for (coding in list(charToRaw("foo"), as.raw(c(0x61, 0xff, 0x62)))) {
  cat("\nhttp, Transfer-Encoding: ", toString(coding), "\n", sep = "")
  con <- NULL
  run(paste0("http://127.0.0.1:", port, "/"), function() {
    con <<- socketAccept(listener, open = "r+b", timeout = 2)
    writeBin(c(
      charToRaw("HTTP/1.1 200 OK\r\nTransfer-Encoding: "), coding,
      charToRaw("\r\nConnection: close\r\n\r\nhello")
    ), con)
    flush(con)
    Sys.sleep(0.2)
    close(con)
  })
}
close(listener)
cat("\n")

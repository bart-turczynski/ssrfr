# What libcurl reports when a process stands still between the start of a
# transfer and libcurl's first turn at it, until the time to connect is over
# (#33). INV-5's detector reads the peer from libcurl's `Trying` line, and such
# an attempt has none.
#
# This drives curl alone (no ssrfr), against listeners on 127.0.0.1 that accept
# a connection and never answer. The pause sits in the debug callback, at the line
# that says the pin was taken, which comes before the `Trying` line and after
# libcurl's clock started, or it comes after libcurl's first turn. In one case
# the pin's entry does not match, so libcurl looks the name up itself and the time
# runs out on that. It has no `Trying` line either, but it lacks `Connecting to`
# as well, which is how ssrfr tells the two apart. The last cases did dial, and
# their timers say so whatever the trace calls it: `namelookup` is set before a
# dial and `pretransfer` before a request, also over a connection that was open
# already. `connect` alone can stay 0 in both, by the version of libcurl. Running
# out of open files leaves no `Trying` line but another error:
# 2026-12-24-parallel-open-files.txt.
#
#   Rscript --vanilla design/evidence/2026-12-25-stall-before-connect.R
#
# Captured output: 2026-12-25-stall-before-connect.txt.

suppressPackageStartupMessages(library(curl))
v <- curl::curl_version()
cat(
  "R ", as.character(getRversion()), ", curl ",
  as.character(packageVersion("curl")), ", libcurl ", v$version, ", ",
  utils::sessionInfo()$running, ", ", R.version$arch, "\n",
  sep = ""
)

listener <- NULL
for (port in sample(20000:40000, 50)) {
  listener <- tryCatch(serverSocket(port), error = function(e) NULL)
  if (!is.null(listener)) break
}

# Which of the three timers ssrfr reads are set.
timers <- function(times) {
  read <- times[c("namelookup", "connect", "pretransfer")]
  paste(names(read), ifelse(read > 0, "above 0", "0"), collapse = ", ")
}

# One transfer as ssrfr makes it: a new handle in a pool of its own, pinned with
# connect_to, run in rounds that never wait.
attempt <- function(
  label,
  pause = 0,
  between = 0,
  connect_ms = 500,
  total_ms = 1500,
  pinned = "pinned.invalid",
  scheme = "http",
  to = port,
  pool = curl::new_pool(total_con = 1L, host_con = 1L, multiplex = FALSE)
) {
  lines <- character()
  failed <- NULL
  h <- curl::new_handle(
    url = sprintf("%s://pinned.invalid:%d/", scheme, to),
    connect_to = paste0(pinned, "::127.0.0.1:"),
    connecttimeout_ms = connect_ms,
    timeout_ms = total_ms,
    proxy = "",
    verbose = TRUE,
    debugfunction = function(type, msg) {
      if (type == 0L) {
        lines <<- c(lines, trimws(strsplit(rawToChar(msg), "\n")[[1L]]))
        if (any(startsWith(lines, "Connecting to "))) {
          Sys.sleep(pause)
          pause <<- 0
        }
      }
    }
  )
  curl::multi_add(
    h,
    done = function(r) NULL,
    fail = function(e) failed <<- e,
    data = function(x, final) NULL,
    pool = pool
  )
  while (length(curl::multi_list(pool))) {
    curl::multi_run(timeout = 0, pool = pool)
    Sys.sleep(0.001 + between)
    between <- 0
  }
  data <- curl::handle_data(h)
  cat(
    "\n", label, "\n",
    "  Trying line:  ", if (any(startsWith(lines, "Trying "))) "yes" else "no",
    "\n  error:        ", if (is.null(failed)) "none" else class(failed)[[1L]],
    "\n  timers:       ", timers(data$times),
    "\n  header bytes: ", length(data$headers),
    "\n  trace:\n", paste0("    ", lines, "\n"),
    sep = ""
  )
}

attempt("no pause: the listener accepts and never answers")
attempt("a pause of 0.8 s, past the 0.5 s to connect", pause = 0.8)
attempt("the same, past the total time too", pause = 0.8, total_ms = 500)
attempt("the same pause after libcurl's first turn instead", between = 0.8)
attempt(
  "no pause, 1 ms to connect, and the pin's entry naming another host",
  connect_ms = 1,
  pinned = "other.invalid"
)
attempt("TLS to the listener that never answers", scheme = "https")
attempt("the same with 1 ms to connect", scheme = "https", connect_ms = 1)
close(listener)

# A server that answers one request and never the next on that connection.
server <- parallel::makePSOCKcluster(1L)
parallel::clusterExport(server, "port")
invisible(parallel::clusterEvalQ(server, {
  listening <- serverSocket(port + 1L)
  NULL
}))
invisible(parallel:::sendCall(server[[1L]], function() {
  con <- socketAccept(listening, blocking = TRUE, open = "r+b")
  while (nzchar(sub("\r$", "", readLines(con, 1L)))) NULL
  writeBin(charToRaw("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"), con)
  flush(con)
  Sys.sleep(4)
  close(con)
  NULL
}, list()))
one <- curl::new_pool(total_con = 1L, host_con = 1L, multiplex = FALSE)
attempt("an answer, on a pool that keeps its connection", to = port + 1L, pool = one)
attempt("no answer, on the connection that was open", to = port + 1L, pool = one)
invisible(parallel:::recvResult(server[[1L]]))
parallel::stopCluster(server)

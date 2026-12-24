# A transfer nobody services, behind ADR 0009's reason to decline a pool the
# caller drives and promises (#16): libcurl's timeout keeps running while R is
# busy elsewhere, so a healthy transfer can fail.
#
# This drives curl alone (no ssrfr). The server is httpuv in a second R
# process and answers after 0.3 s. Each case sends the request, leaves the
# pool alone for `busy` seconds, as a caller parsing a file would, and then
# runs the transfer to its end under a 2 s timeout.
#
#   Rscript --vanilla design/evidence/2026-12-24-idle-transfer.R
#
# Needs curl, callr, httpuv, later and promises, and a free loopback port
# (SSRFR_PROBE_PORT, default 18184). Captured output:
# 2026-12-24-idle-transfer.txt.

port <- as.integer(Sys.getenv("SSRFR_PROBE_PORT", "18184"))

server <- callr::r_bg(
  function(port) {
    httpuv::startServer(
      "127.0.0.1",
      port,
      list(call = function(req) {
        promises::promise(function(resolve, reject) {
          later::later(
            function() {
              resolve(list(status = 200L, headers = list(), body = "hello"))
            },
            0.3
          )
        })
      })
    )
    repeat {
      httpuv::service(100)
    }
  },
  args = list(port = port)
)
Sys.sleep(2)
stopifnot(server$is_alive())

cat(sprintf(
  "curl %s | libcurl %s | R %s | %s\n",
  packageVersion("curl"),
  curl::curl_version()$version,
  getRversion(),
  R.version$platform
))
for (busy in c(0, 1, 3)) {
  pool <- curl::new_pool()
  ending <- NULL
  curl::multi_add(
    curl::new_handle(
      url = sprintf("http://127.0.0.1:%d/", port),
      timeout_ms = 2000
    ),
    done = function(res) ending <<- paste("ok, status", res$status_code),
    fail = function(msg) {
      ending <<- paste("failed:", gsub("\\s+", " ", as.character(msg)))
    },
    pool = pool
  )
  # Long enough to send the request, too short for the answer.
  for (i in 1:20) {
    curl::multi_run(timeout = 0, pool = pool)
    Sys.sleep(0.005)
  }
  Sys.sleep(busy)
  curl::multi_run(pool = pool)
  cat(sprintf("busy %d s, timeout 2 s: %s\n", busy, ending))
}
invisible(server$kill())

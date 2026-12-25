# The files a long batch keeps open, behind the limit on the pools R holds
# (R/dependencies.R, free_curl_pools(); #5).
#
# Every transfer has its own curl pool, and a pool keeps files open until R's
# garbage collector frees it. This fetches 400 hops from a local server with
# ssrfr's own limit and without it, in a session with little in memory and in
# one with much, and reports the most files open, what became of the hops, and
# the time. The process may open 1,024 files, which is what R raises a lower
# limit to where it can.
#
#   Rscript --vanilla design/evidence/2026-12-24-batch-open-files.R
#
# Run it from the package's root. Not for Windows. Needs pkgload, testthat,
# callr, httpuv, later, promises and unix-style limits, and a free loopback port
# (SSRFR_PROBE_PORT, default 18184). Captured output:
# 2026-12-24-batch-open-files.txt.

port <- as.integer(Sys.getenv("SSRFR_PROBE_PORT", "18184"))
hops <- 400L

server <- callr::r_bg(
  function(port) {
    answer <- list(status = 200L, headers = list(), body = "ok")
    app <- list(
      call = function(req) {
        promises::promise(function(resolve, reject) {
          later::later(function() resolve(answer), 0.05)
        })
      }
    )
    httpuv::runServer("127.0.0.1", port, app)
  },
  args = list(port = port)
)

run_case <- function(port, hops, max_active, limited, full_memory) {
  pkgload::load_all(".", quiet = TRUE, helpers = FALSE)
  ballast <- if (full_memory) lapply(seq_len(4e6), function(i) i + 0.5)
  files <- function() {
    proc <- "/proc/self/fd"
    length(list.files(if (dir.exists(proc)) proc else "/dev/fd"))
  }
  policy <- ssrf_policy(
    allow_ranges = "127.0.0.0/8",
    allow_ports = port,
    total_timeout = 60
  )
  bindings <- lapply(seq_len(hops), function(i) {
    url <- sprintf("http://127.0.0.1:%d/%d", port, i)
    ssrf_prepare_hop(url, policy, request = list())
  })
  seen <- new.env()
  seen$most <- 0
  end <- getFromNamespace("end_fetch", "ssrfr")
  started <- proc.time()[["elapsed"]]
  results <- testthat::with_mocked_bindings(
    ssrf_fetch_batch(bindings, max_active),
    end_fetch = function(...) {
      seen$most <- max(seen$most, files())
      end(...)
    },
    most_curl_pools = if (limited) most_curl_pools else Inf,
    .package = "ssrfr"
  )
  took <- proc.time()[["elapsed"]] - started
  ends <- table(vapply(
    results,
    function(x) if (inherits(x, "ssrfr_response")) "response" else x$cause,
    ""
  ))
  sprintf(
    "%s memory | %s | max_active %3d | most files open %4d | %4.1f s | %s",
    if (full_memory) "much  " else "little",
    if (limited) "limited" else "without",
    max_active,
    seen$most,
    took,
    paste(ends, names(ends), collapse = ", ")
  )
}

curl <- curl::curl_version()$version
cat(sprintf(
  "%s | curl %s | libcurl %s | %s | %d hops\n",
  Sys.info()[["sysname"]],
  packageVersion("curl"),
  curl,
  R.version.string,
  hops
))
Sys.sleep(2)
script <- tempfile(fileext = ".R")
for (full_memory in c(FALSE, TRUE)) {
  for (max_active in c(1L, 8L, 100L)) {
    for (limited in c(FALSE, TRUE)) {
      dump("run_case", script)
      cat(
        sprintf(
          "\ncat(run_case(%dL, %dL, %dL, %s, %s), '\\n')\n",
          port,
          hops,
          max_active,
          limited,
          full_memory
        ),
        file = script,
        append = TRUE
      )
      system(paste("ulimit -n 1024; Rscript --vanilla", script))
    }
  }
}
server$kill()

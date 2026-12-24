# Open files and parallel transfers, behind ADR 0009 and the 1-to-100 range
# of `max_active` (ssrfr-v1.md §2.7; #16): what makes many transfers at once
# fail, how that looks to the caller, and whether 100 stays clear of it.
#
# The transfer cases drive curl alone (no ssrfr) the way ssrfr's transport does: every
# transfer in its own pool of one connection, one libcurl round per
# multi_run(timeout = 0). The URL holds an IP address, so no name is looked
# up. The server is httpuv in a second R process and answers each request
# after 0.5 s, so all transfers are open together. Each case runs in a fresh
# R process whose open-file limit, soft and hard, is set first. `others` is
# how many files that process already had open for something else.
#
# The last cases run one ssrf_fetch() with only a few files left to open, to
# show what ssrfr itself reports then. They need ssrfr, and are skipped where
# it is not installed.
#
#   Rscript --vanilla design/evidence/2026-12-24-parallel-open-files.R
#
# Not for Windows. Needs curl, callr, httpuv, later and promises, and a free loopback
# port (SSRFR_PROBE_PORT, default 18183). Captured output:
# 2026-12-24-parallel-open-files.txt.

port <- as.integer(Sys.getenv("SSRFR_PROBE_PORT", "18183"))
url <- sprintf("http://127.0.0.1:%d/", port)
fd_dir <- if (dir.exists("/proc/self/fd")) "/proc/self/fd" else "/dev/fd"
open_files <- function() length(list.files(fd_dir))
one_pool <- function() {
  curl::new_pool(total_con = 1, host_con = 1, multiplex = FALSE)
}

run_case <- function(limit, n, others) {
  at_start <- open_files()
  filler <- list()
  # An idle pool holds a few files; R itself allows only 128 connections.
  while (open_files() - at_start < others) {
    filler[[length(filler) + 1L]] <- one_pool()
  }
  before <- open_files()
  peak <- before
  result <- rep(NA_character_, n)
  why <- NULL
  started <- proc.time()[["elapsed"]]
  pools <- lapply(seq_len(n), function(i) one_pool())
  for (i in seq_len(n)) {
    local({
      at <- i
      curl::multi_add(
        curl::new_handle(url = url, timeout_ms = 20000),
        done = function(res) result[[at]] <<- "ok",
        fail = function(msg) {
          result[[at]] <<- class(msg)[[1]]
          why <<- unique(c(why, gsub("\\s+", " ", as.character(msg))))
        },
        pool = pools[[at]]
      )
    })
  }
  repeat {
    for (pool in pools) {
      curl::multi_run(timeout = 0, pool = pool)
    }
    peak <- max(peak, open_files())
    if (!anyNA(result)) {
      break
    }
    Sys.sleep(0.002)
  }
  counts <- table(result)
  cat(sprintf(
    "limit %5d | others %4d | transfers %3d | peak open %4d | %.1f s | %s\n",
    limit,
    before - at_start,
    n,
    peak,
    proc.time()[["elapsed"]] - started,
    paste(counts, names(counts), collapse = ", ")
  ))
  if (!is.null(why)) {
    cat(paste0("    ", why, "\n"), sep = "")
  }
}

# One guarded fetch with `free` files left under `limit`. The hop is prepared
# first, while files are plentiful, as in a batch.
run_fetch <- function(limit, free) {
  policy <- ssrfr::ssrf_policy(
    allow_ranges = "127.0.0.1/32",
    allow_schemes = "http",
    allow_ports = port
  )
  hop <- ssrfr::ssrf_prepare_hop(url, policy, request = list())
  stopifnot(inherits(hop, "ssrfr_binding"))
  pools <- list()
  while (open_files() < limit - 20L) {
    pools[[length(pools) + 1L]] <- one_pool()
  }
  files <- list()
  repeat {
    one <- tryCatch(
      suppressWarnings(file("/dev/null", "r")),
      error = function(e) NULL
    )
    if (is.null(one)) {
      break
    }
    files[[length(files) + 1L]] <- one
  }
  for (one in files[seq_len(free)]) {
    close(one)
  }
  outcome <- ssrfr::ssrf_fetch(hop)
  for (one in files[-seq_len(free)]) {
    close(one)
  }
  cat(sprintf(
    "limit %5d | files left %2d | one ssrf_fetch(): %s\n",
    limit,
    free,
    if (inherits(outcome, "ssrfr_failure")) {
      sprintf("cause %s, check %s", outcome$cause, outcome$detail$check)
    } else {
      class(outcome)[[1]]
    }
  ))
}

args <- as.integer(commandArgs(TRUE))
if (length(args) == 2L) {
  run_fetch(args[[1]], args[[2]])
  quit(status = 0)
}
if (length(args) == 3L) {
  run_case(args[[1]], args[[2]], args[[3]])
  quit(status = 0)
}

script <- sub("^--file=", "", grep("^--file=", commandArgs(), value = TRUE))
rscript <- file.path(R.home("bin"), "Rscript")
cat(sprintf(
  "curl %s | libcurl %s | R %s | %s\n",
  packageVersion("curl"),
  curl::curl_version()$version,
  getRversion(),
  R.version$platform
))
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
            0.5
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

cases <- rbind(
  expand.grid(n = c(50, 100, 240, 400), others = 0, limit = c(256, 1024, 4096)),
  data.frame(n = 100, others = c(400, 800), limit = 1024)
)
for (i in seq_len(nrow(cases))) {
  case <- cases[i, ]
  system(sprintf(
    "ulimit -Sn %1$d && ulimit -Hn %1$d && exec '%2$s' --vanilla '%3$s' %1$d %4$d %5$d 2>&1",
    as.integer(case$limit),
    rscript,
    script,
    as.integer(case$n),
    as.integer(case$others)
  ))
}
if (requireNamespace("ssrfr", quietly = TRUE)) {
  for (free in c(1L, 2L, 16L)) {
    system(sprintf(
      "ulimit -Sn 256 && ulimit -Hn 256 && exec '%s' --vanilla '%s' 256 %d 2>&1",
      rscript,
      script,
      free
    ))
  }
} else {
  cat("ssrfr is not installed: the ssrf_fetch() cases are skipped\n")
}
invisible(server$kill())

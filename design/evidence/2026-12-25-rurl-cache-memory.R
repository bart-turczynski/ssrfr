# Memory that long crawls leave in rurl's cache (#32): what ssrf_inspect_url()
# keeps after many distinct URLs, by rurl's `max_full_parse`.
#
#   Rscript --vanilla design/evidence/2026-12-25-rurl-cache-memory.R [URLs]
#
# Each limit runs in a fresh R process. The URLs are made up, on names under
# `.test`, and nothing is resolved or fetched. "heap" is what R holds after a
# full garbage collection, less what it held after the first 500 URLs, which
# load the packages' own tables. "resident" is the process's memory, on Linux
# only. CPU is the time per URL over each 1,000. The last lines time one URL
# checked twice, new and again, after all the others. Captured output:
# 2026-12-25-rurl-cache-memory.txt.
#
# Some of the growth stays at any limit. rurl keeps its entries in an
# environment, under keys that hold the URL, and R never frees the name of an
# entry, also after the entry is removed. pslr, which rurl asks about each host,
# keeps results of its own, up to 200,000.

args <- commandArgs(TRUE)
if (length(args) < 2L) {
  n <- if (length(args)) args[[1L]] else "10000"
  script <- sub("^--file=", "", grep("^--file=", commandArgs(), value = TRUE))
  v <- function(p) as.character(utils::packageVersion(p))
  cat(sprintf(
    "ssrfr %s | rurl %s | punycoder %s | R %s | %s\n",
    v("ssrfr"), v("rurl"), v("punycoder"), getRversion(), R.version$platform
  ))
  for (limit in c("100000", "10000", "1000", "200")) {
    system2(file.path(R.home("bin"), "Rscript"), c("--vanilla", script, n, limit))
  }
  quit(status = 0)
}

n <- as.integer(args[[1L]])
limit <- as.numeric(args[[2L]])
rurl::rurl_cache_config(max_full_parse = limit)
set.seed(32)
name <- function(i) {
  paste0(paste(sample(letters, 12, TRUE), collapse = ""), i)
}
urls <- vapply(seq_len(n + 500L), function(i) {
  sprintf("https://www.%s.test/robots.txt", name(i))
}, "")
heap <- function() sum(gc(full = TRUE)[, 2L])
resident <- function() {
  f <- "/proc/self/status"
  if (!file.exists(f)) {
    return(NA_real_)
  }
  as.numeric(gsub("[^0-9]", "", grep("^VmRSS", readLines(f), value = TRUE))) / 1024
}
policy <- ssrfr::ssrf_policy()
check <- function(urls) {
  for (u in urls) {
    ssrfr::ssrf_inspect_url(u, policy)
  }
}
cpu <- function(code) {
  t <- proc.time()
  force(code)
  sum((proc.time() - t)[1:2])
}
check(urls[seq_len(500L)])
h0 <- heap()
r0 <- resident()
cat(sprintf("\nmax_full_parse %s\n", format(limit, big.mark = ",", scientific = FALSE)))
cat("    URLs   heap MB   resident MB   cached   hosts cached   CPU ms per URL\n")
marks <- seq(1000L, n, by = 1000L)
for (m in marks) {
  part <- urls[500L + seq(m - 999L, m)]
  t <- cpu(check(part))
  if (m %in% c(1000L, 2000L, 5000L) || m %% 10000L == 0L || m == n) {
    info <- rurl::rurl_cache_info()
    cat(sprintf(
      "%8d %9.1f %13.1f %8d %14d %16.2f\n",
      m, heap() - h0, resident() - r0, info$entries[[1L]],
      sum(info$entries[-1L]), 1000 * t / 1000
    ))
  }
}
again <- vapply(seq_len(200L), function(i) {
  u <- sprintf("https://www.%s.test/robots.txt", name(n + 500L + i))
  c(cpu(check(u)), cpu(check(u)))
}, numeric(2))
cat(sprintf(
  "one more URL: %.1f ms new, %.1f ms again (mean of 200)\n",
  1000 * mean(again[1L, ]), 1000 * mean(again[2L, ])
))

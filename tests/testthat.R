library(testthat)
library(ssrfr)

# DESCRIPTION lets testthat run the test files side by side. R's check can
# report tests that take much more processor time than time on the clock, and
# the servers and helpers that the tests start count too (2.3 times as much with
# two processes, 1.2 times with one). So on CRAN the files run one at a time.
if (!identical(Sys.getenv("NOT_CRAN"), "true")) {
  Sys.setenv(TESTTHAT_PARALLEL = "false")
}

test_check("ssrfr")

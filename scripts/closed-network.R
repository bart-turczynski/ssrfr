#!/usr/bin/env Rscript
#
# Runs tests/testthat/test-closed-network.R against the installed ssrfr, from
# the package root, on a network that is already closed:
#
#   SSRFR_CLOSED_NETWORK=true Rscript scripts/closed-network.R
#
# scripts/closed-network.sh makes the network and calls this. The test itself
# proves that the network is closed, before it does anything else. This fails
# on a failed test, on a skip and on a run without an expectation.

Sys.setenv(NOT_CRAN = "true", TESTTHAT_PARALLEL = "false")
results <- as.data.frame(testthat::test_dir(
  file.path("tests", "testthat"),
  filter = "^closed-network$",
  package = "ssrfr",
  load_package = "installed",
  stop_on_failure = FALSE
))
bad <- results$failed > 0L | results$error | results$skipped
cat(sprintf(
  "closed network: %d tests, %d failed or skipped, %d expectations passed\n",
  nrow(results),
  sum(bad),
  as.integer(sum(results$passed))
))
if (any(bad) || sum(results$passed) == 0L) {
  quit(status = 1L)
}

# With SSRFR_TEST_HELPER=all, every transfer of the tests runs in the helper
# process (R/helper-process.R), on any system and for http too. Without it only
# https does, on macOS and Windows. test-helper-process.R compares the two
# routes; this shows that every other test holds on both.
if (identical(Sys.getenv("SSRFR_TEST_HELPER"), "all")) {
  local_mocked_bindings(
    needs_helper = function(url) TRUE,
    .package = "ssrfr",
    .env = teardown_env()
  )
}

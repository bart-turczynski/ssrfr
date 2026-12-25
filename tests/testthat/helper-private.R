# Fixed clock and synthetic loopback only. Return the entire comparable
# transcript separately from the result so capture can't hide a change.
capture_case <- function(
  options = list(65536, 1048576, TRUE, TRUE),
  status = 200L,
  reported = status,
  buffer = charToRaw(paste0("HTTP/1.1 ", status, " OK\r\n\r\n")),
  chunks = list(charToRaw("ab"), charToRaw("cdefg")),
  policy = loopback_policy(max_response_size = 4, truncate_body = TRUE),
  mode = "normal"
) {
  count <- if (mode == "failover") 65L else 1L
  queries <- mock_answers(rep("127.0.0.1", count))
  log <- new.env(parent = emptyenv())
  log$clock <- 0
  connects <- function(i) i == count && mode != "exhausted"
  # Plausible reports, which nothing may copy.
  reports <- list(method = "GET", http_version = "HTTP/1.1")
  script <- function(opts, i) {
    if (!connects(i)) {
      return(transfer_script(
        headers = charToRaw("stale-secret"),
        status = reported,
        error = "curl_error_couldnt_connect",
        connect = 0,
        extra = reports
      ))
    }
    transfer_script(
      headers = buffer,
      body = if (mode != "tls") chunks,
      status = reported,
      error = switch(
        mode,
        tls = "curl_error_ssl_connect_error",
        timeout = "curl_error_operation_timedout"
      ),
      connect = 0.1,
      address = if (mode == "mismatch") "127.0.0.2",
      trace = if (mode == "absent") "",
      progress = if (mode == "progress") list(buffer),
      failed = switch(mode, trace = "debug", callback = "data"),
      stopped = mode == "abort",
      on_delivery = function() if (mode == "deadline") log$clock <- 1000,
      on_end = function() if (mode == "late") log$clock <- 1000,
      extra = reports
    )
  }
  fake <- local_fake_transfer(script)
  if (mode == "missing") {
    # A wrapper that answers nothing at all.
    local_mocked_bindings(dep_curl_transfer = function(opts, ...) {
      fake$options <- c(fake$options, list(opts))
      NULL
    })
  }
  local_mocked_bindings(
    now = function() 0,
    elapsed_since = function(start) log$clock
  )
  b <- ssrf_prepare_hop(private_url, policy, list())
  if (mode == "expired") {
    log$clock <- 1000
  }
  if (is.null(options)) {
    result <- NULL
    pair <- ssrf_fetch_diagnostic(b)
  } else {
    result <- do.call(ssrf_fetch_private, c(list(b), options))
    pair <- result$diagnostic
  }
  negative <- inherits(pair$value, c("ssrfr_failure", "ssrfr_refusal"))
  # Raw binding serialization also includes active field closures whose
  # bytecode changes when R compiles them. Compare all stored values and
  # separately scan the untouched serialization for private markers.
  fields <- as.list.environment(b)
  fields$state <- as.list(b$state)
  list(
    serialized = serialize(b, NULL),
    result = result,
    common = list(
      options = fake$options,
      go = fake$delivery,
      progress = fake$progress,
      queries = queries$queries,
      binding = serialize(fields, NULL),
      pair = serialize(pair, NULL),
      public = if (negative) ssrf_public_reason(pair$value)
    )
  )
}

paired_capture <- function(..., options = list(65536, 1048576, TRUE, TRUE)) {
  actual <- capture_case(options, ...)
  plain <- capture_case(NULL, ...)
  expect_identical(actual$common, plain$common)
  actual$result
}

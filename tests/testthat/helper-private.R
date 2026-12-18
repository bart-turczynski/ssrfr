# Fixed clock and synthetic loopback only. Return the entire comparable
# transcript separately from the result so capture can't hide a change.
capture_case <- function(
  options = list(65536, 1048576, TRUE),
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
  log$options <- list()
  send <- function(opts, on_body, debug, progress) {
    i <- length(log$options) + 1L
    log$options[[i]] <- opts
    if (mode == "missing") {
      return(NULL)
    }
    if (mode != "absent") {
      ip <- if (mode == "mismatch") "127.0.0.2" else "127.0.0.1"
      debug(0L, charToRaw(paste0("Trying ", ip, ":80...\n")))
    }
    connected <- i == count && mode != "exhausted"
    incoming <- if (connected) buffer else charToRaw("stale-secret")
    go <- TRUE
    if (mode == "progress") {
      go <- progress(c(0, 0), c(0, 0), function() incoming)
      log$progress <- go
    }
    if (go && connected && mode != "tls") {
      for (chunk in chunks) {
        if (mode == "deadline") {
          log$clock <- 1000
        }
        go <- on_body(chunk, function() incoming)
        log$go <- c(log$go, go)
        if (!go) break
      }
    }
    if (mode == "late") {
      log$clock <- 1000
    }
    list(
      aborted = !go || mode == "abort",
      failed = switch(mode, trace = "debug", callback = "data", NULL),
      error = if (connected) {
        switch(
          mode,
          tls = "curl_error_ssl_connect_error",
          timeout = "curl_error_operation_timedout",
          NULL
        )
      } else {
        "curl_error_couldnt_connect"
      },
      status = reported,
      headers = incoming,
      connect = if (connected) 0.1 else 0,
      method = "GET",
      http_version = "HTTP/1.1"
    )
  }
  local_mocked_bindings(
    dep_curl_transfer = send,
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
      options = log$options,
      go = log$go,
      progress = log$progress,
      queries = queries$queries,
      binding = serialize(fields, NULL),
      pair = serialize(pair, NULL),
      public = if (negative) ssrf_public_reason(pair$value)
    )
  )
}

paired_capture <- function(..., options = list(65536, 1048576, TRUE)) {
  actual <- capture_case(options, ...)
  plain <- capture_case(NULL, ...)
  expect_identical(actual$common, plain$common)
  actual$result
}

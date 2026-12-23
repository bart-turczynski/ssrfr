private_url <- "http://pinned.example.invalid/path?secret=sentinel"

# Whether `x` holds the exact string "ssrfr_observations", as the class of an
# observations object does, wherever it hides: a list, an attribute, an
# environment or a closure. It matches the string's length and bytes as
# serialize() writes them. The bare name would also match ssrfr's own source,
# which a binding's closures carry in their srcrefs under covr.
holds_observations <- function(x) {
  name <- "ssrfr_observations"
  string <- utils::tail(serialize(name, NULL), 4L + nchar(name))
  length(grepRaw(string, serialize(x, NULL), fixed = TRUE)) > 0L
}

expect_private <- function(pair) {
  expect_false(any(grepl(
    "sentinel",
    fixed = TRUE,
    capture.output({
      print(pair)
      str(pair)
      str(pair$observations)
      print(pair$observations)
    })
  )))
  expect_length(grepRaw("sentinel", serialize(pair$observations, NULL)), 0L)
  expect_false(holds_observations(pair$value))
}

run_private_case <- function(mode, capture) {
  url <- if (mode == "tls") {
    sub("http:", "https:", private_url, fixed = TRUE)
  } else {
    private_url
  }
  state <- new.env(parent = emptyenv())
  state$options <- list()
  state$clock <- 0
  n <- if (mode == "failover") 65L else 1L
  seen <- mock_answers(rep("8.8.8.8", n))
  send <- function(opts, on_body, debug, progress) {
    i <- length(state$options) + 1L
    state$options[[i]] <- opts
    port <- if (mode == "tls") 443L else 80L
    debug(0L, charToRaw(paste0("Trying 8.8.8.8:", port, "...\n")))
    status <- if (mode == "redirect") 302L else 200L
    buffer <- charToRaw(
      if (mode == "redirect") {
        "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/?sentinel\r\n\r\n"
      } else {
        "HTTP/1.1 200 OK\r\nX-Test: sentinel\r\n\r\n"
      }
    )
    error <- if (i < n) {
      "curl_error_couldnt_connect"
    } else if (mode == "tls") {
      "curl_error_ssl_connect_error"
    }
    if (mode == "timeout") {
      state$clock <- 10000
    }
    go <- !is.null(error) || on_body(charToRaw("sentinel"), function() buffer)
    state$go <- go
    list(
      aborted = !go,
      failed = NULL,
      error = error,
      status = status,
      headers = buffer,
      connect = if (i < n) 0 else 0.1,
      times = c(namelookup = 0, total = 0.2)
    )
  }
  local_mocked_bindings(
    dep_curl_transfer = send,
    now = function() 0,
    elapsed_since = function(start) state$clock
  )
  policy <- ssrf_policy(
    max_response_size = if (mode %in% c("success", "failover")) 16 else 4,
    truncate_body = mode == "cut",
    max_redirects = if (mode == "redirect") 0 else 2
  )
  if (capture) {
    prep <- ssrf_prepare_hop_diagnostic(url, policy, list())
    expect_private(prep)
    b <- prep$value
    pair <- ssrf_fetch_diagnostic(b)
    expect_private(pair)
    result <- pair$value
  } else {
    b <- ssrf_prepare_hop(url, policy, list())
    result <- ssrf_fetch(b)
  }
  list(
    common = list(
      result = result,
      options = state$options,
      go = state$go,
      queries = seen$queries,
      attempts = b$state$attempts,
      pin = b$state$pin_used
    ),
    obs = if (capture) pair$observations
  )
}

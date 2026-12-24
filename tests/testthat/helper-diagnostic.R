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
  state$clock <- 0
  n <- if (mode == "failover") 65L else 1L
  seen <- mock_answers(rep("8.8.8.8", n))
  redirects <- mode == "redirect"
  headers <- if (redirects) {
    wire("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/?sentinel\r\n\r\n")
  } else {
    wire("HTTP/1.1 200 OK\r\nX-Test: sentinel\r\n\r\n")
  }
  fake <- local_fake_transfer(function(opts, i) {
    error <- if (i < n) {
      "curl_error_couldnt_connect"
    } else if (mode == "tls") {
      "curl_error_ssl_connect_error"
    }
    transfer_script(
      headers = headers,
      body = if (is.null(error)) list(charToRaw("sentinel")),
      status = if (redirects) 302L else 200L,
      error = error,
      connect = if (i < n) 0 else 0.1,
      on_delivery = function() if (mode == "timeout") state$clock <- 10000
    )
  })
  local_mocked_bindings(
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
      options = fake$options,
      go = fake$delivery,
      queries = seen$queries,
      attempts = b$state$attempts,
      pin = b$state$pin_used
    ),
    obs = if (capture) pair$observations
  )
}

# The scripts of collector_leaks()'s attempts: each hop dials `addresses` in
# turn. The first hop redirects, and the second ends as `ending`.
leak_script <- function(ending, addresses) {
  function(opts, call) {
    up <- call %% length(addresses) == 0L
    if (call > length(addresses)) {
      leak_script_ending(ending, up)
    } else if (up) {
      to <- if (ending == "loopback") "http://127.0.0.1/" else "/b"
      leak_script_response(302L, to)
    } else {
      unconnected_script()
    }
  }
}

# An attempt of the second hop, at its last address when `up`.
leak_script_ending <- function(ending, up) {
  if (ending == "connect-timeout") {
    return(unconnected_script("curl_error_operation_timedout"))
  }
  if (!up || ending == "connect-failed") {
    return(unconnected_script())
  }
  leak_script_response(
    if (ending == "redirect-limit") 302L else 200L,
    "/b",
    more = if (ending == "response-too-large") list(raw(100)),
    error = switch(
      ending,
      "tls-failed" = "curl_error_ssl_connect_error",
      timeout = "curl_error_operation_timedout"
    )
  )
}

leak_script_response <- function(status, to, more = NULL, error = NULL) {
  transfer_script(
    headers = wire("HTTP/1.1 ", status, " X\r\nLocation: ", to, "\r\n\r\n"),
    body = c(list(charToRaw("body")), more),
    status = status,
    error = error,
    connect = 0.1
  )
}

# Runs a first hop that redirects and a second that ends as `ending`, in a
# loop as a caller writes it, with a marker in every raw collector. With
# `failover`, no hop connects at its first address. `fetch` makes a
# private pair from a binding. Returns `held`, every ordinary object and
# condition the loop yields, and `leaks`, the names of those the marker was
# found in.
collector_leaks <- function(ending, failover, fetch) {
  marker <- basename(tempfile("collector-only-"))
  create <- new_observations
  addresses <- c("8.8.8.8", "8.8.4.4")[seq_len(1L + failover)]
  mock_answers(addresses)
  log <- new.env(parent = emptyenv())
  log$held <- list()
  log$leaks <- character()
  local_mocked_bindings(
    new_observations = function() {
      obs <- create()
      obs$marker <- marker
      obs
    }
  )
  local_fake_transfer(leak_script(ending, addresses))
  # Every object so far is searched again after each step: a later hop can
  # reach an earlier binding through `from`.
  hold <- function(name, x) {
    log$held[[name]] <- x
    for (n in names(log$held)) {
      bytes <- serialize(log$held[[n]], NULL)
      if (length(grepRaw(marker, bytes, fixed = TRUE))) {
        log$leaks <- union(log$leaks, n)
      }
    }
  }
  # The ordinary half of a private pair, whose other half must hold the
  # marker: a collector without one would leak unseen.
  value <- function(pair) {
    expect_equal(pair$observations$marker, marker)
    pair$value
  }
  thrown <- function(expr) tryCatch(expr, error = identity)
  policy <- ssrf_policy(max_redirects = 1, max_response_size = 50)
  prepare <- function(url, from = NULL, use = policy) {
    request <- if (is.null(from)) list()
    ssrf_prepare_hop_diagnostic(url, use, request, from)
  }
  b <- value(prepare(private_url))
  hold("binding", b)
  hold("fetched", value(fetch(b)))
  hold("record", ssrf_hop_record(b, log$held$fetched))
  hold("spent", thrown(fetch(b)))
  hold("other url", thrown(prepare("/other", b)))
  to <- b$state$location
  hold("budget", thrown(prepare(to, b, ssrf_policy(max_redirects = 9))))
  local({
    local_mocked_bindings(check_request = function(...) stop("defect"))
    hold("defect", thrown(prepare(to, b)))
  })
  following <- value(prepare(to, b))
  hold("next", following)
  if (inherits(following, "ssrfr_binding")) {
    hold("ended", value(fetch(following)))
    hold("next record", ssrf_hop_record(following, log$held$ended))
  }
  list(held = log$held, leaks = log$leaks)
}

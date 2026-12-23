test_that("preserve rejected sets without a second lookup", {
  for (last in c("::1", "not-an-ip", "::ffff:127.0.0.1")) {
    local({
      answers <- c(rep("8.8.8.8", 64), last)
      seen <- mock_answers(answers)
      normal <- ssrf_prepare_hop(private_url, ssrf_policy(), list())
      pair <- ssrf_prepare_hop_diagnostic(private_url, ssrf_policy(), list())
      expect_identical(pair$value, normal)
      expect_identical(
        ssrf_public_reason(pair$value),
        ssrf_public_reason(normal)
      )
      expect_private(pair)
      expect_identical(seen$queries, rep(paste0(pinned_host, "."), 2))
      obs <- pair$observations
      expect_false(obs$complete)
      expect_equal(obs$omitted, 1)
      expect_equal(obs$dns$query, seen$queries[[1L]])
      expect_gte(obs$dns$seconds, 0)
      rows <- obs$dns$answers
      expect_equal(vapply(rows, function(x) x$index, integer(1)), c(1:63, 65L))
      if (last == "not-an-ip") {
        expect_false(rows[[64]]$readable)
        expect_null(rows[[1]]$decision)
      } else {
        expect_equal(rows[[64]]$decision, normal$code)
        expect_equal(rows[[1]]$decision, "admitted")
      }
    })
  }
})

test_that("discard attributes, unknown tokens and unsafe text", {
  obs <- new_observations()
  value <- structure(
    "8.8.8.8",
    names = "sentinel",
    class = "sentinel",
    extra = "sentinel"
  )
  expect_identical(obs_text(obs, value, TRUE), "8.8.8.8")
  expect_true(is.na(obs_text(obs, rawToChar(as.raw(255)))))
  expect_true(is.na(obs_token(obs, "sentinel", "pass")))
  expect_true(is.na(address_row(obs, 1L, "sentinel", NULL, NULL)$readable))
  expect_false(address_row(obs, 1L, "sentinel", FALSE, NULL)$readable)
  local_mocked_bindings(dep_curl_parse = function(url) {
    list(host = "different.invalid", scheme = "http", port = "80")
  })
  pair <- ssrf_prepare_hop_diagnostic(private_url, ssrf_policy(), list())
  expect_equal(pair$observations$agreement, "disagree")
  expect_null(pair$observations$hosts)
  expect_private(pair)
})

test_that("resolver exceptions stay private", {
  mock_answers(function(query) stop("sentinel"))
  pair <- ssrf_prepare_hop_diagnostic(private_url, ssrf_policy(), list())
  expect_equal(pair$observations$dns$result, "resolver-error")
  expect_private(pair)
})

test_that("fetch preserves requests, callback returns and outcomes", {
  for (mode in c("failover", "timeout", "tls", "redirect", "cut", "limit")) {
    plain <- run_private_case(mode, FALSE)
    got <- run_private_case(mode, TRUE)
    expect_identical(got$common, plain$common)
    if (mode == "tls") {
      expect_equal(got$common$result$cause, "tls-failed")
    }
    if (mode == "timeout") {
      expect_equal(got$common$result$cause, "timeout")
    }
    if (mode == "redirect") {
      expect_equal(got$common$result$code, "redirect-limit")
    }
    rows <- got$obs$attempts
    row <- rows[[length(rows)]]
    expect_equal(row$times[["namelookup"]], 0)
    expect_true(is.na(row$times[["handshake"]]))
    if (mode == "cut") {
      expect_equal(row$check, "decoded-bytes")
      expect_equal(row$limit, "max_response_size")
      expect_null(row$cause)
    }
    if (mode == "failover") {
      expect_equal(row$index, 65L)
      expect_s3_class(got$common$result, "ssrfr_response")
      expect_equal(row$measurement, "exact")
      expect_length(rows, 64L)
      expect_equal(got$obs$omitted, 1L)
    }
    if (mode %in% c("cut", "limit", "timeout", "redirect")) {
      expect_equal(row$observed, 8)
      expect_equal(row$retained, if (mode == "cut") 4 else 0)
      expect_equal(row$measurement, "lower-bound")
    }
  }
})

test_that("counter faults cannot stop or rescue a callback", {
  withr::local_options(list(warn = 2))
  for (fault in list(stop, warning)) {
    local({
      local_mocked_bindings(delivery_total = function(...) fault("sentinel"))
      for (mode in c("success", "cut", "timeout", "limit")) {
        got <- run_private_case(mode, TRUE)
        expect_identical(got$common, run_private_case(mode, FALSE)$common)
        expect_false(got$obs$complete)
        expect_equal(got$obs$attempts[[1]]$measurement, "unavailable")
      }
    })
  }
})

test_that("a refused redirect cannot inherit observations or reuse a binding", {
  mock_answers("8.8.8.8")
  policy <- ssrf_policy()
  prep <- ssrf_prepare_hop_diagnostic(private_url, policy, list())
  b <- prep$value
  expect_equal(prep$observations$dns$answers[[1]]$admission, "reachable")
  local_mocked_bindings(dep_curl_transfer = function(
    opts,
    on_body,
    debug,
    progress
  ) {
    debug(0L, charToRaw("Trying 8.8.8.8:80...\n"))
    headers <- "HTTP/1.1 302 OK\r\nLocation: http://127.0.0.1/?sentinel\r\n\r\n"
    list(
      aborted = FALSE,
      failed = NULL,
      error = NULL,
      status = 302L,
      headers = charToRaw(headers),
      connect = 0.1
    )
  })
  fetch <- ssrf_fetch_diagnostic(b)
  expect_private(fetch)
  expect_error(ssrf_fetch_diagnostic(b), class = "ssrfr_error_spent_binding")
  next_hop <- ssrf_prepare_hop_diagnostic(b$state$location, policy, from = b)
  expect_private(next_hop)
  expect_null(next_hop$observations$dns)
  expect_equal(next_hop$observations$literal$decision, "loopback")
  expect_null(prep$observations$attempts)
  expect_null(fetch$observations$dns)
  record <- ssrf_hop_record(b, fetch$value, record_query = "include_sensitive")
  expect_false(any(grepl("sentinel", format(record), fixed = TRUE)))
})

test_that("no attempt is synthesized after a deadline", {
  mock_answers("8.8.8.8")
  b <- ssrf_prepare_hop(private_url, ssrf_policy(), list())
  local_mocked_bindings(elapsed_since = function(start) 10000)
  pair <- ssrf_fetch_diagnostic(b)
  expect_length(pair$observations$attempts, 0L)
  expect_equal(pair$value$cause, "timeout")
})

test_that("a failed row leaves the lookup and its other answers intact", {
  mock_answers(c("8.8.8.8", "127.0.0.1"))
  original <- address_row
  local_mocked_bindings(address_row = function(obs, i, ...) {
    if (i == 1L) {
      stop("sentinel")
    }
    original(obs, i, ...)
  })
  pair <- ssrf_prepare_hop_diagnostic(private_url, ssrf_policy(), list())
  expect_private(pair)
  obs <- pair$observations
  expect_false(obs$complete)
  expect_null(obs$seconds)
  expect_equal(obs$dns$result, "refused")
  expect_true(obs$dns$answers[[1]]$unavailable)
  expect_equal(obs$dns$answers[[2]]$decision, "loopback")
})

test_that("known readings and indeterminate agreement survive", {
  prepare <- function(url) {
    ssrf_prepare_hop_diagnostic(url, ssrf_policy(), list())
  }
  expect_equal(
    prepare("gopher://example.org/")$observations$policy,
    "rejected-scheme"
  )
  obs <- prepare("http://198.18.0.1:80/")$observations
  expect_true("explicit-default-port" %in% obs$input)
  expect_equal(obs$literal$category, "benchmarking")
  local_mocked_bindings(hosts_agree = function(...) NA)
  pair <- prepare(private_url)
  expect_equal(pair$observations$agreement, "indeterminate")
  expect_null(pair$observations$hosts)
})

test_that("failed literal reads cannot confirm the address", {
  local_mocked_bindings(dep_raddr_pton = function(...) stop("sentinel"))
  pair <- ssrf_prepare_hop_diagnostic("http://8.8.8.8/", ssrf_policy(), list())
  expect_false(pair$observations$complete)
  expect_true(is.na(pair$observations$literal$readable))
  expect_true(is.na(pair$observations$literal$address))
})

test_that("the original redirect reading survives canonicalization", {
  obs <- new_observations()
  policy <- ssrf_policy()
  hop <- parse_hop(
    "http://0177.0.0.1/",
    policy,
    base = private_url,
    base_scheme = "http",
    obs = obs
  )
  finding <- host_policy(hop, policy, obs)
  expect_equal(finding$code, "numeric-literal")
  expect_true(any(obs$received %in% numeric_literal_shapes))
})

test_that("a binding never serializes the private collector", {
  marker <- basename(tempfile("diagnostic-only-"))
  create <- new_observations
  local_mocked_bindings(
    new_observations = function() {
      obs <- create()
      obs$marker <- marker
      obs
    },
    dep_curl_transfer = function(...) stop("no transfer")
  )
  mock_answers("8.8.8.8")
  prep <- ssrf_prepare_hop_diagnostic(private_url, ssrf_policy(), list())
  expect_equal(prep$observations$marker, marker)
  b <- prep$value
  expect_length(grepRaw(marker, serialize(b, NULL)), 0L)
  fetched <- ssrf_fetch_diagnostic(b)
  expect_equal(fetched$observations$marker, marker)
  expect_length(grepRaw(marker, serialize(b, NULL)), 0L)
  expect_length(grepRaw(marker, serialize(fetched$value, NULL)), 0L)
})

# Runs a first hop that redirects and a second that ends as `ending`, in a
# loop as a caller writes it, with a marker in every raw collector. With
# `failover`, no hop connects at its first address. `fetch` is either private
# fetch. Returns `held`, every ordinary object and condition the loop yields,
# and `leaks`, the names of those the marker was found in.
collector_leaks <- function(ending, failover, fetch) {
  marker <- basename(tempfile("collector-only-"))
  create <- new_observations
  addresses <- c("8.8.8.8", "8.8.4.4")[seq_len(1L + failover)]
  mock_answers(addresses)
  calls <- 0L
  local_mocked_bindings(
    new_observations = function() {
      obs <- create()
      obs$marker <- marker
      obs
    },
    dep_curl_transfer = function(opts, on_body, debug, progress) {
      calls <<- calls + 1L
      hop <- (calls - 1L) %/% length(addresses) + 1L
      i <- (calls - 1L) %% length(addresses) + 1L
      debug(0L, charToRaw(paste0("Trying ", addresses[[i]], ":80...\n")))
      last <- hop == 2L
      up <- i == length(addresses) && !(last && ending == "connect-failed")
      status <- if (!last || ending == "redirect-limit") 302L else 200L
      to <- if (!last && ending == "loopback") "http://127.0.0.1/" else "/b"
      headers <- charToRaw(paste0(
        "HTTP/1.1 ",
        status,
        " X\r\nLocation: ",
        to,
        "\r\n\r\n"
      ))
      go <- !up || on_body(charToRaw("body"), function() headers)
      if (up && last && ending == "response-too-large") {
        go <- on_body(raw(100), function() headers)
      }
      list(
        aborted = !go,
        failed = NULL,
        error = if (!up) {
          "curl_error_couldnt_connect"
        } else if (last) {
          switch(
            ending,
            "tls-failed" = "curl_error_ssl_connect_error",
            timeout = "curl_error_operation_timedout"
          )
        },
        status = if (up) status else 0L,
        headers = if (up) headers else raw(),
        connect = if (up) 0.1 else 0
      )
    }
  )
  held <- list()
  leaks <- character()
  # Every object so far is searched again after each step: a later hop can
  # reach an earlier binding through `from`.
  hold <- function(name, x) {
    held[[name]] <<- x
    for (n in names(held)) {
      if (length(grepRaw(marker, serialize(held[[n]], NULL), fixed = TRUE))) {
        leaks <<- union(leaks, n)
      }
    }
  }
  thrown <- function(expr) tryCatch(expr, error = identity)
  policy <- ssrf_policy(max_redirects = 1, max_response_size = 50)
  prepare <- function(url, from = NULL, use = policy) {
    request <- if (is.null(from)) list()
    ssrf_prepare_hop_diagnostic(url, use, request, from)
  }
  first <- prepare(private_url)
  # The marker is where the search must find it: in the private half.
  expect_equal(first$observations$marker, marker)
  b <- first$value
  hold("binding", b)
  hold("fetched", fetch(b))
  hold("record", ssrf_hop_record(b, held$fetched))
  hold("spent", thrown(fetch(b)))
  hold("other url", thrown(prepare("/other", b)))
  to <- b$state$location
  hold("budget", thrown(prepare(to, b, ssrf_policy(max_redirects = 9))))
  local({
    local_mocked_bindings(check_request = function(...) stop("defect"))
    hold("defect", thrown(prepare(to, b)))
  })
  hold("next", prepare(to, b)$value)
  if (inherits(held[["next"]], "ssrfr_binding")) {
    hold("ended", fetch(held[["next"]]))
    hold("next record", ssrf_hop_record(held[["next"]], held$ended))
  }
  list(held = held, leaks = leaks)
}

test_that("no redirect or failover path lets the raw collector out", {
  fetches <- list(
    function(b) ssrf_fetch_diagnostic(b)$value,
    function(b) ssrf_fetch_private(b, 100, 100, TRUE)$diagnostic$value
  )
  endings <- c(
    "response",
    "loopback",
    "redirect-limit",
    "connect-failed",
    "tls-failed",
    "timeout",
    "response-too-large"
  )
  for (ending in endings) {
    for (failover in c(FALSE, TRUE)) {
      for (fetch in fetches) {
        got <- collector_leaks(ending, failover, fetch)
        expect_identical(got$leaks, character())
        # Each path was the one meant.
        held <- got$held
        expect_equal(held$fetched$status, 302L)
        expect_length(held$binding$state$attempts, 1L + failover)
        expect_s3_class(held$spent, "ssrfr_error_spent_binding")
        expect_s3_class(held[["other url"]], "ssrfr_error_invalid_from")
        expect_s3_class(held$budget, "ssrfr_error_budget_change")
        expect_equal(conditionMessage(held$defect), "defect")
        if (ending == "loopback") {
          expect_equal(held[["next"]]$code, "loopback")
        } else {
          state <- held[["next"]]$state
          expect_equal(state$outcome, ending)
          expect_length(state$attempts, 1L + failover)
        }
      }
    }
  }
})

test_that("the leak check finds observations but not ssrfr's own source", {
  mock_answers("8.8.8.8")
  pair <- ssrf_prepare_hop_diagnostic(private_url, ssrf_policy(), list())
  obs <- pair$observations
  b <- pair$value
  expect_false(holds_observations(b))
  leaks <- list(
    list(b, obs),
    structure(list(), extra = obs),
    list2env(list(obs = obs), parent = emptyenv()),
    local(function() held, list2env(list(held = obs), parent = baseenv()))
  )
  for (leak in leaks) {
    expect_true(holds_observations(leak))
  }
  # As under covr: a closure whose srcref holds the source text.
  source <- 'function() {\n  # class = "ssrfr_observations"\n  NULL\n}'
  traced <- eval(parse(text = source, keep.source = TRUE), baseenv())
  expect_gt(length(grepRaw("ssrfr_observations", serialize(traced, NULL))), 0L)
  expect_false(holds_observations(traced))
})

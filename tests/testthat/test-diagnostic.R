test_that("preserve rejected sets without a second lookup", {
  skip_on_cran()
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
  skip_on_cran()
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
  skip_on_cran()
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
  local_fake_transfer(transfer_script(
    headers = wire(
      "HTTP/1.1 302 OK\r\nLocation: http://127.0.0.1/?sentinel\r\n\r\n"
    ),
    status = 302L
  ))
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

# #38: a token ssrfr does not know makes the observations incomplete.
test_that("a token rurl documents leaves the observations complete", {
  skip_on_cran()
  policy <- ssrf_policy(allow_ports = c(80, 443, 8080), allow_userinfo = TRUE)
  has <- function(url, token) {
    obs <- ssrf_prepare_hop_diagnostic(url, policy, list())$observations
    expect_true(token %in% obs$input, label = paste(url, "keeps", token))
    expect_true(obs$complete, label = paste(url, "is complete"))
  }
  has("http://8.8.8.8:8080/", "non-default-port")
  has("http://8.8.8.8/%zz", "invalid-URL-unit")
  has("http://8.8.8.8/%2e/x", "encoded-dot-segment")
  has("http://8.8.8.8/a%2Fb", "encoded-reserved-path-byte")
  has("http://8.8.8.8\\x", "invalid-reverse-solidus")
  has(" http://8.8.8.8/", "leading-trailing-stripped")
  has("http://u@8.8.8.8/", "invalid-credentials")
  # A refused hop keeps them too.
  mock_answers("10.0.0.5")
  has("http://a_b.example/", "domain-std3-violation")
})

test_that("ssrfr knows every token of the installed rurl", {
  # An upstream release may add one.
  skip_on_cran()
  tokens <- getFromNamespace(".URL_DIAGNOSTICS", "rurl")
  expect_type(tokens, "character")
  expect_gt(length(tokens), 30L)
  expect_identical(setdiff(tokens, rurl_diagnostics), character())
  expect_identical(anyDuplicated(rurl_diagnostics), 0L)
})

test_that("failed literal reads cannot confirm the address", {
  # raddr answers the host agreement check's two calls and fails after them.
  pton <- dep_raddr_pton
  calls <- new.env(parent = emptyenv())
  calls$n <- 0L
  local_mocked_bindings(dep_raddr_pton = function(text) {
    calls$n <- calls$n + 1L
    if (calls$n <= 2L) pton(text) else stop("sentinel")
  })
  pair <- ssrf_prepare_hop_diagnostic("http://8.8.8.8/", ssrf_policy(), list())
  expect_false(pair$observations$complete)
  expect_true(is.na(pair$observations$literal$readable))
  expect_true(is.na(pair$observations$literal$address))
})

# §6.9: a check never reached, and a reading that failed, are two states.
test_that("a refusal keeps the readings made before it, and no others", {
  observed <- function(url) {
    pair <- ssrf_prepare_hop_diagnostic(url, ssrf_policy(), list())
    sort(setdiff(names(pair$observations), c("complete", "omitted")))
  }
  expect_identical(observed("gopher://example.org/"), c("policy", "syntax"))
  parsed <- c(
    "agreement",
    "hosts",
    "input",
    "is_ip",
    "policy",
    "syntax",
    "tokens_omitted",
    "wire"
  )
  expect_identical(observed("http://u@example.org/"), parsed)
  expect_identical(
    observed("http://127.0.0.1/"),
    sort(c(parsed, "literal"))
  )
  local_mocked_bindings(read_rurl_parse = function(url) NULL)
  pair <- ssrf_prepare_hop_diagnostic(
    "http://example.org/",
    ssrf_policy(),
    list()
  )
  expect_identical(pair$value$detail$check, "syntax")
  expect_identical(pair$observations$is_ip, NA)
  expect_null(pair$observations$wire)
  expect_null(pair$observations$agreement)
})

test_that("a fault in one group of a preparation loses only that group", {
  local_mocked_bindings(observe_agreement = function(...) stop("sentinel"))
  pair <- ssrf_prepare_hop_diagnostic(
    "http://127.0.0.1/",
    ssrf_policy(),
    list()
  )
  expect_private(pair)
  expect_identical(pair$value$code, "loopback")
  expect_false(pair$observations$complete)
  expect_null(pair$observations$agreement)
  expect_identical(pair$observations$syntax, "pass")
  expect_identical(pair$observations$literal$decision, "loopback")
})

# §2.5: the observations are built on the hop's time, so slow ones use it up.
test_that("a preparation's observations count against total_timeout", {
  mock_answers("8.8.8.8")
  clock <- new.env(parent = emptyenv())
  clock$at <- 0
  original <- address_row
  local_mocked_bindings(
    now = function() clock$at,
    elapsed_since = function(start) clock$at - start,
    address_row = function(...) {
      clock$at <- clock$at + 2
      original(...)
    }
  )
  prepare <- function(limit) {
    policy <- ssrf_policy(total_timeout = limit)
    ssrf_prepare_hop_diagnostic(private_url, policy, list())
  }
  expect_identical(prepare(1)$value$cause, "timeout")
  expect_identical(prepare(3)$value$budget$elapsed, 2)
})

test_that("a clock that fails around the lookup costs only the duration", {
  seen <- mock_answers("8.8.8.8")
  for (fault in list(stop, warning)) {
    local({
      calls <- new.env(parent = emptyenv())
      calls$n <- 0L
      local_mocked_bindings(
        now = function() {
          calls$n <- calls$n + 1L
          if (calls$n == 2L) fault("sentinel") else 0
        },
        elapsed_since = function(start) 0
      )
      policy <- ssrf_policy()
      pair <- ssrf_prepare_hop_diagnostic(private_url, policy, list())
      expect_private(pair)
      expect_s3_class(pair$value, "ssrfr_binding")
      expect_false(pair$observations$complete)
      expect_null(pair$observations$dns$seconds)
      expect_identical(pair$observations$dns$result, "validated")
    })
  }
  expect_length(seen$queries, 2L)
})

test_that("the original redirect reading survives canonicalization", {
  obs <- new_observations()
  policy <- ssrf_policy()
  hop <- parse_hop(
    "http://0177.0.0.1/",
    policy,
    base = private_url,
    base_scheme = "http"
  )
  checks <- check_hop(hop, policy)
  observe_preparation(obs, hop, checks)
  expect_equal(checks$finding$code, "numeric-literal")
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

test_that("no redirect or failover path lets the raw collector out", {
  skip_on_cran()
  fetches <- list(
    diagnostic = ssrf_fetch_diagnostic,
    private = function(b) ssrf_fetch_private(b, 100, 100, TRUE)$diagnostic
  )
  endings <- c(
    "response",
    "loopback",
    "redirect-limit",
    "connect-failed",
    "connect-timeout",
    "tls-failed",
    "timeout",
    "response-too-large"
  )
  for (ending in endings) {
    for (failover in c(FALSE, TRUE)) {
      for (name in names(fetches)) {
        got <- collector_leaks(ending, failover, fetches[[name]])
        case <- paste(ending, name, if (failover) "failover")
        expect_identical(got$leaks, character(), info = case)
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
          cause <- if (ending == "connect-timeout") "timeout" else ending
          expect_equal(state$outcome, cause)
          expect_length(state$attempts, 1L + failover)
          if (startsWith(ending, "connect-")) {
            check <- held$ended$detail$check
            expect_equal(check, "failover-exhausted")
          }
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

test_that("a transfer with no phase times still reports its connect time", {
  for (connect in list(0.1, c(connect = 0.1), c(other = 0.1))) {
    times <- attempt_times(list(connect = connect))
    expect_identical(times[["connect"]], 0.1)
    expect_true(is.na(times[["total"]]))
  }
})

test_that("an error of the preparation names the function that was called", {
  url <- "http://127.0.0.1/"
  policy <- ssrf_policy()
  unfetched <- ssrf_prepare_hop("https://8.8.8.8/", policy, list())
  spent <- ssrf_prepare_hop("https://8.8.8.8/", policy, list())
  set_state(
    spent,
    fetchable = FALSE,
    fetched = TRUE,
    outcome = "response",
    status = 302L,
    location = "/next",
    location_count = 1L
  )
  other_budget <- ssrf_policy(max_redirects = 1)
  cases <- list(
    list("invalid_argument", 1, policy, list()),
    list("invalid_argument", url, "policy", list()),
    list("invalid_argument", url, policy),
    list("invalid_argument", url, policy, list(body = 42)),
    list("invalid_argument", url, policy, from = "from"),
    list("invalid_request", url, policy, list(method = "HEAD", body = "a")),
    list("invalid_from", url, policy, from = unfetched),
    list("invalid_from", "/other", policy, from = spent),
    list("budget_change", "/next", other_budget, from = spent)
  )
  for (case in cases) {
    plain <- tryCatch(do.call(ssrf_prepare_hop, case[-1L]), error = identity)
    private <- tryCatch(
      do.call(ssrf_prepare_hop_diagnostic, case[-1L]),
      error = identity
    )
    expect_s3_class(plain, paste0("ssrfr_error_", case[[1L]]))
    expect_identical(conditionCall(plain), quote(ssrf_prepare_hop()))
    expect_identical(
      conditionCall(private),
      quote(ssrf_prepare_hop_diagnostic())
    )
    # Nothing else of the error differs.
    private$call <- plain$call
    expect_identical(private, plain)
  }
  # An error of another function, raised in an argument, keeps its name.
  err <- expect_error(
    ssrf_prepare_hop_diagnostic(url, ssrf_policy(allow_ports = 0), list()),
    class = "ssrfr_error_invalid_policy"
  )
  expect_identical(conditionCall(err), quote(ssrf_policy()))
})

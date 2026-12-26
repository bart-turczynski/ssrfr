# Misuse conditions (ssrfr-v1.md §6.6).

test_that("every misuse kind has the class vector §6.6 names", {
  classes <- ssrf_vocabulary("condition_classes")
  for (i in seq_len(nrow(classes))) {
    cond <- new_ssrfr_error(classes$kind[i], "message", fn = "ssrf_policy")
    expect_s3_class(
      cond,
      c(classes$class[i], "ssrfr_error", "error", "condition"),
      exact = TRUE
    )
    expect_identical(cond$kind, classes$kind[i])
    expect_identical(conditionMessage(cond), "message")
  }
  expect_identical(
    classes$class,
    paste0("ssrfr_error_", classes$kind)
  )
})

test_that("a condition records the bare function name, not the call", {
  cond <- new_ssrfr_error("invalid_policy", "message", fn = "ssrf_policy")
  expect_identical(conditionCall(cond), quote(ssrf_policy()))
  expect_null(conditionCall(new_ssrfr_error("invalid_argument", "message")))
})

test_that("a signaled condition is caught by its kind and by its parent", {
  expect_error(
    abort_ssrfr("spent_binding", "spent", fn = "ssrf_fetch"),
    class = "ssrfr_error_spent_binding"
  )
  expect_error(
    abort_ssrfr("budget_change", "budget", fn = "ssrf_prepare_hop"),
    class = "ssrfr_error"
  )
})

# §2.2's print rule (SSRF-cihouhkl): no condition shows a URL's query. A
# message quotes no value (§2.3), so each exported class, raised by a call
# handed a URL whose query holds a secret, shows neither the secret nor the
# URL in its message, its print or its call.
test_that("no condition shows the query of a URL its call was given", {
  skip_if_no_webfakes()
  web <- local_redirect_server()
  port <- web$get_port()
  mock_answers("127.0.0.1")
  secret <- "SECRET123"
  policy <- loopback_policy(port, max_redirects = 5)
  url <- pinned_url(port, paste0("/a?code=", secret))
  location <- paste0("/echo?code=", secret)
  b <- ssrf_prepare_hop(
    pinned_url(port, paste0("/r/302?to=", utils::URLencode(location, TRUE))),
    policy,
    request = list()
  )
  expect_identical(ssrf_fetch(b)$status, 302L)
  expect_identical(b$state$location, location)
  caught <- function(expr) tryCatch(expr, error = identity)
  conditions <- list(
    caught(ssrf_policy(deny_hosts = url)),
    caught(ssrf_prepare_hop(url, policy, request = list(method = "GE T"))),
    caught(ssrf_prepare_hop(paste0(location, "x"), policy, from = b)),
    caught(ssrf_fetch(b)),
    caught(ssrf_prepare_hop(location, loopback_policy(port), from = b)),
    caught(ssrf_prepare_hop(url, "policy", request = list())),
    caught(ssrf_inspect_url(url, policy = "policy")),
    caught(ssrf_fetch_chain(url, policy, list(), records = NA)),
    caught(ssrf_hop_record(b, "outcome"))
  )
  classes <- ssrf_vocabulary("condition_classes")$class
  raised <- vapply(conditions, function(cond) class(cond)[[1L]], character(1))
  expect_setequal(raised, classes)
  for (cond in conditions) {
    shown <- c(
      conditionMessage(cond),
      utils::capture.output(print(cond)),
      deparse(conditionCall(cond))
    )
    label <- class(cond)[[1L]]
    expect_false(any(grepl(secret, shown, fixed = TRUE)), label = label)
    expect_false(any(grepl("code=", shown, fixed = TRUE)), label = label)
  }
})

test_that("an unknown kind is refused", {
  expect_error(new_ssrfr_error("invalid_url", "message"), "unknown")
  expect_error(
    new_ssrfr_error(c("invalid_policy", "invalid_from"), "m"),
    "unknown"
  )
})

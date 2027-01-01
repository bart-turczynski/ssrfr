# A caller's value may carry a name, a class or another attribute, as
# `cfg["method"]` does. The arguments below read it as the
# plain value (plain(), R/utils.R): the outcome is the same object, so nothing
# later can take the two for different values. No network I/O.

# `x` with each kind of attribute. Only text gets the class "glue": the methods
# of that package, once a test has loaded it, make text of anything else.
dressed <- function(x) {
  added <- if (is.character(x)) "glue" else "cfg"
  forms <- list(
    named = stats::setNames(x, rep("cfg", length(x))),
    classed = structure(x, class = c(added, class(x))),
    asis = I(x),
    matrix = matrix(x, nrow = 1L),
    other = structure(x, comment = "from a file")
  )
  # CRAN's run takes the two a caller is most likely to pass.
  if (on_cran()) forms[c("named", "classed")] else forms
}

# Expects `f` to give for `x` in each of those forms what it gives for `x`.
expect_same <- function(x, f, ...) {
  want <- f(x, ...)
  forms <- dressed(x)
  for (kind in names(forms)) {
    label <- paste(kind, deparse(x)[[1L]])
    expect_identical(f(forms[[kind]], ...), want, label = label)
  }
}

test_that("plain() drops every attribute and keeps the value", {
  text <- "b\u00fccher"
  expect_same(text, function(x) c(plain(x), Encoding(plain(x))))
  expect_identical(plain(text), text)
  expect_same(as.raw(1:3), plain)
  expect_null(attributes(plain(structure(1:2, dim = 2L, class = "a"))))
})

test_that("a policy field is stored as the plain value", {
  skip_on_cran()
  values <- list(
    allow_schemes = "https",
    allow_ports = c(443, 8443),
    deny_hosts = c("a.example", ".b.example"),
    allow_hosts = "metadata",
    deny_ranges = "93.184.216.0/24",
    allow_ranges = "10.0.0.0/8",
    allow_userinfo = TRUE,
    max_redirects = 3,
    connect_timeout = 2,
    total_timeout = 9,
    max_response_size = 100,
    max_header_bytes = 100,
    max_header_fields = 10,
    max_url_length = 100,
    user_agent = "agent/1",
    truncate_body = TRUE,
    allow_downgrade = TRUE,
    allow_provider_endpoints = "169.254.169.254"
  )
  expect_setequal(names(values), names(formals(ssrf_policy)))
  for (field in names(values)) {
    expect_same(values[[field]], function(x) {
      policy <- do.call(ssrf_policy, stats::setNames(list(x), field))
      expect_null(attributes(policy[[field]]))
      policy[[field]]
    })
  }
})

test_that("a request plan is kept as plain values", {
  mock_answers("93.184.216.34")
  plan <- function(x, field) {
    request <- list(
      method = "POST",
      headers = c(`X-A` = "1", `X-B` = "2"),
      body = "a=1"
    )
    request[[field]] <- x
    ssrf_prepare_hop("http://name.example/", ssrf_policy(), request)$request
  }
  expect_same("POST", plan, "method")
  expect_same("a=1", plan, "body")
  expect_same(charToRaw("a=1"), plan, "body")
  expect_same(c("X-A", "X-B"), plan, "carry")
  # A header field's own name is the one attribute that says something.
  value <- structure("1", class = "glue", comment = "from a file")
  want <- c(`X-A` = "1")
  expect_identical(plan(list(`X-A` = value), "headers")$headers, want)
  classed <- structure(want, class = "glue", comment = "from a file")
  expect_identical(plan(classed, "headers")$headers, want)

  # A HEAD request with a body is an error in every form.
  for (method in dressed("HEAD")) {
    expect_error(
      plan(method, "method"),
      class = "ssrfr_error_invalid_request"
    )
  }
})

test_that("a method with a name is turned into GET by a redirect", {
  mock_answers("93.184.216.34")
  after <- function(method, status, url) {
    from <- ssrf_prepare_hop(
      "http://name.example/a",
      ssrf_policy(),
      request = list(method = method, body = if (method != "HEAD") "a=1")
    )
    set_state(
      from,
      fetchable = FALSE,
      fetched = TRUE,
      status = status,
      location = url,
      location_count = 1L,
      outcome = "response"
    )
    hop <- ssrf_prepare_hop(url, ssrf_policy(), from = from)
    list(hop$request, hop$redirect)
  }
  all <- !on_cran()
  for (url in c("/b", if (all) "http://other.example/b")) {
    for (status in c(302L, if (all) c(301L, 303L, 307L))) {
      for (method in c("POST", if (all) c("PUT", "HEAD"))) {
        expect_same(method, after, status, url)
      }
    }
  }
  hop <- after(c(method = "POST"), 302L, "/b")
  expect_identical(hop[[1L]]$method, "GET")
  expect_null(hop[[1L]]$body)
  expect_identical(hop[[2L]]$method, c(from = "POST", to = "GET"))
})

test_that("a URL with a name or a class is the plain URL", {
  seen <- mock_answers("93.184.216.34")
  prepare <- function(url) {
    hop <- ssrf_prepare_hop(url, ssrf_policy(), list())
    list(hop$url, hop$origin)
  }
  expect_same("http://name.example/a?b=1#c", prepare)
  if (!on_cran()) {
    expect_same("http://b\u00fccher.example/", prepare)
  }
  refused <- function(url) ssrf_prepare_hop(url, ssrf_policy(), list())$code
  expect_same("http://127.0.0.1/", refused)

  inspect <- function(url, ...) ssrf_inspect_url(url, ...)
  expect_same("http://name.example/", inspect)
  expect_same("/latest", inspect, base = "http://169.254.169.254/a")
  with_base <- function(base) ssrf_inspect_url("/latest", base = base)
  expect_same("http://169.254.169.254/a", with_base)
})

test_that("a layer with a name resolves the host, as the plain one does", {
  seen <- mock_answers("127.0.0.1")
  inspect <- function(layer) {
    before <- length(seen$queries)
    result <- ssrf_inspect_url("http://name.example/", layer = layer)
    list(result, length(seen$queries) - before)
  }
  expect_same("L0", inspect)
  expect_same("L1", inspect)
  result <- inspect(c(layer = "L1"))
  expect_identical(result[[1L]]$code, "loopback")
  expect_identical(result[[2L]], 1L)
})

test_that("a record's query choice and a domain may carry attributes", {
  skip_on_cran()
  url <- "http://127.0.0.1/a?token=1"
  record <- function(record_query) {
    refused <- ssrf_prepare_hop(url, ssrf_policy(), list())
    ssrf_hop_record(NULL, refused, record_query)
  }
  chained <- function(record_query) {
    ssrf_fetch_chain(url, ssrf_policy(), list(), TRUE, record_query)
  }
  for (choice in c("omit", "include_sensitive")) {
    expect_same(choice, record)
    expect_same(choice, chained)
  }
  expect_same("reason_codes", ssrf_vocabulary)
})

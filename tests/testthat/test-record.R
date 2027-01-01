# The hop record (ssrfr-v1.md §2.5, §6.1, §6.8; SSRF-lejbcwtz): the builder
# on scripted bindings and outcomes, with no network I/O. An address host
# needs no resolution, so ssrf_prepare_hop() binds it offline; set_state()
# then records what ssrf_fetch() would have. The chain through a real server
# is test-chain.R's.

# A query secret that must never reach a print, an error or a default record.
secret <- "s3cret"

# A binding for `url`, spent as a fetch that ended with `outcome` would
# leave it (§2.5), and that outcome: a response of `status` by default.
spent_hop <- function(
  url = paste0("https://93.184.216.34/data?page=2&token=", secret),
  policy = ssrf_policy(),
  status = 200L,
  location = NULL,
  from = NULL
) {
  b <- if (is.null(from)) {
    ssrf_prepare_hop(url, policy, request = list())
  } else {
    ssrf_prepare_hop(url, policy, from = from)
  }
  set_state(
    b,
    fetchable = FALSE,
    fetched = TRUE,
    status = status,
    location = location,
    location_count = if (is.null(location)) 0L else 1L,
    outcome = "response",
    pin_used = b$pin,
    attempts = paste(b$pin, "connected"),
    accept_encoding = "gzip"
  )
  b
}

response_of <- function(status) {
  structure(
    list(status = status, headers = character(), body = raw()),
    class = "ssrfr_response"
  )
}

# §6.1: the field names are API, pinned at every level.
test_that("a record's field names are pinned at every level", {
  b1 <- spent_hop(status = 302L, location = "https://93.184.216.35/next")
  b2 <- spent_hop("https://93.184.216.35/next", from = b1)
  rec <- ssrf_hop_record(b2, response_of(200L))
  expect_s3_class(rec, "ssrfr_hop_record", exact = TRUE)
  expect_named(
    rec,
    c(
      "hop",
      "url",
      "origin",
      "address",
      "pin_used",
      "attempts",
      "status",
      "redirect",
      "downgrade",
      "result",
      "code",
      "cause",
      "check",
      "accept_encoding"
    )
  )
  expect_named(rec$origin, c("scheme", "host", "port"))
  expect_named(
    rec$redirect,
    c("from_hop", "status", "cross_origin", "method", "body_dropped", "dropped")
  )
  expect_named(rec$redirect$method, c("from", "to"))
  # A plain list: no environment, no binding.
  expect_false(any(vapply(rec, is.environment, logical(1))))

  refused <- ssrf_fetch_chain(
    "http://127.0.0.1/",
    ssrf_policy(),
    request = list(),
    records = TRUE
  )
  expect_s3_class(refused, "ssrfr_chain_result", exact = TRUE)
  expect_named(refused, c("result", "chain"))
})

test_that("a fetched hop records its binding's facts and connected address", {
  b1 <- spent_hop(status = 302L, location = "https://93.184.216.35/next")
  rec1 <- ssrf_hop_record(b1, response_of(302L))
  expect_identical(rec1$hop, 1L)
  expect_identical(rec1$url, "https://93.184.216.34/data")
  expect_identical(
    rec1$origin,
    list(scheme = "https", host = "93.184.216.34", port = 443L)
  )
  # Records contain network facts: the address the fetch connected to.
  expect_identical(rec1$pin_used, "93.184.216.34")
  expect_identical(rec1$attempts, "93.184.216.34 connected")
  expect_identical(rec1$accept_encoding, "gzip")
  expect_identical(rec1$address, NA_character_)
  expect_identical(rec1$status, 302L)
  expect_null(rec1$redirect)
  expect_false(rec1$downgrade)
  expect_identical(rec1$result, "response")
  expect_identical(rec1$code, NA_character_)
  expect_identical(rec1$cause, NA_character_)
  expect_identical(rec1$check, NA_character_)

  b2 <- spent_hop("https://93.184.216.35/next", from = b1)
  rec2 <- ssrf_hop_record(b2, response_of(200L))
  expect_identical(rec2$hop, 2L)
  expect_identical(rec2$redirect, b2$redirect)
  expect_identical(rec2$redirect$from_hop, 1L)
  expect_true(rec2$redirect$cross_origin)
})

test_that("a fetch-side failure records its cause, check and attempts", {
  b <- ssrf_prepare_hop(
    "http://93.184.216.34/",
    ssrf_policy(),
    request = list()
  )
  endings <- "93.184.216.34 connect-failed"
  set_state(
    b,
    fetchable = FALSE,
    outcome = "connect-failed",
    attempts = endings
  )
  failure <- new_ssrf_failure(
    "connect-failed",
    1L,
    host = "93.184.216.34",
    url = b$url,
    detail = list(step = 10L, check = "failover-exhausted", attempts = endings)
  )
  rec <- ssrf_hop_record(b, failure)
  expect_identical(rec$result, "failure")
  expect_identical(rec$cause, "connect-failed")
  expect_identical(rec$code, NA_character_)
  expect_identical(rec$check, "failover-exhausted")
  expect_identical(rec$pin_used, NA_character_)
  expect_identical(rec$attempts, endings)
  expect_identical(rec$status, NA_integer_)
  expect_identical(rec$origin$scheme, "http")
  # No connection opened, so no request was sent: no value, as no pin.
  expect_identical(rec$accept_encoding, NA_character_)
})

# SSRF-odvnbocc: the record reads the Accept-Encoding the fetch kept when the
# connection opened. A value ssrfr never sends proves the record copies the
# binding's state.
test_that("a record's accept_encoding is the value the binding kept", {
  b <- spent_hop()
  set_state(b, accept_encoding = "kept-on-connect")
  rec <- ssrf_hop_record(b, response_of(200L))
  expect_identical(rec$accept_encoding, "kept-on-connect")
})

# Ratified choice 4: a hop ssrf_prepare_hop() ended has no binding and no
# connection; its record still exists, with the binding fields NA.
test_that("a hop refused or failed at prepare records without a binding", {
  url <- paste0("http://169.254.169.254/latest/?token=", secret)
  refused <- ssrf_prepare_hop(url, ssrf_policy(), request = list())
  rec <- ssrf_hop_record(NULL, refused)
  expect_identical(
    unclass(rec),
    list(
      hop = 1L,
      url = "http://169.254.169.254/latest/",
      origin = list(
        scheme = NA_character_,
        host = "169.254.169.254",
        port = NA_integer_
      ),
      address = "169.254.169.254",
      pin_used = NA_character_,
      attempts = character(),
      status = NA_integer_,
      redirect = NULL,
      downgrade = NA,
      result = "refusal",
      code = "cloud-metadata",
      cause = NA_character_,
      check = NA_character_,
      accept_encoding = NA_character_
    )
  )

  failed <- new_ssrf_failure(
    "unresolvable",
    2L,
    host = "gone.example",
    url = paste0("https://gone.example/x?code=", secret),
    detail = list(step = 7L, check = "resolver")
  )
  rec <- ssrf_hop_record(NULL, failed)
  expect_identical(rec$hop, 2L)
  expect_identical(rec$result, "failure")
  expect_identical(rec$cause, "unresolvable")
  expect_identical(rec$check, "resolver")
  expect_identical(rec$url, "https://gone.example/x")
  expect_identical(rec$origin$host, "gone.example")
  expect_identical(rec$address, NA_character_)
  expect_identical(rec$downgrade, NA)

  # An outcome whose URL was withheld, or that names no host.
  bare <- new_ssrf_refusal(
    "parse",
    1L,
    url = "not a url",
    detail = list(step = 1L)
  )
  rec <- ssrf_hop_record(NULL, bare)
  expect_identical(rec$url, NA_character_)
  expect_identical(rec$origin$host, NA_character_)
})

# A refused or failed hop's record names the URL a binding would have held.
# The outcome's own `url` is a display form: percent-escapes decoded, a hint
# after an internationalized host.
test_that("a hop ended at prepare records the URL a binding would hold", {
  skip_on_cran()
  urls <- c(
    "http://b\u00fccher.example/latest?token=s3cret",
    "http://b\u00fccher.example:8080/a%2Fb/%C3%A9?q=%23%26%3F",
    "http://xn--bcher-kva.example/",
    "http://b\u00fccher.example",
    "http://plain.example/caf\u00e9/%7Euser?x=caf\u00e9",
    "http://plain.example/a%20%20[host: x.example]?b=1",
    "http://b\u00fccher.example/?b=%20%20%5Bhost%3A%20xn--bcher-kva.example%5D",
    "http://plain.example/%3Fnot=query",
    "http://u:pw@plain.example/p?q=1#frag"
  )
  policy <- ssrf_policy(allow_ports = c(80L, 8080L), allow_userinfo = TRUE)
  prepare <- function(url, answer) {
    mock_answers(answer)
    ssrf_prepare_hop(url, policy, request = list())
  }
  for (url in urls) {
    bound <- prepare(url, "93.184.216.34")
    refused <- prepare(url, "10.0.0.5")
    failed <- prepare(url, character())
    expect_s3_class(bound, "ssrfr_binding")
    expect_s3_class(refused, "ssrfr_refusal")
    expect_s3_class(failed, "ssrfr_failure")
    for (query in c("omit", "include_sensitive")) {
      want <- record_url(bound$url, query)
      expect_false(is.na(want), label = url)
      expect_false(grepl("pw|frag", want), label = url)
      for (ended in list(refused, failed)) {
        expect_identical(
          ssrf_hop_record(NULL, ended, record_query = query)$url,
          want,
          label = paste(url, query)
        )
      }
    }
  }
})

test_that("a chain records an internationalized host it refuses", {
  mock_answers("10.0.0.5")
  record <- function(url, query) {
    out <- ssrf_fetch_chain(url, ssrf_policy(), list(), TRUE, query)
    expect_identical(out$chain[[1L]]$origin$host, "xn--bcher-kva.example")
    shown <- c(format(out), format(out$chain[[1L]]))
    expect_false(any(grepl("s3cret", shown, fixed = TRUE)))
    out$chain[[1L]]$url
  }
  want <- "http://xn--bcher-kva.example/latest"
  url <- "http://b\u00fccher.example/latest"
  expect_identical(record(url, "omit"), want)
  expect_identical(record(url, "include_sensitive"), want)
  url <- paste0(url, "?token=s3cret")
  want_query <- paste0(want, "?token=s3cret")
  expect_identical(record(url, "omit"), want)
  expect_identical(record(url, "include_sensitive"), want_query)
})

# A URL over the length limit is refused before it is resolved, so the record
# reads the one received.
test_that("a hop refused for its length records the URL it was given", {
  policy <- ssrf_policy(max_url_length = 60)
  long <- strrep("a", 60)
  record <- function(url, from = NULL) {
    request <- if (is.null(from)) list()
    refused <- ssrf_prepare_hop(url, policy, request = request, from = from)
    expect_identical(refused$detail$check, "length")
    ssrf_hop_record(NULL, refused)$url
  }
  url <- paste0("http://b\u00fccher.example/%7Eu/", long)
  want <- paste0("http://xn--bcher-kva.example/%7Eu/", long)
  expect_identical(record(url), want)
  expect_identical(record(url, spent_hop(status = 302L, location = url)), want)
  # A reference to the page's own host names none by itself.
  starts <- c("/", "https:/2024/", "https:2024/", "//b.example/")
  for (url in paste0(starts, long)) {
    from <- spent_hop(status = 302L, location = url)
    expect_identical(record(url, from), NA_character_, label = url)
  }
})

# A URL no parser may see, and a Location that did not resolve, have none.
test_that("a hop with no URL to parse records none", {
  bytes <- "http://plain.example/\xff"
  Encoding(bytes) <- "bytes"
  expect_identical(record_url(bytes, "omit"), NA_character_)
  refused <- ssrf_prepare_hop(bytes, ssrf_policy(), request = list())
  expect_identical(ssrf_hop_record(NULL, refused)$url, NA_character_)
  from <- spent_hop(status = 302L, location = "http://[::1/")
  refused <- ssrf_prepare_hop("http://[::1/", ssrf_policy(), from = from)
  expect_s3_class(refused, "ssrfr_refusal")
  expect_identical(ssrf_hop_record(NULL, refused)$url, NA_character_)
})

# Ratified choice 3: the query is omitted by default and kept only under
# record_query = "include_sensitive"; userinfo and the fragment never are.
test_that("the query is omitted by default and kept only on request", {
  url <- paste0("https://u:pw@93.184.216.34/a/b?page=2&token=", secret, "#frag")
  b <- spent_hop(url, policy = ssrf_policy(allow_userinfo = TRUE))
  # The request is made with the full URL: the binding keeps the query.
  expect_match(b$url, secret, fixed = TRUE)
  rec <- ssrf_hop_record(b, response_of(200L))
  expect_identical(rec$url, "https://93.184.216.34/a/b")
  expect_identical(
    ssrf_hop_record(b, response_of(200L), record_query = "omit"),
    rec
  )
  kept <- ssrf_hop_record(
    b,
    response_of(200L),
    record_query = "include_sensitive"
  )
  expect_identical(
    kept$url,
    paste0("https://93.184.216.34/a/b?page=2&token=", secret)
  )

  refused <- ssrf_prepare_hop(
    paste0("http://10.0.0.1:8080/p?token=", secret),
    ssrf_policy(),
    request = list()
  )
  expect_identical(ssrf_hop_record(NULL, refused)$url, "http://10.0.0.1:8080/p")
  expect_identical(
    ssrf_hop_record(NULL, refused, "include_sensitive")$url,
    paste0("http://10.0.0.1:8080/p?token=", secret)
  )

  for (bad in list("all", NA_character_, 1, c("omit", "omit"), NULL)) {
    expect_error(
      ssrf_hop_record(b, response_of(200L), record_query = bad),
      class = "ssrfr_error_invalid_argument"
    )
  }
})

# §2.2's print rule: retention and printing are separate. Even a record
# that keeps its query never prints it, nor a userinfo or a fragment.
test_that("print and format never show the query, even one a record keeps", {
  url <- paste0("https://u:pw@93.184.216.34/a?token=", secret, "#frag")
  b <- spent_hop(url, policy = ssrf_policy(allow_userinfo = TRUE))
  kept <- ssrf_hop_record(b, response_of(200L), "include_sensitive")
  shown <- c(format(kept), utils::capture.output(print(kept)))
  for (s in c(secret, "token", "pw", "frag")) {
    expect_false(any(grepl(s, shown, fixed = TRUE)), label = s)
  }
  expect_true(any(grepl("?<query withheld>", shown, fixed = TRUE)))

  refused <- ssrf_prepare_hop(
    paste0("http://10.0.0.1/p?token=", secret),
    ssrf_policy(),
    request = list()
  )
  chained <- ssrf_fetch_chain(
    paste0("http://10.0.0.1/p?token=", secret),
    ssrf_policy(),
    request = list(),
    records = TRUE,
    record_query = "include_sensitive"
  )
  expect_identical(chained$result, refused)
  expect_match(chained$chain[[1L]]$url, secret, fixed = TRUE)
  shown <- c(format(chained), utils::capture.output(print(chained)))
  expect_false(any(grepl(secret, shown, fixed = TRUE)))
  # An outcome's URL can keep a fragment; a chain result's print drops it.
  for (tail in c("#access_token=", "?q=1#access_token=")) {
    fragment <- ssrf_fetch_chain(
      paste0("http://10.0.0.1/p", tail, secret),
      ssrf_policy(),
      request = list(),
      records = TRUE,
      record_query = "include_sensitive"
    )
    shown <- c(format(fragment), utils::capture.output(print(fragment)))
    expect_false(any(grepl(secret, shown, fixed = TRUE)), label = tail)
    expect_false(any(grepl("access_token", shown, fixed = TRUE)), label = tail)
  }
  expect_identical(
    format(chained)[c(1:2, length(format(chained)) - 1:0)],
    c(
      "<ssrfr_chain_result> (1 hop)",
      "  result:",
      "  chain:",
      "    hop 1: refusal private, http://10.0.0.1/p?<query withheld>"
    )
  )
  expect_identical(
    format(kept),
    c(
      "<ssrfr_hop_record> (hop 1, response)",
      "  status: 200",
      "  url: https://93.184.216.34/a?<query withheld>",
      "  origin: https://93.184.216.34:443",
      "  pin: 93.184.216.34",
      "  attempts: 93.184.216.34 connected",
      "  downgrade: FALSE",
      "  accept-encoding: gzip"
    )
  )
})

test_that("the builder refuses a pair that does not belong together", {
  bad <- function(binding, outcome) {
    err <- expect_error(
      ssrf_hop_record(binding, outcome),
      class = "ssrfr_error_invalid_argument"
    )
    # A message quotes no value (§2.3), so no query either.
    expect_false(grepl(secret, conditionMessage(err), fixed = TRUE))
  }
  b <- spent_hop()
  ok <- response_of(200L)
  # Not an outcome.
  bad(b, list(status = 200L))
  bad(NULL, "refused")
  # A response, or an outcome of ssrf_fetch(), needs its binding.
  bad(NULL, ok)
  fetch_side <- new_ssrf_refusal(
    "redirect-limit",
    1L,
    url = b$url,
    detail = list(step = 13L)
  )
  bad(NULL, fetch_side)
  # An outcome of ssrf_prepare_hop() names no step past 8.
  bad(NULL, new_ssrf_failure("timeout", 1L))
  # A binding that is not one, or not yet fetched.
  bad(list(state = list()), ok)
  fresh <- ssrf_prepare_hop(
    "https://93.184.216.34/",
    ssrf_policy(),
    request = list()
  )
  bad(fresh, ok)
  # An outcome of another status, class, hop, code or step.
  bad(b, response_of(404L))
  bad(b, fetch_side)
  set_state(b, outcome = "redirect-limit", fetched = FALSE)
  bad(b, ok)
  bad(b, new_ssrf_refusal("redirect-limit", 2L, detail = list(step = 13L)))
  bad(b, new_ssrf_refusal("redirect-limit", 1L, detail = list(step = 8L)))
  bad(b, new_ssrf_failure("timeout", 1L, detail = list(step = 10L)))
  expect_identical(ssrf_hop_record(b, fetch_side)$code, "redirect-limit")
})

# §2.5: the binding's top-level `downgrade`, TRUE only for an https to http
# hop that allow_downgrade admitted.
test_that("a binding flags an https to http hop allow_downgrade admitted", {
  open <- ssrf_policy(allow_downgrade = TRUE)
  b1 <- spent_hop(
    "https://93.184.216.34/",
    policy = open,
    status = 302L,
    location = "http://93.184.216.35/"
  )
  expect_false(b1$downgrade)
  b2 <- spent_hop(
    "http://93.184.216.35/",
    policy = open,
    status = 302L,
    location = "https://93.184.216.34/end",
    from = b1
  )
  expect_true(b2$downgrade)
  expect_true(ssrf_hop_record(b2, response_of(302L))$downgrade)
  b3 <- ssrf_prepare_hop("https://93.184.216.34/end", open, from = b2)
  expect_false(b3$downgrade)
  # Without the flag the hop is refused, so no binding ever says TRUE.
  refused <- ssrf_prepare_hop("http://93.184.216.35/", ssrf_policy(), from = b1)
  expect_identical(refused$code, "downgrade")
})

# Text from outside (ssrfr#42). The bytes of a string are checked before R
# converts them: enc2utf8() writes a byte it can't convert as the text "<ff>",
# in R 4.1 and in a C session, and that text would pass every later check. So
# the same bytes come to the same answer on every R version. No test here makes
# a DNS query: the resolver is a tripwire.

test_that("is_text() reads the bytes in the encoding they are marked with", {
  each_odd_string(function(x, name, text) {
    expect_identical(is_text(x), text, label = name)
  })
  expect_identical(is_text(c("a", "\xff", NA)), c(TRUE, FALSE, TRUE))
  expect_identical(is_text(character()), logical())
})

test_that("as_utf8() converts text and keeps the bytes of the rest", {
  each_odd_string(function(x, name, text) {
    got <- as_utf8(x)
    if (text) {
      expect_identical(charToRaw(got), charToRaw(enc2utf8(x)), label = name)
      expect_false(is_bytes(got), label = name)
      expect_true(validUTF8(got), label = name)
    } else {
      expect_identical(charToRaw(got), charToRaw(x), label = name)
      expect_true(is_bytes(got), label = name)
    }
  })
  # Names, order and NA are kept.
  x <- c(a = "\xff", b = NA, c = "c")
  expect_named(as_utf8(x), c("a", "b", "c"))
  expect_identical(is.na(as_utf8(x)), c(a = FALSE, b = TRUE, c = FALSE))
})

test_that("an address that is not text is a parse refusal, silently", {
  local_mocked_bindings(
    dep_nslookup = function(query) stop("resolver called")
  )
  policy <- ssrf_policy()
  places <- list(
    c("http://93.184.216.34/", ""),
    c("http://93.184.216.34/?q=", "&b=1"),
    c("http://93.184.216.34/#", ""),
    c("http://user", "@93.184.216.34/")
  )
  each_odd_string(function(x, name, text) {
    for (place in places) {
      url <- between(place[[1L]], x, place[[2L]])
      label <- paste0(place[[1L]], ": ", name)
      expect_no_warning(seen <- ssrf_inspect_url(url), message = NULL)
      expect_no_warning(
        hop <- ssrf_prepare_hop(url, policy, request = list()),
        message = NULL
      )
      expect_identical(identical(seen$code, "parse"), !text, label = label)
      if (text) {
        next
      }
      expect_identical(seen$detail$check, "syntax", label = label)
      expect_s3_class(hop, "ssrfr_refusal")
      expect_identical(hop$code, "parse", label = label)
      # Nothing shows the bytes.
      withheld <- "<withheld: not a parseable URL>"
      expect_identical(seen$url, withheld, label = label)
      expect_identical(hop$url, withheld, label = label)
    }
  })
})

test_that("a host that is not text is a parse refusal", {
  local_mocked_bindings(dep_nslookup = function(query) "93.184.216.34")
  each_odd_string(function(x, name, text) {
    # A noncharacter is text, but no host.
    if (name %in% c("a noncharacter", "a noncharacter, C session")) {
      text <- FALSE
    }
    url <- between("http://b", x, ".example/")
    hop <- ssrf_prepare_hop(url, ssrf_policy(), request = list())
    expect_identical(inherits(hop, "ssrfr_binding"), text, label = name)
    expect_identical(hop$code, if (!text) "parse", label = name)
  })
  # The same letter in either encoding is the same host.
  hosts <- lapply(
    list(marked(c(0xc3, 0xa9), "UTF-8"), marked(0xe9, "latin1")),
    function(x) {
      url <- between("http://b", x, ".example/")
      ssrf_prepare_hop(url, ssrf_policy(), request = list())$origin$host
    }
  )
  expect_identical(hosts, list("xn--b-bga.example", "xn--b-bga.example"))
})

test_that("a base or a reference that is not text is a parse refusal", {
  base <- "http://93.184.216.34/"
  each_odd_string(function(x, name, text) {
    code <- if (text) NA_character_ else "parse"
    seen <- ssrf_inspect_url("/a", base = between(base, x))
    expect_identical(seen$code, code, label = name)
    expect_identical(seen$detail$check, if (!text) "base", label = name)
    seen <- ssrf_inspect_url(between("/", x), base = base)
    expect_identical(seen$code, code, label = name)
    expect_identical(seen$detail$check, if (!text) "resolution", label = name)
  })
})

# What rurl or curl would answer decides nothing: neither is asked. Each still
# reads the good string beside the bad one, such as the base of a reference.
test_that("no parser reads a string that is not text", {
  seen <- new.env(parent = emptyenv())
  seen$read <- character()
  watch <- function(parser) {
    force(parser)
    function(...) {
      seen$read <- c(seen$read, ...)
      parser(...)
    }
  }
  local_mocked_bindings(
    dep_rurl_verdicts = watch(dep_rurl_verdicts),
    dep_rurl_parse = watch(dep_rurl_parse),
    dep_rurl_serialize = watch(dep_rurl_serialize),
    dep_rurl_resolve = watch(dep_rurl_resolve),
    dep_rurl_diagnostics = watch(dep_rurl_diagnostics),
    dep_rurl_format = watch(dep_rurl_format),
    dep_curl_parse = watch(dep_curl_parse)
  )
  good <- "http://93.184.216.34/"
  ssrf_inspect_url("/a", base = good)
  expect_true(all(c("/a", good) %in% seen$read))
  for (encoding in c("UTF-8", "bytes")) {
    byte <- marked(0xff, encoding)
    seen$read <- character()
    expect_identical(ssrf_inspect_url(between(good, byte))$code, "parse")
    expect_identical(seen$read, character())
    for (pair in list(
      list(between("/", byte), good),
      list("/a", between(good, byte)),
      list(between(good, byte), between(good, byte))
    )) {
      code <- ssrf_inspect_url(pair[[1L]], base = pair[[2L]])$code
      expect_identical(code, "parse")
    }
    expect_true(all(validUTF8(seen$read) & !is_bytes(seen$read)))
  }
})

# The Location a binding recorded is prepared as it was recorded: text, or
# marked "bytes" and refused.
test_that("a recorded Location that is not text is a parse refusal", {
  policy <- ssrf_policy()
  recorded <- function(location) {
    b <- ssrf_prepare_hop("http://93.184.216.34/", policy, request = list())
    set_state(
      b,
      fetchable = FALSE,
      fetched = TRUE,
      outcome = "response",
      status = 302L,
      location_count = 1L,
      location = location
    )
    b
  }
  each_odd_string(function(x, name, text) {
    location <- between("/", x)
    hop <- ssrf_prepare_hop(location, policy, from = recorded(location))
    expect_identical(inherits(hop, "ssrfr_binding"), text, label = name)
    expect_identical(hop$code, if (!text) "parse", label = name)
  })
})

test_that("a policy entry that is not text is a construction error", {
  fields <- list(
    deny_hosts = c("b", ".example"),
    allow_hosts = c(".b", ".example"),
    allow_schemes = c("http", ""),
    allow_ranges = c("10.0.0.0/8", ""),
    allow_provider_endpoints = c("169.254.169.254", "")
  )
  each_odd_string(function(x, name, text) {
    for (field in names(fields)) {
      around <- fields[[field]]
      entry <- between(around[[1L]], x, around[[2L]])
      out <- tryCatch(
        do.call(ssrf_policy, stats::setNames(list(entry), field)),
        condition = identity
      )
      label <- paste(field, name)
      if (!text) {
        expect_s3_class(out, "ssrfr_error_invalid_policy")
        expect_match(
          conditionMessage(out),
          paste0("`", field, "[1]` is not valid text"),
          fixed = TRUE,
          label = label
        )
      } else if (
        endsWith(field, "_hosts") && !grepl("noncharacter", name, fixed = TRUE)
      ) {
        expect_s3_class(out, "ssrfr_policy")
      } else {
        expect_s3_class(out, "ssrfr_error_invalid_policy")
      }
    }
  })
})

# A user agent may hold any byte but a control (§5.3), text or not.
test_that("a user agent is checked and kept byte by byte", {
  each_odd_string(function(x, name, text) {
    agent <- between("a/1 ", x)
    kept <- ssrf_policy(user_agent = agent)$user_agent
    expect_identical(charToRaw(kept), charToRaw(agent), label = name)
    for (control in c("\r", "\n", "\r\n", "\x01", "\x7f")) {
      expect_error(
        ssrf_policy(user_agent = between("a/1 ", x, paste0(control, "b"))),
        class = "ssrfr_error_invalid_policy",
        label = name
      )
    }
  })
})

test_that("a body that is not text is sent as the bytes it has", {
  each_odd_string(function(x, name, text) {
    body <- between("b", x)
    b <- ssrf_prepare_hop(
      "http://93.184.216.34/",
      ssrf_policy(),
      request = list(method = "POST", body = body)
    )
    sent <- charToRaw(if (text) enc2utf8(body) else body)
    expect_identical(b$request$body, sent, label = name)
  })
})

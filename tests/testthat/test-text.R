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

# What a conversion makes of such a byte depends on the platform (ssrfr#44).
# Code page 20127 of Windows is US-ASCII too, under another locale name.
test_that("only ASCII is text without a mark in a session of ASCII", {
  skip_on_cran()
  check <- function() {
    for (byte in 0x80:0xff) {
      x <- marked(c(0x61, byte), "unknown")
      expect_false(is_text(x), label = as.hexmode(byte))
      expect_identical(charToRaw(as_utf8(x)), charToRaw(x))
    }
    expect_true(is_text("a1"))
    for (bytes in list(0xb1, 0x80, c(0xc3, 0xb1))) {
      host <- between("http://127.0.0.", marked(bytes, "unknown"), "/")
      expect_identical(ssrf_inspect_url(host)$code, "parse")
      expect_error(
        ssrf_policy(
          deny_hosts = between("a", marked(bytes, "unknown"), ".com")
        ),
        class = "ssrfr_error_invalid_policy"
      )
    }
    # With its mark, the same letter is text in every session.
    expect_identical(
      ssrf_policy(deny_hosts = "espa\u00f1a.com")$deny_hosts,
      "xn--espaa-rta.com"
    )
  }
  has <- in_locale("C", function() {
    # In a C session no conversion is even asked.
    local_mocked_bindings(converts_whole = function(string) stop("asked"))
    check()
  })
  expect_true(has)
  in_locale("English_United States.20127", check)
})

test_that("a session of another encoding reads its own letters", {
  # A letter in the session's encoding and in UTF-8.
  o <- list(0xf6, c(0xc3, 0xb6))
  tse <- list(0xf6, c(0xd1, 0x86))
  letters <- list(
    "pl_PL.ISO8859-2" = o,
    "pl_PL.iso88592" = o,
    "tr_TR.ISO8859-9" = o,
    "tr_TR.iso88599" = o,
    "ru_RU.CP1251" = tse,
    "Polish_Poland.1250" = o,
    "Russian_Russia.1251" = tse,
    "Japanese_Japan.932" = list(c(0x82, 0xa0), c(0xe3, 0x81, 0x82))
  )
  has <- vapply(
    names(letters),
    function(locale) {
      in_locale(locale, function() {
        letter <- letters[[locale]]
        x <- marked(c(0x62, letter[[1L]]), "unknown")
        expect_true(is_text(x), label = locale)
        expect_identical(
          charToRaw(as_utf8(x)),
          as.raw(c(0x62, letter[[2L]])),
          label = locale
        )
      })
    },
    NA
  )
  skip_if(!any(has), "no session of another encoding")
})

# R 4.1 on Linux reads the bytes 80 to 9f as control characters there, if
# nothing marks them.
test_that("a Latin-1 session reads a string as if it were marked", {
  names <- c("en_US.ISO8859-1", "en_US.iso88591", "English_United States.1252")
  has <- vapply(
    names,
    in_locale,
    NA,
    code = function() {
      for (mark in c("unknown", "latin1")) {
        letter <- marked(c(0x61, 0x9a), mark)
        utf8 <- as_utf8(letter)
        expect_identical(charToRaw(utf8), as.raw(c(0x61, 0xc5, 0xa1)))
        expect_true(is_bytes(as_utf8(marked(c(0x61, 0x81), mark))))
      }
      expect_identical(as_utf8("a\u0161"), "a\u0161")
    }
  )
  skip_if(!any(has), "no Latin-1 session")
})

# R converts such a string too, and the result looks like text.
test_that("what a session's conversion would change is not text", {
  refused <- function(x, label) {
    expect_false(is_text(x), label = label)
    expect_identical(charToRaw(as_utf8(x)), charToRaw(x), label = label)
  }
  # No character of ISO 8859-7, and none of US-ASCII.
  none <- list("el_GR.ISO8859-7" = 0xff, "en_US.US-ASCII" = 0xb1)
  has <- vapply(
    names(none),
    function(locale) {
      in_locale(locale, function() {
        refused(marked(c(0x61, none[[locale]]), "unknown"), locale)
      })
    },
    NA
  )
  # Shift-JIS has a yen sign where ASCII has "\\", and an overline for "~". Some
  # systems read ASCII there, and the string is then text with both kept.
  for (locale in c("ja_JP.SJIS", "ja_JP.SHIFT_JIS", "Japanese_Japan.932")) {
    has[[locale]] <- in_locale(locale, function() {
      x <- marked(c(0x5c, 0x82, 0xa0, 0x7e), "unknown")
      if (is_text(x)) {
        kept <- as.raw(c(0x5c, 0xe3, 0x81, 0x82, 0x7e))
        expect_identical(charToRaw(as_utf8(x)), kept, label = locale)
      } else {
        refused(x, locale)
      }
      expect_true(is_text("\\~"), label = locale)
    })
  }
  skip_if(!any(has), "no session of another encoding")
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
  skip_on_cran()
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
  skip_on_cran()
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
  skip_on_cran()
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
  skip_on_cran()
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

# The request plan's own answers (§2.3): a header value is text or bytes the
# caller marked as such, sent as it is, and everything else in the plan is
# ASCII. No condition quotes what the caller wrote.
plan_outcome <- function(request, policy = ssrf_policy()) {
  tryCatch(
    ssrf_prepare_hop("http://93.184.216.34/", policy, request = request),
    condition = identity
  )
}

test_that("a header value is text, or bytes marked as such", {
  each_odd_string(function(x, name, text) {
    value <- between("v", x)
    admitted <- text || is_bytes(x)
    sent <- charToRaw(if (text) enc2utf8(value) else value)
    forms <- list(c("X-A" = value), list("X-A" = value))
    for (headers in forms) {
      out <- plan_outcome(list(headers = headers))
      if (admitted) {
        expect_s3_class(out, "ssrfr_binding")
        expect_identical(charToRaw(out$request$headers[["X-A"]]), sent)
      } else {
        expect_s3_class(out, "ssrfr_error_invalid_request")
        expect_match(
          conditionMessage(out),
          "`request$headers[1]` has a value that is not valid text",
          fixed = TRUE,
          label = name
        )
      }
    }
  })
})

# What is checked is what is sent, whatever a class makes of the vector.
test_that("a class of the headers has no say in what is sent", {
  hides <- function(x, i) "ok"
  registerS3method("[[", "ssrfr_test_hides", hides, baseenv())
  headers <- structure(c("X-A" = "v\r\nX-B: 1"), class = "ssrfr_test_hides")
  expect_identical(headers[[1L]], "ok")
  out <- plan_outcome(list(headers = headers))
  expect_s3_class(out, "ssrfr_error_invalid_request")
  headers <- structure(c("X-A" = "v"), class = "ssrfr_test_hides")
  out <- plan_outcome(list(headers = headers))
  expect_identical(out$request$headers, c("X-A" = "v"))
})

test_that("CR and LF are found in every header value", {
  skip_on_cran()
  breaks <- c("\r\n", "\r", "\n")
  each_odd_string(function(x, name, text) {
    for (at in breaks) {
      values <- list(
        after = between("v", x, paste0(at, "b")),
        before = between(paste0("v", at), x),
        last = between("v", x, at),
        first = between(at, x)
      )
      for (place in names(values)) {
        out <- plan_outcome(list(headers = c("X-A" = values[[place]])))
        label <- paste(name, place, encodeString(at))
        expect_s3_class(out, "ssrfr_error_invalid_request")
        expect_match(
          conditionMessage(out),
          "`request$headers[1]` has a value containing CR or LF",
          fixed = TRUE,
          label = label
        )
      }
    }
  })
})

test_that("a field name, a method and a nomination are read byte by byte", {
  skip_on_cran()
  each_odd_string(function(x, name, text) {
    ascii <- identical(charToRaw(x), charToRaw("a"))
    headers <- stats::setNames("v", between("X", x))
    out <- plan_outcome(list(headers = headers))
    expect_identical(inherits(out, "ssrfr_binding"), ascii, label = name)
    # A field name outside ASCII before and after one that is refused.
    for (request in list(
      list(headers = c(headers, "X-B" = "1")),
      list(headers = c("X-B" = "1", headers)),
      list(method = between("M", x)),
      list(headers = c("X-B" = "1"), carry = between("X-B", x)),
      list(headers = c("X-B" = "1"), carry = c("X-B", between("X", x)))
    )) {
      out <- plan_outcome(request)
      if (ascii && is.null(request$carry)) {
        expect_s3_class(out, "ssrfr_binding")
      } else {
        expect_s3_class(out, "ssrfr_error_invalid_request")
      }
    }
  })
  # A line break at the end is part of the string.
  for (end in c("\n", "\r", "\r\n")) {
    for (request in list(
      list(headers = stats::setNames("v", paste0("X-A", end))),
      list(method = paste0("GET", end)),
      list(headers = c("X-A" = "v"), carry = paste0("X-A", end))
    )) {
      expect_s3_class(plan_outcome(request), "ssrfr_error_invalid_request")
    }
  }
})

# A redirect hop checks the plan it inherits again, so bytes stay as they are.
test_that("a redirect hop keeps the bytes of the header it inherits", {
  policy <- ssrf_policy()
  value <- marked(c(0x76, 0xff), "bytes")
  b <- ssrf_prepare_hop(
    "http://93.184.216.34/",
    policy,
    request = list(headers = c("X-A" = value))
  )
  set_state(
    b,
    fetchable = FALSE,
    fetched = TRUE,
    outcome = "response",
    status = 302L,
    location_count = 1L,
    location = "/next"
  )
  hop <- ssrf_prepare_hop("/next", policy, from = b)
  expect_identical(hop$request$headers, c("X-A" = value))
  expect_identical(charToRaw(hop$request$headers[["X-A"]]), charToRaw(value))
})

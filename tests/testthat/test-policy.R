# Policy fields and construction validation (ssrfr-v1.md §5.3), with hostname
# rules normalized as §5.0 says.

expect_invalid_policy <- function(...) {
  expect_error(ssrf_policy(...), class = "ssrfr_error_invalid_policy")
}

test_that("the default policy builds with every §5.3 default", {
  p <- ssrf_policy()
  expect_s3_class(p, "ssrfr_policy")
  expect_named(
    p,
    c(
      "allow_schemes",
      "allow_ports",
      "deny_hosts",
      "allow_hosts",
      "deny_ranges",
      "allow_ranges",
      "allow_userinfo",
      "max_redirects",
      "connect_timeout",
      "total_timeout",
      "max_response_size",
      "max_header_bytes",
      "max_header_fields",
      "max_url_length",
      "user_agent",
      "truncate_body",
      "allow_downgrade",
      "allow_provider_endpoints"
    )
  )
  expect_identical(p$allow_schemes, c("http", "https"))
  expect_identical(p$allow_ports, c(80L, 443L))
  expect_identical(p$deny_hosts, character())
  expect_identical(p$allow_hosts, character())
  expect_identical(p$deny_ranges, character())
  expect_identical(p$allow_ranges, character())
  expect_false(p$allow_userinfo)
  expect_identical(p$max_redirects, 20)
  expect_identical(p$connect_timeout, 3)
  expect_identical(p$total_timeout, 30)
  expect_identical(p$max_response_size, 10 * 1024^2)
  expect_identical(p$max_header_bytes, 16 * 1024)
  expect_identical(p$max_header_fields, 128)
  expect_identical(p$max_url_length, 8000)
  # SSRF-pnzhhlve: truncation is opt-in.
  expect_false(p$truncate_body)
})

test_that("the default user agent is assembled from DESCRIPTION", {
  version <- as.character(utils::packageVersion("ssrfr"))
  expect_identical(
    ssrf_policy()$user_agent,
    paste0("ssrfr/", version, " (+https://gitlab.com/bart-turczynski/ssrfr)")
  )
})

test_that("an empty or missing entry is a construction error", {
  expect_invalid_policy(deny_hosts = "")
  expect_invalid_policy(allow_hosts = c("example.com", NA))
  expect_invalid_policy(deny_ranges = "")
  expect_invalid_policy(allow_ranges = NA_character_)
  expect_invalid_policy(allow_schemes = "")
})

test_that("an entry padded with whitespace is a construction error", {
  expect_invalid_policy(deny_hosts = " example.com")
  expect_invalid_policy(allow_hosts = "example.com\t")
  expect_invalid_policy(deny_hosts = "example.com\u00a0")
  expect_invalid_policy(deny_ranges = " 10.0.0.0/8")
  expect_invalid_policy(allow_ranges = "10.0.0.0/8\n")
  expect_invalid_policy(allow_schemes = "https ")
})

test_that("an entry joining several values is a construction error", {
  expect_invalid_policy(deny_hosts = "com, ru")
  expect_invalid_policy(deny_hosts = "com,ru")
  expect_invalid_policy(allow_hosts = "a.example b.example")
  expect_invalid_policy(deny_ranges = "10.0.0.0/8;192.168.0.0/16")
  expect_invalid_policy(allow_ranges = "10.0.0.0/8,::1/128")
  expect_invalid_policy(allow_schemes = "http,https")
})

test_that("an invalid hostname rule is a construction error", {
  skip_on_cran()
  expect_invalid_policy(deny_hosts = "*.corp")
  expect_invalid_policy(deny_hosts = "api.*.corp")
  # Nor is one that is a star only once the name is read.
  for (star in c("%2A", "%2a", "\uff0a", "%EF%BC%8A")) {
    for (rule in paste0(c("", ".", "api."), star, ".corp")) {
      expect_invalid_policy(deny_hosts = rule)
      expect_invalid_policy(allow_hosts = rule)
    }
  }
  # A separator joins two names, also when it is one only once the name is read.
  for (separator in c(
    ",",
    ";",
    "%2c",
    "%2C",
    "%3b",
    "%3B",
    "\uff0c",
    "\uff1b"
  )) {
    for (rule in paste0(c("com", ".corp"), separator, c("ru", ""))) {
      expect_invalid_policy(deny_hosts = rule)
      expect_invalid_policy(allow_hosts = rule)
    }
  }
  # Nor has a hostname any other punctuation that a URL's host may have.
  for (mark in strsplit("!\"$&'()+=`{}~", "", fixed = TRUE)[[1]]) {
    expect_invalid_policy(deny_hosts = paste0("a", mark, "b.example"))
  }
  expect_invalid_policy(deny_hosts = ".")
  expect_invalid_policy(deny_hosts = "example.com:80")
  expect_invalid_policy(deny_hosts = "example.com/path")
  expect_invalid_policy(deny_hosts = "user@example.com")
  expect_invalid_policy(deny_hosts = "https://example.com/")
  expect_invalid_policy(deny_hosts = "a.b?c")
  expect_invalid_policy(deny_hosts = "a#b")
  expect_invalid_policy(deny_hosts = "a|b")
  expect_invalid_policy(deny_hosts = "1.2.3.08")
  expect_invalid_policy(allow_hosts = "10.0.0.1")
  expect_invalid_policy(allow_hosts = "[::1]")
  expect_invalid_policy(allow_hosts = "0x7f.1")
  expect_invalid_policy(deny_hosts = 1)
})

test_that("a hostname rule may have an underscore", {
  p <- ssrf_policy(deny_hosts = c("_dmarc.example", ".my_host.example"))
  expect_identical(p$deny_hosts, c("_dmarc.example", ".my_host.example"))
})

# §5.0: a rule is matched in its A-label form. A rule WHATWG reads as a host
# that is only the root dot, however it is spelled, has none.
test_that("a rule whose host is only the root dot has no A-label form", {
  for (rule in c("..", ".%2e", "。", ".。")) {
    expect_error(
      ssrf_policy(deny_hosts = rule),
      regexp = "has no IDNA A-label form",
      class = "ssrfr_error_invalid_policy",
      label = rule
    )
  }
})

# §5: a rule that can match no host is a fail-open for a deny list, so a rule
# with an empty label, or an `xn--` label that is not a genuine A-label (§5.0),
# is a construction error. One trailing root dot is not an empty label.
test_that("a rule with an empty label is a construction error", {
  skip_on_cran()
  # U+3002, U+FF0E and U+FF61 map to `.` (UTS #46), as `%2e` decodes to it.
  rules <- c(
    "evil.com..",
    "a..",
    "...",
    "a..b",
    "..a",
    ".a..b",
    "a.%2e",
    "a%2e%2eb",
    "a\u3002\u3002b",
    "a\uff0e\uff0eb",
    "a\uff61\uff61b",
    "evil.com\u3002\uff61"
  )
  for (field in c("deny_hosts", "allow_hosts")) {
    for (rule in rules) {
      expect_error(
        do.call(ssrf_policy, stats::setNames(list(rule), field)),
        regexp = "has an empty label",
        class = "ssrfr_error_invalid_policy",
        label = paste(field, rule)
      )
    }
  }
  expect_identical(
    ssrf_policy(deny_hosts = "evil.com.")$deny_hosts,
    "evil.com"
  )
  expect_identical(
    ssrf_policy(deny_hosts = "evil.com\u3002")$deny_hosts,
    "evil.com"
  )
})

# IDNA mapping drops ignored code points (U+00AD, U+200B, U+034F), so a label
# of them alone is empty once mapped, and a first label of them would turn an
# exact rule into a subdomain rule (`.internal` reopening the built-in
# metadata names). Whichever check rurl's version trips, the rule is refused.
test_that("a label empty once IDNA drops ignored code points is refused", {
  rules <- c(
    "a.\u00ad.b",
    "a.\u034f.com",
    ".\u00ad.com",
    "\u00ad.internal",
    "\u200b.evil.com"
  )
  for (field in c("deny_hosts", "allow_hosts")) {
    for (rule in rules) {
      expect_error(
        do.call(ssrf_policy, stats::setNames(list(rule), field)),
        class = "ssrfr_error_invalid_policy",
        label = paste(field, encodeString(rule))
      )
    }
  }
  # An ignored code point inside a label is dropped, not refused.
  expect_identical(
    ssrf_policy(deny_hosts = "ev\u00adil.com")$deny_hosts,
    "evil.com"
  )
})

test_that("a rule with a false A-label is a construction error", {
  rules <- c("xn--", "xn--a", "XN--a.com", ".xn--abc-.com", "a.xn--.b")
  for (field in c("deny_hosts", "allow_hosts")) {
    for (rule in rules) {
      expect_error(
        do.call(ssrf_policy, stats::setNames(list(rule), field)),
        regexp = "is not a genuine A-label",
        class = "ssrfr_error_invalid_policy",
        label = paste(field, rule)
      )
    }
  }
  expect_identical(
    ssrf_policy(deny_hosts = "XN--BCHER-KVA.example")$deny_hosts,
    "xn--bcher-kva.example"
  )
})

test_that("a rule whose labels rurl cannot report is a construction error", {
  local_mocked_bindings(dep_rurl_diagnostics = function(url) NA_character_)
  expect_error(
    ssrf_policy(deny_hosts = "example.com"),
    regexp = "labels could not be checked",
    class = "ssrfr_error_invalid_policy"
  )
})

# SSRF-gtpebxfi: `deny_hosts = "evil.com.."` built, stored `evil.com.`, and
# let `http://evil.com/` through to resolution. The policy now never exists,
# and the rule written as intended refuses the host before resolution.
test_that("a mistyped deny rule cannot leave its host unrefused", {
  seen <- mock_answers("93.184.216.34")
  expect_error(
    ssrf_policy(deny_hosts = "evil.com.."),
    class = "ssrfr_error_invalid_policy"
  )
  for (rule in c("evil.com", "evil.com.", "EVIL.com")) {
    b <- ssrf_prepare_hop(
      "http://evil.com/",
      ssrf_policy(deny_hosts = rule),
      request = list()
    )
    expect_s3_class(b, "ssrfr_refusal")
    expect_identical(b$code, "host-denied", label = rule)
  }
  expect_length(seen$queries, 0L)
})

test_that("a range raddr cannot parse is a construction error", {
  expect_invalid_policy(deny_ranges = "10.0.0.1")
  expect_invalid_policy(deny_ranges = "192.168.1.1/24")
  expect_invalid_policy(deny_ranges = "10.0.0.0/33")
  expect_invalid_policy(allow_ranges = "10.0.0.1")
  expect_invalid_policy(allow_ranges = "010.0.0.0/8")
  expect_invalid_policy(allow_ranges = "fe80::%eth0/64")
  expect_invalid_policy(allow_ranges = "example.com/8")
  expect_invalid_policy(allow_ranges = 10)
})

test_that("a missing, NA, negative, infinite or fractional limit is an error", {
  limits <- c(
    "max_redirects",
    "connect_timeout",
    "total_timeout",
    "max_response_size",
    "max_header_bytes",
    "max_header_fields",
    "max_url_length"
  )
  bad <- list(NULL, numeric(), NA_real_, NA, -1, Inf, NaN, 1.5, "10", c(1, 2))
  if (on_cran()) {
    bad <- bad[c(1L, 3L, 5L, 8L)]
  }
  for (limit in limits) {
    for (value in bad) {
      args <- stats::setNames(list(value), limit)
      expect_error(
        do.call(ssrf_policy, args),
        class = "ssrfr_error_invalid_policy",
        label = paste(limit, "=", deparse(value))
      )
    }
  }
})

test_that("0 is accepted by max_redirects only, and never means unlimited", {
  expect_identical(ssrf_policy(max_redirects = 0)$max_redirects, 0)
  expect_invalid_policy(connect_timeout = 0)
  expect_invalid_policy(total_timeout = 0)
  expect_invalid_policy(max_response_size = 0)
  expect_invalid_policy(max_header_bytes = 0)
  expect_invalid_policy(max_header_fields = 0)
  expect_invalid_policy(max_url_length = 0)
})

test_that("every limit can be raised without a ceiling", {
  p <- ssrf_policy(
    max_redirects = 1e6,
    connect_timeout = 86400,
    total_timeout = 1e7,
    max_response_size = 2^40,
    max_header_bytes = 2^31,
    max_header_fields = 1e6,
    max_url_length = 8e6
  )
  expect_identical(p$max_response_size, 2^40)
  expect_identical(p$max_header_bytes, 2^31)
})

test_that("a user agent that is not a valid field value is an error", {
  expect_invalid_policy(user_agent = "agent\r\nX-Injected: 1")
  expect_invalid_policy(user_agent = "agent\nX-Injected: 1")
  expect_invalid_policy(user_agent = "agent\r")
  expect_invalid_policy(user_agent = "agent\001")
  expect_invalid_policy(user_agent = "agent\177")
  expect_invalid_policy(user_agent = " agent")
  expect_invalid_policy(user_agent = "agent\t")
  expect_invalid_policy(user_agent = "")
  expect_invalid_policy(user_agent = NA_character_)
  expect_invalid_policy(user_agent = c("a", "b"))
  expect_identical(
    ssrf_policy(user_agent = "my-app/1.0 (+https://example.com)\tx")$user_agent,
    "my-app/1.0 (+https://example.com)\tx"
  )
})

test_that("schemes, ports and the userinfo flag are validated", {
  expect_invalid_policy(allow_schemes = "ftp")
  expect_invalid_policy(allow_schemes = "HTTP")
  expect_invalid_policy(allow_schemes = character())
  expect_invalid_policy(allow_ports = 0)
  expect_invalid_policy(allow_ports = 65536)
  expect_invalid_policy(allow_ports = 80.5)
  expect_invalid_policy(allow_ports = NA_real_)
  expect_invalid_policy(allow_ports = "80")
  expect_invalid_policy(allow_ports = numeric())
  expect_invalid_policy(allow_userinfo = NA)
  expect_invalid_policy(allow_userinfo = "yes")
  expect_identical(ssrf_policy(allow_schemes = "https")$allow_schemes, "https")
  expect_identical(ssrf_policy(allow_ports = 8443)$allow_ports, 8443L)
  # All ports are checked at once, and the message names the first bad one.
  expect_identical(ssrf_policy(allow_ports = 1:65535)$allow_ports, 1:65535)
  for (bad in list(0, 65536, 80.5, NA, NaN, Inf, -Inf)) {
    expect_error(
      ssrf_policy(allow_ports = c(80, 80, bad, 0.5)),
      "`allow_ports[3]` is not a port number from 1 to 65535.",
      fixed = TRUE,
      class = "ssrfr_error_invalid_policy"
    )
  }
  expect_true(ssrf_policy(allow_userinfo = TRUE)$allow_userinfo)
})

test_that("hostname rules are stored normalized", {
  p <- ssrf_policy(
    deny_hosts = c("EXAMPLE.com.", ".Corp", "bücher.example", "BÜCHER.example"),
    allow_hosts = "metadata.google.internal."
  )
  expect_identical(
    p$deny_hosts,
    c(
      "example.com",
      ".corp",
      "xn--bcher-kva.example",
      "xn--bcher-kva.example"
    )
  )
  expect_identical(p$allow_hosts, "metadata.google.internal")
  expect_identical(ssrf_policy(deny_hosts = ".Corp.")$deny_hosts, ".corp")
  expect_identical(ssrf_policy(deny_hosts = NULL)$deny_hosts, character())
})

test_that("hostname rules fold case the same way in any locale", {
  old <- Sys.getlocale("LC_CTYPE")
  on.exit(Sys.setlocale("LC_CTYPE", old), add = TRUE)
  for (locale in c("C", "tr_TR.UTF-8")) {
    set <- suppressWarnings(Sys.setlocale("LC_CTYPE", locale))
    # The rule is at stake in a Turkish locale only.
    skip_if_not(nzchar(set), "no Turkish locale")
    expect_identical(
      ssrf_policy(deny_hosts = "INTERNAL.example")$deny_hosts,
      "internal.example"
    )
  }
})

test_that("valid ranges are kept as written", {
  p <- ssrf_policy(
    deny_ranges = c("203.0.113.7/32", "2001:db8::/32"),
    allow_ranges = c("10.0.0.0/8", "::1/128")
  )
  expect_identical(p$deny_ranges, c("203.0.113.7/32", "2001:db8::/32"))
  expect_identical(p$allow_ranges, c("10.0.0.0/8", "::1/128"))
})

test_that("a policy prints every field", {
  out <- capture.output(print(ssrf_policy(deny_hosts = ".corp")))
  expect_identical(out[[1L]], "<ssrfr_policy>")
  expect_match(out, "deny_hosts +\"\\.corp\"", all = FALSE)
  expect_match(out, "max_response_size +10485760", all = FALSE)
  expect_match(out, "allow_ports +80, 443", all = FALSE)
  expect_match(out, "truncate_body +FALSE", all = FALSE)
  expect_match(out, "allow_downgrade +FALSE", all = FALSE)
  expect_match(out, "allow_provider_endpoints +\\(none\\)", all = FALSE)
  expect_length(out, 19L)
})

# A list's rules are read in one call to each of rurl's functions, and checked
# one by one (ssrfr#94).

# Names that rurl reads as they are, maps, or refuses, and what each does as a
# rule on its own: the stored rule, or the error's text after the entry's label.
mixed_rules <- c(
  "example.com",
  ".Corp.",
  "b\u00fccher.example",
  "evil.com\u3002",
  "ev\u00adil.com",
  "XN--BCHER-KVA.example",
  "_dmarc.example",
  "*.corp",
  ".",
  "a.b/c",
  "u@a.b",
  "10.0.0.1",
  "0x7f.1",
  "[::1]",
  "::1",
  "%2A.corp",
  "com%2cru",
  "a..b",
  "a.\u00ad.b",
  "xn--a.example",
  strrep("a", 300)
)

ruled <- function(...) {
  tryCatch(
    ssrf_policy(...)$deny_hosts,
    ssrfr_error_invalid_policy = conditionMessage
  )
}

test_that("a rule in a list does what it does alone", {
  skip_on_cran()
  for (rule in mixed_rules) {
    rurl::rurl_clear_caches()
    alone <- ruled(deny_hosts = rule)
    rurl::rurl_clear_caches()
    listed <- ruled(deny_hosts = c("a.example", rule, "z.example", rule))
    expected <- if (startsWith(alone, "`")) {
      sub("[1]", "[2]", alone, fixed = TRUE)
    } else {
      c("a.example", alone, "z.example", alone)
    }
    expect_identical(listed, expected, label = encodeString(rule))
  }
})

test_that("the error names the first wrong rule, whatever is wrong with it", {
  wrong <- c("a..b", "10.0.0.1", "*.corp", "a.b/c", "com%2cru")
  for (first in wrong) {
    expect_identical(
      ruled(deny_hosts = c("a.example", first, wrong)),
      sub("[1]", "[2]", ruled(deny_hosts = first), fixed = TRUE)
    )
  }
})

test_that("a long list takes one call to each rurl function", {
  calls <- new.env()
  counting <- function(name) {
    whole <- get(name, envir = asNamespace("ssrfr"))
    function(...) {
      calls$names <- c(calls$names, name)
      whole(...)
    }
  }
  local_mocked_bindings(
    dep_rurl_parse = counting("dep_rurl_parse"),
    dep_rurl_parses = counting("dep_rurl_parses"),
    dep_rurl_verdicts = counting("dep_rurl_verdicts"),
    dep_rurl_diagnostics = counting("dep_rurl_diagnostics")
  )
  rules <- sprintf(c("h%d.example", ".H%d.example", "b\u00fc%d.example"), 1:60)
  expect_length(ssrf_policy(deny_hosts = rules)$deny_hosts, 60L)
  expect_identical(
    calls$names,
    c("dep_rurl_parses", "dep_rurl_verdicts", "dep_rurl_diagnostics")
  )
})

# Steps 6-8 (R/checks.R): one set of checks for inspection and the guard.

# The refusal-relevant fields of an inspection or a preparation.
decided <- function(x) {
  step <- if (inherits(x, "ssrfr_inspection")) x$step else x$detail$step
  field <- function(value) if (is.null(value)) NA_character_ else value
  list(
    code = field(x$code),
    cause = field(x$cause),
    step = if (is.null(step)) NA_integer_ else step
  )
}

test_that("inspection at L1 and the guard decide a first hop alike", {
  skip_on_cran()
  answers <- list(
    public = c("93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"),
    second = c("93.184.216.34", "::1"),
    embedded = "::ffff:169.254.169.254",
    provider = "168.63.129.16",
    range = "10.1.2.3",
    garbage = c("93.184.216.34", "nope"),
    empty = character()
  )
  urls <- c(
    "http://name.example/",
    "http://metadata.google.internal/",
    "http://denied.example/",
    "http://127.0.0.1/",
    "http://0x7f.1/",
    "http://10.1.2.3/",
    "http://[::ffff:127.0.0.1]/",
    "http://[2606:4700:4700::1111]/",
    "http://8.8.8.8/",
    "http://168.63.129.16/",
    "http://name.example:25/",
    "http://u:p@name.example/",
    "http://bad host/"
  )
  policies <- list(
    ssrf_policy(),
    ssrf_policy(
      allow_ranges = "10.0.0.0/8",
      deny_hosts = "denied.example",
      deny_ranges = "8.8.8.0/24"
    )
  )
  seen <- list()
  for (set in answers) {
    mock_answers(set)
    for (url in urls) {
      for (policy in policies) {
        inspected <- decided(ssrf_inspect_url(url, policy, layer = "L1"))
        prepared <- decided(ssrf_prepare_hop(url, policy, list()))
        expect_identical(inspected, prepared, info = url)
        seen <- c(seen, list(prepared))
      }
    }
  }
  reached <- unique(vapply(seen, function(x) x$step, integer(1L)))
  expect_setequal(reached, c(2L, 4L, 5L, 6L, 7L, 8L, NA))
})

test_that("both callers run the same checks, and L0 never the lookup", {
  calls <- new.env(parent = emptyenv())
  calls$resolve <- list()
  original <- check_hop
  local_mocked_bindings(check_hop = function(hop, policy, resolve = TRUE, ...) {
    calls$resolve <- c(calls$resolve, resolve)
    original(hop, policy, resolve, ...)
  })
  seen <- mock_answers("8.8.8.8")
  ssrf_inspect_url("http://name.example/")
  expect_length(seen$queries, 0L)
  ssrf_inspect_url("http://name.example/", layer = "L1")
  ssrf_prepare_hop("http://name.example/", ssrf_policy(), list())
  expect_identical(calls$resolve, list(FALSE, TRUE, TRUE))
  expect_length(seen$queries, 2L)
})

# §5.1: an address raddr reads but cannot write back has no pin target.
test_that("a literal without a canonical text refuses for both callers", {
  classified <- new.env(parent = emptyenv())
  classified$yes <- FALSE
  reachability <- dep_raddr_reachability
  format_address <- dep_raddr_format
  local_mocked_bindings(
    dep_raddr_reachability = function(x) {
      classified$yes <- TRUE
      reachability(x)
    },
    dep_raddr_format = function(x) {
      if (classified$yes) stop("raddr") else format_address(x)
    }
  )
  for (layer in c("L0", "L1")) {
    classified$yes <- FALSE
    res <- ssrf_inspect_url("http://8.8.8.8/", layer = layer)
    expect_identical(res$code, "malformed-address")
    expect_identical(res$step, 8L)
    expect_true(classified$yes)
  }
  classified$yes <- FALSE
  hop <- ssrf_prepare_hop("http://8.8.8.8/", ssrf_policy(), list())
  expect_identical(hop$code, "malformed-address")
  expect_identical(hop$detail, c(list(step = 8L), res$detail))
})

# §6.9: what admitted an address is a private observation.
test_that("an inspection never returns what admitted an address", {
  policy <- ssrf_policy(allow_ranges = "10.0.0.0/8")
  mock_answers(c("10.1.2.3", "8.8.8.8"))
  literal <- ssrf_inspect_url("http://10.1.2.3/", policy)
  named <- ssrf_inspect_url("http://name.example/", policy, layer = "L1")
  expect_true(is.na(named$code))
  shown <- c(
    names(unlist(unclass(literal))),
    names(unlist(unclass(named)))
  )
  expect_false(any(grepl("admission|readings|seconds|decided_by", shown)))
  pair <- ssrf_prepare_hop_diagnostic("http://x.example/", policy, list())
  admitted <- vapply(
    pair$observations$dns$answers,
    function(row) row$admission,
    character(1L)
  )
  expect_identical(admitted, c("range", "reachable"))
})

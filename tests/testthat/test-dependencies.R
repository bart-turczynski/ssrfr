# r-binding.md §7: a failing dependency refuses. Each internal wrapper of
# R/dependencies.R is made to stop(), return NULL, or return a value of the
# wrong shape. A parser wrapper then refuses as `parse` (§5.3), a raddr
# wrapper as `malformed-address` (§6.5, §8 item 32), and neither raises an
# error to the caller (INV-11).

failure_modes <- list(
  stop = function(...) stop("dependency failed"),
  null = function(...) NULL,
  wrong_shape = function(...) list(unexpected = 42)
)

inspect_with <- function(wrapper, failure, url, base = NULL) {
  do.call(
    local_mocked_bindings,
    stats::setNames(list(failure), wrapper)
  )
  ssrf_inspect_url(url, base = base)
}

test_that("a failing parser wrapper refuses as parse, never an error", {
  wrappers <- c(
    "dep_rurl_verdicts",
    "dep_rurl_parse",
    "dep_rurl_serialize",
    "dep_rurl_resolve",
    "dep_rurl_diagnostics",
    "dep_curl_parse"
  )
  for (wrapper in wrappers) {
    for (mode in names(failure_modes)) {
      label <- paste(wrapper, mode)
      res <- NULL
      expect_no_error(
        res <- inspect_with(
          wrapper,
          failure_modes[[mode]],
          "/next",
          base = "https://example.com/a"
        )
      )
      expect_identical(res$code, "parse", label = label)
    }
  }
})

test_that("a failing raddr wrapper refuses as malformed-address", {
  skip_on_cran()
  wrappers <- c(
    "dep_raddr_pton",
    "dep_raddr_reachability",
    "dep_raddr_category",
    "dep_raddr_family",
    "dep_raddr_embeddings",
    "dep_raddr_within_any",
    "dep_raddr_format"
  )
  # Each of these admits when raddr answers.
  urls <- c(
    "http://93.184.216.34/",
    "http://[2606:4700:4700::1111]/",
    "http://[64:ff9b::5db8:d822]/"
  )
  for (url in urls) {
    expect_identical(ssrf_inspect_url(url)$code, NA_character_, label = url)
  }
  for (wrapper in wrappers) {
    for (mode in names(failure_modes)) {
      for (url in urls) {
        label <- paste(wrapper, mode, url)
        res <- NULL
        expect_no_error(
          res <- inspect_with(wrapper, failure_modes[[mode]], url)
        )
        expect_identical(res$code, "malformed-address", label = label)
      }
    }
  }
})

test_that("canonical_address() tells a name from a raddr failure", {
  canonical <- canonical_address
  expect_identical(canonical("0:0:0:0:0:0:0:1"), "::1")
  expect_identical(canonical("127.0.0.1"), "127.0.0.1")
  expect_null(canonical("pinned.example.invalid"))
  local_mocked_bindings(dep_raddr_format = function(x) stop("raddr"))
  expect_identical(canonical("::1"), NA_character_)
  # A reading that fails is not raddr's answer that the text is a name (#35).
  for (mode in names(failure_modes)) {
    local_mocked_bindings(dep_raddr_pton = failure_modes[[mode]])
    for (text in c("::1", "pinned.example.invalid")) {
      expect_identical(canonical(text), NA_character_, label = mode)
    }
  }
})

# §6.5, INV-11 (#35): the host agreement check asks raddr about each parser's
# host. A call that fails leaves open what that host is, so the hop refuses,
# whichever call it was and whatever the host; nothing is resolved.
test_that("a raddr failure in the host agreement check refuses", {
  skip_on_cran()
  urls <- c(
    "http://a.example/",
    "http://93.184.216.34/",
    "http://10.0.0.1/",
    "http://[2606:4700:4700::1111]/"
  )
  pton <- dep_raddr_pton
  calls <- new.env(parent = emptyenv())
  looked_up <- function(query) {
    calls$lookups <- calls$lookups + 1L
    "93.184.216.34"
  }
  for (mode in names(failure_modes)) {
    for (failing in list(1L, 2L, 1:2)) {
      local_mocked_bindings(
        dep_nslookup = looked_up,
        dep_raddr_pton = function(text) {
          calls$n <- calls$n + 1L
          if (calls$n %in% failing) failure_modes[[mode]]() else pton(text)
        }
      )
      for (url in urls) {
        label <- paste(mode, toString(failing), url)
        calls$n <- calls$lookups <- 0L
        hop <- ssrf_prepare_hop(url, ssrf_policy(), list())
        expect_s3_class(hop, "ssrfr_refusal")
        expect_identical(hop$code, "malformed-address", label = label)
        expect_identical(hop$detail, list(step = 2L, check = "agreement"))
        expect_identical(calls$lookups, 0L, label = label)
        calls$n <- 0L
        seen <- ssrf_inspect_url(url, layer = "L1")
        expect_identical(seen$code, "malformed-address", label = label)
        expect_identical(calls$lookups, 0L, label = label)
      }
    }
  }
})

test_that("a dependency's warning is muffled and never refuses", {
  local_mocked_bindings(
    dep_rurl_verdicts = function(url) {
      warning("a rurl warning quoting http://user:secret@example.com/")
      data.frame(
        layer1_syntax_verdict = "pass",
        layer2_policy_verdict = "admitted",
        layer3_annotation_state = "warning-no-tld"
      )
    }
  )
  res <- NULL
  expect_no_warning(res <- ssrf_inspect_url("http://localhost/"))
  expect_identical(res$code, NA_character_)
})

# §4.2, r-binding.md §2.2: a PSL annotation is not ambiguity.
test_that("parse_status annotations do not refuse", {
  for (url in c("http://localhost/", "http://internal-api.corp/")) {
    expect_identical(ssrf_inspect_url(url)$code, NA_character_, label = url)
  }
})

# A raddr call that fails on one reading only, after the others answered,
# refuses as `malformed-address` at gate 1b too (§6.5, §8 item 32, INV-11):
# the embedded address of a mapped or translated literal, the embedding
# rows' reachability, and a caller range.
expect_malformed_at_1b <- function(res, label) {
  expect_identical(res$code, "malformed-address", label = label)
  expect_identical(res$step, 8L, label = label)
  expect_identical(res$detail$gate, "1b", label = label)
  expect_identical(res$detail$tier, 1L, label = label)
}

test_that("raddr failing on an embedded address refuses as malformed-address", {
  urls <- c("http://[::ffff:169.254.169.254]/", "http://[64:ff9b::a9fe:a9fe]/")
  # Read whole, the embedded address is the metadata endpoint.
  for (url in urls) {
    expect_identical(ssrf_inspect_url(url)$code, "cloud-metadata", label = url)
  }
  pton <- dep_raddr_pton
  local_mocked_bindings(
    dep_raddr_pton = function(text) {
      if (identical(text, "169.254.169.254")) stop("raddr") else pton(text)
    }
  )
  for (url in urls) {
    expect_malformed_at_1b(ssrf_inspect_url(url), url)
  }
})

test_that("raddr failing on embedding reachability refuses as malformed", {
  reachability <- dep_raddr_reachability
  local_mocked_bindings(
    dep_raddr_reachability = function(x) {
      if (inherits(x, "raddr_embedding")) stop("raddr") else reachability(x)
    }
  )
  # The address's own reachability is read; its NAT64 embedding's is not.
  expect_malformed_at_1b(
    ssrf_inspect_url("http://[64:ff9b::5db8:d822]/"),
    "nat64"
  )
  # An address with no embedding never asks for an embedding's.
  expect_identical(
    ssrf_inspect_url("http://93.184.216.34/")$code,
    NA_character_
  )
})

test_that("an embedding record of the wrong shape refuses as malformed", {
  embeddings <- dep_raddr_embeddings
  rows <- unclass(embeddings(raddr::addr_pton("64:ff9b::5db8:d822"))[[1L]])
  record <- function(fields) {
    function(x) list(structure(fields, class = "raddr_embedding"))
  }
  shapes <- list(
    "no address" = rows[c("kind", "role")],
    "an NA kind" = modifyList(rows, list(kind = NA_character_)),
    "a short role" = modifyList(rows, list(role = character()))
  )
  for (shape in names(shapes)) {
    local({
      local_mocked_bindings(dep_raddr_embeddings = record(shapes[[shape]]))
      expect_malformed_at_1b(
        ssrf_inspect_url("http://[64:ff9b::5db8:d822]/"),
        shape
      )
    })
  }
})

test_that("raddr failing on a caller range refuses with the facts it read", {
  # Built first: a policy asks raddr about its ranges too.
  policies <- list(
    deny = ssrf_policy(deny_ranges = "10.0.0.0/8"),
    allow = ssrf_policy(allow_ranges = "10.0.0.0/8")
  )
  within <- dep_raddr_within_any
  local_mocked_bindings(
    dep_raddr_within_any = function(x, blocks) {
      if ("10.0.0.0/8" %in% blocks) stop("raddr") else within(x, blocks)
    }
  )
  for (name in names(policies)) {
    res <- ssrf_inspect_url("http://93.184.216.34/", policies[[name]])
    expect_malformed_at_1b(res, name)
    # The reading failed at tier 2 or 3, after raddr reported the facts.
    expect_identical(res$address$address, "93.184.216.34", label = name)
    expect_true(res$address$reachability, label = name)
    expect_identical(res$address$category, "global", label = name)
  }
})

# Gate 2 (§5) asks raddr about the whole provider-endpoint list in one call,
# so the count holds for an address that is none of them, the common case.
test_that("the provider-endpoint check is one raddr call per address", {
  within <- dep_raddr_within_any
  seen <- new.env(parent = emptyenv())
  local_mocked_bindings(dep_raddr_within_any = function(x, blocks) {
    seen$blocks <- c(seen$blocks, list(blocks))
    within(x, blocks)
  })
  table <- ssrf_vocabulary("provider_endpoints")$address
  v6 <- grepl(":", table, fixed = TRUE)
  addresses <- list(
    "93.184.216.34" = sprintf("%s/32", table[!v6]),
    "2606:4700:4700::1111" = sprintf("%s/128", table[v6])
  )
  for (address in names(addresses)) {
    seen$blocks <- list()
    expect_null(address_gates(address, ssrf_policy())$finding)
    expect_identical(seen$blocks, addresses[address], ignore_attr = "names")
  }
  # An embedded destination is a second address, so a second call.
  seen$blocks <- list()
  expect_null(address_gates("64:ff9b::5db8:d822", ssrf_policy())$finding)
  expect_identical(
    seen$blocks,
    rev(addresses),
    ignore_attr = "names"
  )
  # Each row is still found as itself.
  for (i in seq_along(table)) {
    addr <- read_address(table[[i]])
    found <- provider_endpoint_of(addr, if (v6[[i]]) "v6" else "v4")
    expect_identical(found, table[[i]])
  }
})

# INV-11, §8 item 32: a failure on any row refuses, whether raddr fails on the
# one call, or on a row once that call has said yes, even after a row matched.
test_that("a raddr failure on any provider-endpoint row refuses", {
  skip_on_cran()
  within <- dep_raddr_within_any
  refuses <- function(address, answer, label) {
    local_mocked_bindings(dep_raddr_within_any = answer)
    finding <- address_gates(address, ssrf_policy())$finding
    expect_identical(finding$code, "malformed-address", label = label)
  }
  list_of <- function(blocks) length(blocks) > 1L
  bad <- list(
    stop = function() stop("raddr"),
    null = function() NULL,
    na = function() NA,
    two = function() c(TRUE, FALSE),
    text = function() "TRUE"
  )
  for (how in names(bad)) {
    # The one call, for the address itself and, in the last two, for the IPv4
    # address it embeds: there the IPv6 list, asked first, answers.
    failing <- c(
      "93.184.216.34" = "/32",
      "169.254.169.254" = "/32",
      "fd00:ec2::254" = "/128",
      "::ffff:169.254.169.254" = "/32",
      "64:ff9b::5db8:d822" = "/32"
    )
    for (address in names(failing)) {
      refuses(
        address,
        function(x, blocks) {
          fails <- list_of(blocks) && all(endsWith(blocks, failing[[address]]))
          if (fails) bad[[how]]() else within(x, blocks)
        },
        paste(how, address)
      )
    }
    # One row of the second reading: the row that matches, and a later one.
    for (row in c("169.254.169.254/32", "168.63.129.16/32")) {
      refuses(
        "169.254.169.254",
        function(x, blocks) {
          if (identical(blocks, row)) bad[[how]]() else within(x, blocks)
        },
        paste(how, row)
      )
    }
  }
  # The list holds the address, yet no row does.
  refuses("93.184.216.34", function(x, blocks) list_of(blocks), "no row")
  # A policy that needs the check is an error (§5.3).
  local_mocked_bindings(dep_raddr_within_any = function(x, blocks) {
    if (list_of(blocks)) stop("raddr") else within(x, blocks)
  })
  expect_error(
    ssrf_policy(allow_ranges = "10.0.0.5/32"),
    "could not be checked against the provider-endpoint list",
    class = "ssrfr_error_invalid_policy"
  )
  expect_error(
    ssrf_policy(allow_provider_endpoints = "169.254.169.254"),
    class = "ssrfr_error_invalid_policy"
  )
})

# §6.5: a provider endpoint is the most specific fact, so it names the
# refusal even where an unknown reachability refuses first (gate 1b).
test_that("a provider endpoint outranks unknown reachability at gate 1b", {
  local_mocked_bindings(dep_raddr_reachability = function(x) {
    rep(NA, length(x))
  })
  cases <- list(
    "http://169.254.169.254/" = NULL,
    "http://[::ffff:169.254.169.254]/" = "ipv4_mapped"
  )
  for (url in names(cases)) {
    res <- ssrf_inspect_url(url)
    expect_identical(res$code, "cloud-metadata", label = url)
    expect_identical(res$detail$gate, "1b", label = url)
    expect_identical(res$detail$provider_kind, "instance-metadata", label = url)
    expect_identical(res$detail$embedding_kind, cases[[url]], label = url)
  }
})

# The transfer wrapper's answer keeps a failed transfer's curl class, and of
# libcurl's message only whether it is libcurl 8.17's refusal of a second,
# differing Location field, "Multiple Location headers", matched exactly: a
# curl message may quote response bytes (INV-12). curl hands the `fail`
# callback libcurl's own text after its generic message and the host, or
# alone. Any other shape is no refusal, never an error.
test_that("the transfer wrapper keeps libcurl's Location refusal as a flag", {
  info <- list(
    status_code = 302L,
    headers = charToRaw("HTTP/1.1 302 Found\r\nLocation: /a\r\n"),
    times = c(connect = 0.01)
  )
  weird <- c("curl_error_weird_server_reply", "curl_error")
  as_fail <- function(message, class = weird) {
    structure(message, class = c(class, "character"))
  }
  as_condition <- function(message) {
    structure(
      class = c(weird, "error", "condition"),
      list(message = message, call = NULL)
    )
  }
  refusal <- "Multiple Location headers"
  invalid <- rawToChar(c(charToRaw(refusal), as.raw(0xff)))
  cases <- list(
    curl = list(
      fail = as_fail(paste0("Weird server reply [127.0.0.1]:\n", refusal)),
      flag = TRUE
    ),
    alone = list(fail = as_fail(refusal), flag = TRUE),
    condition = list(
      fail = as_condition(paste0("Weird server reply:\n", refusal)),
      flag = TRUE
    ),
    none = list(fail = NULL, flag = FALSE),
    other_class = list(
      fail = as_fail(refusal, c("curl_error_recv_error", "curl_error")),
      flag = FALSE
    ),
    other_case = list(
      fail = as_fail("multiple location headers"),
      flag = FALSE
    ),
    longer = list(fail = as_fail(paste(refusal, "seen")), flag = FALSE),
    shorter = list(fail = as_fail("Multiple Location"), flag = FALSE),
    invalid = list(fail = as_fail(invalid), flag = FALSE),
    missing = list(fail = as_fail(NA_character_), flag = FALSE),
    empty = list(fail = as_fail(character()), flag = FALSE),
    two = list(fail = as_fail(c(refusal, refusal)), flag = FALSE),
    number = list(fail = structure(8, class = weird), flag = FALSE),
    bad_condition = list(fail = as_condition(8), flag = FALSE)
  )
  for (name in names(cases)) {
    outcome <- dep_curl_transfer_outcome()
    outcome$fail <- cases[[name]]$fail
    r <- NULL
    expect_no_condition(r <- dep_curl_transfer_result(outcome, info))
    expect_identical(r$multiple_location, cases[[name]]$flag, label = name)
    expect_true(read_transfer_valid(r), label = name)
    expect_named(
      r,
      c(
        "aborted",
        "failed",
        "error",
        "multiple_location",
        "status",
        "headers",
        "connect",
        "times"
      )
    )
    # Nothing of libcurl's message but the flag leaves the wrapper.
    kept <- unlist(lapply(r[names(r) != "headers"], as.character))
    expect_false(any(grepl("Location", kept, fixed = TRUE)), label = name)
  }
})

# The same for the readings outside the parse and the gates: a hostname rule,
# a range, a URL shown to an operator and a hop record's URL. Each fails
# closed, with the message or marker of an entry that cannot be read.
test_that("a failing wrapper is never a policy entry", {
  not_a_name <- "`deny_hosts[1]` is not a valid hostname rule: it is not a"
  not_a_range <- "`deny_ranges[1]` is not a range raddr can parse"
  unchecked <- "`deny_ranges` could not be checked with raddr."
  cases <- list(
    dep_rurl_parse = list(deny_hosts = "example.com", says = not_a_name),
    dep_rurl_verdicts = list(deny_hosts = "example.com", says = not_a_name),
    dep_raddr_pton = list(deny_ranges = "10.0.0.0/8", says = unchecked),
    dep_raddr_within_any = list(deny_ranges = "10.0.0.0/8", says = not_a_range)
  )
  for (wrapper in names(cases)) {
    case <- cases[[wrapper]]
    entry <- case[names(case) != "says"]
    expect_s3_class(do.call(ssrf_policy, entry), "ssrfr_policy")
    for (mode in names(failure_modes)) {
      local({
        do.call(
          local_mocked_bindings,
          stats::setNames(list(failure_modes[[mode]]), wrapper)
        )
        expect_error(
          do.call(ssrf_policy, entry),
          case$says,
          fixed = TRUE,
          class = "ssrfr_error_invalid_policy",
          label = paste(wrapper, mode)
        )
      })
    }
  }
})

test_that("a rule needs every component of its probe, absent or read", {
  whole <- dep_rurl_parse("http://example.com:1/")
  expect_identical(rule_host("example.com")$a_label, "example.com")
  for (field in c("port", "path", "user", "password", "query", "fragment")) {
    local_mocked_bindings(dep_rurl_parse = function(url) {
      whole[names(whole) != field]
    })
    expect_null(rule_host("example.com"), label = field)
  }
})

test_that("a URL a failing wrapper cannot read is withheld", {
  url <- "http://user:secret@example.com/a?b"
  expect_identical(redact_url(url), "http://<redacted>@example.com/a?b")
  expect_identical(record_url(url, "omit"), "http://example.com/a")
  for (mode in names(failure_modes)) {
    local_mocked_bindings(
      dep_rurl_format = failure_modes[[mode]],
      dep_rurl_parse = failure_modes[[mode]]
    )
    expect_identical(
      redact_url(url),
      "<withheld: not a parseable URL>",
      label = mode
    )
    expect_identical(record_url(url, "omit"), NA_character_, label = mode)
  }
})

test_that("a warning from a policy or display reading is muffled", {
  warns <- function(wrapper) {
    force(wrapper)
    function(...) {
      warning("a warning quoting http://user:secret@example.com/")
      wrapper(...)
    }
  }
  local_mocked_bindings(
    dep_rurl_parse = warns(dep_rurl_parse),
    dep_rurl_verdicts = warns(dep_rurl_verdicts),
    dep_rurl_format = warns(dep_rurl_format),
    dep_raddr_within_any = warns(dep_raddr_within_any)
  )
  expect_no_warning({
    policy <- ssrf_policy(deny_hosts = ".corp", deny_ranges = "10.0.0.0/8")
    shown <- redact_url("http://user:secret@example.com/")
  })
  expect_identical(policy$deny_hosts, ".corp")
  expect_identical(shown, "http://<redacted>@example.com/")
})

# R/dependencies.R is the only file that calls rurl, raddr or curl. The walk
# runs on the namespace, since an installed package has no R/, so it knows the
# file by its wrappers' names. Like "one place dials", it is a tripwire: a
# call built from a string, one in a function kept in a list and one made only
# while the package loads all escape it.
test_that("one file calls the dependencies", {
  wrappers <- c(
    "dep_rurl_verdicts",
    "dep_rurl_parse",
    "dep_rurl_parses",
    "dep_rurl_serialize",
    "dep_rurl_resolve",
    "dep_rurl_diagnostics",
    "dep_rurl_format",
    "dep_curl_parse",
    "dep_raddr_pton",
    "dep_raddr_reachability",
    "dep_raddr_category",
    "dep_raddr_family",
    "dep_raddr_embeddings",
    "dep_raddr_within_any",
    "dep_raddr_format",
    "dep_raddr_bytes",
    "dep_raddr_from_bytes",
    "dep_raddr_nat64",
    "dep_nslookup",
    "dep_curl_transfer_here",
    "dep_curl_transfer_pause",
    "dep_curl_transfer_unworded",
    "dep_curl_version",
    "dep_curl_options",
    # Runs in the helper process, which has no other wrapper for it.
    "helper_hello"
  )
  ns <- asNamespace("ssrfr")
  expect_setequal(package_callers(ns, c("rurl", "raddr", "curl")), wrappers)
  # Nor is one imported, which would let a call name no package.
  imported <- names(getNamespaceImports(ns))
  expect_false(any(c("rurl", "raddr", "curl") %in% imported))

  # Positive control: a call, a function passed on, and a default argument.
  planted <- new.env()
  planted$calls <- function(u) function() rurl::get_host(u)
  planted$passes <- function(u) do.call(raddr::addr_pton, list(u))
  planted$defaults <- function(u, f = curl:::curl_escape) f(u)
  planted$quiet <- function(u) paste0("rurl::get_host", u)
  expect_setequal(
    package_callers(planted, c("rurl", "raddr", "curl")),
    c("calls", "passes", "defaults")
  )
})

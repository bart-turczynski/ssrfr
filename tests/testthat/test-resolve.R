# L1 resolved inspection (ssrfr-v1.md §1, §1.2, §5.0 "Names resolve as
# absolute", §12 steps 7-8, INV-4, INV-5, INV-11) and the named L1 tests of
# r-binding.md §7. The resolver is always the mocked internal wrapper, so no
# test here makes a real DNS query; the corpus rows run in test-corpus.R.

# Replaces the resolver wrapper for the calling test with `answers`, a
# function of the query or an `answers` column value (helper-corpus.R), and
# returns the environment recording every query.
mock_resolver <- function(answers, env = parent.frame()) {
  seen <- new.env(parent = emptyenv())
  seen$queries <- character()
  fn <- if (is.function(answers)) answers else answers_resolver(answers)$fn
  local_mocked_bindings(
    dep_nslookup = function(query) {
      seen$queries <- c(seen$queries, query)
      fn(query)
    },
    .env = env
  )
  seen
}

inspect_l1 <- function(url, policy = ssrf_policy(), base = NULL) {
  ssrf_inspect_url(url, policy, base = base, layer = "L1")
}

# Evaluates `code` with `fn` bound as dep_nslookup in the global environment.
with_global_shadow <- function(fn, code) {
  assign("dep_nslookup", fn, envir = globalenv())
  on.exit(rm("dep_nslookup", envir = globalenv()))
  force(code)
}

# L1 inspection of `url` with the resolver answering `answers` and the raddr
# wrapper named `wrapper` replaced with `failure`.
inspect_l1_failing <- function(wrapper, failure, answers, url) {
  mock_resolver(answers)
  do.call(local_mocked_bindings, stats::setNames(list(failure), wrapper))
  inspect_l1(url)
}

# r-binding.md §7, Rules: no public resolver argument, and a test that the
# seam cannot be overridden from outside the namespace (INV-5).
test_that("the resolver seam cannot be overridden from outside ssrfr", {
  ns <- asNamespace("ssrfr")
  expect_false("dep_nslookup" %in% getNamespaceExports("ssrfr"))
  # No exported function takes a resolver, and a policy cannot carry one.
  for (fn in getNamespaceExports("ssrfr")) {
    value <- get(fn, envir = ns)
    if (is.function(value)) {
      expect_false(
        any(grepl("resolv|dns|lookup", names(formals(value)))),
        label = fn
      )
    }
  }
  expect_error(ssrf_policy(resolver = function(q) "127.0.0.1"))
  # The namespace binding is locked against assignment from outside.
  expect_true(bindingIsLocked("dep_nslookup", ns))
  expect_error(assign("dep_nslookup", function(q) "127.0.0.1", envir = ns))

  # A same-named function in the caller's or the global environment is never
  # consulted: the wrapper is looked up in the namespace. The mock stands in
  # for the real resolver and answers with a public address.
  seen <- mock_resolver("93.184.216.34")
  dep_nslookup <- function(query) "127.0.0.1"
  res <- with_global_shadow(dep_nslookup, inspect_l1("http://example.com/"))
  expect_identical(res$code, NA_character_)
  expect_identical(res$answers, "93.184.216.34")
  # The internal seam stays mockable: the mock, not the caller's function,
  # answered.
  expect_identical(seen$queries, "example.com.")
})

# r-binding.md §7: one resolution per hop (INV-5, INV-7), by counting mock.
test_that("a name is resolved exactly once per hop", {
  seen <- mock_resolver("93.184.216.34,2606:2800:220:1:248:1893:25c8:1946")
  inspect_l1("https://example.com/a")
  expect_length(seen$queries, 1L)

  # A redirect hop resolves its own host once, never the previous hop's.
  seen <- mock_resolver("93.184.216.34")
  inspect_l1("https://next.example/b", base = "https://example.com/a")
  expect_identical(seen$queries, "next.example.")
  seen <- mock_resolver("93.184.216.34")
  inspect_l1("/relative", base = "https://example.com/a")
  expect_identical(seen$queries, "example.com.")

  # A refused set and a failed resolution are not retried.
  seen <- mock_resolver("93.184.216.34,127.0.0.1")
  expect_identical(inspect_l1("http://mixed.example/")$code, "loopback")
  expect_length(seen$queries, 1L)
  seen <- mock_resolver("error")
  expect_identical(inspect_l1("http://error.example/")$cause, "unresolvable")
  expect_length(seen$queries, 1L)
})

# r-binding.md §7: scheme and port refused before resolution (§12), and every
# other refusal before step 7 as well: zero calls on the counting mock.
test_that("a URL refused before step 7 is never resolved", {
  refused <- list(
    "ftp://files.example/" = "scheme",
    "gopher://files.example/" = "scheme",
    "http://files.example:6379/" = "port",
    "https://files.example:22/" = "port",
    "http://user:pw@files.example/" = "userinfo",
    "http://metadata.google.internal/" = "cloud-metadata",
    "http://0x7f.1/" = "numeric-literal",
    "http://a b.example/" = "parse"
  )
  for (url in names(refused)) {
    seen <- mock_resolver("93.184.216.34")
    expect_identical(inspect_l1(url)$code, refused[[url]], label = url)
    expect_identical(seen$queries, character(), label = url)
  }
  # A downgrade on a redirect hop, and a caller deny_hosts rule.
  seen <- mock_resolver("93.184.216.34")
  expect_identical(
    inspect_l1("http://next.example/", base = "https://example.com/")$code,
    "downgrade"
  )
  expect_identical(
    inspect_l1("http://api.corp/", ssrf_policy(deny_hosts = ".corp"))$code,
    "host-denied"
  )
  expect_identical(seen$queries, character())

  # An address literal is classified, not resolved; L0 never resolves.
  seen <- mock_resolver("93.184.216.34")
  expect_identical(inspect_l1("http://127.0.0.1/")$code, "loopback")
  expect_identical(inspect_l1("http://[2606:4700::1111]/")$code, NA_character_)
  res <- ssrf_inspect_url("http://example.com/")
  expect_identical(res$code, NA_character_)
  expect_null(res$answers)
  expect_identical(seen$queries, character())
})

# §5 gate 5 matches exact whole hosts, after ASCII case folding and removal of
# one root dot. The bare GCP name `metadata` is on the list (SSRF-figjvukt): it
# refuses by name before step 7, whatever it would resolve to.
test_that("gate 5 refuses bare metadata without resolving it", {
  for (url in c("http://metadata/", "http://METADATA/", "http://metadata./")) {
    seen <- mock_resolver("93.184.216.34")
    res <- inspect_l1(url)
    expect_identical(res$code, "cloud-metadata", label = url)
    expect_identical(res$detail$gate, "5", label = url)
    expect_identical(seen$queries, character(), label = url)
  }
})

# Names gate 5 declines (§5: no current vendor document names them as an
# endpoint of gate 2's table, or no exact whole-host entry can hold them) and
# near-misses of listed names: none is refused by name, so each resolves once
# and its public answer admits.
test_that("gate 5 matches no declined name and no near-miss", {
  urls <- c(
    "http://instance-data/",
    "http://instance-data.ec2.internal/",
    "http://instance-data.us-east-1.compute.internal/",
    "http://metadata.example/",
    "http://xmetadata/",
    "http://metadata-server/",
    "http://x.metadata/"
  )
  for (url in urls) {
    seen <- mock_resolver("93.184.216.34")
    expect_identical(inspect_l1(url)$code, NA_character_, label = url)
    expect_identical(length(seen$queries), 1L, label = url)
  }
})

# §5.0, "Names resolve as absolute": the query carries a single trailing root
# dot, so no search domain applies; the host itself keeps libcurl's spelling,
# which the Host header, SNI and the pin key use.
test_that("a name is resolved as absolute, with one trailing root dot", {
  # Each is a URL, its query and its host. The last URL is a value, not a name,
  # and has no letter outside ASCII in this file: a C session can keep neither.
  cases <- list(
    c("http://intranet/", "intranet.", "intranet"),
    c("http://Example.COM/", "example.com.", "example.com"),
    c("http://LoCalHost./", "localhost.", "localhost."),
    c(
      paste0("http://b", intToUtf8(0xfc), "cher.example/"),
      "xn--bcher-kva.example.",
      "xn--bcher-kva.example"
    )
  )
  for (case in cases) {
    url <- case[[1L]]
    seen <- mock_resolver("93.184.216.34")
    res <- inspect_l1(url)
    expect_identical(seen$queries, case[[2L]], label = url)
    expect_identical(res$host, case[[3L]], label = url)
  }
  hop <- parse_hop("http://intranet/", ssrf_policy())
  expect_identical(
    resolve_hop(hop, ssrf_policy())$query,
    "intranet."
  )
  expect_identical(hop$wire, "http://intranet/")
})

# r-binding.md §7: one bad address refuses the set (INV-4), with INV-4's own
# cases: public+private, A public + AAAA ::1, all-private, all-public. The
# order of the answers does not matter, and the set is never filtered down.
test_that("one bad address refuses the whole answer set", {
  cases <- list(
    "93.184.216.34,10.0.0.1" = "private",
    "10.0.0.1,93.184.216.34" = "private",
    "93.184.216.34,::1" = "loopback",
    "::1,93.184.216.34" = "loopback",
    "10.0.0.1,10.0.0.2" = "private",
    "93.184.216.34,8.8.8.8,169.254.169.254" = "cloud-metadata",
    "93.184.216.34,64:ff9b::a9fe:a9fe" = "cloud-metadata",
    "93.184.216.34,2606:2800:220:1:248:1893:25c8:1946" = NA_character_
  )
  for (answers in names(cases)[if (on_cran()) c(1:3, 7:8) else TRUE]) {
    mock_resolver(answers)
    res <- inspect_l1("http://mixed.example/")
    expect_identical(res$code, cases[[answers]], label = answers)
    expect_identical(res$step, if (is.na(res$code)) NA_integer_ else 8L)
    # Every address is kept and classified, in the resolver's order.
    listed <- strsplit(answers, ",", fixed = TRUE)[[1L]]
    expect_identical(res$answers, listed, label = answers)
    expect_identical(
      vapply(res$addresses, function(a) a$address, ""),
      listed,
      label = answers
    )
    for (a in res$addresses) {
      expect_identical(a$facts$address, a$address, label = answers)
    }
  }

  # The refused address is named, and the permitted one keeps its facts.
  mock_resolver("93.184.216.34,::1")
  res <- inspect_l1("http://dual.example/")
  expect_identical(res$host, "dual.example")
  codes <- vapply(res$addresses, function(a) a$code, "")
  expect_identical(codes, c(NA_character_, "loopback"))
  expect_true(res$addresses[[1L]]$facts$reachability)
  expect_false(res$addresses[[2L]]$facts$reachability)
  expect_identical(res$addresses[[2L]]$detail$gate, "1a")

  # The internal step L2 reuses: nothing validated from a refused set.
  hop <- parse_hop("http://dual.example/", ssrf_policy())
  resolved <- resolve_hop(hop, ssrf_policy())
  expect_identical(resolved$finding$code, "loopback")
  expect_identical(resolved$finding$address, "::1")
  expect_identical(resolved$validated, character())
  expect_identical(resolved$decided_by, 2L)
})

# §6.5: the first refused answer decides, and an answer that is not an address
# decides before any is classified. The lookup says which one it was.
test_that("the lookup reports which answer decided it", {
  decided_by <- function(...) {
    mock_answers(c(...))
    hop <- parse_hop("http://set.example/", ssrf_policy())
    resolve_hop(hop, ssrf_policy())$decided_by
  }
  expect_null(decided_by("8.8.8.8", "1.1.1.1"))
  expect_identical(decided_by("8.8.8.8", "::1", "127.0.0.1"), 2L)
  expect_identical(decided_by("127.0.0.1", "8.8.8.8", "nope", "none"), 3L)
  expect_null(decided_by())
})

# §5.3, INV-4: whoever controls a name chooses how many addresses it has, and
# each takes time to check. The clock here moves by itself, by `step` seconds
# at every reading.
test_that("an answer with thousands of addresses ends at total_timeout", {
  before <- as.list(session_clock)
  withr::defer(list2env(before, session_clock))
  clock <- new.env(parent = emptyenv())
  clock$says <- now()
  clock$reads <- 0L
  tick <- if (on_cran()) 0.05 else 0.01
  clock$step <- tick
  local_mocked_bindings(r_clock = function() {
    clock$reads <- clock$reads + 1L
    clock$says <- clock$says + clock$step
    clock$says
  })
  many <- sprintf("93.184.%d.%d", rep(0:15, each = 250), rep(1:250, 16))
  if (on_cran()) {
    many <- many[1:80]
  }
  policy <- ssrf_policy(total_timeout = 1)
  prepare <- function() {
    ssrf_prepare_hop_diagnostic("http://many.example/", policy, list())
  }

  mock_answers(many)
  late <- prepare()
  expect_lt(clock$reads, 110)
  expect_s3_class(late$value, "ssrfr_failure")
  expect_identical(late$value$cause, "timeout")
  expect_identical(late$observations$dns$result, "timeout")
  expect_length(late$observations$dns$answers, 64L)
  expect_equal(late$observations$omitted, length(many) - 64)
  # A refused address among those the hop did read says more than that.
  mock_answers(replace(many, 64L, "10.0.0.5"))
  expect_identical(prepare()$value$code, "private")

  # It is the failure of a lookup that took all the time.
  mock_answers(function(query) {
    clock$says <- clock$says + 1
    "93.184.0.1"
  })
  expect_identical(prepare()$value, late$value)

  # Now the time runs out while the addresses are classified. One of the first
  # 64 that is refused still refuses the hop. A later one is not seen.
  clock$step <- 0
  classify <- address_gates
  clock$classified <- 0L
  local_mocked_bindings(
    read_is_address = function(text) TRUE,
    address_gates = function(text, policy) {
      clock$classified <- clock$classified + 1L
      clock$says <- clock$says + tick
      classify(text, policy)
    }
  )
  mock_answers(replace(many, 64L, "10.0.0.5"))
  expect_identical(prepare()$value$code, "private")
  mock_answers(replace(many, length(many), "10.0.0.5"))
  clock$classified <- 0L
  expect_identical(prepare()$value, late$value)
  expect_lt(clock$classified, 110)
})

test_that("a long answer checked in time is used whole", {
  skip_on_cran()
  many <- sprintf("93.184.216.%d", 1:80)
  mock_answers(many)
  hop <- ssrf_prepare_hop("http://many.example/", ssrf_policy(), list())
  expect_identical(hop$validated, many)
  # One refused address at the end refuses the hop (INV-4).
  mock_answers(c(many, "10.0.0.5"))
  hop <- ssrf_prepare_hop("http://many.example/", ssrf_policy(), list())
  expect_identical(hop$code, "private")
  expect_identical(hop$address, "10.0.0.5")
})

# §1.2: L1 returns evidence, the address set and each address's facts, not a
# summary "all permitted" boolean.
test_that("L1 returns per-address evidence and no roll-up boolean", {
  mock_resolver("93.184.216.34,2606:2800:220:1:248:1893:25c8:1946")
  res <- inspect_l1("https://example.com/")
  expect_identical(res$layer, "L1")
  expect_identical(res$code, NA_character_)
  expect_identical(res$cause, NA_character_)
  flags <- vapply(res, function(x) is.logical(x) && length(x) == 1L, TRUE)
  expect_identical(names(res)[flags], c("userinfo", "host_depends_on_parser"))
  expect_length(res$addresses, 2L)
  for (a in res$addresses) {
    expect_named(a, c("address", "code", "detail", "facts"))
    expect_true(a$facts$reachability)
    expect_identical(nrow(a$facts$embeddings), 0L)
  }
  out <- paste(format(res), collapse = "\n")
  expect_match(out, "L1: facts, not a defense", fixed = TRUE)
  expect_match(out, "none at L1", fixed = TRUE)
  expect_match(out, "93.184.216.34: none", fixed = TRUE)

  # The internal step L2 reuses returns the validated set with its facts.
  hop <- parse_hop("https://example.com/", ssrf_policy())
  resolved <- resolve_hop(hop, ssrf_policy())
  expect_null(resolved$finding)
  expect_identical(
    resolved$validated,
    c("93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946")
  )
  expect_identical(resolved$addresses[[2L]]$facts$family, "v6")
})

# r-binding.md §7: an empty answer or a resolver error is `unresolvable`
# (§6.6, INV-11), and so is an answer raddr cannot read as an address. It is
# an operational cause, not a reason code (§6.2).
test_that("an empty answer or a resolver error is unresolvable", {
  cases <- list(
    empty = list(fn = function(q) character(), check = "empty"),
    error = list(
      fn = function(q) stop("Failed to resolve hostname"),
      check = "resolver-error"
    ),
    null = list(fn = function(q) NULL, check = "resolver-error"),
    na = list(fn = function(q) NA_character_, check = "resolver-error"),
    numeric = list(fn = function(q) 2130706433, check = "resolver-error"),
    list = list(
      fn = function(q) list("93.184.216.34"),
      check = "resolver-error"
    ),
    garbage = list(fn = function(q) "not-an-address", check = "unparseable"),
    partly = list(
      fn = function(q) c("93.184.216.34", "999.1.1.1"),
      check = "unparseable"
    )
  )
  for (name in names(cases)) {
    mock_resolver(cases[[name]]$fn)
    res <- NULL
    expect_no_error(res <- inspect_l1("http://nx.example/"))
    expect_identical(res$cause, "unresolvable", label = name)
    expect_identical(res$code, NA_character_, label = name)
    expect_identical(res$step, 7L, label = name)
    expect_identical(res$detail$check, cases[[name]]$check, label = name)
    expect_null(res$addresses)
  }
  mock_resolver("empty")
  expect_identical(inspect_l1("http://nx.example/")$answers, character())
  out <- paste(format(inspect_l1("http://nx.example/")), collapse = "\n")
  expect_match(out, "cause: unresolvable", fixed = TRUE)

  # The cause is one of the closed operational causes.
  expect_true("unresolvable" %in% ssrf_vocabulary("causes")$cause)
})

# r-binding.md §7, INV-11, §6.5, §8 item 32: a raddr call that fails on a
# resolved answer refuses the set as `malformed-address`, never an R error.
# dep_raddr_format is not on this path: it serves the parse agreement check,
# covered in test-dependencies.R. dep_raddr_pton serves both, so it fails here
# only from the second reading of the answer on, the one gates 1-3 make; the
# first is the test after next.
test_that("a failing raddr wrapper refuses an answer as malformed-address", {
  skip_on_cran()
  wrappers <- c(
    "dep_raddr_pton",
    "dep_raddr_reachability",
    "dep_raddr_category",
    "dep_raddr_family",
    "dep_raddr_embeddings",
    "dep_raddr_within_any"
  )
  failures <- list(
    stop = function(...) stop("dependency failed"),
    null = function(...) NULL,
    wrong_shape = function(...) list(unexpected = 42)
  )
  pton <- dep_raddr_pton
  calls <- new.env(parent = emptyenv())
  second_reading <- function(answer, failure) {
    calls$n <- 0L
    function(text) {
      calls$n <- calls$n + identical(text, answer)
      if (calls$n >= 2L) failure() else pton(text)
    }
  }
  # Each answer admits when raddr answers.
  answers <- c(
    "1.1.1.1",
    "2606:4700:4700::1111",
    "64:ff9b::5db8:d822"
  )
  for (answer in answers) {
    mock_resolver(answer)
    expect_identical(inspect_l1("http://a.example/")$code, NA_character_)
  }
  for (wrapper in wrappers) {
    for (mode in names(failures)) {
      for (answer in answers) {
        label <- paste(wrapper, mode, answer)
        failure <- failures[[mode]]
        if (wrapper == "dep_raddr_pton") {
          failure <- second_reading(answer, failure)
        }
        res <- NULL
        expect_no_error(
          res <- inspect_l1_failing(
            wrapper,
            failure,
            paste0("93.184.216.34,", answer),
            "http://a.example/"
          )
        )
        expect_identical(res$code, "malformed-address", label = label)
        expect_identical(res$cause, NA_character_, label = label)
        expect_identical(res$step, 8L, label = label)
      }
    }
  }
})

# §8 item 32: an answer raddr parses into a value it cannot then say is or
# is not an address is a raddr failure, `malformed-address`, not an answer
# that is no address (`unresolvable`, §6.6).
test_that("an answer raddr cannot report missing or not is malformed", {
  pton <- dep_raddr_pton
  # One raddr_address whose is.na() is no single flag.
  unreadable <- structure(
    data.frame(x = integer()),
    class = c("raddr_address", "data.frame")
  )
  local_mocked_bindings(
    dep_raddr_pton = function(text) {
      if (identical(text, "203.0.113.9")) unreadable else pton(text)
    }
  )
  mock_resolver("93.184.216.34,203.0.113.9")
  res <- inspect_l1("http://a.example/")
  expect_identical(res$code, "malformed-address")
  expect_identical(res$cause, NA_character_)
  expect_identical(res$step, 8L)
})

# INV-11 (ssrfr#30): raddr is asked about each answer twice, whether it is an
# address and then what it is. A first call that fails refuses the set, even
# when the second would succeed.
test_that("an answer raddr failed to check once is refused", {
  pton <- dep_raddr_pton
  calls <- new.env(parent = emptyenv())
  modes <- list(
    stop = function() stop("raddr"),
    null = function() NULL,
    wrong_shape = function() list(unexpected = 42)
  )
  # The first call for 1.1.1.1 fails, and every later one succeeds.
  resolve <- function(answers, mode, value) {
    calls$n <- 0L
    local_mocked_bindings(dep_raddr_pton = function(text) {
      if (identical(text, "1.1.1.1")) {
        calls$n <- calls$n + 1L
        if (calls$n == 1L) {
          return(modes[[mode]]())
        }
      }
      pton(text)
    })
    mock_answers(answers)
    value()
  }
  url <- "http://set.example/"
  resolved <- function() {
    resolve_hop(parse_hop(url, ssrf_policy()), ssrf_policy())
  }
  for (mode in if (on_cran()) "stop" else names(modes)) {
    out <- resolve(c("8.8.8.8", "1.1.1.1", "::1"), mode, resolved)
    expect_identical(out$finding$code, "malformed-address", label = mode)
    expect_identical(out$finding$address, "1.1.1.1")
    expect_identical(out$finding$host, "set.example")
    expect_identical(out$finding$detail$step, 8L)
    expect_identical(out$decided_by, 2L)
    expect_identical(out$validated, character())
    expect_null(out$addresses[[2L]]$facts)
    # An answer refused before it still decides, as does one that is no
    # address, wherever it is.
    out <- resolve(c("::1", "1.1.1.1"), mode, resolved)
    expect_identical(out$finding$code, "loopback", label = mode)
    expect_identical(out$decided_by, 1L)
    out <- resolve(c("1.1.1.1", "nope"), mode, resolved)
    expect_identical(out$finding$cause, "unresolvable", label = mode)
    expect_identical(out$decided_by, 2L)

    # The records keep the names of the answers, when they have any.
    out <- resolve(c(a = "8.8.8.8", b = "1.1.1.1"), mode, resolved)
    expect_named(out$addresses, c("a", "b"))

    # Both callers refuse, and the private row says what happened.
    prepared <- resolve("1.1.1.1", mode, function() {
      ssrf_prepare_hop_diagnostic(url, ssrf_policy(), list())
    })
    expect_s3_class(prepared$value, "ssrfr_refusal")
    expect_identical(prepared$value$code, "malformed-address", label = mode)
    row <- prepared$observations$dns$answers[[1L]]
    expect_identical(row$readable, NA)
    expect_identical(row$decision, "malformed-address")
    expect_false(prepared$observations$complete)
    inspected <- resolve("1.1.1.1", mode, function() inspect_l1(url))
    expect_identical(inspected$code, "malformed-address", label = mode)
  }
})

# INV-4, INV-5: the one resolver call asks libcurl for every address of both
# families and raises on failure, which the caller turns into `unresolvable`.
test_that("the resolver asks libcurl once for every address of both families", {
  calls <- new.env(parent = emptyenv())
  calls$args <- list()
  local_mocked_bindings(
    nslookup = function(...) {
      calls$args[[length(calls$args) + 1L]] <- list(...)
      c("93.184.216.34", "2606:4700:4700::1111")
    },
    .package = "curl"
  )
  b <- ssrf_prepare_hop("http://a.example/", ssrf_policy(), request = list())
  expect_s3_class(b, "ssrfr_binding")
  expect_identical(b$validated, c("93.184.216.34", "2606:4700:4700::1111"))
  expect_length(calls$args, 1L)
  expect_identical(
    calls$args[[1L]],
    list("a.example.", ipv4_only = FALSE, multiple = TRUE, error = TRUE)
  )
})

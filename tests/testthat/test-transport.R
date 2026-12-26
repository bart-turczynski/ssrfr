# The pure parts of the transport (ssrfr-v1.md §14, INV-5, INV-6, INV-9,
# INV-10; r-binding.md §5-§7): the option-list builder every attempt's
# options come from, the one-place-dials tripwire and the trace matcher. No
# test here opens a connection.

caps_modern <- list(
  version = numeric_version("8.14.1"),
  protocols_str = TRUE
)
caps_old <- list(
  version = numeric_version("7.81.0"),
  protocols_str = FALSE
)

# A binding for `url`, with the resolver answering `answers`.
binding_for <- function(url, answers = "93.184.216.34") {
  local_mocked_bindings(dep_nslookup = function(query) answers)
  policy <- ssrf_policy(allow_ports = c(80, 443, 8080))
  ssrf_prepare_hop(url, policy, request = list())
}

# r-binding.md §7, Rules: every handle carries the pin; TLS is never
# weakened; the "never set" options are absent. Each scheme, with explicit,
# default and non-default ports, a name and both address families, and both
# forms of the protocol restriction.
test_that("every handle carries the pin; TLS is never weakened", {
  cases <- list(
    list(url = "http://pin.example/", answers = "93.184.216.34"),
    list(url = "http://pin.example:80/", answers = "93.184.216.34"),
    list(url = "http://pin.example:8080/", answers = "93.184.216.34"),
    list(url = "https://pin.example/", answers = "93.184.216.34"),
    list(url = "https://pin.example:443/", answers = "93.184.216.34"),
    list(url = "https://pin.example:8080/", answers = "93.184.216.34"),
    list(url = "https://PIN.Example./x", answers = "2606:4700:4700::1111"),
    list(url = "http://93.184.216.34:8080/", answers = NULL),
    list(url = "https://[2606:4700:4700::1111]/", answers = NULL)
  )
  for (case in cases) {
    b <- binding_for(case$url, case$answers)
    expect_s3_class(b, "ssrfr_binding")
    for (caps in list(caps_modern, caps_old, NULL)) {
      for (address in b$validated) {
        opts <- transport_options(b, address, 10, caps)
        expect_identical(
          option_problems(opts, b$origin$host, address),
          character(),
          label = paste(case$url, address)
        )
        # The key is libcurl's own host, with no port field to mismatch.
        expect_true(startsWith(opts$connect_to, paste0(b$origin$host, "::")))
        expect_identical(opts$url, b$url)
      }
    }
  }
  # The restriction takes the string form from libcurl 7.85, else the bitmask.
  b <- binding_for("http://pin.example/")
  modern <- transport_options(b, "93.184.216.34", 10, caps_modern)
  old <- transport_options(b, "93.184.216.34", 10, caps_old)
  unknown <- transport_options(b, "93.184.216.34", 10, NULL)
  expect_identical(modern$protocols_str, "http,https")
  expect_null(modern[["protocols"]])
  expect_identical(old[["protocols"]], 3L)
  expect_null(old$protocols_str)
  expect_identical(unknown[["protocols"]], 3L)
  # gzip is all that is asked for, and libcurl decodes nothing (§5.3).
  for (opts in list(modern, old, unknown)) {
    expect_identical(opts$accept_encoding, "gzip")
    expect_identical(opts$http_content_decoding, 0L)
  }
})

# INV-6, r-binding.md §4.2: the connect_to key is libcurl's host. Should
# libcurl spell an IPv6 host without brackets, the key is bracketed, so its
# colons never read as the port fields of the entry.
test_that("an IPv6 host libcurl spells bare is bracketed in the pin key", {
  local_mocked_bindings(dep_curl_parse = function(url) {
    p <- curl::curl_parse_url(url)
    p$host <- gsub("[][]", "", p$host)
    p
  })
  b <- binding_for("https://[2606:4700:4700::1111]/", NULL)
  expect_s3_class(b, "ssrfr_binding")
  expect_identical(b$origin$host, "2606:4700:4700::1111")
  opts <- transport_options(b, b$validated, 10, caps_modern)
  expect_identical(
    opts$connect_to,
    "[2606:4700:4700::1111]::[2606:4700:4700::1111]:"
  )
})

test_that("the option checker fires on a planted violation", {
  b <- binding_for("http://pin.example/")
  good <- transport_options(b, "93.184.216.34", 10, caps_modern)
  expect_identical(
    option_problems(good, "pin.example", "93.184.216.34"),
    character()
  )
  planted <- list(
    missing_pin = within(good, rm(connect_to)),
    port_keyed = replace(good, "connect_to", "pin.example:80:93.184.216.34:80"),
    empty_host = replace(good, "connect_to", "::93.184.216.34:"),
    no_trailing_colon = replace(
      good,
      "connect_to",
      "pin.example::93.184.216.34"
    ),
    resolve = c(good, list(resolve = "pin.example:80:93.184.216.34")),
    verify_off = replace(good, "ssl_verifypeer", list(0L)),
    host_off = replace(good, "ssl_verifyhost", list(0L)),
    proxy = replace(good, "proxy", "http://proxy.example:3128"),
    noproxy_empty = replace(good, "noproxy", ""),
    reuse = replace(good, "forbid_reuse", list(0L)),
    follow = replace(good, "followlocation", list(1L)),
    netrc = replace(good, "netrc", list(1L)),
    auth_any = replace(good, "httpauth", list(-17L)),
    h2 = replace(good, "http_version", list(3L)),
    version_default = good[names(good) != "http_version"],
    cookie_engine = replace(good, "cookiefile", ""),
    protocols = within(good, rm(protocols_str, redir_protocols_str)),
    unix = c(good, list(unix_socket_path = "/var/run/docker.sock")),
    altsvc = c(good, list(altsvc = "altsvc.txt"))
  )
  for (name in names(planted)) {
    expect_gt(
      length(option_problems(planted[[name]], "pin.example", "93.184.216.34")),
      0L,
      label = name
    )
  }
})

# r-binding.md §5, §7: the exact set of libcurl options a hop is made with.
# option_problems() checks the rows it knows, so an option added to the
# builder would pass it unnoticed; here every name is written out, never
# taken from fixed_transport_options, so an option added or removed anywhere
# in transport_options(), or in the call that sets the rest on the handle,
# turns this red with its name. The set varies with libcurl's capabilities
# (the form of the protocol restriction) and the request plan (the method
# and body options), never with a policy field: allow_userinfo, the
# timeouts and user_agent change values only.
#
# `httpauth = 1L` (CURLAUTH_BASIC) is harmless: no `userpwd`, `username`,
# `password` or auth-callback option is ever set, so the only credential
# libcurl can send is URL userinfo, which only allow_userinfo = TRUE admits,
# and Basic sends it once, with the one request, never after a 401 (§2.5).
test_that("a hop carries exactly the pinned libcurl options", {
  fixed <- list(
    accept_encoding = "gzip",
    http_content_decoding = 0L,
    followlocation = 0L,
    forbid_reuse = 1L,
    dns_cache_timeout = 0L,
    dns_shuffle_addresses = 0L,
    proxy = "",
    noproxy = "*",
    unrestricted_auth = 0L,
    httpauth = 1L,
    http_version = 2L,
    netrc = 0L,
    cookiefile = NULL,
    path_as_is = 1L,
    ssl_verifypeer = 1L,
    ssl_verifyhost = 2L
  )
  every_hop <- c(
    "url",
    "connect_to",
    "accept_encoding",
    "http_content_decoding",
    "followlocation",
    "forbid_reuse",
    "dns_cache_timeout",
    "dns_shuffle_addresses",
    "proxy",
    "noproxy",
    "unrestricted_auth",
    "httpauth",
    "http_version",
    "netrc",
    "cookiefile",
    "path_as_is",
    "ssl_verifypeer",
    "ssl_verifyhost",
    "connecttimeout_ms",
    "timeout_ms",
    "useragent",
    "httpheader"
  )
  restriction <- list(
    modern = c("protocols_str", "redir_protocols_str"),
    old = c("protocols", "redir_protocols"),
    unknown = c("protocols", "redir_protocols")
  )
  capabilities <- list(modern = caps_modern, old = caps_old, unknown = NULL)
  plans <- list(
    GET = list(
      request = list(method = "GET"),
      names = "httpget"
    ),
    HEAD = list(
      request = list(method = "HEAD"),
      names = "nobody"
    ),
    `POST without a body` = list(
      request = list(method = "POST"),
      names = c("postfields", "postfieldsize_large")
    ),
    `POST with a body` = list(
      request = list(method = "POST", body = "payload"),
      names = c("postfields", "postfieldsize_large")
    ),
    `PATCH with a body` = list(
      request = list(method = "PATCH", body = "payload"),
      names = c("postfields", "postfieldsize_large", "customrequest")
    ),
    DELETE = list(
      request = list(method = "DELETE"),
      names = "customrequest"
    )
  )
  local_mocked_bindings(dep_nslookup = function(query) "93.184.216.34")
  policies <- list(
    default = list(url = "https://pin.example/", policy = ssrf_policy()),
    # URL userinfo reaches `url` alone: no auth option carries it.
    userinfo = list(
      url = "https://user:pw@pin.example/",
      policy = ssrf_policy(allow_userinfo = TRUE)
    )
  )
  for (p in names(policies)) {
    for (m in names(plans)) {
      b <- ssrf_prepare_hop(
        policies[[p]]$url,
        policies[[p]]$policy,
        request = plans[[m]]$request
      )
      expect_s3_class(b, "ssrfr_binding")
      for (cap in names(capabilities)) {
        opts <- transport_options(b, "93.184.216.34", 10, capabilities[[cap]])
        got <- names(opts)
        want <- c(every_hop, restriction[[cap]], plans[[m]]$names)
        expect_identical(
          list(
            added = setdiff(got, want),
            missing = setdiff(want, got),
            repeated = got[duplicated(got)]
          ),
          list(
            added = character(),
            missing = character(),
            repeated = character()
          ),
          label = paste(p, m, cap)
        )
        expect_identical(opts[names(fixed)], fixed, label = paste(p, m, cap))
        # Beside other hops there is one more, and nothing else differs.
        more <- transport_options(
          b,
          "93.184.216.34",
          10,
          capabilities[[cap]],
          beside = TRUE
        )
        expect_identical(more$buffersize, 4096L)
        expect_identical(more[names(more) != "buffersize"], opts)
      }
    }
  }

  # The rest of the handle's options: dep_curl_transfer_here() makes a bare
  # handle, sets the builder's list, then the trace and progress callbacks.
  # curl::handle_data() cannot read options back (r-binding.md §7, Rules),
  # so the calls themselves are read.
  steps <- lapply(as.list(body(dep_curl_transfer_here)), uncovr)
  calls <- Filter(is.call, steps)
  is_call_to <- function(call, fun) {
    head <- call[[1L]]
    identical(head, call("::", quote(curl), as.name(fun)))
  }
  steps <- lapply(calls, function(call) {
    if (identical(call[[1L]], quote(`<-`))) call[[3L]] else call
  })
  steps <- Filter(is.call, steps)
  made <- Filter(function(call) is_call_to(call, "new_handle"), steps)
  expect_length(made, 1L)
  expect_identical(sum(call_heads(dep_curl_transfer_here) == "new_handle"), 1L)
  expect_length(as.list(made[[1L]]), 1L)
  setopt <- Filter(function(call) is_call_to(call, "handle_setopt"), steps)
  expect_identical(
    sum(call_heads(dep_curl_transfer_here) == "handle_setopt"),
    2L
  )
  expect_length(setopt, 2L)
  expect_named(as.list(setopt[[1L]]), c("", "", ".list"))
  expect_identical(setopt[[1L]]$.list, quote(opts))
  expect_named(
    as.list(setopt[[2L]]),
    c("", "", "verbose", "debugfunction", "noprogress", "xferinfofunction")
  )
  expect_true(setopt[[2L]]$verbose)
  expect_identical(setopt[[2L]]$noprogress, 0L)
})

# A limit in seconds may be larger than libcurl's milliseconds can hold.
test_that("a timeout is at least 1 ms and at most what an integer holds", {
  expect_identical(as_timeout_ms(1e-9), 1L)
  expect_identical(as_timeout_ms(1.5), 1500L)
  expect_identical(as_timeout_ms(1e10), .Machine$integer.max)
})

test_that("limits and the request plan reach the options", {
  local_mocked_bindings(dep_nslookup = function(query) "93.184.216.34")
  policy <- ssrf_policy(
    connect_timeout = 2,
    total_timeout = 7,
    max_response_size = 12345,
    user_agent = "tester/1"
  )
  b <- ssrf_prepare_hop(
    "https://pin.example/",
    policy,
    request = list(
      method = "PATCH",
      headers = c(`X-A` = "1", `X-Empty` = "", `X-Blank` = " \t "),
      body = "payload"
    )
  )
  opts <- transport_options(b, "93.184.216.34", 5, caps_modern)
  expect_identical(opts$connecttimeout_ms, 2000L)
  expect_identical(opts$timeout_ms, 5000L)
  # libcurl's declared-size cap is never set (§5.3): the limit is the
  # decoded-byte counter.
  expect_null(opts$maxfilesize_large)
  expect_null(opts$maxfilesize)
  expect_identical(opts$useragent, "tester/1")
  expect_identical(opts$customrequest, "PATCH")
  expect_identical(opts$postfields, charToRaw("payload"))
  # Fields libcurl would add on its own are suppressed (§2.3).
  expect_identical(
    opts$httpheader,
    c("X-A: 1", "X-Empty;", "X-Blank;", "Accept:", "Content-Type:", "Expect:")
  )
  # The connect timeout never exceeds what is left of the total.
  opts <- transport_options(b, "93.184.216.34", 0.5, caps_modern)
  expect_identical(opts$connecttimeout_ms, 500L)

  methods <- list(
    GET = list(httpget = 1L, httpheader = "Accept:"),
    HEAD = list(nobody = 1L, httpheader = "Accept:"),
    POST = list(
      postfields = raw(),
      postfieldsize_large = 0,
      httpheader = c("Accept:", "Content-Type:")
    ),
    DELETE = list(customrequest = "DELETE", httpheader = "Accept:")
  )
  for (m in names(methods)) {
    b <- ssrf_prepare_hop(
      "https://pin.example/",
      policy,
      request = list(method = m)
    )
    opts <- transport_options(b, "93.184.216.34", 5, caps_modern)
    for (field in names(methods[[m]])) {
      expect_identical(opts[[field]], methods[[m]][[field]], label = m)
    }
  }
  # A field the plan carries is sent as the plan says, never suppressed.
  b <- ssrf_prepare_hop(
    "https://pin.example/",
    policy,
    request = list(
      method = "POST",
      headers = c(`content-type` = "text/plain", ACCEPT = "text/html"),
      body = "x"
    )
  )
  opts <- transport_options(b, "93.184.216.34", 5, caps_modern)
  expect_identical(
    opts$httpheader,
    c("content-type: text/plain", "ACCEPT: text/html", "Expect:")
  )
  # Expect is the transport's (§2.5): 100-continue lets libcurl send the
  # request again after a 417. prepare refuses it in a plan, and the
  # builder suppresses it on every body, whatever a plan says.
  planted <- list(
    method = "POST",
    headers = c(Expect = "100-continue"),
    body = charToRaw("x")
  )
  lines <- request_options(planted, policy)$httpheader
  expect_identical(lines[[length(lines)]], "Expect:")
})

# r-binding.md §7, Rules: one place dials. Walk every closure in the
# installed namespace, nested closures included, for calls to a network entry
# point; only the resolver wrapper and the transport wrapper may make one.
test_that("one place dials", {
  ns <- asNamespace("ssrfr")
  callers <- network_callers(ns)
  expect_setequal(names(callers), c("dep_nslookup", "dep_curl_transfer_here"))
  expect_identical(callers[["dep_nslookup"]], "nslookup")
  expect_setequal(
    strsplit(callers[["dep_curl_transfer_here"]], ",", fixed = TRUE)[[1L]],
    c("new_handle", "handle_setopt", "multi_add", "multi_run")
  )

  # Positive control: a planted closure, nested one level down, is found.
  planted <- new.env()
  planted$sneaky <- function(u) {
    inner <- function() curl::curl_fetch_memory(u)
    inner
  }
  planted$quiet <- function(u) paste0(u, "/")
  expect_named(network_callers(planted), "sneaky")
})

# r-binding.md §6-§7: the trace matcher fails safe. Synthetic traces: none,
# garbled, another address or port are mismatches; the pinned address is a
# match, an IPv6 address compared as a raddr value (INV-3).
test_that("the trace matcher fails safe", {
  check <- pin_check
  expect_identical(check(character(), "127.0.0.1", 80L), "absent")
  expect_identical(
    check(
      c("Connecting to hostname: 127.0.0.1", "Connected to x"),
      "127.0.0.1",
      80L
    ),
    "absent"
  )
  expect_identical(
    check("Trying pinned.invalid:80...", "127.0.0.1", 80L),
    "garbled"
  )
  expect_identical(check("Trying 127.0.0.1...", "127.0.0.1", 80L), "garbled")
  expect_identical(
    check("Trying 127.0.0.1:80:81...", "127.0.0.1", 80L),
    "garbled"
  )
  expect_identical(check("Trying 999.0.0.1:80...", "127.0.0.1", 80L), "garbled")
  expect_identical(
    check("Trying 10.0.0.1:80...", "127.0.0.1", 80L),
    "other-address"
  )
  expect_identical(
    check("Trying 127.0.0.1:8080...", "127.0.0.1", 80L),
    "other-address"
  )
  expect_identical(
    check(
      c("Trying 127.0.0.1:80...", "Trying 10.0.0.1:80..."),
      "127.0.0.1",
      80L
    ),
    "other-address"
  )
  expect_identical(check("Trying 127.0.0.1:80...", "127.0.0.1", 80L), "match")
  # libcurl 8.x brackets an IPv6 address, 7.x does not; both are one value.
  for (line in c(
    "Trying [::1]:8080...",
    "Trying ::1:8080...",
    "Trying [0:0:0:0:0:0:0:1]:8080..."
  )) {
    expect_identical(check(line, "::1", 8080L), "match", label = line)
  }
  expect_identical(check("Trying [::2]:8080...", "::1", 8080L), "other-address")
  # A raddr failure is never a match (INV-11).
  local_mocked_bindings(dep_raddr_pton = function(...) stop("raddr"))
  expect_identical(check("Trying 127.0.0.1:80...", "127.0.0.1", 80L), "garbled")
})

test_that("the displayed media type drops parameters and withholds junk", {
  show <- display_media_type
  expect_identical(show("Text/HTML; charset=utf-8"), "text/html")
  expect_identical(show(character()), NA_character_)
  expect_identical(show("\033[31mred\033[0m/x"), "<withheld>")
  expect_identical(show("not a type"), "<withheld>")
})

test_that("libcurl's capabilities are read once per session", {
  cache <- curl_capabilities_cache
  saved <- cache$value
  withr::defer(assign("value", saved, envir = cache))
  version <- dep_curl_version
  calls <- new.env(parent = emptyenv())
  calls$n <- 0L
  local_mocked_bindings(dep_curl_version = function() {
    calls$n <- calls$n + 1L
    version()
  })
  cache$value <- NULL
  first <- session_curl_capabilities()
  second <- session_curl_capabilities()
  expect_identical(first, read_curl_capabilities())
  expect_identical(second, first)
  # The two session readings made one call; the direct reading another.
  expect_identical(calls$n, 2L)
  # A failed reading is not kept.
  cache$value <- NULL
  local_mocked_bindings(dep_curl_version = function() stop("x"))
  expect_null(session_curl_capabilities())
  expect_null(cache$value)
})

test_that("libcurl's capabilities are read through guarded wrappers", {
  caps <- read_curl_capabilities()
  expect_s3_class(caps$version, "numeric_version")
  expect_type(caps$protocols_str, "logical")
  for (wrapper in c("dep_curl_version", "dep_curl_options")) {
    for (failure in list(function() stop("x"), function() NULL, function() {
      42
    })) {
      local({
        do.call(local_mocked_bindings, stats::setNames(list(failure), wrapper))
        expect_null(read_curl_capabilities(), label = wrapper)
      })
    }
  }
})

# A version string that does not start with a number reads as no
# capabilities, so the builder falls back to the forms every libcurl takes.
test_that("a libcurl version with no number reads as no capabilities", {
  version <- dep_curl_version
  local_mocked_bindings(dep_curl_version = function() {
    modifyList(version(), list(version = "unknown"))
  })
  expect_null(read_curl_capabilities())
  local_mocked_bindings(dep_curl_version = function() {
    modifyList(version(), list(version = "8.14.1-DEV"))
  })
  caps <- read_curl_capabilities()
  expect_identical(caps$version, numeric_version("8.14.1"))
})

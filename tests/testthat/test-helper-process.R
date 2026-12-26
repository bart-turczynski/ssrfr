# The helper process (R/helper-process.R; ssrfr-v1.md §14, ADR 0011). On macOS
# and Windows an https transfer runs in it. Here most tests force one there, so
# that every system runs them.

local_helper <- function(env = parent.frame()) {
  local_mocked_bindings(
    needs_helper = function(url) TRUE,
    .package = "ssrfr",
    .env = env
  )
}

local_no_helper <- function(env = parent.frame()) {
  local_mocked_bindings(
    needs_helper = function(url) FALSE,
    .package = "ssrfr",
    .env = env
  )
}

# The process id of the helper kept for the next call.
idle_pid <- function() {
  if (is.null(helpers$idle)) NA else helpers$idle$process$get_pid()
}

test_that("only a transfer that checks a certificate needs the helper", {
  systems <- list(
    mac = list(on_macos = function() TRUE, on_windows = function() FALSE),
    windows = list(on_macos = function() FALSE, on_windows = function() TRUE),
    other = list(on_macos = function() FALSE, on_windows = function() FALSE)
  )
  skip_if(
    identical(Sys.getenv("SSRFR_TEST_HELPER"), "all"),
    "every transfer is forced into the helper"
  )
  needs <- needs_helper
  for (name in names(systems)) {
    environment(needs) <- list2env(systems[[name]], parent = baseenv())
    expect_identical(needs("https://a.test/"), name != "other", label = name)
    expect_false(needs("http://a.test/"), label = name)
    # Anything that isn't plainly http counts as https.
    expect_identical(needs("HTTP://a.test/"), name != "other", label = name)
  }
  expect_identical(
    on_macos() || on_windows(),
    Sys.info()[["sysname"]] %in% c("Darwin", "Windows")
  )
})

# The helper gets the functions by name. One that is missing would only show
# when it is called, and then as a failed transfer.
test_that("the helper is sent every function that its own functions call", {
  ns <- asNamespace("ssrfr")
  sent <- environment(helper_code())
  expect_setequal(
    setdiff(ls(sent), c("curl_pools", "helper_libraries")),
    helper_names
  )
  for (name in helper_names) {
    value <- get(name, envir = ns)
    if (is.function(value)) {
      expect_identical(environment(sent[[name]]), sent, label = name)
      used <- c(
        all.names(body(value)),
        all.names(as.call(c(
          quote(list),
          Filter(is.call, as.list(formals(value)))
        )))
      )
      ours <- intersect(used, ls(ns, all.names = TRUE))
      # A name that is also an argument, a local variable or a list's field.
      own <- c(helper_names, "curl_pools", "helper_libraries", "open")
      expect_identical(setdiff(ours, own), character(), label = name)
    }
  }
  expect_identical(parent.env(sent), baseenv())
  expect_identical(sent$curl_pools$made, 0)
})

# The same exchanges on both routes: outcome, detail, header, body and what the
# binding records.
test_that("a transfer ends the same in the helper as in this session", {
  skip_on_cran()
  mock_answers("127.0.0.1")
  head <- "HTTP/1.1 200 OK\r\nConnection: close\r\n"
  long <- strrep("x", 300000)
  chunks <- paste0(strrep("1\r\nz\r\n", 3000), "0\r\nX-Trailer: t\r\n\r\n")
  cases <- list(
    whole = list(wire(head, "Content-Length: 5\r\n\r\nhello")),
    empty = list(wire(head, "Content-Length: 0\r\n\r\n")),
    large = list(wire(head, "Content-Length: 300000\r\n\r\n", long)),
    chunks = list(wire(head, "Transfer-Encoding: chunked\r\n\r\n", chunks)),
    interim = list(wire(
      "HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n",
      head,
      "Content-Length: 2\r\n\r\nok"
    )),
    short = list(wire(head, "Content-Length: 9\r\n\r\nhello")),
    no_http = list(wire("hello\r\n\r\n")),
    silent = list(raw()),
    redirect = list(wire(
      "HTTP/1.1 302 Found\r\nLocation: /b\r\nContent-Length: 0\r\n\r\n"
    )),
    past_redirects = list(
      wire("HTTP/1.1 302 Found\r\nLocation: /b\r\nContent-Length: 0\r\n\r\n"),
      max_redirects = 0
    ),
    body_limit = list(
      wire(head, "Content-Length: 300000\r\n\r\n", long),
      max_response_size = 1000
    ),
    cut_body = list(
      wire(head, "Transfer-Encoding: chunked\r\n\r\n", chunks),
      max_response_size = 1000,
      truncate_body = TRUE
    ),
    header_limit = list(
      wire(head, strrep("X-A: b\r\n", 50), "Content-Length: 0\r\n\r\n"),
      max_header_fields = 20
    ),
    coding = list(wire(
      head,
      "Content-Encoding: br\r\nContent-Length: 5\r\n\r\nhello"
    ))
  )
  run <- function(case) {
    server <- local_raw_server(case[[1L]])
    policy <- do.call(loopback_policy, c(list(server$port), case[-1L]))
    request <- list(method = "POST", body = "a body", headers = c(`X-B` = "c"))
    out <- guarded_get(pinned_url(server$port), policy, request)
    state <- as.list(attr(out, "binding")$state)
    attr(out, "binding") <- NULL
    attributes(out)$url <- NULL
    list(
      out = unclass(out)[setdiff(names(out), "url")],
      class = class(out),
      state = state[setdiff(names(state), c("elapsed", "started", "location"))],
      location = is.null(state$location),
      request = sub("Host: [^\r]*", "", rawToChar(server$request()))
    )
  }
  for (name in names(cases)) {
    here <- local({
      local_no_helper()
      run(cases[[name]])
    })
    there <- local({
      local_helper()
      run(cases[[name]])
    })
    if (name == "body_limit") {
      # How much a delivery brings is not the same in any two transfers.
      expect_gt(there$out$detail$observed_bytes, 1000)
      there$out$detail$observed_bytes <- here$out$detail$observed_bytes
    }
    expect_identical(there, here, label = name)
  }
})

test_that("a refused connection fails over in the helper too", {
  skip_on_cran()
  local_helper()
  server <- local_raw_server(wire(
    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
  ))
  mock_answers(c("127.0.0.2", "127.0.0.1"))
  dead <- free_port()
  r <- guarded_get(pinned_url(dead), loopback_policy(dead, connect_timeout = 1))
  expect_identical(r$detail$check, "failover-exhausted")
  expect_length(r$detail$attempts, 2L)
  mock_answers("127.0.0.1")
  r <- guarded_get(pinned_url(server$port), loopback_policy(server$port))
  expect_identical(body_text(r), "ok")
})

test_that("https works through the helper on every system", {
  skip_on_cran()
  skip_if_no_webfakes()
  local_helper()
  tls <- local_test_server(tls = TRUE)
  mock_answers("127.0.0.1")
  url <- function(host) {
    pinned_url(tls$get_port(), scheme = "https", host = host)
  }
  policy <- loopback_policy(tls$get_port())
  local({
    local_trust_test_ca()
    expect_identical(
      guarded_get(url("alpha.example.invalid"), policy)$status,
      200L
    )
    r <- guarded_get(url("beta.example.invalid"), policy)
    expect_identical(r$cause, "tls-failed")
  })
  r <- guarded_get(url("alpha.example.invalid"), policy)
  expect_identical(r$cause, "tls-failed")
})

# §14.1: the server's certificate is judged by what the server sent and by the
# certificates of the CA file, the same way on every system.
test_that("the helper starts with the settings of its system", {
  local_mocked_bindings(
    on_macos = function() TRUE,
    on_windows = function() FALSE
  )
  expect_identical(helper_environment()[["OPENSSL_X509_TEA_DISABLE"]], "1")
  local_mocked_bindings(
    on_macos = function() FALSE,
    on_windows = function() TRUE
  )
  expect_identical(helper_environment()[["CURL_SSL_BACKEND"]], "openssl")
})

test_that("ssrfr changes no setting of the caller's session", {
  skip_on_cran()
  local_helper()
  before <- Sys.getenv()
  mock_answers("127.0.0.1")
  port <- free_port()
  guarded_get(pinned_url(port), loopback_policy(port))
  expect_identical(Sys.getenv(), before)
})

# §14.1: on macOS and Windows https has no way around the helper.
test_that("an https hop is never fetched in this session where it needs one", {
  skip_if_not(on_macos() || on_windows(), "https runs in the session here")
  mock_answers("127.0.0.1")
  listener <- local_listener()
  opened <- new.env()
  opened$count <- 0L
  local_mocked_bindings(
    dep_curl_transfer_here = function(...) {
      opened$count <- opened$count + 1L
      stop("not here")
    },
    helper_start = function() stop("no process"),
    helper_from_idle = function() NULL
  )
  r <- guarded_get(
    pinned_url(listener$port, scheme = "https"),
    loopback_policy(listener$port)
  )
  expect_identical(r$detail$check, "no-helper")
  expect_identical(opened$count, 0L)
  expect_false(connection_arrives(listener$socket, 0.5))
})

test_that("a CA file is found whatever folder either process is in", {
  withr::local_envvar(CURL_CA_BUNDLE = NA)
  local_mocked_bindings(standard_ca_file = function() {
    test_path("certs", "ca.crt")
  })
  whole <- normalizePath(test_path("certs", "ca.crt"), "/")
  expect_identical(helper_options(list())$cainfo, whole)
  expect_identical(
    helper_options(list(cainfo = test_path("certs", "ca.crt")))$cainfo,
    whole
  )
  # The variable's file stands in for the standard one, not beside it.
  other <- normalizePath(test_path("certs", "alpha.crt"), "/")
  withr::local_envvar(CURL_CA_BUNDLE = test_path("certs", "alpha.crt"))
  expect_identical(helper_options(list())$cainfo, other)
  withr::local_envvar(CURL_CA_BUNDLE = NA)
  # No list, no fetch.
  local_mocked_bindings(standard_ca_file = function() tempfile())
  expect_error(helper_options(list()), "no list of certificate authorities")
  local_mocked_bindings(standard_ca_file = function() NULL)
  expect_null(helper_options(list())$cainfo)
})

test_that("macOS and Windows have a list of trusted certificates to name", {
  if (on_macos() || on_windows()) {
    # Only R's own installer brings the list for Windows.
    skip_on_cran()
    expect_true(file.exists(standard_ca_file()))
  }
  local_mocked_bindings(
    on_macos = function() TRUE,
    on_windows = function() FALSE
  )
  expect_identical(standard_ca_file(), "/etc/ssl/cert.pem")
  expect_null(helper_options(list(cainfo = "a.crt"))$ssl_options)
  local_mocked_bindings(
    on_macos = function() FALSE,
    on_windows = function() TRUE
  )
  expect_identical(
    standard_ca_file(),
    file.path(R.home("etc"), "curl-ca-bundle.crt")
  )
  # Not the value that adds the Windows certificate stores.
  expect_identical(helper_options(list(cainfo = "a.crt"))$ssl_options, 2L)
  local_mocked_bindings(on_windows = function() FALSE)
  expect_null(standard_ca_file())
})

test_that("a helper with another TLS library than it should have is refused", {
  local_mocked_bindings(on_windows = function() TRUE)
  expect_true(helper_sound(list(ssl = "OpenSSL/3.5.10 (Schannel)")))
  expect_true(helper_sound(list(ssl = "(Schannel) LibreSSL/3.3.6")))
  expect_false(helper_sound(list(ssl = "(OpenSSL/3.5.10) Schannel")))
  expect_false(helper_sound(list(ssl = NULL)))
  expect_false(helper_sound(NULL))
  local_mocked_bindings(on_windows = function() FALSE)
  expect_true(helper_sound(list(ssl = "OpenSSL/3.5.10")))
  expect_false(helper_sound(list(ssl = NULL)))
})

test_that("without a helper nothing is fetched, and it is tried once a call", {
  local_helper()
  mock_answers("127.0.0.1")
  listener <- local_listener()
  url <- pinned_url(listener$port)
  policy <- loopback_policy(listener$port)
  tries <- new.env()
  tries$count <- 0L
  local_mocked_bindings(
    helper_start = function() {
      tries$count <- tries$count + 1L
      stop("no process")
    },
    helper_from_idle = function() NULL
  )
  hops <- lapply(1:3, function(i) {
    ssrf_prepare_hop(url, policy, request = list())
  })
  for (r in ssrf_fetch_batch(hops, 2)) {
    expect_identical(r$cause, "pin-mismatch")
    expect_identical(r$detail, list(step = 10L, check = "no-helper"))
  }
  expect_identical(tries$count, 1L)
  # The next call tries again.
  expect_identical(guarded_get(url, policy)$detail$check, "no-helper")
  expect_identical(tries$count, 2L)
  expect_false(connection_arrives(listener$socket, 0.5))
})

test_that("a helper is kept for the next call, and only a good one", {
  skip_on_cran()
  local_helper()
  mock_answers("127.0.0.1")
  port <- free_port()
  get <- function() guarded_get(pinned_url(port), loopback_policy(port))
  expect_identical(get()$cause, "connect-failed")
  first <- idle_pid()
  expect_false(is.na(first))
  get()
  expect_identical(idle_pid(), first)
  # Other trust settings need a new one: TLS libraries read them once.
  kept <- helpers$idle
  local({
    withr::local_envvar(SSL_CERT_FILE = tempfile())
    get()
    expect_false(idle_pid() == first)
    expect_false(kept$process$is_alive())
  })
  # One that has ended is replaced.
  gone <- idle_pid()
  helpers$idle$process$kill()
  expect_identical(get()$cause, "connect-failed")
  expect_false(idle_pid() == gone)
})

test_that("a call that is cut short ends the helper it used", {
  skip_on_cran()
  local_helper()
  mock_answers("127.0.0.1")
  listener <- local_listener()
  b <- ssrf_prepare_hop(
    pinned_url(listener$port),
    loopback_policy(listener$port, total_timeout = 20),
    request = list()
  )
  helper_ready("x")
  used <- helpers$ready
  helper_end_run(NULL, whole = TRUE)
  expect_identical(helpers$idle, used)
  ended <- tryCatch(
    {
      setTimeLimit(elapsed = 0.5, transient = TRUE)
      ssrf_fetch(b)
    },
    error = identity
  )
  setTimeLimit()
  expect_true(is_time_limit(ended))
  expect_null(helpers$idle)
  expect_null(helpers$ready)
  expect_false(used$process$is_alive())
})

# The helper is stopped, not ended, so it answers nothing. This session's own
# clock ends the fetch.
test_that("a helper that doesn't answer ends the fetch in time", {
  skip_on_cran()
  skip_on_os("windows")
  local_helper()
  mock_answers("127.0.0.1")
  listener <- local_listener()
  policy <- loopback_policy(listener$port, total_timeout = 1)
  b <- ssrf_prepare_hop(pinned_url(listener$port), policy, request = list())
  rounds <- new.env()
  rounds$count <- 0L
  open <- helper_transfer
  local_mocked_bindings(helper_transfer = function(...) {
    transfer <- open(...)
    used <- helpers$ready
    round <- transfer$round
    transfer$round <- function() {
      wait <- round()
      # By now the trace has named the peer.
      if (isTRUE(wait > 0)) {
        rounds$count <- rounds$count + 1L
        if (rounds$count == 5L) {
          tools::pskill(used$process$get_pid(), tools::SIGSTOP)
        }
      }
      wait
    }
    transfer
  })
  took <- system.time(r <- ssrf_fetch(b))[["elapsed"]]
  expect_gte(rounds$count, 5L)
  expect_identical(r$cause, "timeout")
  expect_gt(took, 0.9)
  expect_lt(took, 3)
  expect_null(helpers$idle)
})

test_that("a helper that ends takes its transfers with it, and is replaced", {
  skip_on_cran()
  local_helper()
  mock_answers("127.0.0.1")
  listener <- local_listener()
  port <- free_port()
  policy <- loopback_policy(c(listener$port, port), total_timeout = 20)
  hops <- lapply(c(listener$port, port), function(p) {
    ssrf_prepare_hop(pinned_url(p), policy, request = list())
  })
  open <- helper_transfer
  ended <- new.env()
  ended$yet <- FALSE
  local_mocked_bindings(helper_transfer = function(...) {
    transfer <- open(...)
    used <- helpers$ready
    if (!ended$yet) {
      ended$yet <- TRUE
      round <- transfer$round
      transfer$round <- function() {
        used$process$kill()
        round()
      }
    }
    transfer
  })
  results <- ssrf_fetch_batch(hops, 1)
  expect_identical(results[[1L]]$cause, "pin-mismatch")
  expect_identical(results[[1L]]$detail$check, "no-transfer")
  expect_identical(results[[2L]]$cause, "connect-failed")
})

test_that("a forked process starts a helper of its own", {
  skip_on_cran()
  skip_on_os("windows")
  local_helper()
  mock_answers("127.0.0.1")
  port <- free_port()
  get <- function(i) {
    r <- guarded_get(pinned_url(port), loopback_policy(port))
    gc()
    list(cause = r$cause, pid = idle_pid())
  }
  mine <- get(0)
  theirs <- parallel::mclapply(1:2, get, mc.cores = 2)
  pids <- vapply(theirs, function(x) x$pid, 0L)
  expect_identical(
    vapply(theirs, function(x) x$cause, ""),
    rep("connect-failed", 2L)
  )
  expect_length(unique(c(mine$pid, pids)), 3L)
  # This session's is untouched, and still works.
  expect_true(helpers$idle$process$is_alive())
  expect_identical(get(0), mine)
})

test_that("a hop of a batch doesn't wait for another in the helper", {
  skip_on_cran()
  local_helper()
  mock_answers("127.0.0.1")
  listener <- local_listener()
  server <- local_raw_server(wire(
    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
  ))
  hop <- function(port) {
    ssrf_prepare_hop(
      pinned_url(port),
      loopback_policy(port, total_timeout = 2),
      request = list()
    )
  }
  hops <- list(hop(listener$port), hop(server$port))
  results <- ssrf_fetch_batch(hops, 2)
  expect_identical(results[[1L]]$cause, "timeout")
  expect_identical(body_text(results[[2L]]), "ok")
  expect_lt(hops[[2L]]$state$elapsed, 1.5)
})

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

drop_idle_helper <- function() {
  if (!is.null(helpers$idle)) {
    helper_kill(helpers$idle)
    helpers$idle <- NULL
  }
}

# Has a new helper ready for the next call, so that what a test times leaves out
# the start. Under covr each helper loads covr first, so that a start takes more
# than a second.
ready_helper <- function() {
  drop_idle_helper()
  helper <- helper_start()
  while (!helper_started(helper, 50L)) {}
  helpers$idle <- helper
}

# A helper of the test's own, whose transfers are opened by `serve_open`, sent
# to it in place of helper_serve_open(). None is left for the next test.
local_own_helper <- function(serve_open, env = parent.frame()) {
  drop_idle_helper()
  withr::defer(drop_idle_helper(), envir = env)
  local_mocked_bindings(
    helper_serve_open = serve_open,
    .package = "ssrfr",
    .env = env
  )
}

# A raw server's response that has sent 5,000 bytes and goes on, so that only a
# limit can end the transfer.
unfinished <- function(con) {
  head <- "HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n"
  writeBin(charToRaw(paste0(head, strrep("x", 5000))), con)
  flush(con)
  Sys.sleep(5)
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

# R deletes its temporary folder when it ends by itself. A helper is ended from
# outside.
test_that("a helper's temporary files are deleted with this session's", {
  skip_on_cran()
  before <- dir(tempdir())
  helper <- helper_start()
  withr::defer(helper_kill(helper))
  while (!helper_started(helper, 50L)) {}
  made <- setdiff(dir(tempdir()), before)
  expect_length(grep("^Rtmp", made), 1L)
  # On Windows R keeps the code it starts with in a file.
  expect_length(grep("^Rscript", made), if (on_windows()) 1L else 0L)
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
  if (!on_macos() && !on_windows()) {
    # Elsewhere the code is told that it runs on a Mac.
    local_mocked_bindings(on_macos = function() TRUE)
    withr::local_envvar(CURL_CA_BUNDLE = test_path("certs", "ca.crt"))
  }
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
  local_mocked_bindings(standard_ca_file = function() NULL)
  expect_null(helper_options(list())$cainfo)
})

# Or the helper, which stays in the folder it started in, would take a file of
# that name there.
test_that("a CA file that isn't there is named by its whole path too", {
  folder <- withr::local_tempdir()
  withr::local_dir(folder)
  # The last three are relative names too, but on Windows.
  names <- c("none.crt", "certs/none.crt", "a ~.crt")
  if (!on_windows()) {
    names <- c(names, "~none.crt", "C:none.crt", "\\none.crt")
  }
  for (name in names) {
    withr::local_envvar(CURL_CA_BUNDLE = name)
    expect_identical(
      helper_options(list())$cainfo,
      # Not normalized: on Windows that would lengthen a short folder name.
      file.path(getwd(), name),
      label = name
    )
  }
  # A package that has lost its list names none.
  withr::local_envvar(CURL_CA_BUNDLE = NA)
  local_mocked_bindings(standard_ca_file = function() "")
  expect_false(has_ca_file())
  expect_identical(helper_options(list())$cainfo, "")
})

# A libcurl can be built with a folder of trusted certificates, which counts
# beside the file unless it is taken out.
test_that("no folder of certificates counts beside the file on a Mac", {
  local_mocked_bindings(
    on_macos = function() TRUE,
    on_windows = function() FALSE
  )
  opts <- helper_options(list(capath = "certs", url = "https://a.example/"))
  expect_true("capath" %in% names(opts))
  expect_null(opts$capath)
  expect_identical(opts$url, "https://a.example/")
})

test_that("without a list of trusted certificates nothing is fetched", {
  local_helper()
  mock_answers("127.0.0.1")
  listener <- local_listener()
  tries <- new.env()
  tries$count <- 0L
  start <- helper_start
  local_mocked_bindings(
    standard_ca_file = function() tempfile(),
    helper_from_idle = function() NULL,
    helper_start = function() {
      tries$count <- tries$count + 1L
      start()
    }
  )
  withr::local_envvar(CURL_CA_BUNDLE = NA)
  r <- guarded_get(pinned_url(listener$port), loopback_policy(listener$port))
  expect_identical(r$cause, "pin-mismatch")
  expect_identical(r$detail, list(step = 10L, check = "no-helper"))
  expect_identical(tries$count, 0L)
  expect_false(connection_arrives(listener$socket, 0.5))
  # A file the user named is libcurl's to read, or to refuse.
  withr::local_envvar(CURL_CA_BUNDLE = tempfile())
  expect_true(has_ca_file())
})

# §14.1, on any system: with no CURL_CA_BUNDLE, the list that comes with ssrfr
# decides. The tests' own root is in no public list. So a server whose
# certificate leads to it is refused, and accepted once the root is added to the
# list, in this one file and nowhere else on the computer.
test_that("the list that comes with ssrfr decides which roots are trusted", {
  skip_on_cran()
  skip_if_no_webfakes()
  local_helper()
  withr::local_envvar(CURL_CA_BUNDLE = NA)
  tls <- local_test_server(tls = TRUE)
  mock_answers("127.0.0.1")
  port <- tls$get_port()
  url <- pinned_url(port, scheme = "https", host = "alpha.example.invalid")
  policy <- loopback_policy(port)
  list <- system.file("cacert.pem", package = "ssrfr")
  local_mocked_bindings(standard_ca_file = function() list)
  expect_identical(guarded_get(url, policy)$cause, "tls-failed")
  longer <- withr::local_tempfile(fileext = ".pem")
  file.copy(list, longer)
  file.append(longer, test_path("certs", "ca.crt"))
  local_mocked_bindings(standard_ca_file = function() longer)
  expect_identical(guarded_get(url, policy)$status, 200L)
  # The helper that accepted it remembers nothing of the longer list, not even
  # when the file has the same name.
  helper <- idle_pid()
  expect_false(is.na(helper))
  file.copy(list, longer, overwrite = TRUE)
  expect_identical(guarded_get(url, policy)$cause, "tls-failed")
  expect_identical(idle_pid(), helper)
})

test_that("macOS and Windows have a list of trusted certificates to name", {
  if (on_windows()) {
    # Only R's own installer brings the list for Windows.
    skip_on_cran()
    expect_true(file.exists(standard_ca_file()))
  }
  local_mocked_bindings(
    on_macos = function() TRUE,
    on_windows = function() FALSE
  )
  # The one that comes with ssrfr, not the system's.
  expect_identical(
    standard_ca_file(),
    system.file("cacert.pem", package = "ssrfr", mustWork = TRUE)
  )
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
  local_mocked_bindings(
    on_macos = function() FALSE,
    on_windows = function() TRUE
  )
  expect_true(helper_sound(list(ssl = "OpenSSL/3.5.10 (Schannel)")))
  expect_true(helper_sound(list(ssl = "(Schannel) LibreSSL/3.3.6")))
  expect_false(helper_sound(list(ssl = "(OpenSSL/3.5.10) Schannel")))
  expect_false(helper_sound(list(ssl = NULL)))
  expect_false(helper_sound(NULL))
  local_mocked_bindings(on_windows = function() FALSE)
  expect_true(helper_sound(list(ssl = "OpenSSL/3.5.10")))
  expect_false(helper_sound(list(ssl = NULL)))
})

test_that("on macOS a helper is used only with a TLS library known to fit", {
  local_mocked_bindings(
    on_macos = function() TRUE,
    on_windows = function() FALSE
  )
  sound <- function(names) {
    vapply(names, function(ssl) helper_sound(list(ssl = ssl)), NA)
  }
  accepted <- c(
    # CRAN's curl, and the libcurl that comes with macOS
    "LibreSSL/3.3.6 (SecureTransport)",
    "(SecureTransport) LibreSSL/2.8.3",
    "LibreSSL/2.0.20",
    # Homebrew, conda, MacPorts and Nix
    "OpenSSL/4.1.1",
    "OpenSSL/3.6.1",
    "OpenSSL/1.1.1w",
    # a choice of MacPorts or Nix
    "GnuTLS/3.8.9",
    "wolfSSL/5.8.2",
    "mbedTLS/3.6.4",
    "rustls-ffi/0.15.0/rustls/0.23.27",
    # the other names libcurl has for what its OpenSSL code was built with
    "quictls/3.3.0",
    "AWS-LC/1.52.0",
    "BoringSSL/20250818",
    "BoringSSL",
    "(GnuTLS/3.8.9) OpenSSL/3.6.1"
  )
  expect_identical(accepted[!sound(accepted)], character())
  refused <- c(
    "(LibreSSL/3.3.6) SecureTransport",
    "SecureTransport (LibreSSL/3.3.6)",
    "SecureTransport",
    "(OpenSSL/3.6.1) Unknown/1.0",
    "Unknown/1.0 (OpenSSL/3.6.1)",
    "Unknown/1.0 OpenSSL/3.6.1",
    "OpenSSLish/1.0",
    "(OpenSSL/3.6.1)",
    ""
  )
  expect_identical(refused[sound(refused)], character())
  expect_false(helper_sound(list(ssl = NULL)))
  expect_false(helper_sound(NULL))
})

test_that("without a helper nothing is fetched, and it is tried once a call", {
  skip_on_cran()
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
  withr::local_envvar(CURL_SSL_BACKEND = NA)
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
  # So does another choice of the TLS library, which libcurl reads once.
  get()
  second <- helpers$idle
  pid <- idle_pid()
  local({
    withr::local_envvar(CURL_SSL_BACKEND = "openssl")
    get()
    expect_false(idle_pid() == pid)
    expect_false(second$process$is_alive())
    pid <- idle_pid()
    get()
    expect_identical(idle_pid(), pid)
  })
  get()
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
  port <- free_port()
  guarded_get(pinned_url(port), loopback_policy(port))
  used <- helpers$idle
  expect_true(used$process$is_alive())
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
    used <- list(...)$helper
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
  ready_helper()
  took <- system.time(
    captured <- ssrf_fetch_private(b, errors = TRUE)
  )[["elapsed"]]
  r <- captured$diagnostic$value
  expect_gte(rounds$count, 5L)
  expect_identical(r$cause, "timeout")
  # libcurl reported no error of its own.
  errors <- ssrf_extract_sensitive(captured, "errors")
  expect_length(errors$attempts, 0L)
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
    used <- list(...)$helper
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

# Stands in for helper_serve_open(): the helper takes 5 seconds to close a
# transfer. It makes the file `closing`, if there is one, as it begins to.
slow_to_close <- function(opts, end, closing = NULL) {
  open <- helper_record()
  open$late <- FALSE
  open$transfer <- dep_curl_transfer_here(
    opts,
    open$on_body,
    open$debug,
    open$progress
  )
  close <- open$transfer$close
  open$transfer$close <- function() {
    if (!is.null(closing)) {
      file.create(closing)
    }
    close()
    Sys.sleep(5)
  }
  open
}

# §2.7: the hop beside it runs in this session, so only waiting for the helper
# could hold it up. This transfer is stopped by a limit, the next one ends by
# itself.
test_that("a transfer that is slow to close holds up no other hop", {
  skip_on_cran()
  mock_answers("127.0.0.1")
  local_own_helper(slow_to_close)
  stopped <- local_raw_server(unfinished)
  beside <- local_raw_server(function(con) {
    Sys.sleep(0.4)
    writeBin(
      charToRaw("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"),
      con
    )
  })
  local_mocked_bindings(needs_helper = function(url) {
    grepl(stopped$port, url, fixed = TRUE)
  })
  hops <- list(
    ssrf_prepare_hop(
      pinned_url(stopped$port),
      loopback_policy(stopped$port, max_response_size = 1000),
      request = list()
    ),
    ssrf_prepare_hop(
      pinned_url(beside$port),
      loopback_policy(beside$port),
      request = list()
    )
  )
  ready_helper()
  took <- system.time(results <- ssrf_fetch_batch(hops, 2))[["elapsed"]]
  expect_identical(results[[1L]]$cause, "response-too-large")
  expect_identical(body_text(results[[2L]]), "ok")
  expect_lt(hops[[2L]]$state$elapsed, 3)
  expect_lt(took, 4)
  # It had not closed the transfer when the call ended, so it is not kept.
  expect_null(helpers$idle)
})

test_that("nor does one that ended by itself and is slow to close", {
  skip_on_cran()
  mock_answers("127.0.0.1")
  closing <- tempfile("closing-")
  serve_open <- slow_to_close
  formals(serve_open)$closing <- closing
  local_own_helper(serve_open)
  whole <- local_raw_server(wire(
    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nme"
  ))
  # Answers only once the helper is closing the other hop's transfer.
  answer <- function(con, closing) {
    end <- Sys.time() + 20
    while (!file.exists(closing) && Sys.time() < end) {
      Sys.sleep(0.01)
    }
    if (file.exists(closing)) {
      writeBin(
        charToRaw("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"),
        con
      )
    }
  }
  formals(answer)$closing <- closing
  beside <- local_raw_server(answer)
  local_mocked_bindings(needs_helper = function(url) {
    grepl(whole$port, url, fixed = TRUE)
  })
  hops <- lapply(c(whole$port, beside$port), function(port) {
    ssrf_prepare_hop(pinned_url(port), loopback_policy(port), request = list())
  })
  ready_helper()
  used <- helpers$idle
  results <- ssrf_fetch_batch(hops, 2)
  expect_identical(body_text(results[[1L]]), "me")
  expect_identical(body_text(results[[2L]]), "ok")
  # When each ended, in seconds from the call. The helper answers once it has
  # closed the transfer, so its hop waits for that. The one beside it ends long
  # before.
  ended <- vapply(hops, function(b) b$state$started + b$state$elapsed, 0)
  expect_gt(ended[[1L]] - ended[[2L]], 1)
  expect_identical(helpers$idle, used)
})

test_that("a transfer that can't be closed is not read, nor its helper kept", {
  skip_on_cran()
  local_helper()
  mock_answers("127.0.0.1")
  local_own_helper(function(opts, end) {
    open <- helper_record()
    open$late <- FALSE
    open$transfer <- dep_curl_transfer_here(
      opts,
      open$on_body,
      open$debug,
      open$progress
    )
    open$transfer$close <- function() stop("not closed")
    open
  })
  get <- function(response, ...) {
    server <- local_raw_server(response)
    guarded_get(pinned_url(server$port), loopback_policy(server$port, ...))
  }
  whole <- get(wire("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
  expect_identical(whole$cause, "pin-mismatch")
  expect_identical(whole$detail$check, "no-transfer")
  expect_null(helpers$idle)
  # This session stopped this one, so its outcome is known.
  stopped <- get(unfinished, max_response_size = 1000)
  expect_identical(stopped$cause, "response-too-large")
  expect_null(helpers$idle)
})

test_that("the helper ends even when this session can't clean up", {
  skip_on_cran()
  local_helper()
  mock_answers("127.0.0.1")
  port <- free_port()
  b <- ssrf_prepare_hop(
    pinned_url(port),
    loopback_policy(port),
    request = list()
  )
  used <- new.env()
  local_mocked_bindings(
    service_fetch = function(fetch, run) {
      used$helper <- fetch$helper
      stop("cut short")
    },
    abandon_fetches = function(...) stop("not cleaned up")
  )
  # The second error comes while R leaves the call because of the first.
  tryCatch(
    tryCatch(run_fetches(list(new_fetch(b))), error = identity),
    error = identity
  )
  expect_type(used$helper, "environment")
  expect_null(helpers$idle)
  expect_false(used$helper$process$is_alive())
})

test_that("a transfer that can't be opened leaves nothing in the helper", {
  local_mocked_bindings(
    helper_serve_open = function(opts, end) stop("not opened")
  )
  mine <- new.env(parent = emptyenv())
  mine$open <- "the last one"
  expect_error(helper_serve(mine, list(opts = list(), end = 0)), "not opened")
  expect_null(mine$open)
})

test_that("the limit on a helper's start counts all of it", {
  skip_on_cran()
  code <- helper_code
  local_mocked_bindings(
    helper_start_limit = 0.5,
    helper_code = function() {
      Sys.sleep(0.6)
      code()
    }
  )
  helper <- helper_start()
  withr::defer(helper_kill(helper))
  expect_error(helper_started(helper, 0L), "did not start in time")
})

# R copies the rest of a piece whenever the pipe has taken some of it.
test_that("a large request goes to the helper in small pieces, and whole", {
  skip_on_cran()
  local_helper()
  mock_answers("127.0.0.1")
  bytes <- as.raw(seq_len(1e6) %% 251)
  local({
    # Only what is to be written, and nothing written.
    local_mocked_bindings(helper_flush = function(helper) NULL)
    helper <- new.env()
    helper$outbox <- list()
    helper_write(helper, bytes)
    helper_write(helper, bytes[1:10])
    expect_lte(max(lengths(helper$outbox)), 65536L)
    expect_identical(do.call(c, helper$outbox), c(bytes, bytes[1:10]))
  })
  answer <- wire("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
  server <- local_raw_server(answer)
  b <- ssrf_prepare_hop(
    pinned_url(server$port),
    loopback_policy(server$port, total_timeout = 20),
    request = list(method = "POST", body = bytes)
  )
  expect_identical(body_text(ssrf_fetch(b)), "ok")
  expect_identical(utils::tail(server$request(), length(bytes)), bytes)
})

# However this session ends, its end of the pipe closes.
test_that("a helper ends when its session is gone", {
  skip_on_cran()
  helper <- helper_start()
  withr::defer(helper_kill(helper))
  while (!helper_started(helper, 50L)) {}
  expect_true(helper$process$is_alive())
  close(helper$process$get_input_connection())
  helper$process$wait(5000)
  expect_false(helper$process$is_alive())
})

# --- a run with several helpers -----------------------------------------------

# A server whose response to its one request takes `seconds`.
local_slow_server <- function(seconds, env = parent.frame()) {
  answer <- function(con) NULL
  body(answer) <- bquote({
    Sys.sleep(.(seconds))
    ok <- "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
    writeBin(charToRaw(ok), con)
  })
  local_raw_server(answer, env = env)
}

# Each helper started from here on takes `seconds` before it says hello.
local_slow_start <- function(seconds, env = parent.frame()) {
  hello <- helper_hello
  body(hello) <- bquote({
    Sys.sleep(.(seconds))
    .(body(helper_hello))
  })
  local_mocked_bindings(helper_hello = hello, .package = "ssrfr", .env = env)
}

# Whether the arguments of helper_transfer() are those of `hop`. The hops of a
# batch may start in another order than theirs: the one whose helper is ready
# first starts first.
transfer_of <- function(hop, ...) {
  identical(list(...)[[1L]]$url, hop$url)
}

# The helpers that a test starts, and the one of each transfer, in order.
local_seen_helpers <- function(env = parent.frame()) {
  used <- new.env()
  used$started <- list()
  used$transfers <- list()
  start <- helper_start
  open <- helper_transfer
  local_mocked_bindings(
    helper_start = function() {
      helper <- start()
      used$started <- c(used$started, list(helper))
      helper
    },
    helper_transfer = function(...) {
      used$transfers <- c(used$transfers, list(list(...)$helper))
      open(...)
    },
    .package = "ssrfr",
    .env = env
  )
  used
}

alive <- function(helpers) {
  vapply(helpers, function(x) x$process$is_alive(), NA)
}

# Hops to servers that answer after `seconds`, each with a server of its own.
slow_hops <- function(seconds, ..., env = parent.frame()) {
  lapply(seconds, function(s) {
    server <- local_slow_server(s, env = env)
    ssrf_prepare_hop(
      pinned_url(server$port),
      loopback_policy(server$port, ...),
      request = list()
    )
  })
}

# The body of each response, and the cause of each failure.
how_ended <- function(results) {
  vapply(
    results,
    function(r) if (is.null(r$cause)) body_text(r) else r$cause,
    ""
  )
}

# §14.1: at most 10 hops have a helper, and the time the others wait is not
# theirs. One that ends lets the next one start, whatever the others do.
test_that("hops beyond the most helpers wait, and keep their whole time", {
  skip_on_cran()
  local_helper()
  mock_answers("127.0.0.1")
  local_own_helper(helper_serve_open)
  expect_identical(helper_most, 10L)
  used <- local_seen_helpers()
  slow <- slow_hops(10, total_timeout = 30)
  # Two of these waits would be longer than their time.
  hops <- c(slow, slow_hops(rep(2.5, 11), total_timeout = 4))
  results <- ssrf_fetch_batch(hops, 12)
  expect_identical(how_ended(results), rep("ok", 12L))
  started <- vapply(hops, function(hop) hop$state$started, 0)
  took <- vapply(hops, function(hop) hop$state$elapsed - hop$budget$elapsed, 0)
  ended <- started + took
  running <- vapply(started, function(at) sum(started <= at & ended > at), 0L)
  expect_lte(max(running), 10L)
  expect_gte(sum(started >= min(ended)), 2L)
  expect_true(all(ended[-1L] < ended[[1L]]))
  expect_length(used$started, 10L)
  expect_length(used$transfers, 12L)
  # One is kept.
  expect_identical(sum(alive(used$started)), 1L)
  expect_true(helpers$idle$process$is_alive())
})

test_that("a call that is cut short while hops wait leaves no helper", {
  skip_on_cran()
  local_helper()
  mock_answers("127.0.0.1")
  local_own_helper(helper_serve_open)
  used <- local_seen_helpers()
  hops <- slow_hops(rep(5, 12), total_timeout = 20)
  ended <- tryCatch(
    {
      setTimeLimit(elapsed = 2, transient = TRUE)
      ssrf_fetch_batch(hops, 12)
    },
    error = identity
  )
  setTimeLimit()
  expect_true(is_time_limit(ended))
  expect_length(used$started, 10L)
  expect_false(any(alive(used$started)))
  expect_null(helpers$idle)
  # Those that waited are spent too, and never started.
  never <- vapply(hops, function(hop) is.null(hop$state$started), NA)
  expect_gte(sum(never), 2L)
  expect_false(any(vapply(hops, function(hop) hop$state$fetchable, NA)))
})

test_that("an interrupt while hops wait leaves no helper", {
  skip_on_cran()
  skip_if_not_installed("callr")
  skip_on_os("windows")
  local_helper()
  mock_answers("127.0.0.1")
  local_own_helper(helper_serve_open)
  used <- local_seen_helpers()
  hops <- slow_hops(rep(5, 12), total_timeout = 20)
  # Once ten have their transfer, and the other two wait.
  opened <- tempfile("ten-opened-")
  open <- helper_transfer
  local_mocked_bindings(helper_transfer = function(...) {
    transfer <- open(...)
    if (length(used$transfers) == 10L) {
      file.create(opened)
    }
    transfer
  })
  interrupter <- callr::r_bg(
    function(pid, opened) {
      t0 <- Sys.time()
      while (!file.exists(opened)) {
        if (difftime(Sys.time(), t0, units = "secs") > 30) {
          return("none opened")
        }
        Sys.sleep(0.05)
      }
      Sys.sleep(0.3)
      tools::pskill(pid, tools::SIGINT)
    },
    args = list(pid = Sys.getpid(), opened = opened)
  )
  withr::defer(interrupter$kill())
  got <- tryCatch(ssrf_fetch_batch(hops, 12), interrupt = function(c) {
    "interrupt"
  })
  expect_identical(got, "interrupt")
  expect_length(used$started, 10L)
  expect_false(any(alive(used$started)))
  expect_null(helpers$idle)
  for (hop in hops) {
    expect_false(hop$state$fetchable)
    expect_null(hop$state$outcome)
  }
})

# With one helper for all, the hop after another gets it only when the first one
# gave it back, however that one ended.
test_that("a hop gives its helper back however it ends", {
  skip_on_cran()
  local_helper()
  mock_answers("127.0.0.1")
  local_own_helper(helper_serve_open)
  local_mocked_bindings(helper_most = 1L)
  here <- environment()
  raw <- function(...) local_raw_server(wire(...), env = here)$port
  whole <- function(...) raw("HTTP/1.1 200 OK\r\n", ...)
  # Fails the first transfer in one of its four parts.
  broken <- function(part) {
    open <- helper_transfer
    yet <- new.env()
    yet$count <- 0L
    function(...) {
      yet$count <- yet$count + 1L
      if (yet$count > 1L) {
        return(open(...))
      }
      if (part == "open") {
        stop("not opened")
      }
      transfer <- open(...)
      if (part == "die") {
        list(...)$helper$process$kill()
      } else {
        transfer[[part]] <- function() stop("a defect")
      }
      transfer
    }
  }
  no_answer <- function(con) Sys.sleep(3)
  packed <- gzip_bytes(charToRaw(strrep("x", 50000)))
  gzip <- c(
    wire("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n"),
    wire("Content-Length: ", length(packed), "\r\n\r\n"),
    packed
  )
  ways <- list(
    ok = list(port = whole("Content-Length: 2\r\n\r\nok")),
    `connect-failed` = list(port = free_port()),
    `protocol-error` = list(port = raw("nothing like a header")),
    `response-too-large` = list(
      port = whole("Content-Length: 2\r\n\r\nok"),
      max_response_size = 1
    ),
    timeout = list(
      port = local_raw_server(no_answer)$port,
      total_timeout = 1
    ),
    packed = list(port = local_raw_server(gzip)$port),
    `packed-too-large` = list(
      port = local_raw_server(gzip)$port,
      max_response_size = 1000
    ),
    open = list(port = free_port(), part = "open"),
    round = list(port = free_port(), part = "round"),
    result = list(port = free_port(), part = "result"),
    close = list(port = free_port(), part = "close"),
    die = list(port = free_port(), part = "die")
  )
  # What the first hop comes to, so that none ends in another way than meant.
  causes <- c(
    ok = "ok",
    `connect-failed` = "connect-failed",
    `protocol-error` = "protocol-error",
    `response-too-large` = "response-too-large",
    timeout = "timeout",
    packed = "ok",
    `packed-too-large` = "response-too-large",
    open = "pin-mismatch",
    round = "pin-mismatch",
    result = "pin-mismatch",
    close = "pin-mismatch",
    die = "pin-mismatch"
  )
  expect_named(causes, names(ways))
  open <- helper_transfer
  # Before its body is unpacked, not after.
  unpack <- unpack_step
  unpacking <- new.env()
  unpacking$steps <- 0L
  unpacking$held <- 0L
  local_mocked_bindings(unpack_step = function(fetch, run) {
    unpacking$steps <- unpacking$steps + 1L
    unpacking$held <- unpacking$held + !is.null(fetch$helper)
    unpack(fetch, run)
  })
  for (way in names(ways)) {
    first <- ways[[way]]
    part <- first$part
    first$part <- NULL
    if (!is.null(part)) {
      local_mocked_bindings(helper_transfer = broken(part))
    }
    hops <- list(
      ssrf_prepare_hop(
        pinned_url(first$port),
        do.call(loopback_policy, first),
        request = list()
      ),
      slow_hops(0, total_timeout = 10)[[1L]]
    )
    results <- tryCatch(
      {
        setTimeLimit(elapsed = 20, transient = TRUE)
        ssrf_fetch_batch(hops, 2)
      },
      error = identity
    )
    setTimeLimit()
    local_mocked_bindings(helper_transfer = open)
    expect_false(inherits(results, "error"), label = way)
    if (!inherits(results, "error")) {
      ended <- how_ended(results)
      if (way == "packed") {
        expect_identical(ended[[1L]], strrep("x", 50000))
        ended[[1L]] <- "ok"
      }
      expect_identical(ended, c(causes[[way]], "ok"), label = way)
    }
  }
  expect_gt(unpacking$steps, 0L)
  expect_identical(unpacking$held, 0L)
})

# Ten hops have a helper that starts when the list of trusted certificates is
# gone for a moment.
test_that("a list of certificates that goes missing leaves no hop waiting", {
  skip_on_cran()
  local_helper()
  mock_answers("127.0.0.1")
  local_own_helper(helper_serve_open)
  used <- local_seen_helpers()
  asked <- new.env()
  asked$count <- 0L
  local_mocked_bindings(has_ca_file = function() {
    asked$count <- asked$count + 1L
    asked$count <= 10L || asked$count > 20L || length(used$transfers) > 0L
  })
  port <- free_port()
  hops <- lapply(1:11, function(i) {
    ssrf_prepare_hop(pinned_url(port), loopback_policy(port), request = list())
  })
  results <- tryCatch(
    {
      setTimeLimit(elapsed = 20, transient = TRUE)
      ssrf_fetch_batch(hops, 10)
    },
    error = identity
  )
  setTimeLimit()
  expect_false(inherits(results, "error"))
  expect_identical(how_ended(results), rep("connect-failed", 11L))
  expect_length(used$started, 10L)
})

test_that("a helper that can't be ended keeps no other from being ended", {
  ended <- new.env()
  ended$yet <- FALSE
  pretend <- function(kill) {
    helper <- new.env()
    helper$owner <- Sys.getpid()
    helper$lost <- FALSE
    helper$process <- list(kill = kill)
    helper
  }
  pool <- helper_pool()
  pool$all <- list(
    pretend(function() stop("can't be ended")),
    pretend(function() ended$yet <- TRUE)
  )
  expect_no_error(helper_end_pool(pool, FALSE))
  expect_true(ended$yet)
  expect_length(pool$all, 0L)
})

test_that("a hop waits for another's helper when no more can be started", {
  skip_on_cran()
  local_helper()
  mock_answers("127.0.0.1")
  local_own_helper(helper_serve_open)
  start <- helper_start
  tries <- new.env()
  tries$count <- 0L
  local_mocked_bindings(helper_start = function() {
    tries$count <- tries$count + 1L
    if (tries$count > 1L) {
      stop("no process")
    }
    start()
  })
  results <- ssrf_fetch_batch(slow_hops(c(0.2, 0, 0)), 3)
  expect_identical(how_ended(results), rep("ok", 3L))
  expect_identical(tries$count, 2L)
})

# --- the time of a transfer ---------------------------------------------------

test_that("the helper gives a transfer the time that is left of it", {
  now <- as.numeric(Sys.time())
  expect_gt(helper_time_left(1000, now + 0.5), 200)
  expect_lte(helper_time_left(1000, now + 0.5), 500)
  # Never more than it had, should the machine's clock have been set back.
  expect_identical(helper_time_left(1000, now + 60), 1000)
  expect_lte(helper_time_left(1000, now - 1), 0)
  expect_null(helper_time_left(NULL, Inf))
  open <- helper_serve_open(list(timeout_ms = 1000), now - 1)
  expect_true(open$late)
  expect_null(open$transfer)
})

# The helper is stopped before it opens the transfer, and goes on when the hop's
# time is over: once while this session would still take an answer, once later.
test_that("a helper that goes on too late sends nothing", {
  skip_on_cran()
  skip_on_os("windows")
  local_helper()
  mock_answers("127.0.0.1")
  open <- helper_transfer
  for (pause in c(1.1, 1.5)) {
    listener <- local_listener()
    used <- new.env()
    local_mocked_bindings(helper_transfer = function(...) {
      used$helper <- list(...)$helper
      pid <- used$helper$process$get_pid()
      tools::pskill(pid, tools::SIGSTOP)
      transfer <- open(...)
      Sys.sleep(pause)
      tools::pskill(pid, tools::SIGCONT)
      transfer
    })
    r <- guarded_get(
      pinned_url(listener$port),
      loopback_policy(listener$port, total_timeout = 1)
    )
    expect_identical(r$cause, "pin-mismatch")
    expect_false(connection_arrives(listener$socket, 0.5))
    expect_false(used$helper$process$is_alive())
    expect_null(helpers$idle)
  }
})

# This session itself is slow, between the start of the hop's clock and the
# question that opens the transfer.
test_that("a transfer that is asked for too late is not opened", {
  skip_on_cran()
  local_helper()
  mock_answers("127.0.0.1")
  options <- helper_options
  for (pause in c(1.1, 1.5)) {
    listener <- local_listener()
    local_mocked_bindings(helper_options = function(opts) {
      Sys.sleep(pause)
      options(opts)
    })
    r <- guarded_get(
      pinned_url(listener$port),
      loopback_policy(listener$port, total_timeout = 1)
    )
    expect_identical(r$cause, "pin-mismatch")
    expect_false(connection_arrives(listener$socket, 0.5))
  }
})

# The response is in the pipe in time, and this session looks too late.
test_that("an answer that is read too late is not taken", {
  skip_on_cran()
  local_helper()
  mock_answers("127.0.0.1")
  open <- helper_transfer
  local_mocked_bindings(helper_transfer = function(...) {
    transfer <- open(...)
    round <- transfer$round
    rounds <- new.env()
    rounds$count <- 0L
    transfer$round <- function() {
      rounds$count <- rounds$count + 1L
      if (rounds$count == 2L) {
        Sys.sleep(1.5)
      }
      round()
    }
    transfer
  })
  server <- local_slow_server(0)
  r <- guarded_get(
    pinned_url(server$port),
    loopback_policy(server$port, total_timeout = 1)
  )
  expect_s3_class(r, "ssrfr_failure")
  expect_null(helpers$idle)
})

# --- one hop's trouble and the others -----------------------------------------

# §14.1: a start is not charged to a chain, nor does a hop wait for another's.
test_that("the start of a second helper holds up no other hop", {
  skip_on_cran()
  mock_answers("127.0.0.1")
  local_own_helper(helper_serve_open)
  local_slow_start(2.5)
  ends <- local_slow_server(5)
  beside <- local_slow_server(0.4)
  last <- local_slow_server(0)
  local_mocked_bindings(needs_helper = function(url) {
    !grepl(beside$port, url, fixed = TRUE)
  })
  open <- helper_transfer
  local_mocked_bindings(helper_transfer = function(...) {
    transfer <- open(...)
    if (transfer_of(hops[[1L]], ...)) {
      list(...)$helper$process$kill()
    }
    transfer
  })
  hops <- lapply(list(ends, beside, last), function(server) {
    ssrf_prepare_hop(
      pinned_url(server$port),
      loopback_policy(server$port, total_timeout = 2),
      request = list()
    )
  })
  results <- ssrf_fetch_batch(hops, 2)
  expect_identical(results[[1L]]$detail$check, "no-transfer")
  expect_identical(body_text(results[[2L]]), "ok")
  expect_identical(body_text(results[[3L]]), "ok")
  expect_lt(hops[[3L]]$state$elapsed, 2)
})

test_that("a hop keeps its helper for all its addresses", {
  skip_on_cran()
  skip_if_no_webfakes()
  local_helper()
  mock_answers(c("127.0.0.2", "127.0.0.1"))
  # It listens at 127.0.0.1 alone, which a raw server doesn't.
  server <- local_test_server()
  port <- server$get_port()
  used <- local_seen_helpers()
  get <- function() {
    guarded_get(
      pinned_url(port),
      loopback_policy(port, connect_timeout = 1)
    )
  }
  expect_s3_class(get(), "ssrfr_response")
  expect_length(used$transfers, 2L)
  expect_identical(used$transfers[[1L]], used$transfers[[2L]])
  # One that ends between two addresses ends the hop, as at any other time.
  over <- fail_over
  local_mocked_bindings(fail_over = function(fetch) {
    fetch$helper$process$kill()
    over(fetch)
  })
  r <- get()
  expect_identical(r$cause, "pin-mismatch")
  expect_identical(r$detail$check, "no-transfer")
  expect_length(r$detail$attempts, 2L)
})

# §6.10: what is recorded changes no outcome, however long its reading takes.
test_that("libcurl's error text comes with the round that ends a transfer", {
  skip_on_cran()
  skip_if_no_webfakes()
  local_helper()
  mock_answers(c("127.0.0.2", "127.0.0.1"))
  local_own_helper(function(opts, end) {
    open <- helper_record()
    open$late <- FALSE
    open$transfer <- dep_curl_transfer_here(
      opts,
      open$on_body,
      open$debug,
      open$progress
    )
    message <- open$transfer$message
    open$transfer$message <- function() {
      Sys.sleep(1.3)
      message()
    }
    open
  })
  port <- local_test_server()$get_port()
  hop <- ssrf_prepare_hop(
    pinned_url(port),
    loopback_policy(port, connect_timeout = 1, total_timeout = 10),
    request = list()
  )
  captured <- ssrf_fetch_private(hop, errors = TRUE)
  expect_s3_class(captured$diagnostic$value, "ssrfr_response")
  errors <- ssrf_extract_sensitive(captured, "errors")
  expect_length(errors$attempts, 1L)
  expect_gt(errors$attempts[[1L]]$source_bytes, 0)
})

test_that("a helper that can't close a transfer ends at once", {
  skip_on_cran()
  mock_answers("127.0.0.1")
  local_own_helper(function(opts, end) {
    open <- helper_record()
    open$late <- FALSE
    open$transfer <- dep_curl_transfer_here(
      opts,
      open$on_body,
      open$debug,
      open$progress
    )
    open$transfer$close <- function() stop("not closed")
    open
  })
  for (response in list(
    wire("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"),
    unfinished
  )) {
    first <- local_raw_server(response)
    beside <- local_slow_server(1.5)
    local_mocked_bindings(needs_helper = function(url) {
      grepl(first$port, url, fixed = TRUE)
    })
    look <- new.env()
    look$helper <- NULL
    look$after <- NA
    open <- helper_transfer
    service <- service_fetch
    local_mocked_bindings(
      helper_transfer = function(...) {
        look$helper <- list(...)$helper
        look$opened <- now()
        open(...)
      },
      service_fetch = function(...) {
        if (
          is.na(look$after) &&
            !is.null(look$helper) &&
            !look$helper$process$is_alive()
        ) {
          look$after <- elapsed_since(look$opened)
        }
        service(...)
      }
    )
    ready_helper()
    results <- ssrf_fetch_batch(
      lapply(list(first, beside), function(server) {
        ssrf_prepare_hop(
          pinned_url(server$port),
          loopback_policy(server$port, max_response_size = 1000),
          request = list()
        )
      }),
      2
    )
    expect_identical(body_text(results[[2L]]), "ok")
    expect_lt(look$after, 1)
    local_mocked_bindings(
      helper_transfer = open,
      service_fetch = service
    )
  }
})

# The hops are done, and the call isn't.
test_that("a call that is cut short at its end keeps no helper", {
  skip_on_cran()
  local_helper()
  mock_answers("127.0.0.1")
  local_own_helper(helper_serve_open)
  used <- local_seen_helpers()
  give_back <- helper_give_back
  local_mocked_bindings(helper_give_back = function(fetch, pool) {
    give_back(fetch, pool)
    # The engine asks once whether the hop is done, then collects its result.
    result <- fetch$result
    rm("result", envir = fetch)
    reads <- new.env()
    reads$count <- 0L
    read <- function() {
      reads$count <- reads$count + 1L
      if (reads$count == 2L) {
        stop("cut short")
      }
      result
    }
    makeActiveBinding("result", read, fetch)
  })
  port <- free_port()
  b <- ssrf_prepare_hop(
    pinned_url(port),
    loopback_policy(port),
    request = list()
  )
  expect_error(ssrf_fetch(b), "cut short")
  expect_length(used$started, 1L)
  expect_false(any(alive(used$started)))
  expect_null(helpers$idle)
})

test_that("a call that ends in an error keeps no helper", {
  skip_on_cran()
  local_helper()
  mock_answers("127.0.0.1")
  port <- free_port()
  abandon <- abandon_fetches
  local_mocked_bindings(abandon_fetches = function(...) {
    abandon(...)
    stop("not cleaned up")
  })
  expect_error(
    guarded_get(pinned_url(port), loopback_policy(port)),
    "not cleaned up"
  )
  expect_null(helpers$idle)
})

# helper_record() leaves these calls out of what it sends.
test_that("the debug callback does nothing with what the helper leaves out", {
  seen <- attempt_address_seen()
  before <- as.list(seen)
  debug <- attempt_address_debug(seen)
  for (type in c(1L, 3L, 5L, 6L)) {
    debug(type, charToRaw("Connected to a (127.0.0.1) port 1"))
  }
  expect_identical(as.list(seen), before)
})

test_that("a helper that doesn't answer affects no other hop", {
  skip_on_cran()
  skip_on_os("windows")
  local_helper()
  mock_answers("127.0.0.1")
  local_own_helper(helper_serve_open)
  used <- local_seen_helpers()
  open <- helper_transfer
  local_mocked_bindings(helper_transfer = function(...) {
    first <- transfer_of(hops[[1L]], ...)
    if (first) {
      used$silent <- list(...)$helper
    }
    transfer <- open(...)
    pid <- list(...)$helper$process$get_pid()
    round <- transfer$round
    opened <- now()
    transfer$round <- function() {
      # By now it has connected, and doesn't have its answer.
      if (first && elapsed_since(opened) > 0.4) {
        tools::pskill(pid, tools::SIGSTOP)
      }
      round()
    }
    transfer
  })
  hops <- c(
    slow_hops(2.5, total_timeout = 3),
    slow_hops(4, total_timeout = 20),
    slow_hops(0, total_timeout = 20)
  )
  results <- ssrf_fetch_batch(hops, 2)
  expect_identical(how_ended(results), c("timeout", "ok", "ok"))
  expect_length(used$started, 3L)
  expect_false(used$silent$process$is_alive())
})

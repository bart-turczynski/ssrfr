# ssrf_fetch() end to end (ssrfr-v1.md §2.2, §2.5, §5.3, §6.6, §12 steps
# 9-12, §14, INV-5, INV-6, INV-9, INV-10, INV-12), and the behavior tests of
# r-binding.md §7 that need a server. Every server is on loopback, every
# host a `.invalid` name the resolver mock maps to it, so a fetch that
# arrives proves the pin was used.

# --- the pin -----------------------------------------------------------------

test_that("the pin is load-bearing and Host is kept", {
  skip_if_no_webfakes()
  web <- local_test_server()
  port <- web$get_port()
  seen <- mock_answers("127.0.0.1")
  r <- guarded_get(pinned_url(port), loopback_policy(port))
  expect_s3_class(r, "ssrfr_response")
  expect_identical(r$status, 200L)
  expect_identical(body_text(r), paste0("host=", pinned_host, ":", port))
  b <- attr(r, "binding")
  expect_identical(b$state$pin_used, "127.0.0.1")
  expect_identical(b$state$attempts, "127.0.0.1 connected")
  expect_identical(seen$queries, paste0(pinned_host, "."))
})

test_that("the pin holds on explicit, default and non-default ports", {
  mock_answers("127.0.0.1")
  cases <- list(
    list(url = paste0("http://", pinned_host, "/"), port = 80L),
    list(url = paste0("http://", pinned_host, ":80/"), port = 80L),
    list(url = paste0("https://", pinned_host, "/"), port = 443L),
    list(url = paste0("https://", pinned_host, ":443/"), port = 443L),
    list(url = paste0("http://", pinned_host, ":1/"), port = 1L)
  )
  # Windows takes two seconds to say that nothing listens on a port.
  if (on_cran()) {
    cases <- cases[c(1L, 4L)]
  }
  for (case in cases) {
    local({
      trace <- local_trace_recorder()
      b <- ssrf_prepare_hop(case$url, loopback_policy(1), request = list())
      expect_identical(b$origin$port, case$port, label = case$url)
      ssrf_fetch(b)
      # Whatever answers there, the connection went to the pinned address on
      # the request's own port, and the pin check saw it.
      tries <- grep("^Trying ", trace$lines, value = TRUE)
      expect_identical(
        tries[[1L]],
        paste0("Trying 127.0.0.1:", case$port, "..."),
        label = case$url
      )
      expect_true(startsWith(b$state$attempts[[1L]], "127.0.0.1 "))
      expect_false(identical(b$state$outcome, "pin-mismatch"))
    })
  }
})

test_that("a changed second resolver answer is never used", {
  skip_if_no_webfakes()
  web <- local_test_server()
  port <- web$get_port()
  seen <- mock_answers(function(q) {
    if (length(seen$queries) == 1L) "127.0.0.1" else "10.0.0.5"
  })
  b <- ssrf_prepare_hop(
    pinned_url(port),
    loopback_policy(port),
    request = list()
  )
  r <- ssrf_fetch(b)
  expect_identical(r$status, 200L)
  expect_length(seen$queries, 1L)
  # The flipped answer exists, and a new hop would meet it.
  r2 <- ssrf_prepare_hop(
    pinned_url(port),
    loopback_policy(port),
    request = list()
  )
  expect_identical(r2$code, "private")
})

test_that("a missing trace or another peer is pin-mismatch", {
  skip_if_no_webfakes()
  web <- local_test_server()
  port <- web$get_port()
  mock_answers("127.0.0.1")
  transfer <- dep_curl_transfer
  rewrite <- function(fn) {
    local_mocked_bindings(
      dep_curl_transfer = function(opts, on_body, debug, progress, ...) {
        rewriting <- function(type, msg) {
          if (type == 0L) {
            msg <- charToRaw(fn(rawToChar(msg)))
          }
          debug(type, msg)
        }
        transfer(opts, on_body, rewriting, progress, ...)
      },
      .env = parent.frame()
    )
  }
  cases <- list(
    absent = function(x) gsub("Trying ", "Dialing ", x, fixed = TRUE),
    `other-address` = function(x) {
      gsub("127.0.0.1", "10.0.0.7", x, fixed = TRUE)
    },
    garbled = function(x) sub("Trying [^ \n]*", "Trying ???", x)
  )
  for (check in names(cases)) {
    local({
      rewrite(cases[[check]])
      b <- ssrf_prepare_hop(
        pinned_url(port),
        loopback_policy(port),
        request = list()
      )
      r <- ssrf_fetch(b)
      expect_s3_class(r, "ssrfr_failure")
      expect_identical(r$cause, "pin-mismatch", label = check)
      expect_identical(r$detail$check, check)
      # The response the server did send is discarded, not returned, and no
      # address is recorded as the one it came from.
      expect_null(b$state$status)
      expect_null(b$state$pin_used)
    })
  }
})

# INV-5, §6.6 (#33): an attempt that is out of time before libcurl begins to
# connect dialed no peer, so it is a connect timeout, and the next address is
# tried. The pause stands for a process that got no turn. It sits at the line
# that says the pin was taken, when libcurl's clock runs and nothing was dialed.
test_that("an attempt that ran out of time before connecting is a timeout", {
  skip_on_cran()
  # ssrfr's own clock stands still, so a busy machine can't spend the budget on
  # the way; libcurl's runs.
  run <- new.env(parent = emptyenv())
  run$pause <- 1.2
  run$timers <- list()
  transfer <- dep_curl_transfer
  local_mocked_bindings(
    elapsed_since = function(start) 0,
    dep_curl_transfer = function(opts, on_body, debug, progress, ...) {
      paused <- function(type, msg) {
        debug(type, msg)
        if (type == 0L && length(grepRaw("Connecting to ", msg))) {
          Sys.sleep(run$pause)
          run$pause <- 0
        }
      }
      open <- transfer(opts, on_body, paused, progress, ...)
      change_result(open, function(result) {
        phases <- c("namelookup", "connect", "pretransfer")
        run$timers[[length(run$timers) + 1L]] <- result$times[phases]
        result
      })
    }
  )
  server <- local_raw_server(wire(
    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
  ))
  # More addresses than it takes: a slow machine may run out of time again.
  mock_answers(rep("127.0.0.1", 5L))
  trace <- local_trace_recorder()
  b <- ssrf_prepare_hop(
    pinned_url(server$port),
    loopback_policy(server$port, connect_timeout = 1),
    request = list()
  )
  r <- ssrf_fetch(b)
  # Such a libcurl gives no evidence that it didn't dial: `pin-mismatch`, as the
  # scripted attempts below show.
  skip_if(run$pause > 0, "this libcurl has no such line about the pin (#55)")
  skip_if(any(run$timers[[1L]] != 0), "this libcurl sets its timers early")
  attempts <- b$state$attempts
  tried <- length(attempts)
  expect_gt(tried, 1L)
  expect_identical(
    attempts,
    rep(c("127.0.0.1 connect-timeout", "127.0.0.1 connected"), c(tried - 1L, 1))
  )
  expect_lt(length(grep("^Trying ", trace$lines)), tried)
  expect_identical(body_text(r), "ok")
})

# §2.5: the transport speaks HTTP/1.1 only (r-binding.md §5). Over HTTP/2
# libcurl sends a request again after the server refuses its stream
# (RST_STREAM REFUSED_STREAM). webfakes has no HTTP/2, so what shows the
# pin on the wire is the TLS handshake: h2 is never offered in ALPN.
test_that("HTTP/2 is never offered, even over TLS", {
  skip_on_cran()
  skip_if_no_webfakes()
  skip_if_not(isTRUE(curl::curl_version()$http2), "libcurl has no HTTP/2")
  tls <- local_test_server(tls = TRUE)
  port <- tls$get_port()
  local_trust_test_ca()
  mock_answers("127.0.0.1")
  trace <- local_trace_recorder()
  r <- guarded_get(
    pinned_url(port, scheme = "https", host = "alpha.example.invalid"),
    loopback_policy(port)
  )
  expect_identical(r$status, 200L)
  offers <- grep("ALPN", trace$lines, value = TRUE, fixed = TRUE)
  expect_gt(length(offers), 0L)
  expect_false(any(grepl("h2", offers, fixed = TRUE)))
})

# --- the request plan (§2.3) --------------------------------------------------

# The request head a raw server received, split into lines.
request_head <- function(server) {
  bytes <- server$request()
  text <- rawToChar(bytes)
  head <- substr(text, 1L, regexpr("\r\n\r\n", text, fixed = TRUE) - 1L)
  strsplit(head, "\r\n", fixed = TRUE)[[1L]]
}

# §2.3: the plan the binding records is the plan the transport sends. libcurl
# adds Accept: */* to every request, a form Content-Type to every POST and
# Expect: 100-continue to a large body; none was in the plan, so none may
# reach the wire.
test_that("the transport sends no field the plan did not carry", {
  skip_on_cran()
  mock_answers("127.0.0.1")
  ok <- wire(
    "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
  )
  fields <- function(head) {
    ascii_lower(sub(":.*$", "", head[-1L]))
  }
  empty <- local_raw_server(ok)
  r <- guarded_get(
    pinned_url(empty$port, "/p"),
    loopback_policy(empty$port),
    request = list(method = "POST")
  )
  expect_identical(r$status, 200L)
  head <- request_head(empty)
  expect_identical(head[[1L]], "POST /p HTTP/1.1")
  expect_setequal(
    fields(head),
    c("host", "user-agent", "accept-encoding", "content-length")
  )
  expect_true("Content-Length: 0" %in% head)

  # 1.5 MiB: over libcurl's threshold for Expect: 100-continue.
  body <- as.raw(rep(0x61, 1.5 * 2^20))
  big <- local_raw_server(ok)
  r <- guarded_get(
    pinned_url(big$port, "/p"),
    loopback_policy(big$port),
    request = list(method = "POST", body = body)
  )
  expect_identical(r$status, 200L)
  head <- request_head(big)
  expect_setequal(
    fields(head),
    c("host", "user-agent", "accept-encoding", "content-length")
  )
  sent <- big$request()
  expect_identical(tail(sent, length(body)), body)

  # A Content-Type the plan carries is sent once, as given.
  typed <- local_raw_server(ok)
  guarded_get(
    pinned_url(typed$port, "/p"),
    loopback_policy(typed$port),
    request = list(
      method = "POST",
      headers = c(`Content-Type` = "text/plain"),
      body = "x"
    )
  )
  head <- request_head(typed)
  expect_identical(
    grep("^Content-Type", head, value = TRUE),
    "Content-Type: text/plain"
  )
  expect_false(any(grepl("^Expect", head)))

  # An Accept the plan carries is sent once, as given.
  accepts <- local_raw_server(ok)
  guarded_get(
    pinned_url(accepts$port, "/a"),
    loopback_policy(accepts$port),
    request = list(headers = c(Accept = "application/json"))
  )
  head <- request_head(accepts)
  expect_identical(
    grep("^Accept:", head, value = TRUE),
    "Accept: application/json"
  )
})

# --- the response ------------------------------------------------------------

# Records every warning raised inside the transport's callbacks. libcurl
# runs them as top-level calls, where no handler of the caller's sees a
# warning: R prints it later, header bytes and all.
local_callback_warnings <- function(env = parent.frame()) {
  transfer <- dep_curl_transfer
  seen <- new.env(parent = emptyenv())
  seen$warnings <- character()
  record <- function(f) {
    function(...) {
      withCallingHandlers(f(...), warning = function(w) {
        seen$warnings <- c(seen$warnings, conditionMessage(w))
        invokeRestart("muffleWarning")
      })
    }
  }
  local_mocked_bindings(
    dep_curl_transfer = function(opts, on_body, debug, ...) {
      transfer(opts, record(on_body), record(debug), ...)
    },
    .package = "ssrfr",
    .env = env
  )
  seen
}

# RFC 9110 §5.5: obs-text in a field value, here a Latin-1 filename, is a
# valid response, and no warning quotes the header block, Set-Cookie
# included (INV-12, §2.3).
test_that("a Latin-1 byte in a header value is a response, with no warning", {
  skip_on_cran()
  e9 <- as.raw(0xe9)
  web <- local_raw_server(c(
    wire(
      "HTTP/1.1 200 OK\r\n",
      "Content-Type: text/plain\r\n",
      "Set-Cookie: session=secret-cookie\r\n",
      "Content-Disposition: attachment; filename=\"caf"
    ),
    e9,
    wire(".txt\"\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
  ))
  mock_answers("127.0.0.1")
  callbacks <- local_callback_warnings()
  r <- NULL
  expect_no_warning(
    r <- guarded_get(pinned_url(web$port), loopback_policy(web$port))
  )
  expect_s3_class(r, "ssrfr_response")
  expect_identical(r$status, 200L)
  expect_identical(body_text(r), "ok")
  expect_identical(
    charToRaw(unname(r$headers[["content-disposition"]])),
    c(wire("attachment; filename=\"caf"), e9, wire(".txt\""))
  )
  expect_identical(callbacks$warnings, character())
  expect_identical(format(r)[[3L]], "  type: text/plain")
})

# R's curl keeps a chunked body's trailer fields in the header bytes it
# returns. A trailer is not the header: its Location is neither a header
# field nor the redirect target the binding records (§2.3).
test_that("a trailer field never joins the header", {
  skip_on_cran()
  web <- local_raw_server(wire(
    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: Location\r\n",
    "Connection: close\r\n\r\n",
    "5\r\nhello\r\n0\r\nLocation: /trailer\r\nX-Trailer: t\r\n\r\n"
  ))
  mock_answers("127.0.0.1")
  r <- guarded_get(pinned_url(web$port), loopback_policy(web$port))
  expect_s3_class(r, "ssrfr_response")
  expect_identical(body_text(r), "hello")
  expect_named(r$headers, c("transfer-encoding", "trailer", "connection"))
  b <- attr(r, "binding")
  expect_identical(b$state$location_count, 0L)
  expect_null(b$state$location)
})

# §6.6 (ssrfr#60): with every version of libcurl, a header that leaves the end
# of the body open is no response, so a body cut short never looks whole. The
# versions differ in two cases where nothing is cut short (ssrfr#63), so what
# this test expects of those depends on the version.
test_that("a response that does not say where it ends is a protocol error", {
  skip_on_cran()
  mock_answers("127.0.0.1")
  answer <- function(head, body = "helloworld", method = "GET") {
    server <- local_raw_server(wire(
      "HTTP/1.1 ",
      head,
      "\r\nConnection: close\r\n\r\n",
      body
    ))
    guarded_get(
      pinned_url(server$port),
      loopback_policy(server$port),
      request = list(method = method)
    )
  }
  refused <- c(
    "200 OK\r\nContent-Length: 10\r\nContent-Length: 5",
    "200 OK\r\nContent-Length: 5, 10",
    "200 OK\r\nContent-Length: 5abc",
    "200 OK\r\nContent-Length: 0x5",
    "404 Not Found\r\nContent-Length: 1 0",
    "200 OK\r\nX: a\rSet-Cookie: b=c"
  )
  for (head in refused) {
    r <- answer(head)
    expect_s3_class(r, "ssrfr_failure")
    expect_identical(r$cause, "protocol-error", label = head)
    expect_null(r$detail$status, label = head)
  }
  libcurl <- numeric_version(sub("-.*$", "", curl::curl_version()$version))
  # From 8.18.0 on, libcurl joins the lines of a folded field, reads the body
  # by the whole value and shows ssrfr the one line.
  joins <- libcurl >= "8.18.0"
  folded <- list(
    c("Transfer-Encoding:\r\n chunked", "5\r\nhello\r\n0\r\n\r\n"),
    c("Content-Length:\r\n 5", "helloworld")
  )
  for (case in folded) {
    r <- answer(paste0("200 OK\r\n", case[[1L]]), case[[2L]])
    if (joins) {
      expect_identical(body_text(r), "hello", label = case[[1L]])
    } else {
      expect_identical(r$cause, "protocol-error", label = case[[1L]])
    }
  }
  # Joined or not, a value that says two things or a body cut short is refused.
  refused <- list(
    c("Transfer-Encoding:\r\n chunked", "5\r\nhel"),
    c("Transfer-Encoding: chunked\r\n , gzip", "5\r\nhello\r\n0\r\n\r\n"),
    c("Content-Length: 1\r\n 0", "helloworld"),
    c("Content-Length: 5\r\n , 10", "helloworld")
  )
  for (case in refused) {
    r <- answer(paste0("200 OK\r\n", case[[1L]]), case[[2L]])
    expect_identical(r$cause, "protocol-error", label = case[[1L]])
  }
  # The same number twice is one length.
  r <- answer("200 OK\r\nContent-Length: 10, 10\r\nContent-Length: 10")
  expect_identical(body_text(r), "helloworld")
  # A response with no body by rule has no end to miss.
  for (head in c("204 No Content", "304 Not Modified")) {
    r <- answer(paste0(head, "\r\nContent-Length: 5, 10"), "")
    expect_s3_class(r, "ssrfr_response")
  }
  # ssrfr refuses no such answer to a HEAD either, but libcurl does from 8.17.0
  # on.
  for (length in c("5abc", "5, 10")) {
    r <- answer(paste0("200 OK\r\nContent-Length: ", length), "", "HEAD")
    if (libcurl >= "8.17.0") {
      expect_identical(r$cause, "protocol-error", label = length)
    } else {
      expect_s3_class(r, "ssrfr_response")
    }
  }
})

# The status libcurl reports and the status line of the header block ssrfr
# reads must be one response's; when they differ, neither is recorded
# (§2.3: the status is transport-observed).
test_that("a status that disagrees with the header block is a protocol error", {
  mock_answers("127.0.0.1")
  # The second buffer holds two final blocks: the first is the one read,
  # and the second, trailer lines (R/header.R, header_segments()).
  buffers <- list(
    one = wire("HTTP/1.1 302 Found\r\nLocation: /x\r\n\r\n"),
    two = wire(
      "HTTP/1.1 302 Found\r\nLocation: /x\r\n\r\n",
      "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
    )
  )
  for (name in names(buffers)) {
    local({
      local_fake_transfer(transfer_script(headers = buffers[[name]]))
      b <- ssrf_prepare_hop(
        paste0("http://", pinned_host, "/"),
        loopback_policy(),
        request = list()
      )
      r <- ssrf_fetch(b)
      expect_s3_class(r, "ssrfr_failure")
      expect_identical(r$cause, "protocol-error", label = name)
      expect_identical(r$detail$check, "header", label = name)
      expect_null(b$state$status)
      expect_null(b$state$location)
    })
  }
})

# The measure and the parse of a completed transfer read one segmentation
# of the header buffer: the bytes are segmented once, not once for each.
test_that("a completed transfer's header is segmented once", {
  mock_answers("127.0.0.1")
  segmenter <- header_segments
  calls <- new.env(parent = emptyenv())
  calls$n <- 0L
  local_mocked_bindings(
    header_segments = function(buffer, from = NULL) {
      calls$n <- calls$n + 1L
      segmenter(buffer, from)
    }
  )
  # No progress call, so the completed transfer alone reads the header.
  local_fake_transfer(transfer_script(
    headers = wire("HTTP/1.1 200 OK\r\nX-One: 1\r\n\r\n"),
    progress = NULL
  ))
  b <- ssrf_prepare_hop(
    paste0("http://", pinned_host, "/"),
    loopback_policy(),
    request = list()
  )
  r <- ssrf_fetch(b)
  expect_s3_class(r, "ssrfr_response")
  expect_identical(r$headers, c(`x-one` = "1"))
  expect_identical(calls$n, 1L)
})

# RFC 9112 §4: a status line is HTTP-version SP status-code SP
# [reason-phrase]. A tab after the code is not SP, so the block does not read
# as a status line and the response is a protocol error, although libcurl
# reports 200. Deliberate: it fails closed.
test_that("a status line with a tab for its space is a protocol error", {
  skip_on_cran()
  mock_answers("127.0.0.1")
  web <- local_raw_server(wire(
    "HTTP/1.1 200\tOK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
  ))
  r <- guarded_get(pinned_url(web$port), loopback_policy(web$port))
  expect_s3_class(r, "ssrfr_failure")
  expect_identical(r$cause, "protocol-error")
  expect_identical(r$detail$check, "header")
  expect_null(attr(r, "binding")$state$status)
})

# libcurl 8.17.0 and later fail a transfer at a second Location field that
# differs from the first (CURLE_WEIRD_SERVER_REPLY, "Multiple Location
# headers"; curl commit 9596c4a), before writing that line to the header
# buffer, which ends with the 3xx status line and the first Location, not
# yet ended. The wrapper reduces libcurl's message to `multiple_location`;
# with that buffer, it is the refusal ssrfr's own check makes on older
# libcurl: `location`, at step 12 (§2.3). The status is kept only when
# libcurl reports the status line's (transport-observed, §2.3), and no
# Location is counted: ssrfr read one line, and libcurl refused the second.
# Anything less, and the transport error ends the fetch as before.
test_that("libcurl's refusal of a second Location is the location check", {
  skip_on_cran()
  mock_answers("127.0.0.1")
  redirect <- wire("HTTP/1.1 302 Found\r\nLocation: /a\r\n")
  fetch_with <- function(...) {
    fields <- utils::modifyList(
      list(
        error = "curl_error_weird_server_reply",
        multiple_location = TRUE,
        status = 302L,
        headers = redirect
      ),
      list(...),
      keep.null = TRUE
    )
    local_fake_transfer(do.call(transfer_script, fields))
    guarded_get(paste0("http://", pinned_host, "/"), loopback_policy())
  }
  mapped <- list(
    reported = list(status = 302L),
    interim = list(
      headers = wire(
        "HTTP/1.1 100 Continue\r\n\r\n",
        "HTTP/1.1 302 Found\r\nLocation: /a\r\n"
      )
    ),
    unreported = list(status = 0L),
    disagreeing = list(status = 301L)
  )
  for (name in names(mapped)) {
    r <- do.call(fetch_with, mapped[[name]])
    expect_s3_class(r, "ssrfr_failure")
    expect_identical(r$cause, "protocol-error", label = name)
    expect_identical(r$detail$step, 12L, label = name)
    expect_identical(r$detail$check, "location", label = name)
    # Only a failure at a check of the body carries the status (§6.6).
    expect_null(r$detail$status, label = name)
    b <- attr(r, "binding")
    status <- if (name %in% c("reported", "interim")) 302L
    expect_identical(b$state$status, status, label = name)
    expect_null(b$state$location, label = name)
    expect_null(b$state$location_count, label = name)
    expect_false(b$state$fetched, label = name)
  }
  # Each lacks one of the two facts: libcurl's own refusal, or a 3xx status
  # line already holding one Location in a header block not yet ended.
  unmapped <- list(
    unflagged = list(multiple_location = FALSE),
    absent = list(multiple_location = NULL),
    other_class = list(error = "curl_error_recv_error"),
    success = list(
      status = 200L,
      headers = wire("HTTP/1.1 200 OK\r\nLocation: /a\r\n")
    ),
    no_location = list(headers = wire("HTTP/1.1 302 Found\r\nX-One: 1\r\n")),
    ended = list(headers = wire("HTTP/1.1 302 Found\r\nLocation: /a\r\n\r\n")),
    empty = list(headers = raw()),
    nul = list(
      headers = c(
        wire("HTTP/1.1 302 Found\r\nLocation: /"),
        as.raw(0L),
        wire("a\r\n")
      )
    ),
    not_fields = list(headers = wire("HTTP/1.1 302 Found\r\nLocation /a\r\n"))
  )
  for (name in names(unmapped)) {
    r <- do.call(fetch_with, unmapped[[name]])
    expect_s3_class(r, "ssrfr_failure")
    expect_identical(r$cause, "protocol-error", label = name)
    expect_identical(r$detail$check, "transport", label = name)
    b <- attr(r, "binding")
    expect_null(b$state$status, label = name)
    expect_null(b$state$location_count, label = name)
  }
})

# --- failover (§2.5, §6.6) ---------------------------------------------------

# Replaces the transport with a script: `outcomes` maps each address to how
# its attempt ends. Records the addresses in the order they were tried.
scripted_transfer <- function(outcomes, env = parent.frame()) {
  connected <- function(error) transfer_script(status = 0L, error = error)
  local_fake_transfer(
    function(opts, i) {
      switch(
        outcomes[[pinned_address(opts)]],
        refused = unconnected_script(),
        timeout = unconnected_script("curl_error_operation_timedout"),
        mismatch = unconnected_script(address = "fd00::66"),
        tls = connected("curl_error_peer_failed_verification"),
        ssl = connected("curl_error_ssl_connect_error"),
        recv = connected("curl_error_recv_error"),
        ok = transfer_script(
          headers = wire("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"),
          body = list(charToRaw("hello"))
        )
      )
    },
    env = env
  )
}

failover_fetch <- function(outcomes) {
  addresses <- names(outcomes)
  local_mocked_bindings(dep_nslookup = function(query) addresses)
  policy <- ssrf_policy(allow_ranges = c("192.0.2.0/24", "2001:db8::/32"))
  b <- ssrf_prepare_hop("http://multi.invalid/", policy, request = list())
  list(result = ssrf_fetch(b), binding = b)
}

test_that("failover follows resolver order and stops at the first connection", {
  tried <- scripted_transfer(list(
    "192.0.2.3" = "refused",
    "2001:db8::1" = "timeout",
    "192.0.2.1" = "ok",
    "192.0.2.2" = "ok"
  ))
  out <- failover_fetch(list(
    "192.0.2.3" = 1,
    "2001:db8::1" = 1,
    "192.0.2.1" = 1,
    "192.0.2.2" = 1
  ))
  expect_identical(tried$addresses, c("192.0.2.3", "2001:db8::1", "192.0.2.1"))
  expect_s3_class(out$result, "ssrfr_response")
  expect_identical(body_text(out$result), "hello")
  expect_identical(out$binding$state$pin_used, "192.0.2.1")
  expect_identical(
    out$binding$state$attempts,
    c(
      "192.0.2.3 connect-failed",
      "2001:db8::1 connect-timeout",
      "192.0.2.1 connected"
    )
  )
})

test_that("exhausted failover is timeout only when every connect timed out", {
  run <- function(script) {
    local({
      tried <- scripted_transfer(script)
      out <- failover_fetch(lapply(script, function(x) 1))
      list(cause = out$result$cause, tried = tried$addresses, out = out$result)
    })
  }
  all_timeout <- run(list("192.0.2.1" = "timeout", "192.0.2.2" = "timeout"))
  expect_identical(all_timeout$cause, "timeout")
  expect_identical(all_timeout$tried, c("192.0.2.1", "192.0.2.2"))
  expect_identical(
    all_timeout$out$detail$attempts,
    c("192.0.2.1 connect-timeout", "192.0.2.2 connect-timeout")
  )
  mixed <- run(list("192.0.2.1" = "timeout", "192.0.2.2" = "refused"))
  expect_identical(mixed$cause, "connect-failed")
  mixed2 <- run(list("192.0.2.1" = "refused", "192.0.2.2" = "timeout"))
  expect_identical(mixed2$cause, "connect-failed")
  refused <- run(list("192.0.2.1" = "refused"))
  expect_identical(refused$cause, "connect-failed")
})

# §6.6: total_timeout elapsing during failover is `timeout`, naming the
# address last attempted; no further address is tried.
test_that("total_timeout ends failover as timeout", {
  tried <- local_fake_transfer(unconnected_script())
  # Each failed attempt costs 0.6 s on a fake clock, not a sleep, so a slow
  # machine cannot spend the 1 s budget before the second attempt: the clock
  # reads 0 until the first attempt, 0.6 after it and 1.2 after the second.
  local_mocked_bindings(
    elapsed_since = function(start) 0.6 * length(tried$addresses)
  )
  addresses <- c("192.0.2.1", "192.0.2.2", "192.0.2.3")
  local_mocked_bindings(dep_nslookup = function(query) addresses)
  policy <- ssrf_policy(allow_ranges = "192.0.2.0/24", total_timeout = 1)
  b <- ssrf_prepare_hop("http://multi.invalid/", policy, request = list())
  r <- ssrf_fetch(b)
  expect_identical(r$cause, "timeout")
  expect_identical(r$detail$step, 10L)
  expect_identical(r$detail$limit, "total_timeout")
  expect_identical(r$address, "192.0.2.2")
  expect_identical(tried$addresses, c("192.0.2.1", "192.0.2.2"))
  expect_identical(
    r$detail$attempts,
    c("192.0.2.1 connect-failed", "192.0.2.2 connect-failed")
  )
})

test_that("pin-mismatch or an opened connection ends failover", {
  run <- function(script) {
    local({
      tried <- scripted_transfer(script)
      out <- failover_fetch(lapply(script, function(x) 1))
      list(cause = out$result$cause, tried = tried$addresses)
    })
  }
  first <- run(list("192.0.2.1" = "mismatch", "192.0.2.2" = "ok"))
  expect_identical(first$cause, "pin-mismatch")
  expect_identical(first$tried, "192.0.2.1")
  second <- run(list(
    "192.0.2.1" = "refused",
    "192.0.2.2" = "mismatch",
    "192.0.2.3" = "ok"
  ))
  expect_identical(second$cause, "pin-mismatch")
  expect_identical(second$tried, c("192.0.2.1", "192.0.2.2"))
  tls <- run(list("192.0.2.1" = "tls", "192.0.2.2" = "ok"))
  expect_identical(tls$cause, "tls-failed")
  expect_identical(tls$tried, "192.0.2.1")
})

# INV-5, §6.6 (#33): the script of an attempt that was out of time before
# libcurl began to connect: no `Trying` line, no byte, no connection. All that
# libcurl has said is that it took the pinned address in place of the host.
stalled_script <- function(address = "192.0.2.1") {
  unconnected_script(
    "curl_error_operation_timedout",
    trace = paste0("Connecting to hostname: ", address, "\n")
  )
}

test_that("an attempt that never began fails over as a connect timeout", {
  tried <- local_fake_transfer(function(opts, i) {
    if (i == 1L) {
      stalled_script()
    } else {
      transfer_script(
        headers = wire("HTTP/1.1 204 No Content\r\n\r\n"),
        status = 204L
      )
    }
  })
  out <- failover_fetch(list("192.0.2.1" = 1, "192.0.2.2" = 1))
  expect_identical(tried$addresses, c("192.0.2.1", "192.0.2.2"))
  expect_s3_class(out$result, "ssrfr_response")
  expect_identical(
    out$binding$state$attempts,
    c("192.0.2.1 connect-timeout", "192.0.2.2 connected")
  )
})

# INV-5, §6.6 (#61): the script of an attempt for which the system gave libcurl
# no socket, in the words of libcurl 8.17.0 or, without a `reason`, of 8.16.0.
no_socket_script <- function(
  address = "2001:db8::1",
  reason = "Address family not supported by protocol",
  ...
) {
  unconnected_script(
    trace = c(
      paste0("Connecting to hostname: ", address, "\n"),
      if (!is.null(reason)) paste0("failed to open socket: ", reason, "\n"),
      paste0(
        "Failed to connect to ",
        address,
        " port 80 after 0 ms: Could not connect to server\n"
      ),
      "closing connection #0\n"
    ),
    ...
  )
}

# Has ssrfr take libcurl for this `version`, NULL for one it can't tell.
local_libcurl <- function(version, env = parent.frame()) {
  known <- if (!is.null(version)) {
    list(version = numeric_version(version), protocols_str = TRUE)
  }
  local_mocked_bindings(
    session_curl_capabilities = function() known,
    .env = env
  )
}

no_content_script <- function() {
  transfer_script(
    headers = wire("HTTP/1.1 204 No Content\r\n\r\n"),
    status = 204L
  )
}

test_that("an IPv6 address without a socket is followed by the next one", {
  skip_on_cran()
  why <- "Address family not supported by protocol"
  cases <- list(
    list("7.88.0", NULL),
    list("8.5.0", NULL),
    list("8.16.0", NULL),
    list("8.17.0", why),
    list("8.20.0", why),
    # Whatever the reason, a shortage of files included.
    list("8.17.0", "Too many open files")
  )
  for (case in cases) {
    local({
      label <- toString(case)
      local_libcurl(case[[1L]])
      tried <- local_fake_transfer(function(opts, i) {
        if (i == 1L) {
          no_socket_script(reason = case[[2L]])
        } else {
          no_content_script()
        }
      })
      out <- failover_fetch(list("2001:db8::1" = 1, "192.0.2.2" = 1))
      expect_s3_class(out$result, "ssrfr_response")
      expect_identical(
        out$binding$state$attempts,
        c("2001:db8::1 connect-failed", "192.0.2.2 connected"),
        label = label
      )
    })
  }
})

test_that("libcurl's further lines about a missing socket are known", {
  script <- no_socket_script()
  run <- function(version, trace) {
    local({
      local_libcurl(version)
      script$trace <- trace
      local_fake_transfer(script)
      failover_fetch(list("2001:db8::1" = 1))$result$cause
    })
  }
  # Of 8.20.0, about the socket it never had, and of 8.5.0.
  nowhere <- "connect to  port 0 from  port 0 failed: Address family\n"
  cookies <- "WARNING: failed to open cookie file \"\"\n"
  expect_identical(run("8.20.0", c(script$trace, nowhere)), "connect-failed")
  without <- script$trace[-2L]
  expect_identical(run("8.5.0", c(cookies, without)), "connect-failed")
  # An earlier libcurl doesn't write what a later one does.
  expect_identical(run("8.16.0", c(without, nowhere)), "pin-mismatch")
  expect_identical(run("8.16.0", script$trace), "pin-mismatch")
})

test_that("an address without a socket ends the fetch like a failed one", {
  local_libcurl("8.17.0")
  # The only address, which is IPv6.
  tried <- local_fake_transfer(no_socket_script())
  r <- failover_fetch(list("2001:db8::1" = 1))$result
  expect_identical(r$cause, "connect-failed")
  expect_identical(r$detail$check, "failover-exhausted")
  expect_identical(r$detail$attempts, "2001:db8::1 connect-failed")
  # After one that ran out of time.
  tried <- local_fake_transfer(function(opts, i) {
    if (i == 1L) stalled_script() else no_socket_script()
  })
  r <- failover_fetch(list("192.0.2.1" = 1, "2001:db8::1" = 1))$result
  expect_identical(r$cause, "connect-failed")
  expect_identical(
    r$detail$attempts,
    c("192.0.2.1 connect-timeout", "2001:db8::1 connect-failed")
  )
  # A shortage of files that meets the IPv4 address next.
  files <- "Too many open files"
  tried <- local_fake_transfer(function(opts, i) {
    no_socket_script(pinned_address(opts), reason = files)
  })
  r <- failover_fetch(list("2001:db8::1" = 1, "192.0.2.2" = 1))$result
  expect_identical(r$cause, "pin-mismatch")
  expect_identical(
    r$detail$attempts,
    c("2001:db8::1 connect-failed", "192.0.2.2 pin-mismatch")
  )
})

# Outside the versions whose words are known, nothing libcurl says counts.
test_that("a missing socket counts with the known versions of libcurl alone", {
  skip_on_cran()
  why <- "Address family not supported by protocol"
  versions <- list("7.50.0", "7.87.0", "8.21.0", "8.24.0", "9.0.0", NULL)
  expect_mismatch <- function(version, reason) {
    local_libcurl(version)
    tried <- local_fake_transfer(no_socket_script(reason = reason))
    out <- failover_fetch(list("2001:db8::1" = 1, "192.0.2.2" = 1))
    label <- toString(c(version, reason))
    expect_identical(out$result$cause, "pin-mismatch", label = label)
    expect_identical(out$result$detail$check, "absent", label = label)
    expect_identical(tried$addresses, "2001:db8::1", label = label)
  }
  for (version in versions) {
    expect_mismatch(version, why)
    expect_mismatch(version, NULL)
  }
  # Each side of 8.17.0 in the other's words.
  expect_mismatch("8.16.0", why)
  expect_mismatch("8.17.0", NULL)
  expect_mismatch("8.20.0", NULL)
})

# Each condition broken alone, in the words of both sides of 8.17.0.
test_that("any other attempt without a socket is pin-mismatch", {
  skip_on_cran()
  gave_up <- function(to) {
    paste0("Failed to connect to ", to, " after 0 ms: No\n")
  }
  # `add` lines, or `replace` the one that begins as its name does.
  cases <- list(
    `an IPv4 address` = list(address = "192.0.2.1"),
    `a dial in other words` = list(add = "Dialing [2001:db8::1]:80...\n"),
    `a dial that failed` = list(
      add = "connect to 2001:db8::1 port 80 from :: port 1 failed: Refused\n"
    ),
    `a dial that failed at once` = list(
      add = "Immediate connect fail for 2001:db8::1: No route\n"
    ),
    `the pin not taken` = list(replace = c(Connecting = NA)),
    `the pin taken twice` = list(
      add = "Connecting to hostname: 2001:db8::1\n"
    ),
    `another address taken` = list(
      replace = c(Connecting = "Connecting to hostname: 2001:db8::2\n")
    ),
    `another peer named` = list(add = "Trying 198.51.100.7:80...\n"),
    `a connected line` = list(
      add = "Connected to 2001:db8::1 (2001:db8::1) port 80\n"
    ),
    `another address failed` = list(
      replace = c(Failed = gave_up("2001:db8::2 port 80"))
    ),
    `a name failed` = list(
      replace = c(Failed = gave_up("multi.invalid port 80"))
    ),
    `another port` = list(
      replace = c(Failed = gave_up("2001:db8::1 port 81"))
    ),
    `a proxy` = list(replace = c(Failed = gave_up("::1 port 80"))),
    `a proxy, from 8.17.0 on` = list(
      replace = c(Failed = gave_up("2001:db8::1 port 80 via ::1"))
    ),
    `nothing said to have failed` = list(replace = c(Failed = NA)),
    `failed twice` = list(add = gave_up("2001:db8::1 port 80")),
    `an unknown line` = list(add = "Something new\n"),
    `an empty line` = list(add = "\n"),
    `a cookie file` = list(
      add = "WARNING: failed to open cookie file \"/tmp/x\"\n"
    ),
    `too many lines` = list(add = rep("closing connection #0\n", 9L)),
    `another error` = list(error = "curl_error_couldnt_resolve_host"),
    `no error` = list(error = NULL),
    `a timeout after the lookup` = list(
      error = "curl_error_operation_timedout",
      times = c(namelookup = 1e-4)
    ),
    connected = list(connect = 0.01),
    `connected by its timer` = list(times = c(connect = 0.01)),
    `a request ready` = list(times = c(pretransfer = 1e-4)),
    `header bytes` = list(headers = wire("HTTP/1.1 200 OK\r\n\r\n")),
    `a stop` = list(stopped = TRUE),
    `a failed callback` = list(failed = "progress"),
    `a failed trace` = list(failed = "debug")
  )
  expect_mismatch <- function(name, version, reason) {
    case <- cases[[name]]
    label <- paste(name, version)
    address <- if (is.null(case$address)) "2001:db8::1" else case$address
    script <- no_socket_script(address, reason)
    for (start in names(case$replace)) {
      at <- startsWith(script$trace, start)
      script$trace[at] <- case$replace[[start]]
    }
    script$trace <- c(script$trace[!is.na(script$trace)], case$add)
    changed <- setdiff(names(case), c("address", "add", "replace"))
    script[changed] <- case[changed]
    local_libcurl(version)
    tried <- local_fake_transfer(script)
    out <- failover_fetch(stats::setNames(list(1, 1), c(address, "192.0.2.2")))
    expect_identical(out$result$cause, "pin-mismatch", label = label)
    expect_identical(tried$addresses, address, label = label)
  }
  for (name in names(cases)) {
    expect_mismatch(name, "8.17.0", "Address family not supported by protocol")
    expect_mismatch(name, "8.16.0", NULL)
  }
})

# What no script can break alone.
test_that("an attempt without a socket needs all of its evidence", {
  local_libcurl("8.17.0")
  heard <- function(...) {
    seen <- attempt_address_seen()
    debug <- attempt_address_debug(seen)
    for (text in list(...)) {
      debug(0L, if (is.raw(text)) text else charToRaw(text))
    }
    seen
  }
  # Any word of it counts, and `lines` is all it said.
  said <- no_socket_script()$trace
  undialed <- function(seen = list(), transfer = list(), port = 80, ...) {
    record <- do.call(heard, c(as.list(said), list(...)))
    list2env(seen, record)
    sound <- list(
      error = "curl_error_couldnt_connect",
      connect = 0,
      times = c(namelookup = 1e-4, connect = 0, pretransfer = 0),
      headers = raw(),
      aborted = FALSE
    )
    sound[names(transfer)] <- transfer
    attempt_address_no_socket(record, sound, "2001:db8::1", port)
  }
  expect_true(undialed())
  for (phase in c("connect", "pretransfer")) {
    for (time in list(1e-6, -1, NA_real_)) {
      times <- c(connect = 0, pretransfer = 0)
      times[[phase]] <- time
      expect_false(undialed(transfer = list(times = times)), label = phase)
    }
  }
  expect_false(undialed(transfer = list(times = NULL)))
  expect_false(undialed(transfer = list(connect = 0.01)))
  expect_false(undialed(transfer = list(aborted = NULL)))
  expect_false(undialed(seen = list(sent = TRUE)))
  expect_false(undialed(seen = list(body_started = TRUE)))
  expect_false(undialed(port = 443))
  # A text that can't be read may name a peer, and so may one with no line.
  dial <- charToRaw("Trying [2001:db8::1]:80...\n")
  expect_false(undialed(list(), list(), 80, c(as.raw(0L), dial)))
  expect_false(undialed(list(), list(), 80, raw()))
  # A gate that can't read an address confirms nothing (INV-11).
  local_mocked_bindings(canonical_address = function(text) NA_character_)
  expect_false(undialed())
})

# The same script through both sides of the helper process: what the one records
# of it, the other plays.
test_that("a missing socket ends the same way in the helper process", {
  fetch_with <- function(script) {
    log <- new.env(parent = emptyenv())
    log$open <- integer()
    log$most_open <- 0L
    log$tried <- character()
    asked <- function(helper, opts = NULL, end = NULL) {
      record <- helper_record()
      record$late <- FALSE
      record$transfer <- fake_transfer(
        script(length(log$tried)),
        opts,
        log,
        list(
          on_body = record$on_body,
          debug = record$debug,
          progress = record$progress
        ),
        length(log$tried)
      )
      ask <- helper_new_ask()
      ask$done <- TRUE
      ask$answer <- unserialize(serialize(helper_serve_round(record), NULL))
      ask
    }
    local_mocked_bindings(
      helper_ask = asked,
      dep_curl_transfer = function(opts, on_body, debug, progress, ...) {
        log$tried <- c(log$tried, pinned_address(opts))
        helper_transfer(
          opts,
          on_body,
          debug,
          progress,
          helper = list2env(list(lost = FALSE, clean = TRUE, alone = TRUE)),
          remaining = function() 10
        )
      }
    )
    failover_fetch(list("2001:db8::1" = 1, "192.0.2.2" = 1))$result
  }
  local_libcurl("8.17.0")
  after <- function(first) {
    function(i) if (i == 1L) first else no_content_script()
  }
  expect_s3_class(fetch_with(after(no_socket_script())), "ssrfr_response")
  dialed <- no_socket_script()
  dialed$trace <- c(dialed$trace, "Dialing [2001:db8::1]:80...\n")
  r <- fetch_with(after(dialed))
  expect_identical(r$cause, "pin-mismatch")
  expect_identical(r$detail$attempts, "2001:db8::1 pin-mismatch")
})

# A real refused dial, whose `Trying` line, here, doesn't arrive. libcurl's
# other lines still show that it dialed.
test_that("a refused dial without its line is no missing socket", {
  skip_on_cran()
  skip_if_no_ipv6_socket()
  transfer <- dep_curl_transfer
  local_mocked_bindings(
    dep_curl_transfer = function(opts, on_body, debug, progress, ...) {
      without <- function(type, msg) {
        if (type != 0L || !grepl("^[ *]*Trying ", rawToChar(msg))) {
          debug(type, msg)
        }
      }
      transfer(opts, on_body, without, progress, ...)
    }
  )
  mock_answers(c("::1", "127.0.0.1"))
  port <- free_port()
  r <- guarded_get(pinned_url(port), loopback_policy(port))
  expect_identical(r$cause, "pin-mismatch")
  expect_identical(r$detail$attempts, "::1 pin-mismatch")
})

# §2.5 (#51): a peer that accepts the connection and never answers the TLS
# handshake. Most versions of libcurl report the connection as made then.
unanswered_script <- function(...) {
  transfer_script(
    status = 0L,
    error = "curl_error_operation_timedout",
    times = c(pretransfer = 0),
    ...
  )
}

test_that("a handshake that is not answered fails over", {
  tried <- local_fake_transfer(function(opts, i) {
    if (i == 1L) {
      unanswered_script()
    } else {
      transfer_script(
        headers = wire("HTTP/1.1 204 No Content\r\n\r\n"),
        status = 204L
      )
    }
  })
  out <- failover_fetch(list("192.0.2.1" = 1, "192.0.2.2" = 1))
  expect_identical(tried$addresses, c("192.0.2.1", "192.0.2.2"))
  expect_s3_class(out$result, "ssrfr_response")
  expect_identical(
    out$binding$state$attempts,
    c("192.0.2.1 connect-timeout", "192.0.2.2 connected")
  )
  # Every one of them: the limit that ran out is connect_timeout.
  tried <- local_fake_transfer(unanswered_script())
  r <- failover_fetch(list("192.0.2.1" = 1, "192.0.2.2" = 1))$result
  expect_identical(tried$addresses, c("192.0.2.1", "192.0.2.2"))
  expect_identical(r$cause, "timeout")
  expect_identical(r$detail$check, "failover-exhausted")
  expect_identical(
    r$detail$attempts,
    c("192.0.2.1 connect-timeout", "192.0.2.2 connect-timeout")
  )
  # The pin is judged first.
  tried <- local_fake_transfer(unanswered_script(address = "198.51.100.1"))
  r <- failover_fetch(list("192.0.2.1" = 1, "192.0.2.2" = 1))$result
  expect_identical(tried$addresses, "192.0.2.1")
  expect_identical(r$cause, "pin-mismatch")
})

test_that("a request that may have left is never sent to another address", {
  transfer <- list(
    aborted = FALSE,
    error = "curl_error_operation_timedout",
    connect = 0.01,
    headers = raw(),
    times = c(namelookup = 0.001, connect = 0.01, pretransfer = 0)
  )
  ending <- function(change = list(), seen = list()) {
    transfer[names(change)] <- change
    record <- attempt_address_seen()
    list2env(seen, record)
    attempt_address_unconnected(record, transfer)$ending
  }
  expect_identical(ending(), "connect-timeout")
  traced <- list(trace = "Connected to 192.0.2.1 (192.0.2.1) port 443")
  expect_identical(ending(list(connect = 0), traced), "connect-timeout")

  # Each sign alone is enough to end the fetch with this attempt.
  times <- function(pretransfer) {
    list(times = c(connect = 0.01, pretransfer = pretransfer))
  }
  expect_null(ending(times(0.02)))
  expect_null(ending(times(NA_real_)))
  expect_null(ending(list(times = c(connect = 0.01))))
  expect_null(ending(list(headers = charToRaw("HTTP/1.1 "))))
  expect_null(ending(seen = list(sent = TRUE)))
  expect_null(ending(seen = list(body_started = TRUE)))
  expect_null(ending(list(error = "curl_error_peer_failed_verification")))
  expect_null(ending(list(aborted = TRUE)))

  # The trace says so by the type of what it shows: 2 and 4 are the request's
  # header and body.
  for (type in 0:6) {
    seen <- attempt_address_seen()
    attempt_address_debug(seen)(type, charToRaw("GET / HTTP/1.1\r\n"))
    expect_identical(seen$sent, type %in% c(2L, 4L), label = paste(type))
  }
})

# A real handshake: the listener's system accepts, and nobody answers.
test_that("libcurl's own stalled handshake fails over", {
  skip_on_cran()
  listener <- local_listener()
  mock_answers(c("127.0.0.1", "127.0.0.1"))
  url <- paste0("https://stalled.example:", listener$port, "/")
  policy <- loopback_policy(listener$port, connect_timeout = 1)
  request <- list(method = "POST", body = "once")
  r <- ssrf_fetch(ssrf_prepare_hop(url, policy, request))
  expect_s3_class(r, "ssrfr_failure")
  expect_identical(r$cause, "timeout")
  expect_identical(r$detail$check, "failover-exhausted")
  expect_identical(r$detail$attempts, rep("127.0.0.1 connect-timeout", 2L))

  # Without TLS the request leaves at once, so it is not sent again.
  url <- sub("https", "http", url, fixed = TRUE)
  policy <- loopback_policy(
    listener$port,
    connect_timeout = 1,
    total_timeout = 2
  )
  r <- ssrf_fetch(ssrf_prepare_hop(url, policy, request))
  expect_identical(r$cause, "timeout")
  expect_identical(r$detail$limit, "total_timeout")
  expect_identical(r$detail$attempts, "127.0.0.1 connected")
})

# §6.6: the time that ran out may be total_timeout's.
test_that("an attempt that never began can use up total_timeout", {
  clock <- new.env(parent = emptyenv())
  clock$now <- 0
  local_mocked_bindings(elapsed_since = function(start) clock$now)
  script <- stalled_script()
  script$on_end <- function() clock$now <- 1000
  tried <- local_fake_transfer(script)
  r <- failover_fetch(list("192.0.2.1" = 1, "192.0.2.2" = 1))$result
  expect_identical(tried$addresses, "192.0.2.1")
  expect_identical(r$cause, "timeout")
  expect_identical(r$detail$check, "total")
  expect_identical(r$detail$limit, "total_timeout")
  expect_identical(r$address, "192.0.2.1")
  expect_identical(r$detail$attempts, "192.0.2.1 connect-timeout")
})

# §6.9, §6.10: the private evidence says what the pin check found: no peer
# where none was dialed, and the pinned one where it was, though it never
# answered. There is nothing to withhold.
test_that("the private evidence says whether a peer was seen", {
  skip_on_cran()
  local_mocked_bindings(dep_nslookup = function(query) "192.0.2.1")
  policy <- ssrf_policy(allow_ranges = "192.0.2.0/24")
  timed_out <- unconnected_script("curl_error_operation_timedout")
  cases <- list(
    list(stalled_script(), ending = "connect-timeout", pin = "absent"),
    list(timed_out, ending = "connect-timeout", pin = "match"),
    list(unconnected_script(), ending = "connect-failed", pin = "match"),
    list(
      transfer_script(headers = wire("HTTP/1.1 200 OK\r\n\r\n")),
      ending = "connected",
      pin = "match"
    ),
    list(
      transfer_script(trace = ""),
      ending = "pin-mismatch",
      pin = "absent"
    ),
    list(
      transfer_script(address = "192.0.2.9"),
      ending = "pin-mismatch",
      pin = "other-address"
    )
  )
  for (i in seq_along(cases)) {
    local({
      case <- cases[[i]]
      local_fake_transfer(case[[1L]])
      b <- ssrf_prepare_hop("http://multi.invalid/", policy, request = list())
      got <- ssrf_fetch_private(b, header_bytes = 100, failure_bytes = 100)
      row <- got$diagnostic$observations$attempts[[1L]]
      expect_identical(row$ending, case$ending, label = i)
      expect_identical(row$pin, case$pin, label = i)
      expect_identical(
        ssrf_extract_sensitive(got, "headers")$state,
        switch(
          case$ending,
          connected = "available",
          `pin-mismatch` = "withheld",
          "not-applicable"
        ),
        label = i
      )
    })
  }
})

test_that("the private evidence names no peer where there was no socket", {
  local_libcurl("8.17.0")
  local_mocked_bindings(dep_nslookup = function(query) "2001:db8::1")
  policy <- ssrf_policy(allow_ranges = "2001:db8::/32")
  local_fake_transfer(no_socket_script())
  b <- ssrf_prepare_hop("http://multi.invalid/", policy, request = list())
  got <- ssrf_fetch_private(b, header_bytes = 100, failure_bytes = 100)
  row <- got$diagnostic$observations$attempts[[1L]]
  expect_identical(row$ending, "connect-failed")
  expect_identical(row$pin, "absent")
  headers <- ssrf_extract_sensitive(got, "headers")
  expect_identical(headers$state, "not-applicable")
})

# Each condition of the exception broken alone: missing evidence on anything
# that may have dialed a peer is a mismatch, and no other address is tried.
test_that("any other attempt without peer evidence is pin-mismatch", {
  skip_on_cran()
  head <- wire("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n")
  taken <- stalled_script()$trace
  cases <- list(
    `another error` = list(error = "curl_error_couldnt_connect"),
    `out of files` = list(error = "curl_error_failed_init"),
    `no error` = list(error = NULL),
    `connected in time` = list(connect = 0.01),
    `a peer dialed, named in other words` = list(times = c(namelookup = 1e-4)),
    `a connection used again` = list(times = c(pretransfer = 1e-4)),
    `a connected line` = list(
      trace = c(taken, "Connected to 192.0.2.1 (192.0.2.1) port 80\n")
    ),
    `another peer` = list(
      trace = c(taken, "Trying 198.51.100.7:80...\n")
    ),
    `an unreadable peer` = list(trace = c(taken, "Trying ???...\n")),
    `header bytes` = list(headers = head),
    `a stop` = list(stopped = TRUE),
    `a failed callback` = list(failed = "progress"),
    `a failed trace` = list(failed = "debug"),
    # The pin's entry did not match, so libcurl looked the host up itself, and
    # that took all of the time.
    `the pin not taken` = list(
      trace = "Resolving timed out after 1001 milliseconds\n"
    ),
    `another address taken` = list(trace = stalled_script("192.0.2.2")$trace)
  )
  for (case in names(cases)) {
    local({
      script <- stalled_script()
      script[names(cases[[case]])] <- cases[[case]]
      tried <- local_fake_transfer(script)
      out <- failover_fetch(list("192.0.2.1" = 1, "192.0.2.2" = 1))
      expect_identical(out$result$cause, "pin-mismatch", label = case)
      expect_identical(tried$addresses, "192.0.2.1", label = case)
      expect_identical(
        out$result$detail$attempts,
        "192.0.2.1 pin-mismatch",
        label = case
      )
    })
  }
})

# The same rule read on its own, for what no script can break alone: a delivery
# always comes with another sign, and the wrapper always gives a time.
test_that("an attempt that never began needs all of its evidence", {
  taken <- "Connecting to hostname: 192.0.2.1"
  unset <- c(namelookup = 0, connect = 0, pretransfer = 0)
  began <- function(seen = list(), transfer = list()) {
    !attempt_address_never_began(
      utils::modifyList(
        list(trace = character(), taken = taken, body_started = FALSE),
        seen
      ),
      utils::modifyList(
        list(
          error = "curl_error_operation_timedout",
          connect = 0,
          times = unset,
          headers = raw(),
          aborted = FALSE
        ),
        transfer
      ),
      "192.0.2.1"
    )
  }
  expect_false(began())
  # Each timer that is set, missing or unreadable is a sign that it began.
  for (phase in names(unset)) {
    for (time in list(1e-6, -1, NA_real_)) {
      times <- replace(unset, phase, time)
      expect_true(began(transfer = list(times = times)), label = phase)
    }
    times <- unset[names(unset) != phase]
    expect_true(began(transfer = list(times = times)), label = phase)
  }
  expect_true(began(transfer = list(times = NULL)))
  expect_true(began(transfer = list(times = "0")))
  expect_true(began(seen = list(body_started = TRUE)))
  expect_true(began(seen = list(taken = character())))
  expect_true(began(transfer = list(aborted = NULL)))
  expect_true(began(transfer = list(failed = "debug")))
})

# A real dial that libcurl's timers show, and its trace, here, only in words
# ssrfr doesn't know. The listener takes the connection and never answers, so
# over TLS the time to connect runs out in the handshake.
test_that("a peer the trace names in other words is still a peer", {
  skip_on_cran()
  seen <- new.env(parent = emptyenv())
  transfer <- dep_curl_transfer
  local_mocked_bindings(
    elapsed_since = function(start) 0,
    dep_curl_transfer = function(opts, on_body, debug, progress, ...) {
      reworded <- function(type, msg) {
        if (type == 0L) {
          text <- rawToChar(msg)
          text <- sub("^[ *]*Trying ", "Dialing ", text, useBytes = TRUE)
          text <- sub("^[ *]*Connected to ", "Reached ", text, useBytes = TRUE)
          msg <- charToRaw(text)
        }
        debug(type, msg)
      }
      open <- transfer(opts, on_body, reworded, progress, ...)
      change_result(open, function(result) {
        seen$times <- result$times[c("namelookup", "connect", "pretransfer")]
        result
      })
    }
  )
  mock_answers(c("127.0.0.1", "127.0.0.2"))
  for (scheme in c("https", "http")) {
    listener <- local_listener()
    port <- listener$port
    policy <- loopback_policy(port, connect_timeout = 1, total_timeout = 2)
    r <- guarded_get(pinned_url(port, scheme = scheme), policy)
    skip_if(all(seen$times == 0), "this machine gave libcurl no turn to dial")
    expect_identical(r$cause, "pin-mismatch", label = scheme)
    expect_identical(r$detail$attempts, "127.0.0.1 pin-mismatch")
  }
})

test_that("only libcurl's own word names the address the pin gave it", {
  heard <- function(...) {
    seen <- attempt_address_seen()
    debug <- attempt_address_debug(seen)
    for (said in list(...)) {
      debug(said[[1L]], charToRaw(said[[2L]]))
    }
    seen$taken
  }
  line <- function(x) list(0L, paste0("Connecting to hostname: ", x, "\n"))
  expect_true(pin_taken(heard(line("192.0.2.1")), "192.0.2.1"))
  # One address in its spellings, as raddr values (INV-3).
  for (x in c("2001:db8::1", "[2001:db8::1]", "2001:DB8:0::1")) {
    expect_true(pin_taken(heard(line(x)), "2001:db8::1"), label = x)
  }
  wrong <- list(
    nothing = list(),
    `another address` = list(line("192.0.2.2")),
    `more digits` = list(line("192.0.2.10")),
    `a name` = list(line("multi.invalid")),
    `an address and more` = list(line("192.0.2.1 (multi.invalid)")),
    `a port` = list(line("192.0.2.1"), list(0L, "Connecting to port: 81\n")),
    `the port in it` = list(line("192.0.2.1:80")),
    twice = list(line("192.0.2.1"), line("192.0.2.1")),
    `other words` = list(list(0L, "Connect to hostname: 192.0.2.1\n")),
    `within a text` = list(
      list(0L, "Host multi\nConnecting to hostname: 192.0.2.1\n")
    ),
    # libcurl's types of what is no text of its own, each on its own: together
    # they would fail as three lines.
    `a header received` = list(list(1L, "Connecting to hostname: 192.0.2.1\n")),
    `a header sent` = list(list(2L, "Connecting to hostname: 192.0.2.1\n")),
    `a body received` = list(list(3L, "Connecting to hostname: 192.0.2.1\n"))
  )
  for (case in names(wrong)) {
    said <- do.call(heard, wrong[[case]])
    expect_false(pin_taken(said, "192.0.2.1"), label = case)
  }
  # A gate that can't read an address confirms nothing (INV-11).
  local_mocked_bindings(canonical_address = function(text) NA_character_)
  expect_false(pin_taken(heard(line("192.0.2.1")), "192.0.2.1"))
})

# A server's own words, as in a header, don't say where the connection went.
test_that("only libcurl's own word names the peer", {
  heard <- function(type) {
    seen <- attempt_address_seen()
    debug <- attempt_address_debug(seen)
    debug(type, charToRaw("Trying 192.0.2.1:80...\n"))
    debug(type, charToRaw("Connected to 192.0.2.1 (192.0.2.1) port 80\n"))
    seen$trace
  }
  expect_length(heard(0L), 2L)
  for (type in 1:6) {
    expect_length(heard(type), 0L)
  }
})

# §6.6: a transport error once connected is mapped by its curl class. Every
# curl_error_ssl_* class is `tls-failed` at step 10; a class with no mapping
# of its own is `protocol-error` at step 12. Neither tries another address.
test_that("a transport error after connecting maps by its curl class", {
  cases <- list(
    ssl = list(cause = "tls-failed", step = 10L),
    recv = list(cause = "protocol-error", step = 12L)
  )
  for (outcome in names(cases)) {
    local({
      tried <- scripted_transfer(list(
        "192.0.2.1" = outcome,
        "192.0.2.2" = "ok"
      ))
      r <- failover_fetch(list("192.0.2.1" = 1, "192.0.2.2" = 1))$result
      expect_s3_class(r, "ssrfr_failure")
      expect_identical(r$cause, cases[[outcome]]$cause, label = outcome)
      expect_identical(r$detail$step, cases[[outcome]]$step, label = outcome)
      expect_identical(r$detail$check, "transport", label = outcome)
      expect_identical(tried$addresses, "192.0.2.1", label = outcome)
    })
  }
})

# libcurl may call the write callback with no bytes, for an empty body. Such
# a delivery is not the first body byte: the header is not read for it.
test_that("an empty delivery does not start the body", {
  fake <- local_fake_transfer(transfer_script(
    headers = wire("HTTP/1.1 200 OK\r\n", "Content-Type: text/plain\r\n\r\n"),
    body = list(raw(), charToRaw("hello"))
  ))
  local_mocked_bindings(dep_nslookup = function(query) "192.0.2.1")
  policy <- ssrf_policy(allow_ranges = "192.0.2.0/24")
  b <- ssrf_prepare_hop("http://empty.invalid/", policy, request = list())
  r <- ssrf_fetch(b)
  expect_true(fake$delivery[[1L]])
  # The empty delivery left the header unread; the first byte read it.
  expect_identical(fake$reads, c(0L, 1L))
  expect_s3_class(r, "ssrfr_response")
  expect_identical(r$status, 200L)
  expect_identical(body_text(r), "hello")
})

# Without an IPv6 socket, `::1` is not even dialed, and only some versions of
# libcurl say enough for the next address to be tried (#61). One built without
# IPv6 refuses the pin itself.
test_that("failover reaches the listener after a dead address", {
  skip_if_no_webfakes()
  dials <- has_ipv6_socket()
  if (!dials) {
    libcurl <- session_curl_capabilities()$version
    told <- isTRUE(curl::curl_version()$ipv6) &&
      libcurl >= "7.88.0" &&
      libcurl < "8.21.0"
    skip_if(on_cran() || !told, "no IPv6 socket")
  }
  web <- local_test_server()
  port <- web$get_port()
  mock_answers(c("::1", "127.0.0.1"))
  trace <- local_trace_recorder()
  r <- guarded_get(pinned_url(port), loopback_policy(port))
  expect_identical(r$status, 200L)
  b <- attr(r, "binding")
  expect_match(b$state$attempts[[1L]], "^::1 connect-(failed|timeout)$")
  expect_identical(b$state$attempts[[2L]], "127.0.0.1 connected")
  # The connection that opened after the failover keeps the Accept-Encoding,
  # with its pin (§6.8, SSRF-odvnbocc).
  expect_identical(b$state$pin_used, "127.0.0.1")
  expect_identical(
    ssrf_hop_record(b, r)$accept_encoding,
    "gzip"
  )
  tries <- grep("^Trying ", trace$lines, value = TRUE)
  expect_length(tries, 1L + dials)
  if (dials) {
    expect_match(tries[[1L]], paste0("^Trying \\[?::1\\]?:", port))
  }
  expect_identical(
    tries[[1L + dials]],
    paste0("Trying 127.0.0.1:", port, "...")
  )
})

# §2.5, §6.6: a fetch whose total_timeout is already spent makes no
# attempt at all, rather than dialing with the shortest timeout libcurl
# takes.
test_that("a spent total_timeout makes no attempt", {
  skip_on_cran()
  mock_answers("127.0.0.1")
  listener <- local_listener()
  b <- ssrf_prepare_hop(
    pinned_url(listener$port),
    loopback_policy(listener$port),
    request = list()
  )
  local_mocked_bindings(elapsed_since = function(start) 1e6)
  r <- ssrf_fetch(b)
  expect_s3_class(r, "ssrfr_failure")
  expect_identical(r$cause, "timeout")
  expect_identical(r$detail$check, "total")
  expect_identical(r$detail$limit, "total_timeout")
  expect_identical(r$detail$step, 10L)
  expect_null(r$detail$attempts)
  expect_identical(b$state$attempts, character())
  # No request was handed to libcurl, so none recorded an Accept-Encoding.
  expect_null(b$state$accept_encoding)
  expect_identical(ssrf_hop_record(b, r)$accept_encoding, NA_character_)
  expect_false(connection_arrives(listener$socket, 1))
})

# --- callback failures -------------------------------------------------------

# A defect in ssrfr's own write or progress callback is not a limit: the
# transfer still ends, with no R error raised inside the callback, and the
# failure says a callback failed rather than passing for a limit stop.
test_that("an error in ssrfr's own callback fails closed and says so", {
  skip_on_cran()
  skip_if_not_installed("withr")
  mock_answers("127.0.0.1")
  hook <- new.env(parent = emptyenv())
  hook$runs <- 0L
  withr::local_options(error = function() hook$runs <- hook$runs + 1L)
  transfer <- dep_curl_transfer
  broken <- list(
    data = function(on_body, progress) {
      list(on_body = function(x, ...) stop("a defect"), progress = progress)
    },
    progress = function(on_body, progress) {
      failing <- function(down, up, received) {
        if (length(received())) {
          stop("a defect")
        }
        progress(down, up, received)
      }
      list(on_body = on_body, progress = failing)
    }
  )
  for (name in names(broken)) {
    local({
      local_mocked_bindings(
        dep_curl_transfer = function(opts, on_body, debug, progress, ...) {
          cb <- broken[[name]](on_body, progress)
          transfer(opts, cb$on_body, debug, cb$progress, ...)
        }
      )
      server <- local_raw_server(wire(
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\n",
        "hello"
      ))
      r <- NULL
      expect_no_error(
        r <- guarded_get(pinned_url(server$port), loopback_policy(server$port))
      )
      expect_s3_class(r, "ssrfr_failure")
      expect_identical(r$cause, "protocol-error", label = name)
      expect_identical(r$detail$check, "callback-error", label = name)
      expect_identical(r$detail$callback, name, label = name)
      expect_null(attr(r, "binding")$state$status)
      expect_identical(hook$runs, 0L, label = name)
    })
  }
})

# R's curl discards an error from the trace callback and goes on. The trace
# is the pin's only evidence, so a trace callback that fails leaves the pin
# unconfirmed: the fetch ends as pin-mismatch, whatever arrived.
test_that("an error in the trace callback fails closed as pin-mismatch", {
  skip_on_cran()
  skip_if_not_installed("withr")
  mock_answers("127.0.0.1")
  hook <- new.env(parent = emptyenv())
  hook$runs <- 0L
  withr::local_options(error = function() hook$runs <- hook$runs + 1L)
  transfer <- dep_curl_transfer
  delivered <- new.env(parent = emptyenv())
  delivered$bytes <- 0L
  local_mocked_bindings(
    dep_curl_transfer = function(opts, on_body, debug, progress, ...) {
      counting <- function(x, received) {
        delivered$bytes <- delivered$bytes + length(x)
        on_body(x, received)
      }
      traced <- new.env(parent = emptyenv())
      traced$trying <- FALSE
      failing <- function(type, msg) {
        if (traced$trying) {
          stop("a defect")
        }
        out <- debug(type, msg)
        traced$trying <- type == 0L &&
          grepl("Trying ", rawToChar(msg), fixed = TRUE)
        out
      }
      transfer(opts, counting, failing, progress, ...)
    }
  )
  server <- local_raw_server(wire(
    "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"
  ))
  r <- NULL
  expect_no_error(
    r <- guarded_get(pinned_url(server$port), loopback_policy(server$port))
  )
  expect_s3_class(r, "ssrfr_failure")
  expect_identical(r$cause, "pin-mismatch")
  expect_identical(r$detail$check, "trace-error")
  expect_identical(r$detail$callback, "debug")
  expect_null(attr(r, "binding")$state$status)
  # The transfer ends at the failed trace: no body byte is read after it.
  expect_identical(delivered$bytes, 0L)
  expect_identical(hook$runs, 0L)
})

# Whether libcurl traces `Trying` before the libcurl round of its first
# progress call ends is the build's (design/evidence/
# 2026-09-28-progress-trace-order.txt). A progress callback that fails on its
# first call stops the transfer after that round, so the check the attempt
# reports records the order: `absent` (pin-mismatch) when no `Trying` line
# reached the trace, `callback-error` when one did and the pin matched.
# Either way the failure names progress.
test_that("a progress callback that fails on its first call is named", {
  skip_if_not_installed("withr")
  mock_answers("127.0.0.1")
  hook <- new.env(parent = emptyenv())
  hook$runs <- 0L
  withr::local_options(error = function() hook$runs <- hook$runs + 1L)
  listener <- local_listener()
  transfer <- dep_curl_transfer
  seen <- new.env(parent = emptyenv())
  seen$calls <- 0L
  seen$trying <- FALSE
  local_mocked_bindings(
    dep_curl_transfer = function(opts, on_body, debug, progress, ...) {
      recording <- function(type, msg) {
        # A `Trying` line as the debug callback collects it for pin_check().
        if (type == 0L) {
          lines <- trimws(strsplit(rawToChar(msg), "\n", fixed = TRUE)[[1L]])
          if (any(startsWith(lines, "Trying "))) {
            seen$trying <- TRUE
          }
        }
        debug(type, msg)
      }
      failing <- function(down, up, received) {
        seen$calls <- seen$calls + 1L
        stop("a defect")
      }
      transfer(opts, on_body, recording, failing, ...)
    }
  )
  r <- NULL
  expect_no_error(
    r <- guarded_get(pinned_url(listener$port), loopback_policy(listener$port))
  )
  expect_s3_class(r, "ssrfr_failure")
  # The wrapper calls a failed progress callback no more.
  expect_identical(seen$calls, 1L)
  order <- if (seen$trying) "traced first" else "progress first"
  want <- if (seen$trying) {
    list(cause = "protocol-error", check = "callback-error")
  } else {
    list(cause = "pin-mismatch", check = "absent")
  }
  expect_identical(r$cause, want$cause, label = order)
  expect_identical(r$detail$check, want$check, label = order)
  expect_identical(r$detail$callback, "progress", label = order)
  expect_null(attr(r, "binding")$state$status)
  expect_identical(hook$runs, 0L)
})

# §6.6: a pin-mismatch names every callback that failed, in the order they
# first failed, and none when none did; the check is the trace's own, or
# `trace-error` when the trace matches but the trace callback failed. Which
# callback cut the trace short is never inferred from the check.
test_that("a pin-mismatch names every failed callback, in order", {
  skip_on_cran()
  mock_answers("127.0.0.1")
  cases <- list(
    `other-address, none` = list(
      trace = "Trying 10.0.0.7:80...\n",
      failed = NULL,
      check = "other-address",
      callback = NULL
    ),
    `garbled, none` = list(
      trace = "Trying ???\n",
      failed = NULL,
      check = "garbled",
      callback = NULL
    ),
    # What the wrapper reports when progress fails on its first call before
    # libcurl traces anything or connects.
    `absent, nothing traced` = list(
      trace = "",
      failed = "progress",
      check = "absent",
      callback = "progress",
      connect = 0
    ),
    `other-address` = list(
      trace = "Trying 10.0.0.7:80...\n",
      failed = "data",
      check = "other-address",
      callback = "data"
    ),
    `other-address, debug` = list(
      trace = "Trying 10.0.0.7:80...\n",
      failed = "debug",
      check = "other-address",
      callback = "debug"
    ),
    absent = list(
      trace = "Dialing\n",
      failed = "progress",
      check = "absent",
      callback = "progress"
    ),
    `absent after data` = list(
      trace = "Dialing\n",
      failed = "data",
      check = "absent",
      callback = "data"
    ),
    # The wrapper records this: it stops calling progress once progress
    # fails, but still calls the trace callback until the round ends, and
    # libcurl can call progress in the round it then traces `Trying` in
    # (design/evidence/2026-09-28-progress-trace-order.txt). A trace
    # callback that fails on that line leaves no `Trying` traced.
    `absent, progress then debug` = list(
      trace = "Dialing\n",
      failed = c("progress", "debug"),
      check = "absent",
      callback = c("progress", "debug")
    ),
    garbled = list(
      trace = "Trying ???\n",
      failed = "data",
      check = "garbled",
      callback = "data"
    ),
    debug = list(
      trace = "Dialing\n",
      failed = "debug",
      check = "absent",
      callback = "debug"
    ),
    `trace-error` = list(
      trace = "Trying 127.0.0.1:80...\n",
      failed = "debug",
      check = "trace-error",
      callback = "debug"
    ),
    `trace-error after data` = list(
      trace = "Trying 127.0.0.1:80...\n",
      failed = c("data", "debug"),
      check = "trace-error",
      callback = c("data", "debug")
    )
  )
  for (name in names(cases)) {
    case <- cases[[name]]
    local({
      local_fake_transfer(transfer_script(
        status = 0L,
        connect = default_if_null(case$connect, 0.01),
        trace = case$trace,
        failed = case$failed,
        stopped = TRUE
      ))
      b <- ssrf_prepare_hop(
        paste0("http://", pinned_host, "/"),
        loopback_policy(),
        request = list()
      )
      r <- ssrf_fetch(b)
      expect_identical(r$cause, "pin-mismatch", label = name)
      expect_identical(r$detail$check, case$check, label = name)
      expect_identical(r$detail$callback, case$callback, label = name)
      expect_null(b$state$status, label = name)
    })
  }
})

# A callback-error names every callback that failed, in order, not the first.
test_that("a callback-error names every failed callback, in order", {
  mock_answers("127.0.0.1")
  local_fake_transfer(transfer_script(
    status = 0L,
    failed = c("data", "progress")
  ))
  b <- ssrf_prepare_hop(
    paste0("http://", pinned_host, "/"),
    loopback_policy(),
    request = list()
  )
  r <- ssrf_fetch(b)
  expect_identical(r$cause, "protocol-error")
  expect_identical(r$detail$check, "callback-error")
  expect_identical(r$detail$callback, c("data", "progress"))
})

# INV-11: a transfer the wrapper reports as stopped by a callback, with
# neither a limit record nor a callback failure to say why, fails closed. Its
# header block is complete and its status agrees, yet it is never a response.
test_that("a stopped transfer with no record fails closed", {
  mock_answers("127.0.0.1")
  local_fake_transfer(transfer_script(
    headers = wire("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
    stopped = TRUE
  ))
  b <- ssrf_prepare_hop(
    paste0("http://", pinned_host, "/"),
    loopback_policy(),
    request = list()
  )
  r <- ssrf_fetch(b)
  expect_s3_class(r, "ssrfr_failure")
  expect_identical(r$cause, "protocol-error")
  expect_identical(r$detail$check, "aborted")
  expect_null(r$detail$callback)
  expect_null(b$state$status)
  expect_false(b$state$fetched)
})

# --- single use (§2.5) -------------------------------------------------------

test_that("a binding is spent on entry, even when the fetch fails", {
  mock_answers("127.0.0.1")
  b <- ssrf_prepare_hop(
    "http://spent.invalid:1/",
    loopback_policy(1),
    request = list()
  )
  expect_true(b$state$fetchable)
  r <- ssrf_fetch(b)
  expect_identical(r$cause, "connect-failed")
  expect_false(b$state$fetchable)
  err <- expect_error(ssrf_fetch(b), class = "ssrfr_error_spent_binding")
  expect_s3_class(err, "ssrfr_error")
  # A copy is the same binding: spending one spends both.
  b2 <- ssrf_prepare_hop(
    "http://spent.invalid:1/",
    loopback_policy(1),
    request = list()
  )
  alias <- b2
  ssrf_fetch(alias)
  expect_error(ssrf_fetch(b2), class = "ssrfr_error_spent_binding")
  # A transport that errors still leaves the binding spent.
  local({
    local_mocked_bindings(dep_curl_transfer = function(...) stop("boom"))
    b3 <- ssrf_prepare_hop(
      "http://spent.invalid:1/",
      loopback_policy(1),
      request = list()
    )
    r <- NULL
    expect_no_error(r <- ssrf_fetch(b3))
    expect_identical(r$cause, "pin-mismatch")
    expect_error(ssrf_fetch(b3), class = "ssrfr_error_spent_binding")
  })
  expect_error(ssrf_fetch(r), class = "ssrfr_error_invalid_argument")
  expect_error(ssrf_fetch("http://x/"), class = "ssrfr_error_invalid_argument")
})

# §2.5: no retries. libcurl's default auth, CURLAUTH_ANY, answers a 401
# challenge by sending the request again with the URL's credentials; the
# server here offers Digest and Basic and counts the requests it receives.
test_that("an auth challenge never makes the request a second time", {
  skip_if_no_webfakes()
  web <- local_test_server()
  port <- web$get_port()
  mock_answers("127.0.0.1")
  r <- guarded_get(
    paste0("http://user:pass@", pinned_host, ":", port, "/auth"),
    loopback_policy(port, allow_userinfo = TRUE)
  )
  expect_s3_class(r, "ssrfr_response")
  expect_identical(r$status, 401L)
  # One request, and it carried the credentials the URL named.
  # "dXNlcjpwYXNz" is base64 of "user:pass".
  expect_identical(body_text(r), "hits=1 auth=Basic dXNlcjpwYXNz")
})

# §2.5: no retries. Each response here is one libcurl could answer by
# sending the request again within one fetch: a 417 to a body sent with
# 100-continue, a redirect it follows, or interim responses. The server
# answers every request on every connection it accepts and keeps them open,
# so a request sent again, on either, is counted. (A 401 challenge is the
# test above.)
test_that("a request reaches the server once, whatever the response", {
  skip_on_cran()
  mock_answers("127.0.0.1")
  body <- as.raw(rep(0x61, 1.5 * 2^20))
  cases <- list(
    expectation = list(
      response = wire(
        "HTTP/1.1 417 Expectation Failed\r\nContent-Length: 0\r\n\r\n"
      ),
      request = list(method = "POST", body = body),
      status = 417L
    ),
    redirect = list(
      response = wire(
        "HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 0\r\n\r\n"
      ),
      request = list(),
      status = 302L
    ),
    interim = list(
      response = wire(
        "HTTP/1.1 100 Continue\r\n\r\n",
        "HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
      ),
      request = list(),
      status = 200L
    )
  )
  for (name in names(cases)) {
    case <- cases[[name]]
    local({
      server <- local_counting_server(case$response)
      r <- guarded_get(
        pinned_url(server$port, "/once"),
        loopback_policy(server$port, total_timeout = 10),
        request = case$request
      )
      expect_s3_class(r, "ssrfr_response")
      expect_identical(r$status, case$status, label = name)
      seen <- server$stop()
      expect_identical(nrow(seen), 1L, label = name)
      expect_match(seen$line, " /once HTTP/1[.]1$", label = name)
    })
  }
})

test_that("a failing transport wrapper fails closed, never an R error", {
  # A well-formed answer from a confirmed pin, but for its
  # `multiple_location`, which must be NULL or a single, non-NA logical:
  # never libcurl's message.
  flagged <- function(flag) {
    transfer_script(
      headers = wire("HTTP/1.1 302 Found\r\nLocation: /a\r\n"),
      status = 302L,
      error = "curl_error_weird_server_reply",
      multiple_location = flag
    )
  }
  modes <- list(
    stop = function(...) stop("dependency failed"),
    null = function(...) NULL,
    wrong_shape = function(...) list(unexpected = 42),
    flag_text = flagged("Multiple Location headers"),
    flag_na = flagged(NA),
    flag_two = flagged(c(TRUE, TRUE))
  )
  mock_answers("127.0.0.1")
  for (mode in names(modes)) {
    local({
      if (is.function(modes[[mode]])) {
        local_mocked_bindings(dep_curl_transfer = modes[[mode]])
      } else {
        local_fake_transfer(modes[[mode]])
      }
      b <- ssrf_prepare_hop(
        "http://wrapper.invalid:1/",
        loopback_policy(1),
        request = list()
      )
      r <- NULL
      expect_no_error(r <- ssrf_fetch(b))
      expect_s3_class(r, "ssrfr_failure")
      expect_identical(r$cause, "pin-mismatch", label = mode)
      expect_identical(r$detail$check, "no-transfer", label = mode)
      # No connection opened, so no Accept-Encoding is kept (§6.8).
      expect_null(b$state$accept_encoding, label = mode)
    })
  }
})

# libcurl 8.14.0 and later quote a server's bytes in what they say of a
# failure. Where those are not text, curl can't put its message together and
# raises an error of its own, once the transfer is over (ssrfr#54). The trace
# still tells where the connection went, so the fetch fails as it would with
# readable bytes, in a session of either kind. Older ones quote nothing: some
# fail the transfer, and others hand it over for ssrfr to fail.
test_that("a transfer whose error curl cannot word is judged by its trace", {
  skip_on_cran()
  skip_if_not_installed("withr")
  answer <- function(coding) {
    c(
      wire("HTTP/1.1 200 OK\r\nTransfer-Encoding: "),
      coding,
      wire("\r\nConnection: close\r\n\r\nhello")
    )
  }
  codings <- list(
    text = charToRaw("foo"),
    invalid = as.raw(c(0x61, 0xff, 0x62))
  )
  mock_answers("127.0.0.1")
  fails_plainly <- function(session) {
    for (name in names(codings)) {
      label <- paste(name, session)
      server <- local_raw_server(answer(codings[[name]]))
      r <- guarded_get(pinned_url(server$port), loopback_policy(server$port))
      expect_s3_class(r, "ssrfr_failure")
      expect_identical(r$cause, "protocol-error", label = label)
      expect_match(rawToChar(server$request()), "^GET / HTTP/1.1\r\n")
    }
  }
  fails_plainly("in this session")
  withr::local_locale(LC_CTYPE = "C")
  fails_plainly("in a C session")
})

# The same with curl's error scripted, which any libcurl then gives. A transfer
# that is over is judged by its trace and its timers. One that is not over
# leaves no result, and its handle is closed.
test_that("an error of curl's own ends a transfer only when it is over", {
  skip_on_cran()
  # The helper process has a curl of its own, which is not replaced.
  local_mocked_bindings(needs_helper = function(url) FALSE)
  mock_answers("127.0.0.1")
  run <- curl::multi_run
  for (over in c(TRUE, FALSE)) {
    local({
      server <- local_raw_server(function(con) {
        writeBin(charToRaw("HTTP/1.1 200 OK\r\n"), con)
        flush(con)
        readBin(con, raw(), 1L)
      })
      seen <- new.env(parent = emptyenv())
      local_mocked_bindings(
        multi_run = function(..., pool) {
          run(..., pool = pool)
          seen$pool <- pool
          if (length(server$request())) {
            if (over) {
              lapply(curl::multi_list(pool), curl::multi_cancel)
            }
            stop("invalid multibyte string, element 1")
          }
        },
        .package = "curl"
      )
      r <- guarded_get(pinned_url(server$port), loopback_policy(server$port))
      expect_s3_class(r, "ssrfr_failure")
      cause <- if (over) "protocol-error" else "pin-mismatch"
      expect_identical(r$cause, cause, label = over)
      if (!over) {
        expect_identical(r$detail$check, "no-transfer")
      }
      expect_length(curl::multi_list(seen$pool), 0L)
    })
  }
})

# Without a connection in the trace, that error leaves the pin unconfirmed.
test_that("an error of curl's own confirms no pin", {
  local_fake_transfer(transfer_script(error = "curl_error", trace = list()))
  mock_answers("127.0.0.1")
  r <- guarded_get(paste0("http://", pinned_host, "/"), loopback_policy())
  expect_s3_class(r, "ssrfr_failure")
  expect_identical(r$cause, "pin-mismatch")
})

# r-binding.md §7: an interrupt mid-transfer leaves the binding spent and no
# handle open. A raw server sends a header and one chunk, then waits; once
# the chunk is out, a second process interrupts this one. The server then
# reports whether the client closed the connection.
test_that("an interrupt leaves the binding spent and no handle open", {
  skip_on_cran()
  skip_if_not_installed("callr")
  skip_on_os("windows")
  port <- free_port()
  flag <- tempfile("chunk-sent-")
  ready <- tempfile("listening-")
  closed <- tempfile("closed-")
  server <- callr::r_bg(
    function(port, flag, ready, closed) {
      s <- serverSocket(port)
      on.exit(close(s))
      file.create(ready)
      con <- socketAccept(s, blocking = TRUE, open = "r+b", timeout = 30)
      on.exit(close(con), add = TRUE)
      repeat {
        l <- readLines(con, n = 1L, warn = FALSE)
        if (!length(l) || !nzchar(l)) break
      }
      writeBin(
        charToRaw(paste0(
          "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
          "5\r\nfirst\r\n"
        )),
        con
      )
      flush(con)
      file.create(flag)
      t0 <- Sys.time()
      repeat {
        x <- tryCatch(readBin(con, raw(), 1L), error = function(e) NULL)
        if (!length(x)) {
          file.create(closed)
          return("closed")
        }
        if (difftime(Sys.time(), t0, units = "secs") > 20) {
          return("still open")
        }
      }
    },
    args = list(port = port, flag = flag, ready = ready, closed = closed)
  )
  withr::defer(server$kill())
  interrupter <- callr::r_bg(
    function(pid, flag) {
      t0 <- Sys.time()
      while (!file.exists(flag)) {
        if (difftime(Sys.time(), t0, units = "secs") > 30) {
          return("no chunk")
        }
        Sys.sleep(0.05)
      }
      Sys.sleep(0.3)
      tools::pskill(pid, tools::SIGINT)
      "sent"
    },
    args = list(pid = Sys.getpid(), flag = flag)
  )
  withr::defer(interrupter$kill())
  # Wait for the server to listen before preparing the hop.
  wait_for_ready(ready, server)
  expect_true(file.exists(ready))
  mock_answers("127.0.0.1")
  b <- ssrf_prepare_hop(
    pinned_url(port),
    loopback_policy(port, total_timeout = 60),
    request = list()
  )
  got <- tryCatch(ssrf_fetch(b), interrupt = function(c) "interrupted")
  # The connection is closed at once, not whenever the garbage collector
  # finalizes an abandoned handle: poll before anything else allocates.
  t0 <- Sys.time()
  while (!file.exists(closed) && difftime(Sys.time(), t0, units = "secs") < 3) {
    Sys.sleep(0.05)
  }
  closed_at_once <- file.exists(closed)
  expect_identical(got, "interrupted")
  expect_true(closed_at_once)
  expect_false(b$state$fetchable)
  expect_error(ssrf_fetch(b), class = "ssrfr_error_spent_binding")
  server$wait(25000)
  expect_identical(server$get_result(), "closed")
})

# §2.5: every interrupt is the user's and propagates, even one already
# pending at the moment ssrfr stops a transfer at a limit. The SIGINT is
# sent from inside the progress call that reaches max_header_bytes, with
# R's interrupts suspended, so it waits exactly as one delivered while
# libcurl runs in C does: R acts on it only at curl's next interrupt check,
# after ssrfr has decided to stop.
test_that("a user interrupt pending when ssrfr stops at a limit propagates", {
  skip_on_cran()
  skip_on_os("windows")
  mock_answers("127.0.0.1")
  server <- local_raw_server(stream_forever(
    wire("HTTP/1.1 200 OK\r\n"),
    wire("X-Field: ", strrep("v", 50), "\r\n")
  ))
  transfer <- dep_curl_transfer
  sent <- new.env(parent = emptyenv())
  sent$signal <- FALSE
  local_mocked_bindings(
    dep_curl_transfer = function(opts, on_body, debug, progress, ...) {
      pending <- function(down, up, ...) {
        go <- progress(down, up, ...)
        if (!isTRUE(go) && !sent$signal) {
          sent$signal <- TRUE
          suspendInterrupts(tools::pskill(Sys.getpid(), tools::SIGINT))
        }
        go
      }
      transfer(opts, on_body, debug, pending, ...)
    }
  )
  b <- ssrf_prepare_hop(
    pinned_url(server$port),
    loopback_policy(server$port, max_header_bytes = 1000, total_timeout = 20),
    request = list()
  )
  got <- tryCatch(ssrf_fetch(b), interrupt = function(c) "interrupted")
  expect_true(sent$signal)
  expect_identical(got, "interrupted")
  expect_false(b$state$fetchable)
  expect_null(b$state$status)
  expect_error(ssrf_fetch(b), class = "ssrfr_error_spent_binding")
})

# §2.5, §6.6: ssrfr never makes an interrupt of its own, so a limit stop is
# always a failure object, never an R interrupt, however often it happens.
test_that("a limit stop never surfaces as an interrupt", {
  skip_on_cran()
  mock_answers("127.0.0.1")
  # A header that never ends: 100 fields and no empty line.
  server <- local_counting_server(wire(
    "HTTP/1.1 200 OK\r\n",
    strrep("X-Field: 1\r\n", 100)
  ))
  policy <- loopback_policy(
    server$port,
    max_header_fields = 20,
    total_timeout = 10
  )
  ends <- character()
  for (i in seq_len(20L)) {
    r <- tryCatch(
      guarded_get(pinned_url(server$port), policy),
      interrupt = function(c) "interrupt"
    )
    ends <- c(
      ends,
      if (inherits(r, "ssrfr_failure")) {
        paste(r$cause, r$detail$check, r$detail$limit)
      } else {
        paste(class(r), collapse = "/")
      }
    )
  }
  expect_identical(
    ends,
    rep("response-too-large header max_header_fields", 20L)
  )
  expect_identical(nrow(server$stop()), 20L)
})

# §2.3 (#79): libcurl 8.14.1 leaves an empty query out of the request line,
# the versions before and after it send it. The path and the host are the same
# either way, and a query that is not empty always goes along.
test_that("an empty query is sent or left out, and changes nothing else", {
  skip_on_cran()
  mock_answers("127.0.0.1")
  asks <- function(path) {
    server <- local_raw_server(wire(
      "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
    ))
    r <- guarded_get(
      pinned_url(server$port, path),
      loopback_policy(server$port)
    )
    expect_identical(r$status, 200L, label = path)
    head <- recorded_head(server)
    expect_identical(
      head[startsWith(head, "Host:")],
      paste0("Host: ", pinned_host, ":", server$port),
      label = path
    )
    head[[1L]]
  }
  expect_true(asks("/x?") %in% c("GET /x HTTP/1.1", "GET /x? HTTP/1.1"))
  expect_identical(asks("/x?a"), "GET /x?a HTTP/1.1")
  expect_identical(asks("/x"), "GET /x HTTP/1.1")
})

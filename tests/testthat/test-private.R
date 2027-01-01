test_that("a private cap never changes the guard's crossing delivery", {
  skip_on_cran()
  for (status in c(200L, 302L, 404L)) {
    for (cap in c(1, 2, 4)) {
      x <- paired_capture(status = status, options = list(0, cap))
      row <- x$diagnostic$observations$attempts[[1]]
      expect_equal(row$observed, 7)
      expect_equal(row$measurement, "lower-bound")
      value <- x$diagnostic$value
      prefix <- ssrf_extract_sensitive(x, "failure_prefix")
      if (status == 200L) {
        expect_equal(row$retained, 4)
        expect_true(value$truncated)
        expect_identical(value$body, charToRaw("abcd"))
        expect_equal(prefix$state, "not-applicable")
      } else {
        expect_equal(row$retained, 2)
        expect_equal(value$cause, "response-too-large")
        expect_identical(prefix$bytes, charToRaw("ab")[seq_len(min(cap, 2))])
        expect_equal(prefix$source_bytes, 2)
        expect_equal(prefix$kept_bytes, min(cap, 2))
        expect_equal(prefix$capped, cap < 2)
        expect_equal(prefix$extent, "incomplete")
      }
    }
  }
  for (x in list(
    paired_capture(policy = loopback_policy(max_response_size = 4)),
    paired_capture(reported = 201L),
    paired_capture(
      buffer = charToRaw(paste0(
        "HTTP/1.1 200 OK\r\nLocation: /a\r\nLocation: /b\r\n\r\n"
      ))
    )
  )) {
    expect_identical(x$capture$failure_prefix$bytes, charToRaw("ab"))
  }
})

test_that("private header bytes have no authority over redirects", {
  skip_on_cran()
  buffer <- c(
    charToRaw(paste0(
      "HTTP/1.1 103 Early\r\nLocation: /early\r\n\r\n",
      "HTTP/1.1 302 Found\r\nX-a: one\r\nx-A:  "
    )),
    as.raw(255),
    charToRaw("\r\nLocation: /final\r\n\r\nLocation: /trailer\r\n")
  )
  run <- function(...) {
    paired_capture(status = 302L, buffer = buffer, chunks = list(), ...)
  }
  x <- run()
  expect_identical(x$capture$headers$bytes, buffer)
  expect_equal(x$capture$headers$extent, "complete")
  expect_equal(x$diagnostic$value$headers[["location"]], "/final")
  expect_equal(sum(names(x$diagnostic$value$headers) == "x-a"), 2)
  small <- run(options = list(header_bytes = 12))
  expect_identical(small$diagnostic, x$diagnostic)
  expect_identical(small$capture$headers$bytes, buffer[1:12])
  expect_true(small$capture$headers$capped)
  refused <- run(policy = loopback_policy(max_redirects = 0))
  expect_equal(refused$diagnostic$value$code, "redirect-limit")
  expect_equal(refused$capture$failure_prefix$state, "not-applicable")
  expect_identical(refused$capture$headers$bytes, buffer)
  stopped <- paired_capture(
    buffer = buffer,
    status = 302L,
    policy = loopback_policy(max_header_bytes = 20)
  )
  expect_equal(stopped$diagnostic$value$cause, "response-too-large")
  expect_identical(stopped$capture$headers$bytes, buffer[1:20])
  expect_equal(stopped$capture$headers$source_bytes, length(buffer))
  expect_equal(stopped$capture$headers$extent, "incomplete")
  expect_identical(stopped$capture$failure_prefix$bytes, raw())
})

test_that("only the selected attempt can supply bytes or reports", {
  skip_on_cran()
  for (mode in c("missing", "trace", "mismatch", "absent")) {
    x <- paired_capture(mode = mode)
    expect_equal(x$diagnostic$value$cause, "pin-mismatch")
    expect_named(x$capture, "state")
    expect_equal(ssrf_extract_sensitive(x, "headers")$state, "withheld")
  }
  for (mode in c("exhausted", "expired")) {
    x <- paired_capture(mode = mode)
    expect_null(x$capture$attempt)
    expect_equal(x$capture$headers$state, "not-applicable")
    expect_equal(x$capture$reported_method$state, "not-applicable")
  }
  x <- paired_capture(mode = "failover")
  expect_equal(x$capture$attempt, 65L)
  expect_equal(x$diagnostic$observations$attempts[[64]]$index, 65L)
  expect_length(grepRaw("stale-secret", serialize(x$capture, NULL)), 0)
})

test_that("known cuts, empty evidence and late deadlines are distinct", {
  skip_on_cran()
  for (mode in c("timeout", "callback", "abort", "deadline", "late", "tls")) {
    x <- paired_capture(mode = mode, chunks = list(charToRaw("ab")))
    prefix <- x$capture$failure_prefix
    empty <- mode %in% c("deadline", "tls")
    expect_equal(prefix$state, "available")
    expect_identical(prefix$bytes, if (empty) raw() else charToRaw("ab"))
    expect_equal(
      prefix$extent,
      if (mode == "late") "complete" else "incomplete"
    )
    expect_false(prefix$capped)
    expect_equal(x$capture$reported_http_version$state, "unavailable")
  }
  x <- paired_capture(mode = "late")
  expect_identical(x$capture$failure_prefix$bytes, charToRaw("abcd"))
  expect_equal(x$capture$failure_prefix$extent, "incomplete")
  x <- paired_capture(buffer = raw(), chunks = list(), reported = 0L)
  expect_identical(x$capture$headers$bytes, raw())
  expect_equal(x$capture$headers$extent, "unknown")
  expect_false(x$capture$headers$capped)
})

test_that("a reported status cannot complete an unterminated block", {
  buffer <- charToRaw("HTTP/1.1 200 OK\r\nX: value\r\n")
  x <- paired_capture(buffer = buffer, chunks = list())
  expect_equal(x$diagnostic$value$detail$check, "header")
  expect_identical(x$capture$headers$bytes, buffer)
  expect_equal(x$capture$headers$extent, "incomplete")
  expect_equal(x$capture$failure_prefix$extent, "incomplete")
})

test_that("opt-ins are independent and no platform reports are qualified", {
  skip_on_cran()
  for (options in list(
    list(),
    list(reports = TRUE),
    list(header_bytes = 1),
    list(failure_bytes = 1),
    list(errors = TRUE)
  )) {
    x <- paired_capture(options = options, status = 404L)
    for (field in c("reported_method", "reported_http_version")) {
      expect_equal(
        ssrf_extract_sensitive(x, field)$state,
        if (isTRUE(options$reports)) "unavailable" else "disabled"
      )
    }
    expect_equal(
      x$capture$headers$state,
      if (is.null(options$header_bytes)) "disabled" else "available"
    )
    expect_equal(
      x$capture$failure_prefix$state,
      if (is.null(options$failure_bytes)) "disabled" else "available"
    )
    expect_equal(
      ssrf_extract_sensitive(x, "errors")$state,
      if (is.null(options$errors)) "disabled" else "not-applicable"
    )
    expect_named(
      x$capture,
      c(
        "attempt",
        "headers",
        "failure_prefix",
        "reported_method",
        "reported_http_version",
        "errors"
      )
    )
  }
})

test_that("faults lose only the affected component and renderings are fixed", {
  skip_on_cran()
  withr::local_options(list(warn = 2))
  header <- charToRaw("HTTP/1.1 404 OK\r\nSet-Cookie: sentinel\r\n\r\n")
  original <- private_copy
  for (fault in list(stop, warning, message)) {
    local({
      local_mocked_bindings(private_copy = function(chunks, size, cap, extent) {
        if (size == 2) {
          fault("sentinel")
        }
        original(chunks, size, cap, extent)
      })
      expect_silent(x <- paired_capture(buffer = header, status = 404L))
      expect_equal(x$capture$failure_prefix$state, "unavailable")
      expect_named(x$capture$failure_prefix, "state")
      got <- withVisible(ssrf_extract_sensitive(x, "headers"))
      expect_false(got$visible)
      expect_identical(got$value$bytes, header)
      for (item in list(x, x$capture, got$value)) {
        expect_equal(capture.output(print(item)), format(item))
        expect_equal(trimws(capture.output(str(item))), format(item))
        expect_false(grepl("sentinel", format(item), fixed = TRUE))
      }
    })
  }
})

test_that("invalid options do not spend a binding or reveal input", {
  skip_on_cran()
  mock_answers("127.0.0.1")
  b <- ssrf_prepare_hop(private_url, loopback_policy(), list())
  for (options in list(
    list(65537),
    list(0, 1048577),
    list(-1),
    list(1.5),
    list(NULL),
    list(NA),
    list(Inf),
    list("sentinel"),
    list(c(0, 1)),
    list(reports = 1),
    list(reports = NA),
    list(errors = "sentinel"),
    list(errors = NA),
    list(errors = c(x = TRUE))
  )) {
    err <- expect_error(
      do.call(ssrf_fetch_private, c(list(b), options)),
      class = "ssrfr_error_invalid_argument"
    )
    expect_false(grepl("sentinel", conditionMessage(err), fixed = TRUE))
    expect_true(b$state$fetchable)
  }
  x <- paired_capture()
  for (name in list("header", "sentinel", NA, c("headers", "failure_prefix"))) {
    expect_error(
      ssrf_extract_sensitive(x, name),
      class = "ssrfr_error_invalid_argument"
    )
  }
  local_mocked_bindings(new_attempt = function(...) stop("guard"))
  expect_error(ssrf_fetch_private(b), "guard")
  expect_error(ssrf_fetch_private(b), class = "ssrfr_error_spent_binding")
})

test_that("an error about the binding names the function that was called", {
  spent <- ssrf_prepare_hop("https://8.8.8.8/", ssrf_policy(), list())
  set_state(spent, fetchable = FALSE)
  called <- list(
    ssrf_fetch = ssrf_fetch,
    ssrf_fetch_private = ssrf_fetch_private,
    ssrf_fetch_diagnostic = ssrf_fetch_diagnostic
  )
  for (name in names(called)) {
    for (binding in list("no binding", spent)) {
      error <- expect_error(called[[name]](binding), class = "ssrfr_error")
      expect_identical(deparse(conditionCall(error)), paste0(name, "()"))
    }
  }
})

test_that("sensitive content is isolated from serialized ordinary data", {
  marker <- basename(tempfile("private-only-"))
  secret <- charToRaw(marker)
  got <- capture_case(
    mode = "timeout",
    buffer = charToRaw(paste0("HTTP/1.1 200 OK\r\nX: ", marker, "\r\n\r\n")),
    chunks = list(structure(secret, extra = "discard-me")),
    policy = loopback_policy()
  )
  expect_length(grepRaw(marker, got$serialized), 0L)
  expect_length(grepRaw(marker, got$common$pair), 0L)
  expect_identical(got$result$capture$failure_prefix$bytes, secret)
  expect_length(grepRaw("discard-me", serialize(got$result, NULL)), 0L)
})

test_that("both full ceilings bound a many-chunk failure", {
  skip_on_cran()
  chunks <- rep(list(as.raw(0:255)), 4097L)
  header <- charToRaw(paste0(
    "HTTP/1.1 200 OK\r\nX: ",
    strrep("a", 65536),
    "\r\n\r\n"
  ))
  x <- paired_capture(
    mode = "timeout",
    buffer = header,
    chunks = chunks,
    policy = loopback_policy(max_header_bytes = 70000)
  )
  expect_identical(x$capture$headers$bytes, header[seq_len(65536)])
  prefix <- x$capture$failure_prefix
  expect_identical(prefix$bytes, rep(chunks[[1]], 4096L))
  expect_equal(prefix$source_bytes, 1048576 + 256)
  expect_true(prefix$capped)
  expect_true(x$capture$headers$capped)
  expect_equal(prefix$extent, "incomplete")
})

test_that("small private copies allocate independently of source size", {
  # Materialize both sources before profiling the copy alone. Even a single
  # hidden concatenation would allocate 2 MiB for the many-chunk source.
  sources <- list(list(raw(2097152)), rep(list(raw(256)), 8192L))
  path <- withr::local_tempfile()
  profile <- capabilities("profmem")
  for (chunks in sources) {
    if (profile) {
      utils::Rprofmem(path, threshold = 65536)
    }
    part <- tryCatch(
      private_copy(chunks, 2097152, 1024, "incomplete"),
      finally = if (profile) utils::Rprofmem(NULL)
    )
    expect_identical(part$bytes, raw(1024))
    if (profile) {
      expect_length(grep("^[0-9]", readLines(path)), 0L)
    }
  }
})

test_that("unused defaults and plausible reports are never copied", {
  info <- curl::handle_data(curl::new_handle())
  for (token in list(NULL, "GET", "POST", structure("HEAD", x = "secret"))) {
    info$method <- token
    info$http_version <- "HTTP/1.1"
    transfer <- dep_curl_transfer_result(dep_curl_transfer_outcome(), info)
    expect_null(transfer$method)
    expect_null(transfer$http_version)
  }
  header <- charToRaw(paste0(
    "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n",
    "Transfer-Encoding: chunked\r\n\r\n"
  ))
  packed <- gzip_bytes(charToRaw("abc"))
  x <- paired_capture(
    buffer = header,
    chunks = list(packed),
    policy = loopback_policy()
  )
  expect_equal(x$capture$reported_method$state, "unavailable")
  expect_equal(x$capture$reported_http_version$state, "unavailable")
  expect_identical(x$diagnostic$value$body, charToRaw("abc"))
})

test_that("a private POST cannot carry evidence or credentials to a new hop", {
  policy <- loopback_policy()
  calls <- mock_answers("127.0.0.1")
  fake <- local_fake_transfer(function(opts, i) {
    if (i > 1L) {
      return(transfer_script(headers = wire("HTTP/1.1 200 OK\r\n\r\n")))
    }
    transfer_script(
      headers = wire(
        "HTTP/1.1 302 Found\r\nLocation: http://next.invalid/\r\n",
        "Set-Cookie: private-marker\r\n\r\nLocation: /wrong\r\n"
      ),
      status = 302L
    )
  })
  b <- ssrf_prepare_hop(
    private_url,
    policy,
    list(
      method = "POST",
      headers = c(Authorization = "request-marker"),
      body = charToRaw("request-marker")
    )
  )
  x <- ssrf_fetch_private(b, 65536, 1048576, TRUE)
  expect_equal(b$state$location, "http://next.invalid/")
  expect_equal(x$capture$reported_method$state, "unavailable")
  expect_length(grepRaw("request-marker", serialize(x$capture, NULL)), 0L)
  next_hop <- ssrf_prepare_hop(b$state$location, policy, from = b)
  expect_equal(next_hop$request$method, "GET")
  expect_null(next_hop$request$body)
  expect_length(next_hop$request$headers, 0)
  next_result <- ssrf_fetch_private(next_hop)
  expect_equal(next_result$capture$headers$state, "disabled")
  expect_equal(next_result$capture$reported_method$state, "disabled")
  expect_equal(calls$queries, c(paste0(pinned_host, "."), "next.invalid."))
  expect_length(fake$options, 2L)
  for (obj in list(
    next_result,
    fake$options[[2]],
    ssrf_hop_record(b, x$diagnostic$value)
  )) {
    expect_length(grepRaw("private-marker", serialize(obj, NULL)), 0L)
    expect_length(grepRaw("request-marker", serialize(obj, NULL)), 0L)
  }
})

test_that("missing transport evidence and failed header copies differ", {
  missing <- paired_capture(buffer = NULL, chunks = list())
  expect_equal(missing$capture$state, "withheld")
  withr::local_options(list(warn = 2))
  original <- private_copy
  local_mocked_bindings(private_copy = function(chunks, size, cap, extent) {
    if (size > 2) {
      warning("secret")
    }
    original(chunks, size, cap, extent)
  })
  expect_silent(x <- paired_capture(status = 404L))
  expect_equal(x$capture$headers$state, "unavailable")
  expect_named(x$capture$headers, "state")
  expect_identical(x$capture$failure_prefix$bytes, charToRaw("ab"))
})

test_that("a progress-only header stop cancels before any delivery", {
  policy <- loopback_policy(max_header_bytes = 12)
  got <- capture_case(mode = "progress", policy = policy)
  plain <- capture_case(NULL, mode = "progress", policy = policy)
  expect_identical(got$common, plain$common)
  expect_false(got$common$progress)
  expect_null(got$common$go)
  x <- got$result
  expect_equal(x$diagnostic$value$detail$check, "header")
  expect_true(x$diagnostic$observations$attempts[[1]]$stopped)
  expect_equal(x$capture$headers$extent, "incomplete")
  expect_true(x$capture$headers$capped)
  expect_identical(x$capture$failure_prefix$bytes, raw())
})

test_that("a failed cut keeps only deliveries accepted before the cut", {
  make_callback <- attempt_address_on_body
  for (field in c("recent", "cut")) {
    local({
      local_mocked_bindings(attempt_address_on_body = function(seen, ...) {
        accept <- make_callback(seen, ...)
        function(x, received) {
          if (!seen$body$bytes) {
            return(accept(x, received))
          }
          # Interrupt the real callback just before or after storing the cut.
          lockBinding(field, seen$body)
          tryCatch(accept(x, received), error = function(e) FALSE)
        }
      })
      x <- paired_capture(mode = "callback")
      expect_equal(x$diagnostic$value$detail$check, "callback-error")
      expect_identical(x$capture$failure_prefix$bytes, charToRaw("ab"))
      expect_equal(x$capture$failure_prefix$source_bytes, 2)
    })
  }
})

test_that("a failed append cannot inflate source_bytes beyond accepted data", {
  skip_on_cran()
  make_callback <- attempt_address_on_body
  local_mocked_bindings(attempt_address_on_body = function(seen, ...) {
    accept <- make_callback(seen, ...)
    function(x, received) {
      if (!seen$body$bytes) {
        return(accept(x, received))
      }
      # Simulate the wrapper stopping after the counter advanced, before
      # the second chunk was stored. The diagnostic count stays unchanged.
      seen$body$bytes <- seen$body$bytes + length(x)
      FALSE
    }
  })
  for (cap in c(1, 2, 7)) {
    x <- paired_capture(
      mode = "callback",
      policy = loopback_policy(),
      options = list(failure_bytes = cap)
    )
    expect_equal(x$diagnostic$value$detail$check, "callback-error")
    expect_equal(x$diagnostic$observations$attempts[[1]]$retained, 7)
    prefix <- x$capture$failure_prefix
    expect_equal(prefix$source_bytes, 2)
    expect_equal(prefix$capped, cap < 2)
    expect_identical(prefix$bytes, charToRaw("ab")[seq_len(min(cap, 2))])
  }
})

# §6.10: `complete` is claimed only of an attempt that nothing stopped. The
# wrapper reports a failed callback as a stop too; without that, the failure
# alone is enough.
test_that("a failed callback alone makes the capture incomplete", {
  mock_answers("127.0.0.1")
  local_fake_transfer(transfer_script(
    headers = wire("HTTP/1.1 200 OK\r\n\r\n"),
    body = list(wire("ab"))
  ))
  whole <- dep_curl_transfer
  local_mocked_bindings(dep_curl_transfer = function(...) {
    change_result(whole(...), function(out) {
      out$failed <- "data"
      out
    })
  })
  b <- ssrf_prepare_hop(
    "http://a.example.invalid/",
    loopback_policy(),
    request = list()
  )
  x <- ssrf_fetch_private(b, header_bytes = 100, failure_bytes = 100)
  expect_identical(x$diagnostic$value$detail$check, "callback-error")
  expect_identical(x$capture$headers$extent, "incomplete")
  expect_identical(x$capture$failure_prefix$extent, "incomplete")
})

# --- transport errors (§6.10, #29) --------------------------------------------

# `x`'s errors, as the message of each in text.
error_messages <- function(x) {
  rows <- ssrf_extract_sensitive(x, "errors")$attempts
  vapply(rows, function(row) rawToChar(row$message), "")
}

test_that("each attempt libcurl failed keeps its class and message", {
  skip_on_cran()
  for (mode in c("exhausted", "tls", "timeout")) {
    x <- paired_capture(mode = mode, chunks = list(charToRaw("ab")))
    got <- ssrf_extract_sensitive(x, "errors")
    expect_named(got, c("state", "attempts", "omitted"))
    expect_identical(got$state, "available")
    expect_identical(got$omitted, 0L)
    class <- switch(
      mode,
      exhausted = "curl_error_couldnt_connect",
      tls = "curl_error_ssl_connect_error",
      timeout = "curl_error_operation_timedout"
    )
    text <- charToRaw("libcurl's text")
    expect_identical(
      got$attempts,
      list(list(
        attempt = 1L,
        class = class,
        message = text,
        source_bytes = 14,
        kept_bytes = 14,
        capped = FALSE
      )),
      label = mode
    )
  }
  # Those that failed over are kept too, though no other component is theirs.
  x <- paired_capture(mode = "failover")
  got <- ssrf_extract_sensitive(x, "errors")
  expect_identical(vapply(got$attempts, `[[`, 1L, "attempt"), 1:64)
  expect_identical(x$capture$attempt, 65L)
})

test_that("an attempt that ssrfr stopped, or that worked, has no error row", {
  skip_on_cran()
  # `normal` stops at a size limit; so does `timeout`, though libcurl's error
  # is the timeout's. No attempt is made when the time was over before.
  for (mode in c("abort", "callback", "normal", "timeout", "expired")) {
    x <- paired_capture(mode = mode, status = 404L)
    expect_named(x$capture$errors, "state")
    expect_identical(x$capture$errors$state, "not-applicable", label = mode)
  }
  x <- paired_capture(chunks = list(charToRaw("ab")))
  expect_s3_class(x$diagnostic$value, "ssrfr_response")
  expect_identical(x$capture$errors$state, "not-applicable")
})

test_that("a pin mismatch withholds the errors of earlier attempts too", {
  mock_answers(c("127.0.0.1", "127.0.0.2"))
  local_fake_transfer(function(opts, i) {
    if (i == 1L) {
      unconnected_script(message = "marker")
    } else {
      transfer_script(address = "127.0.0.3", error = "curl_error_recv_error")
    }
  })
  b <- ssrf_prepare_hop(private_url, loopback_policy(), list())
  x <- ssrf_fetch_private(b, errors = TRUE)
  expect_identical(x$diagnostic$value$cause, "pin-mismatch")
  expect_named(x$capture, "state")
  expect_identical(ssrf_extract_sensitive(x, "errors")$state, "withheld")
  expect_length(grepRaw("marker", serialize(x, NULL)), 0L)
})

test_that("the first 63 errors and the last are kept, each of bounded size", {
  skip_on_cran()
  mock_answers(rep("127.0.0.1", 66L))
  local_fake_transfer(function(opts, i) {
    unconnected_script(
      error = if (i == 2L) "curl_error_NOT ONE" else "curl_error_recv_error",
      message = strrep(as.character(i %% 10L), if (i == 1L) 1025L else 1024L)
    )
  })
  b <- ssrf_prepare_hop(private_url, loopback_policy(), list())
  got <- ssrf_extract_sensitive(ssrf_fetch_private(b, errors = TRUE), "errors")
  expect_identical(vapply(got$attempts, `[[`, 1L, "attempt"), c(1:63, 66L))
  expect_identical(got$omitted, 2L)
  first <- got$attempts[[1L]]
  expect_identical(first$message, rep(charToRaw("1"), 1024L))
  expect_identical(first$source_bytes, 1025)
  expect_identical(first$kept_bytes, 1024)
  expect_true(first$capped)
  expect_false(got$attempts[[3L]]$capped)
  expect_identical(got$attempts[[2L]]$class, NA_character_)
})

test_that("an error's text that can't be read leaves its class", {
  row <- private_error_row(3L, "curl_error_recv_error", NULL)
  expect_identical(row$class, "curl_error_recv_error")
  expect_null(row$message)
  for (field in c("source_bytes", "kept_bytes", "capped")) {
    expect_true(is.na(row[[field]]), label = field)
  }
  for (class in list(
    NULL,
    NA_character_,
    8,
    "curl_error_",
    "curl_error_recv\n",
    paste0("curl_error_", strrep("a", 65L))
  )) {
    expect_identical(private_error_row(1L, class, raw())$class, NA_character_)
  }
  # The wrapper gives the text of a string or of a condition, else none.
  invalid <- rawToChar(as.raw(c(0x61, 0xff)))
  expect_identical(dep_curl_transfer_message(invalid), as.raw(c(0x61, 0xff)))
  expect_identical(
    dep_curl_transfer_message(simpleCondition("said")),
    charToRaw("said")
  )
  for (fail in list(NULL, NA_character_, 8, c("a", "b"))) {
    expect_null(dep_curl_transfer_message(fail))
  }
  # Anything else but plain bytes is no text either.
  bytes <- charToRaw("said")
  for (text in list("said", structure(bytes, class = "x"), matrix(bytes))) {
    expect_identical(private_error_row(3L, "curl_error_recv_error", text), row)
  }
})

test_that("a fault while an error is kept loses that component alone", {
  withr::local_options(list(warn = 2))
  original <- private_error_row
  for (fault in list(stop, warning, message)) {
    local({
      local_mocked_bindings(private_error_row = function(i, class, text) {
        if (i == 2L) {
          fault("sentinel")
        }
        original(i, class, text)
      })
      mock_answers(rep("127.0.0.1", 3L))
      local_fake_transfer(unconnected_script())
      b <- ssrf_prepare_hop(private_url, loopback_policy(), list())
      expect_silent(x <- ssrf_fetch_private(b, 10, errors = TRUE))
      expect_identical(x$diagnostic$value$cause, "connect-failed")
      expect_identical(unclass(x$capture$errors), list(state = "unavailable"))
      expect_identical(x$capture$headers$state, "not-applicable")
    })
  }
})

test_that("a text that can't be read loses the errors, never the outcome", {
  withr::local_options(list(warn = 2))
  fetch <- function(said) {
    mock_answers("127.0.0.1")
    local_fake_transfer(unconnected_script())
    fake <- dep_curl_transfer
    local_mocked_bindings(dep_curl_transfer = function(...) {
      open <- fake(...)
      open$message <- said
      open
    })
    b <- ssrf_prepare_hop(private_url, loopback_policy(), list())
    ssrf_fetch_private(b, 10, errors = TRUE)
  }
  for (fault in list(stop, warning, message)) {
    expect_silent(x <- fetch(function() fault("not readable")))
    expect_identical(x$diagnostic$value$cause, "connect-failed")
    expect_identical(unclass(x$capture$errors), list(state = "unavailable"))
    expect_identical(x$capture$headers$state, "not-applicable")
    expect_length(grepRaw("not readable", serialize(x, NULL)), 0L)
  }
  # An interrupt is no fault of the capture: it ends the fetch.
  stopped <- tryCatch(
    fetch(function() {
      signalCondition(structure(
        class = c("interrupt", "condition"),
        list(message = "", call = NULL)
      ))
    }),
    interrupt = function(cnd) "interrupted"
  )
  expect_identical(stopped, "interrupted")
})

# Fails when `marker` is in anything of the private result `x`, of the spent
# binding `b` it came from, or of what prints of them, apart from the messages.
expect_only_in_errors <- function(x, b, marker) {
  value <- x$diagnostic$value
  shown <- list(
    x$diagnostic,
    b,
    as.list(b$state),
    ssrf_hop_record(b, value),
    ssrf_public_reason(value)
  )
  rest <- x$capture[setdiff(names(x$capture), "errors")]
  for (item in c(shown, list(rest))) {
    expect_length(grepRaw(marker, serialize(item, NULL)), 0L)
  }
  for (item in c(shown, list(x, x$capture, x$capture$errors))) {
    text <- capture.output(print(item), str(item), cat(format(item)))
    expect_false(any(grepl(marker, text, fixed = TRUE)))
  }
}

test_that("libcurl's text leaves the wrapper only for a caller who asked", {
  marker <- basename(tempfile("said-by-the-server-"))
  asked <- new.env(parent = emptyenv())
  asked$times <- 0L
  run <- function(fetch) {
    mock_answers("127.0.0.1")
    local_fake_transfer(transfer_script(
      error = "curl_error_peer_failed_verification",
      message = marker,
      status = 0L
    ))
    fake <- dep_curl_transfer
    local_mocked_bindings(dep_curl_transfer = function(...) {
      open <- fake(...)
      said <- open$message
      open$message <- function() {
        asked$times <- asked$times + 1L
        said()
      }
      open
    })
    b <- ssrf_prepare_hop(private_url, loopback_policy(), list())
    list(got = fetch(b), binding = b)
  }
  plain <- run(ssrf_fetch)
  run(ssrf_fetch_diagnostic)
  without <- run(function(b) ssrf_fetch_private(b, 65536, 1048576, TRUE))
  expect_length(grepRaw(marker, serialize(without$got, NULL)), 0L)
  expect_identical(asked$times, 0L)
  private <- run(function(b) ssrf_fetch_private(b, errors = TRUE))
  expect_identical(asked$times, 1L)
  x <- private$got
  expect_identical(error_messages(x), marker)
  value <- x$diagnostic$value
  expect_identical(value, plain$got)
  expect_identical(ssrf_public_reason(value), ssrf_public_reason(plain$got))
  expect_only_in_errors(x, private$binding, marker)
})

# A real transfer: newer versions of libcurl quote this header's value.
test_that("a header value libcurl quotes stays in its message", {
  skip_on_cran()
  marker <- basename(tempfile("said-by-the-server-"))
  server <- local_raw_server(
    wire("HTTP/1.1 200 OK\r\nTransfer-Encoding: ", marker, "\r\n\r\nabc")
  )
  mock_answers("127.0.0.1")
  b <- ssrf_prepare_hop(
    pinned_url(server$port, scheme = "http"),
    loopback_policy(server$port),
    list()
  )
  x <- ssrf_fetch_private(b, errors = TRUE)
  # An older libcurl doesn't mind an unknown coding, and ssrfr's own check
  # refuses it: no error of libcurl's, so no message.
  expect_identical(x$diagnostic$value$cause, "protocol-error")
  if (identical(x$diagnostic$value$detail$check, "content-coding")) {
    expect_identical(x$capture$errors$state, "not-applicable")
  } else {
    expect_length(x$capture$errors$attempts, 1L)
  }
  expect_only_in_errors(x, b, marker)
})

# What the class alone doesn't say: these pairs share a cause, and the first a
# class too. Real transfers, so libcurl's own text.
test_that("the errors tell certificates and broken replies apart", {
  skip_on_cran()
  skip_if_no_webfakes()
  tls <- local_test_server(tls = TRUE)
  port <- tls$get_port()
  mock_answers("127.0.0.1")
  fetch <- function(host, port, scheme) {
    b <- ssrf_prepare_hop(
      pinned_url(port, scheme = scheme, host = host),
      loopback_policy(port),
      list()
    )
    x <- ssrf_fetch_private(b, errors = TRUE)
    rows <- x$capture$errors$attempts
    expect_length(rows, 1L)
    list(
      cause = x$diagnostic$value$cause,
      class = rows[[1L]]$class,
      message = rawToChar(rows[[1L]]$message)
    )
  }
  silent <- local_raw_server(raw())
  garbled <- local_raw_server(wire("not HTTP\r\n\r\n"))
  nothing <- fetch(pinned_host, silent$port, "http")
  other <- fetch(pinned_host, garbled$port, "http")
  expect_identical(nothing$cause, "protocol-error")
  expect_identical(other$cause, "protocol-error")
  expect_false(identical(nothing$class, other$class))
  untrusted <- fetch("alpha.example.invalid", port, "https")
  local_trust_test_ca()
  misnamed <- fetch("beta.example.invalid", port, "https")
  expect_identical(untrusted$cause, "tls-failed")
  expect_identical(misnamed$cause, "tls-failed")
  expect_false(identical(untrusted$message, misnamed$message))
  expect_match(misnamed$message, "beta.example.invalid", fixed = TRUE)
})

# The scripted fake of the transfer wrapper (helper-fake-transfer.R) against
# the wrapper itself: both get one binding's options and the same callbacks,
# the wrapper over a loopback connection, and must return the same result
# after the same calls. A change to what they return, to the stop rule or to
# the order of the calls, in either alone, fails here.

# Callbacks that record every call, in order, and answer as `answers` says:
# a function per callback, by default one that goes on.
recording_callbacks <- function(answers = list()) {
  log <- new.env(parent = emptyenv())
  log$calls <- character()
  log$body <- raw()
  log$trying <- character()
  log$stopped <- FALSE
  log$after <- character()
  # Calls the answering function and notes whether it stopped the transfer.
  # The wrapper traces until its round ends, so `after` has no trace.
  answer <- function(name, ...) {
    if (log$stopped) {
      log$after <- c(log$after, name)
    }
    log$calls <- c(log$calls, name)
    log$stopped <- TRUE
    go <- if (is.null(answers[[name]])) TRUE else answers[[name]](...)
    log$stopped <- !isTRUE(go)
    go
  }
  list(
    log = log,
    on_body = function(x, received) {
      if (is.null(log$header)) {
        log$header <- received()
      }
      log$body <- c(log$body, x)
      answer("data", x, received)
    },
    debug = function(type, msg) {
      if (type == 0L) {
        lines <- strsplit(rawToChar(msg), "\n", fixed = TRUE)[[1L]]
        trying <- grep("^ *Trying ", lines, value = TRUE)
        if (length(trying)) {
          log$trying <- c(log$trying, trimws(trying))
          log$calls <- c(log$calls, "trying")
          if (!is.null(answers$debug)) {
            log$stopped <- TRUE
            log$stopped_by_trace <- TRUE
            answers$debug()
          }
        }
      }
      NULL
    },
    progress = function(down, up, received) {
      answer("progress", down, up, received)
    }
  )
}

# What the fake and the wrapper must agree on: the result, with the times,
# which no two transfers share, reduced to their names and to whether the
# connection opened; and the calls, in the order libcurl's builds share. How
# often progress is called, and whether first before `Trying`, is the
# build's (design/evidence/2026-09-28-progress-trace-order.txt). So is
# whether libcurl opened the connection in the round that traced `Trying`,
# which a stop at that line leaves in `connect`.
transfer_facts <- function(result, log) {
  connected <- result$connect > 0
  result$times <- list(
    names = names(result$times),
    type = typeof(result$times),
    connect = result$times[["connect"]] == result$connect
  )
  if (isTRUE(log$stopped_by_trace)) {
    connected <- NA
  }
  result$connect <- list(typeof(result$connect), connected)
  calls <- log$calls[log$calls != "progress"]
  list(
    result = result,
    calls = calls,
    trying = log$trying,
    header = log$header,
    body = log$body,
    after = log$after
  )
}

# Runs one exchange through the wrapper, against a server on `port`, and
# through the fake with `script`, each with new recording callbacks.
compare_transfers <- function(port, script, answers = list()) {
  local_mocked_bindings(needs_helper = function(url) FALSE)
  mock_answers("127.0.0.1")
  binding <- ssrf_prepare_hop(
    pinned_url(port),
    loopback_policy(port),
    request = list()
  )
  opts <- transport_options(binding, "127.0.0.1", 20, read_curl_capabilities())
  run <- function() {
    calls <- recording_callbacks(answers)
    transfer <- dep_curl_transfer(
      opts,
      calls$on_body,
      calls$debug,
      calls$progress
    )
    expect_named(transfer, c("round", "result", "close", "message"))
    result <- transfer_result(transfer)
    expect_true(read_transfer_valid(result))
    facts <- transfer_facts(result, calls$log)
    # The text is libcurl's own; both give one only with an error.
    facts$message <- typeof(transfer$message())
    facts
  }
  real <- run()
  local_fake_transfer(script)
  list(real = real, fake = run())
}

test_that("the fake transfer returns and calls what the wrapper does", {
  skip_on_cran()
  head <- wire(
    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
  )
  hello <- wire("5\r\nhello\r\n")
  chunked <- c(head, hello, wire("5\r\nworld\r\n0\r\n\r\n"))
  parts <- list(wire("hello"), wire("world"))
  moved <- wire(
    "HTTP/1.1 302 Found\r\nLocation: /a\r\nContent-Length: 0\r\n",
    "Connection: close\r\n\r\n"
  )
  short <- wire("HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n")
  # A server that sends a header, then stalls.
  stalled <- function(con) {
    writeBin(HEAD, con)
    flush(con)
    Sys.sleep(3)
  }
  body(stalled) <- do.call(substitute, list(body(stalled), list(HEAD = short)))
  whole <- transfer_script(headers = head, body = parts)
  waiting <- transfer_script(headers = short, progress = list(raw(), short))
  no_header <- function(down, up, received) !length(received())
  defect <- function(...) stop("a defect")
  cases <- list(
    whole = list(bytes = chunked, script = whole),
    "no body" = list(
      bytes = moved,
      script = transfer_script(headers = moved, status = 302L)
    ),
    "cut short" = list(
      bytes = c(short, wire("hello")),
      script = transfer_script(
        headers = short,
        body = parts[1L],
        error = "curl_error_partial_file"
      )
    ),
    "stopped by a delivery" = list(
      bytes = chunked,
      script = whole,
      answers = list(data = function(...) FALSE)
    ),
    "stopped by a delivery that is not TRUE" = list(
      bytes = chunked,
      script = whole,
      answers = list(data = function(...) NULL)
    ),
    "a delivery that fails" = list(
      bytes = chunked,
      script = whole,
      answers = list(data = defect)
    ),
    "stopped by progress" = list(
      bytes = stalled,
      script = waiting,
      answers = list(progress = no_header)
    ),
    "a progress call that fails" = list(
      bytes = stalled,
      script = waiting,
      answers = list(progress = function(down, up, received) {
        if (length(received())) stop("a defect") else TRUE
      })
    ),
    "a trace that fails" = list(
      bytes = chunked,
      script = whole,
      answers = list(debug = defect)
    )
  )
  for (name in names(cases)) {
    local({
      case <- cases[[name]]
      server <- local_raw_server(case$bytes)
      got <- compare_transfers(server$port, case$script, case$answers)
      expect_identical(got$fake, got$real, label = name)
      expect_identical(got$real$after, character(), label = name)
    })
  }
})

test_that("the fake transfer fails to connect as the wrapper does", {
  skip_on_cran()
  got <- compare_transfers(free_port(), unconnected_script())
  expect_identical(got$fake, got$real)
  expect_identical(got$real$result$error, "curl_error_couldnt_connect")
})

test_that("the fake transfer dials the address its options pin", {
  skip_on_cran()
  opts <- function(url, address) {
    host <- curl::curl_parse_url(url)$host
    list(url = url, connect_to = pin_entry(host, address))
  }
  v4 <- opts("https://a.invalid/x", "192.0.2.1")
  expect_identical(trying_line(v4), "Trying 192.0.2.1:443...\n")
  v6 <- opts("http://[2001:db8::2]:8080/", "2001:db8::1")
  expect_identical(pinned_address(v6), "2001:db8::1")
  expect_identical(trying_line(v6), "Trying [2001:db8::1]:8080...\n")
})

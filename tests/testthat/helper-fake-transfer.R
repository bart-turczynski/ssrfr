# The scripted fake of the transfer wrapper, dep_curl_transfer()
# (R/dependencies.R), for a test of what ssrfr makes of a transfer that no
# server can be told to produce. It is the only place a test writes the
# wrapper's result, and it keeps the wrapper's contract:
#
#   order    the `Trying` trace line, the progress calls while the header
#            arrives, then the body deliveries. On some builds libcurl also
#            calls progress before it traces `Trying`; the fake never does;
#   stop     a progress or write callback that answers anything but TRUE, or
#            any callback that fails, ends the transfer: neither of the two
#            is called after it. The wrapper may trace until its round ends;
#            the fake does not;
#   result   every field the wrapper returns, with its type;
#   shape    an open transfer: round(), result(), close() and message().
#
# test-helper-fake-transfer.R runs the fake and the wrapper on the same
# loopback exchanges and compares the result, the stop rule and the order of
# the calls every libcurl build shares, so neither can move alone in those.
# The fake traces no `Connected to` line: `connect` alone says the connection
# opened. What libcurl does is not the fake's to show: that takes a real server
# (helper-transport.R). Nor does it reuse the wrapper's own callbacks or
# result builder, which would hide a change to them from that comparison.

# What one scripted transfer does.
#
#   headers   the header buffer, raw bytes, once it has all arrived; in every
#             delivery and in the result
#   body      the body deliveries, a list of raw vectors
#   status    the status libcurl reports
#   error     the curl error class the transfer fails with, or NULL; a stop
#             in a delivery makes it curl_error_write_error, as libcurl does.
#             After a stop in a progress call, `headers`, `status` and
#             `error` are what the rest of libcurl's round brought, so script
#             only what had arrived unless the test is about that rest
#   message   libcurl's text about `error`, which message() gives when there
#             is one
#   connect   seconds until the connection was open, 0 when it never was
#   address   the address the trace names; by default the one `opts` pins,
#             as libcurl dials it
#   trace     libcurl's texts in the trace, a call each, in place of the
#             `Trying` line
#   progress  the header buffer at each progress call; by default one call,
#             made while nothing has arrived
#   failed    labels of callbacks to report as failed, though none did
#   stopped   TRUE to report a stop, though no callback made one
#   multiple_location  whether `error` is libcurl's refusal of a second
#             Location field
#   waits     rounds that bring nothing before the one that plays all of the
#             above, so that transfers can overlap
#   on_delivery, on_end  functions called before each body delivery and once
#             the callbacks are done, for a test that moves its clock there
#   times     libcurl's timers to report in place of the usual: `connect` for
#             every phase from the connection on, and 0 before it
#   extra     fields the wrapper does not return, added to the result
transfer_script <- function(
  headers = raw(),
  body = list(),
  status = 200L,
  error = NULL,
  message = "libcurl's text",
  connect = 0.01,
  address = NULL,
  trace = NULL,
  progress = list(raw()),
  failed = NULL,
  stopped = FALSE,
  multiple_location = FALSE,
  waits = 0L,
  on_delivery = function() NULL,
  on_end = function() NULL,
  times = NULL,
  extra = list()
) {
  as.list(environment())
}

# The script of an attempt that never connects.
unconnected_script <- function(error = "curl_error_couldnt_connect", ...) {
  transfer_script(status = 0L, error = error, connect = 0, ...)
}

# The address `opts` pins, from its connect_to entry (pin_entry(),
# R/transport.R), without brackets.
pinned_address <- function(opts) {
  bracketed <- "^.*::\\[([^]]*)\\]:$"
  form <- if (grepl(bracketed, opts$connect_to)) bracketed else "^.*::(.*):$"
  sub(form, "\\1", opts$connect_to)
}

# The `Trying` line libcurl traces when it dials `address` for `opts`.
trying_line <- function(opts, address = pinned_address(opts)) {
  url <- curl::curl_parse_url(opts$url)
  port <- url$port
  if (is.null(port)) {
    port <- if (url$scheme == "https") "443" else "80"
  }
  host <- if (grepl(":", address, fixed = TRUE)) {
    paste0("[", address, "]")
  } else {
    address
  }
  paste0("Trying ", host, ":", port, "...\n")
}

# Replaces the wrapper with the fake until the calling test ends. `script` is
# a transfer_script(), or a function of an attempt's options and its number
# that returns one. Returns the log, an environment:
#
#   options    each attempt's options, in order
#   addresses  the address each attempt pinned, in order
#   progress, delivery  what each call of the progress and the write
#              callback answered (FALSE when it failed), or NULL before any
#   reads      how often each delivery read the header buffer
#   callbacks  the last attempt's callbacks, as ssrfr passed them
#   open       the numbers of the attempts not closed yet
#   most_open  the most that were open at one time
local_fake_transfer <- function(script, env = parent.frame()) {
  force(script)
  log <- new.env(parent = emptyenv())
  log$options <- list()
  log$addresses <- character()
  log$open <- integer()
  log$most_open <- 0L
  local_mocked_bindings(
    dep_curl_transfer = function(opts, on_body, debug, progress, ...) {
      log$options[[length(log$options) + 1L]] <- opts
      log$addresses <- c(log$addresses, pinned_address(opts))
      callbacks <- list(on_body = on_body, debug = debug, progress = progress)
      log$callbacks <- callbacks
      attempt <- length(log$options)
      if (is.function(script)) {
        script <- script(opts, attempt)
      }
      fake_transfer(script, opts, log, callbacks, attempt)
    },
    # Nothing connects, so no hop has to wait for a helper process either.
    needs_helper = function(url) FALSE,
    .package = "ssrfr",
    .env = env
  )
  log
}

# The open transfer that attempt number `attempt` of `log` plays `script` as.
fake_transfer <- function(script, opts, log, callbacks, attempt) {
  log$open <- c(log$open, attempt)
  log$most_open <- max(log$most_open, length(log$open))
  state <- new.env(parent = emptyenv())
  state$waits <- script$waits
  list(
    round = function() {
      if (state$waits > 0L) {
        state$waits <- state$waits - 1L
        return(0)
      }
      state$result <- play_script(script, opts, log, callbacks)
      NA_real_
    },
    result = function() state$result,
    close = function() log$open <- setdiff(log$open, attempt),
    message = function() {
      if (!is.null(state$result$error)) charToRaw(script$message)
    }
  )
}

# Runs an open transfer, the wrapper's or the fake's, to its end, and returns
# its result.
transfer_result <- function(transfer) {
  on.exit(transfer$close())
  while (!is.na(wait <- transfer$round())) {
    Sys.sleep(wait)
  }
  transfer$result()
}

# `transfer`, an open one, with `change` applied to its result.
change_result <- function(transfer, change) {
  result <- transfer$result
  transfer$result <- function() change(result())
  transfer
}

# Plays `script` on `callbacks` and returns the wrapper's result.
play_script <- function(script, opts, log, callbacks) {
  run <- new.env(parent = emptyenv())
  run$stopped <- FALSE
  run$failed <- NULL
  run$error <- script$error
  call_back <- function(name, call) {
    go <- tryCatch(isTRUE(call()), error = function(e) {
      run$failed <- union(run$failed, name)
      FALSE
    })
    run$stopped <- !go
    go
  }
  play_script_trace(script, opts, callbacks, call_back)
  if (run$stopped) {
    # The script goes no further: no response arrived. The wrapper may still
    # report the connection open, when libcurl opened it in the same round.
    script$headers <- raw()
    script$status <- 0L
    script$connect <- 0
    run$error <- NULL
  }
  for (buffer in script$progress) {
    if (run$stopped) {
      break
    }
    log$progress <- c(
      log$progress,
      call_back("progress", function() {
        callbacks$progress(c(0, 0), c(0, 0), function() buffer)
      })
    )
  }
  play_script_body(script, run, log, callbacks, call_back)
  script$on_end()
  script_result(script, run)
}

play_script_trace <- function(script, opts, callbacks, call_back) {
  text <- script$trace
  if (is.null(text)) {
    address <- script$address
    if (is.null(address)) {
      address <- pinned_address(opts)
    }
    text <- trying_line(opts, address)
  }
  call_back("debug", function() {
    for (one in text) {
      callbacks$debug(0L, charToRaw(one))
    }
    TRUE
  })
}

play_script_body <- function(script, run, log, callbacks, call_back) {
  for (chunk in script$body) {
    if (run$stopped) {
      break
    }
    script$on_delivery()
    run$reads <- 0L
    received <- function() {
      run$reads <- run$reads + 1L
      script$headers
    }
    go <- call_back("data", function() callbacks$on_body(chunk, received))
    log$delivery <- c(log$delivery, go)
    log$reads <- c(log$reads, run$reads)
    if (!go) {
      run$error <- "curl_error_write_error"
    }
  }
}

script_result <- function(script, run) {
  times <- c(
    redirect = 0,
    namelookup = 0,
    connect = script$connect,
    pretransfer = script$connect,
    starttransfer = script$connect,
    total = script$connect
  )
  times[names(script$times)] <- script$times
  failed <- union(run$failed, script$failed)
  c(
    list(
      aborted = run$stopped || script$stopped || length(failed) > 0L,
      failed = failed,
      error = run$error,
      # The flag describes the script's error, not one a stop put in place.
      multiple_location = if (identical(run$error, script$error)) {
        script$multiple_location
      } else {
        FALSE
      },
      status = script$status,
      headers = script$headers,
      connect = script$connect,
      times = times
    ),
    script$extra
  )
}

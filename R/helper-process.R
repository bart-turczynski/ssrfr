# The helper process (ssrfr-v1.md §14.1; ADR 0011).
#
# On macOS and Windows an https transfer runs in a second R process, the
# helper, so that a server's certificate is checked there as it is on Linux: by
# the TLS library, with the certificates the server sent and a file or store of
# trusted ones. The settings for that are read once, before a process first uses
# TLS. ssrfr must not choose them for the user's session, where they would hold
# for every other package, so it chooses them for a process of its own.
#
# The helper only connects. What it is told to connect to, and every decision
# about what comes back, stay in this session:
#
#   this session        checks the addresses, builds the options with the pin,
#                       counts the bytes, reads the header and the trace, holds
#                       the clock and says when to stop
#   the helper          runs dep_curl_transfer_here() (R/dependencies.R), one
#                       round of libcurl for each it is asked for, and answers
#                       with what libcurl's callbacks were given in that round
#
# helper_transfer() has the interface of dep_curl_transfer_here(), and plays
# each answer through the same callbacks, in the order libcurl made them. So a
# limit is reached at the same byte, whichever process connected. What differs
# is that libcurl has finished the round by then: a transfer that is stopped
# may have read the rest of that round, some 180 KB at most.
#
# Everything passes through two pipes, the helper's standard input and output.
# Nothing of a request or a response is on a disk, a command line or in an
# environment variable. A message is the length of a serialized R value, four
# bytes, and then the value.

# Whether the transfer of `url` has to run in the helper. Only a plain http
# URL never has a certificate to check, so anything else counts as https.
needs_helper <- function(url) {
  (on_windows() || on_macos()) && !startsWith(url, "http:")
}

on_windows <- function() .Platform$OS.type == "windows"

on_macos <- function() startsWith(R.version$os, "darwin")

# --- the helper's side --------------------------------------------------------
# These run in the helper, with the functions of R/dependencies.R that connect.
# This session sends them there (helper_code()), so the helper needs only curl
# and processx, starts sooner than with all of ssrfr, and can't be of another
# version. They call nothing but base R and each other.

helper_names <- c(
  "helper_main",
  "helper_hello",
  "helper_serve",
  "helper_serve_open",
  "helper_serve_round",
  "helper_record",
  "helper_frame",
  "body_append",
  "body_chunks",
  "most_recent_chunks",
  "dep_curl_transfer_here",
  "dep_curl_transfer_outcome",
  "dep_curl_transfer_callbacks",
  "dep_curl_transfer_callbacks_deliver",
  "dep_curl_transfer_pause",
  "dep_curl_transfer_result",
  "dep_curl_transfer_unworded",
  "dep_curl_transfer_message",
  "dep_curl_multiple_location",
  "dep_curl_error_text",
  "count_curl_pool",
  "count_freed_curl_pool",
  "curl_pools_held",
  "free_curl_pools",
  "most_curl_pools",
  "catch_error",
  "is_time_limit",
  "is_string"
)

# The helper's life: says hello, then does what each message asks until its
# input ends, which it does when this session lets go of it or is gone. `input`
# is its standard input, open.
helper_main <- function(input) {
  # Nothing that R or a package prints may get between the messages.
  sink(nullfile())
  .libPaths(helper_libraries)
  output <- processx::conn_create_fd(1L, close = FALSE)
  send <- function(x) {
    left <- helper_frame(x)
    while (length(left)) {
      left <- processx::conn_write(output, left)
    }
  }
  transfers <- new.env(parent = emptyenv())
  send(list(ask = 0, answer = helper_hello()))
  repeat {
    size <- readBin(input, "integer", 1L)
    if (!length(size)) {
      return(invisible())
    }
    ask <- unserialize(readBin(input, "raw", size))
    answer <- catch_error(helper_serve(transfers, ask), function(cnd) NULL)
    if (ask$what != "open") {
      send(list(ask = ask$number, answer = answer))
    }
    # Some versions of libcurl close an https connection only when R frees its
    # pool, and little happens here that would make R do so.
    if (ask$what == "close" && !length(ls(transfers))) {
      gc(verbose = FALSE)
    }
  }
}

# What this session checks before it uses the helper (helper_sound()).
helper_hello <- function() {
  list(ssl = curl::curl_version()$ssl_version)
}

helper_serve <- function(transfers, ask) {
  id <- as.character(ask$id)
  if (ask$what == "open") {
    # If this fails, there is no transfer, and so each of its rounds fails.
    transfers[[id]] <- helper_serve_open(ask$opts)
    return(NULL)
  }
  open <- transfers[[id]]
  if (ask$what == "round") {
    helper_serve_round(open)
  } else if (ask$what == "message") {
    list(message = open$transfer$message())
  } else {
    if (!is.null(open)) {
      open$transfer$close()
      rm(list = id, envir = transfers)
    }
    TRUE
  }
}

# Opens a transfer whose callbacks only record what they are given.
helper_serve_open <- function(opts) {
  free_curl_pools()
  open <- helper_record()
  open$transfer <- dep_curl_transfer_here(
    opts,
    open$on_body,
    open$debug,
    open$progress
  )
  open
}

# The record of one transfer, an environment: the three callbacks, which stop
# nothing, and the `events` of the round so far, a body's list of chunks
# (body_append(), R/fetch.R), because a server chooses how many there are.
#
# An event is a list of `what`, `bytes` and `at`:
#
#   trace     libcurl's own text
#   sent      the first byte of the request, header or body, left
#   body      a delivery of body bytes
#   progress  a progress call that has something to say: the first, one after
#             a delivery, or one with a header that has grown
#
# `at` is how long the header buffer was then, NA where no callback of ssrfr's
# reads it. Reading it copies it, so it is read as rarely as they do.
helper_record <- function() {
  open <- new.env(parent = emptyenv())
  open$events <- new.env(parent = emptyenv())
  open$events$chunks <- list()
  open$events$recent <- list()
  open$headers <- 0L
  seen <- new.env(parent = emptyenv())
  seen$sent <- FALSE
  seen$started <- FALSE
  seen$delivered <- FALSE
  seen$at <- -1L
  note <- function(what, bytes = NULL, at = NA_integer_) {
    body_append(open$events, list(list(what = what, bytes = bytes, at = at)))
  }
  open$on_body <- function(x, received) {
    if (!seen$started) {
      seen$at <- length(received())
    }
    note("body", x, if (seen$started) NA_integer_ else seen$at)
    seen$started <- TRUE
    seen$delivered <- TRUE
    TRUE
  }
  open$debug <- function(type, msg) {
    if (type == 0L) {
      note("trace", msg)
    } else if (type %in% c(2L, 4L) && !seen$sent) {
      seen$sent <- TRUE
      note("sent")
    }
  }
  open$progress <- function(down, up, received) {
    if (seen$delivered) {
      seen$delivered <- FALSE
      note("progress")
    } else {
      at <- length(received())
      if (at > seen$at) {
        seen$at <- at
        note("progress", at = at)
      }
    }
    TRUE
  }
  open
}

# Runs one round and answers with its `events`, the seconds until the `wait`
# is over, NA once the transfer has ended, and libcurl's `result` so far. The
# header is left out of that when it has not grown.
#
# A transfer that has ended is closed at once. When that fails, so does the
# round, and the transfer is not read, as in the session (service_fetch(),
# R/engine.R). So this session needn't wait for it when it lets go of one.
helper_serve_round <- function(open) {
  wait <- open$transfer$round()
  result <- open$transfer$result()
  if (is.na(wait)) {
    open$transfer$close()
  }
  if (length(result$headers) == open$headers) {
    result["headers"] <- list(NULL)
  } else {
    open$headers <- length(result$headers)
  }
  # Each chunk is a list of events.
  events <- do.call(c, body_chunks(open$events))
  open$events$chunks <- list()
  open$events$recent <- list()
  list(events = events, wait = wait, result = result)
}

helper_frame <- function(x) {
  bytes <- serialize(x, NULL, xdr = FALSE)
  c(writeBin(length(bytes), raw()), bytes)
}

# --- this session's side: one helper ------------------------------------------

# helper_main() as it goes to the helper: in an environment that has a copy of
# all it calls, and nothing else of this session.
helper_code <- function() {
  env <- new.env(parent = baseenv())
  for (name in helper_names) {
    value <- get(name, envir = topenv(), inherits = FALSE)
    if (is.function(value)) {
      environment(value) <- env
    }
    assign(name, value, envir = env)
  }
  env$curl_pools <- new.env(parent = emptyenv())
  env$curl_pools$made <- 0
  env$curl_pools$freed <- 0
  env$helper_libraries <- .libPaths()
  env$helper_main
}

# What the helper's R runs. It has no space, which Windows would have to quote.
helper_boot <- paste0(
  "local({i<-file('stdin','rb');",
  "unserialize(readBin(i,'raw',readBin(i,'integer',1L)))(i)})"
)

# The variables the helper starts with, beside this session's. The first two
# are why there is a helper: with them a certificate is checked as on Linux
# (§14.1). R's own check of packages names a startup file in R_TESTS, relative
# to a folder the helper is not in.
helper_environment <- function() {
  c(
    "current",
    if (on_macos()) c(OPENSSL_X509_TEA_DISABLE = "1"),
    if (on_windows()) c(CURL_SSL_BACKEND = "openssl"),
    R_DEFAULT_PACKAGES = "NULL",
    R_TESTS = ""
  )
}

# Variables that TLS libraries and curl read, some of them only once. A helper
# that was started with other values than this session has now is not used.
helper_watched <- c(
  "CURL_CA_BUNDLE",
  "SSL_CERT_FILE",
  "SSL_CERT_DIR",
  "SSLKEYLOGFILE"
)

# R itself, not a front end that would start it: that could be ended without
# it.
helper_command <- function() {
  if (on_windows()) {
    file.path(R.home("bin"), "Rterm.exe")
  } else {
    file.path(R.home("bin"), "R")
  }
}

# Seconds. It takes about 0.2; a computer that is busy or scans every new
# process may need much longer.
helper_start_limit <- 30

# Starts a helper and answers it once it has said hello, or fails. It is an
# environment:
#
#   process   the processx process
#   owner     the process that started it: a fork of this session has a copy of
#             this environment, but the helper isn't its own
#   watched   the values of helper_watched it started with
#   outbox    bytes still to be written, and `inbox`, those read that are no
#             whole message yet
#   asks      the questions without an answer, by number, and `asked`, how many
#             there were
#   live      how many transfers are open in it, and `opened`, how many were
#   ssl       the TLS library it uses, as libcurl names it
#   lost      whether it is gone
#   retired   whether no other transfer may use it, because it didn't answer in
#             time or was started with other settings. It ends with the last
#             transfer that is open in it
helper_start <- function() {
  helper <- new.env(parent = emptyenv())
  helper$owner <- Sys.getpid()
  helper$watched <- Sys.getenv(helper_watched, NA)
  helper$outbox <- raw()
  helper$inbox <- raw()
  helper$asks <- new.env(parent = emptyenv())
  helper$asked <- 0
  helper$live <- 0L
  helper$opened <- 0
  helper$lost <- FALSE
  helper$retired <- FALSE
  sound <- FALSE
  started <- proc.time()[["elapsed"]]
  on.exit(if (!sound) helper_kill(helper))
  suspendInterrupts({
    helper$process <- processx::process$new(
      helper_command(),
      c("--vanilla", "--no-echo", "-e", helper_boot),
      stdin = "|",
      stdout = "|",
      stderr = NULL,
      env = helper_environment(),
      windows_hide_window = TRUE
    )
  })
  hello <- helper_new_ask(helper, 0, "hello")
  suspendInterrupts(helper_write(helper, helper_frame(helper_code())))
  while (!hello$done) {
    if (proc.time()[["elapsed"]] - started > helper_start_limit) {
      stop("the helper process did not start in time")
    }
    suspendInterrupts(helper_exchange(helper, 50L))
    look_at_limits()
  }
  sound <- helper_sound(hello$answer)
  if (!sound) {
    stop("the helper process does not use the TLS library it should")
  }
  helper$ssl <- hello$answer$ssl
  helper
}

# Whether the helper that says `hello` checks certificates as it should. A name
# in brackets is of a library that libcurl has but doesn't use.
helper_sound <- function(hello) {
  if (!is_string(hello$ssl)) {
    return(FALSE)
  }
  used <- trimws(gsub("\\([^)]*\\)", "", hello$ssl, useBytes = TRUE))
  !on_windows() || grepl("^(OpenSSL|LibreSSL)/", used, useBytes = TRUE)
}

helper_kill <- function(helper) {
  helper$lost <- TRUE
  if (!is.null(helper$process) && helper$owner == Sys.getpid()) {
    suspendInterrupts(helper$process$kill())
  }
  invisible()
}

helper_new_ask <- function(helper, number, what) {
  ask <- new.env(parent = emptyenv())
  ask$what <- what
  ask$done <- FALSE
  ask$answer <- NULL
  helper$asks[[as.character(number)]] <- ask
  ask
}

# Sends a question about transfer `id` and answers it, an environment: `done`
# once its `answer` is there. "open" has none.
helper_ask <- function(helper, id, what, ...) {
  helper$asked <- helper$asked + 1
  number <- helper$asked
  ask <- if (what != "open") helper_new_ask(helper, number, what)
  message <- list(number = number, id = id, what = what, ...)
  helper_write(helper, helper_frame(message))
  ask
}

helper_write <- function(helper, bytes) {
  helper$outbox <- c(helper$outbox, bytes)
  helper_flush(helper)
}

# Writes what the pipe takes without waiting.
helper_flush <- function(helper) {
  while (length(helper$outbox) && !helper$lost) {
    left <- catch_error(
      processx::conn_write(
        helper$process$get_input_connection(),
        helper$outbox
      ),
      function(cnd) NULL
    )
    if (is.null(left)) {
      helper$lost <- TRUE
      return(invisible())
    }
    stuck <- length(left) == length(helper$outbox)
    helper$outbox <- left
    if (stuck) {
      return(invisible())
    }
  }
}

# Writes and reads what there is to, and waits up to `ms` milliseconds for
# something to read. Every answer that is whole goes to its question.
helper_exchange <- function(helper, ms) {
  helper_flush(helper)
  if (helper$lost) {
    stop("the helper process is gone")
  }
  output <- helper$process$get_output_connection()
  # With bytes left to write, the helper has to read before it answers.
  processx::poll(list(output), if (length(helper$outbox)) min(ms, 1L) else ms)
  repeat {
    got <- processx::conn_read_bytes(output, helper_read_size)
    if (!length(got)) {
      break
    }
    helper$inbox <- c(helper$inbox, got)
  }
  helper_deliver(helper)
  if (!processx::conn_is_incomplete(output)) {
    helper$lost <- TRUE
  }
}

helper_read_size <- 1048576L

helper_deliver <- function(helper) {
  repeat {
    if (length(helper$inbox) < 4L) {
      return(invisible())
    }
    end <- 4 + readBin(helper$inbox[1:4], "integer")
    if (length(helper$inbox) < end) {
      return(invisible())
    }
    message <- unserialize(helper$inbox[5:end])
    helper$inbox <- helper$inbox[-seq_len(end)]
    number <- as.character(message$ask)
    ask <- helper$asks[[number]]
    if (!is.null(ask)) {
      rm(list = number, envir = helper$asks)
      ask$answer <- message$answer
      ask$done <- TRUE
      # A transfer that couldn't be closed may be open still.
      if (ask$what == "close" && !isTRUE(ask$answer)) {
        helper$retired <- TRUE
      }
    }
  }
}

# Waits for the answer to `ask`, for `limit` seconds at most. A helper that
# doesn't give it is retired.
helper_await <- function(helper, ask, limit = 1) {
  started <- proc.time()[["elapsed"]]
  while (!ask$done && !helper$lost) {
    if (proc.time()[["elapsed"]] - started > limit) {
      helper$retired <- TRUE
      break
    }
    helper_exchange(helper, 20L)
  }
  ask$answer
}

# --- this session's side: which helper ----------------------------------------
# One helper is kept between calls, because starting one takes as long as
# several fetches. It serves one run_fetches() at a time.
#
#   ready   the helper of the run under way; NULL before the run needed one,
#           and FALSE when it couldn't get one
#   idle    the one kept for the next run, or NULL
#   others  helpers of the process this one was forked from. They are held on
#           to, because processx ends a process that nothing refers to
helpers <- new.env(parent = emptyenv())
helpers$ready <- NULL
helpers$idle <- NULL
helpers$others <- list()

# Whether a transfer of `url` can be opened: it needs no helper, or there is a
# list of trusted certificates and one is ready, started now if need be. The
# engine calls this before a fetch's clock starts, so no hop pays for a start.
# A run that couldn't get a helper doesn't try again for its other hops.
helper_ready <- function(url) {
  if (!needs_helper(url)) {
    return(TRUE)
  }
  if (isFALSE(helpers$ready) || !has_ca_file()) {
    return(FALSE)
  }
  if (is.null(helpers$ready) || !helper_usable(helpers$ready)) {
    if (!is.null(helpers$ready)) {
      helper_leave(helpers$ready)
    }
    helpers$ready <- FALSE
    helper <- helper_from_idle()
    if (is.null(helper)) {
      helper <- dep_call(helper_start, valid = is.environment)
    }
    if (!is.null(helper)) {
      helpers$ready <- helper
    }
  }
  !isFALSE(helpers$ready)
}

helper_from_idle <- function() {
  helper <- helpers$idle
  helpers$idle <- NULL
  if (is.null(helper) || helper_usable(helper)) {
    return(helper)
  }
  if (helper$owner == Sys.getpid()) {
    helper_kill(helper)
  } else {
    helpers$others <- c(helpers$others, list(helper))
  }
  NULL
}

helper_usable <- function(helper) {
  helper$owner == Sys.getpid() &&
    !helper$lost &&
    !helper$retired &&
    identical(helper$watched, Sys.getenv(helper_watched, NA)) &&
    isTRUE(dep_call(helper$process$is_alive, valid = is.logical))
}

# Ends a helper that this run no longer uses, unless a transfer is still open
# in it: closing the last one ends it (helper_transfer()).
helper_leave <- function(helper) {
  helper$retired <- TRUE
  if (helper$live == 0L) {
    helper_kill(helper)
  }
}

# Begins a run: what it returns goes to helper_end_run(), so that a run inside
# another, should there ever be one, has a helper of its own.
helper_begin_run <- function() {
  outer <- helpers$ready
  helpers$ready <- NULL
  outer
}

# Whether the helper has answered every question, or does so within
# `helper_grace` seconds. What it is still asked at the end of a run is to close
# the transfers that this session stopped.
helper_settles <- function(helper) {
  started <- proc.time()[["elapsed"]]
  while (length(ls(helper$asks))) {
    if (proc.time()[["elapsed"]] - started > helper_grace) {
      return(FALSE)
    }
    helper_exchange(helper, 20L)
  }
  TRUE
}

# Ends a run. Its helper is kept if every transfer in it came to its end and is
# closed; otherwise it is ended, and with it whatever it had open.
helper_end_run <- function(outer, whole) {
  helper <- helpers$ready
  helpers$ready <- outer
  if (!is.environment(helper)) {
    return(invisible())
  }
  keep <- FALSE
  on.exit(if (!keep) helper_kill(helper))
  suspendInterrupts({
    keep <- whole &&
      helper$live == 0L &&
      is.null(helpers$idle) &&
      helper_usable(helper) &&
      isTRUE(dep_call(helper_settles, helper, valid = isTRUE)) &&
      helper_usable(helper)
    if (keep) {
      helpers$idle <- helper
    }
  })
  invisible()
}

# --- this session's side: one transfer ----------------------------------------

# Seconds a round may be late after the transfer's own time is over, before
# this session gives the helper up.
helper_grace <- 0.25

# The list of trusted certificates that comes with macOS, or with R for Windows,
# which itself names it in CURL_CA_BUNDLE when nothing else is there. It is
# always named, so that the same certificates count whichever libcurl there is
# (r-binding.md §5). NULL elsewhere: libcurl knows its own.
standard_ca_file <- function() {
  if (on_macos()) {
    "/etc/ssl/cert.pem"
  } else if (on_windows()) {
    file.path(R.home("etc"), "curl-ca-bundle.crt")
  }
}

# Whether there is a file to name. A file that CURL_CA_BUNDLE names and that
# isn't there is for libcurl to refuse, as on Linux.
has_ca_file <- function() {
  file <- standard_ca_file()
  nzchar(Sys.getenv("CURL_CA_BUNDLE")) || is.null(file) || file.exists(file)
}

# `opts` with the CA file by its whole path, since the helper may be in another
# folder: the one CURL_CA_BUNDLE names, as R's curl reads it, or the standard
# one. On Windows R's curl would add the certificate stores when that variable
# is unset. libcurl then trusts every intermediate certificate in them by
# itself, so `ssl_options` is what R's curl sets otherwise.
helper_options <- function(opts) {
  bundle <- Sys.getenv("CURL_CA_BUNDLE")
  if (is.null(opts$cainfo) && nzchar(bundle)) {
    opts$cainfo <- bundle
  }
  if (is.null(opts$cainfo)) {
    opts$cainfo <- standard_ca_file()
  }
  if (!is.null(opts$cainfo)) {
    opts$cainfo <- normalizePath(opts$cainfo, "/", mustWork = FALSE)
  }
  if (on_windows()) {
    opts$ssl_options <- 2L
  }
  opts
}

# dep_curl_transfer_here() in the helper that is ready.
helper_transfer <- function(opts, on_body, debug, progress) {
  helper <- helpers$ready
  if (!is.environment(helper) || helper$lost || helper$retired) {
    stop("no helper process is ready")
  }
  opts <- helper_options(opts)
  outcome <- dep_curl_transfer_outcome()
  play <- helper_player(outcome, on_body, debug, progress)
  id <- helper$opened + 1
  limit <- if (is.null(opts$timeout_ms)) Inf else opts$timeout_ms / 1000
  opened <- now()
  # `asked` is the question for a round that has no answer yet.
  state <- new.env(parent = emptyenv())
  state$asked <- NULL
  state$overdue <- FALSE
  state$closed <- FALSE
  suspendInterrupts({
    helper$opened <- id
    helper$live <- helper$live + 1L
    helper_ask(helper, id, "open", opts = opts)
  })
  round <- function() {
    suspendInterrupts({
      if (is.null(state$asked)) {
        state$asked <- helper_ask(helper, id, "round")
      }
      asked <- state$asked
      # By itself, the transfer waits here for its answer. Beside others it
      # looks, and leaves the waiting to the engine.
      alone <- helper$live == 1L
      if (!asked$done) {
        helper_exchange(helper, if (alone) 8L else 0L)
      }
      if (!asked$done) {
        if (elapsed_since(opened) > limit + helper_grace) {
          state$overdue <- TRUE
          helper$retired <- TRUE
          return(NA_real_)
        }
        return(if (alone) 0 else 0.001)
      }
      answer <- asked$answer
      state$asked <- NULL
      if (is.null(answer)) {
        stop("the helper process could not run the transfer")
      }
      play$round(answer)
      if (outcome$stopped) NA_real_ else answer$wait
    })
  }
  close <- function() {
    if (state$closed) {
      return(invisible())
    }
    state$closed <- TRUE
    # Without waiting for it, which would hold up the hops beside it: one that
    # ended is closed already, and helper_end_run() waits for the others.
    suspendInterrupts({
      if (!helper$lost) {
        helper_ask(helper, id, "close")
      }
      helper$live <- helper$live - 1L
      if ((helper$lost || helper$retired) && helper$live == 0L) {
        helper_kill(helper)
      }
    })
  }
  message <- function() {
    if (helper$lost || helper$retired || state$closed || play$cut()) {
      return(NULL)
    }
    helper_await(helper, helper_ask(helper, id, "message"))$message
  }
  list(
    round = round,
    result = function() play$result(state$overdue),
    close = close,
    message = message
  )
}

# Plays the helper's answers through the callbacks of
# dep_curl_transfer_callbacks(), as libcurl would have called them, and builds
# the transfer's result. `cut` says that a delivery ended the transfer, as the
# write callback does in dep_curl_transfer_here(): what the helper read after
# it is not looked at, and the result is that of a failed write. `overdue` says
# that this session gave the transfer up. That counts as a timeout, but it is no
# error of libcurl's (private_error(), R/private.R).
helper_player <- function(outcome, on_body, debug, progress) {
  seen <- new.env(parent = emptyenv())
  seen$headers <- raw()
  seen$at <- 0L
  seen$cut <- FALSE
  seen$last <- list(
    failed = NULL,
    error = NULL,
    multiple_location = FALSE,
    status = 0L,
    connect = 0,
    times = NULL
  )
  received <- function() {
    if (seen$at == length(seen$headers)) {
      seen$headers
    } else {
      seen$headers[seq_len(seen$at)]
    }
  }
  callbacks <- dep_curl_transfer_callbacks(
    outcome,
    on_body,
    debug,
    progress,
    received
  )
  play <- function(event) {
    if (!is.na(event$at)) {
      seen$at <- event$at
    }
    switch(
      event$what,
      trace = callbacks$trace(0L, event$bytes),
      sent = callbacks$trace(2L, raw()),
      progress = callbacks$watch(0, 0),
      body = {
        seen$cut <- TRUE
        withRestarts(
          {
            callbacks$deliver(event$bytes)
            seen$cut <- FALSE
          },
          abort = function() NULL
        )
      }
    )
  }
  list(
    round = function(answer) {
      if (!is.null(answer$result$headers)) {
        seen$headers <- answer$result$headers
      }
      seen$last <- answer$result
      for (event in answer$events) {
        play(event)
        if (seen$cut) {
          return(invisible())
        }
      }
      seen$at <- length(seen$headers)
    },
    cut = function() seen$cut,
    result = function(overdue) {
      last <- seen$last
      error <- if (seen$cut) {
        "curl_error_write_error"
      } else if (overdue) {
        "curl_error_operation_timedout"
      } else {
        last$error
      }
      list(
        overdue = overdue,
        aborted = outcome$stopped,
        failed = union(outcome$failed, last$failed),
        error = error,
        multiple_location = !seen$cut && isTRUE(last$multiple_location),
        status = last$status,
        headers = received(),
        connect = last$connect,
        times = last$times
      )
    }
  )
}

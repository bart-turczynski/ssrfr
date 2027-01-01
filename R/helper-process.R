# The helper process (ssrfr-v1.md §14.1; ADR 0011).
#
# On macOS and Windows an https transfer runs in a second R process, the
# helper, so that a server's certificate is checked there as it is on Linux: by
# the TLS library, with the certificates the server sent and a file or store of
# trusted ones. The settings for that are read once, before a process first uses
# TLS. ssrfr must not choose them for the user's session, where they would hold
# for every other package, so it chooses them for processes of its own. Each
# serves one hop at a time.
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
# helper_transfer() is used as dep_curl_transfer_here() is, and plays each
# answer through the same callbacks, in the order libcurl made them. So a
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
  "helper_time_left",
  "helper_serve_round",
  "helper_record",
  "helper_frame",
  "helper_bytes",
  "is_plain",
  "is_round_answer",
  "run_round_waits",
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

# The folders the helper finds its packages in. helper_code() sets it in the
# copy that goes there.
helper_libraries <- NULL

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
      left <- helper_bytes(processx::conn_write(output, left))
    }
  }
  mine <- new.env(parent = emptyenv())
  send(list(answer = helper_hello()))
  repeat {
    size <- readBin(input, "integer", 1L)
    if (!length(size)) {
      return(invisible())
    }
    ask <- unserialize(readBin(input, "raw", size))
    answer <- catch_error(helper_serve(mine, ask), function(cnd) NULL)
    send(list(answer = answer))
    # Some versions of libcurl close an https connection only when R frees its
    # pool, and little happens here that would make R do so.
    if (is.null(mine$open)) {
      gc(verbose = FALSE)
    }
  }
}

# What this session checks before it uses the helper (helper_sound()).
helper_hello <- function() {
  list(ssl = curl::curl_version()$ssl_version)
}

# Runs one round of the transfer `mine$open`. There is one at a time, and the
# question for its first round brings its `opts` and opens it. An answer of NULL
# says that this failed.
helper_serve <- function(mine, ask) {
  if (!is.null(ask$opts)) {
    mine$open <- NULL
    mine$open <- helper_serve_open(ask$opts, ask$end)
  }
  answer <- helper_serve_round(mine$open)
  if (is.na(answer$wait)) {
    mine$open <- NULL
  }
  answer
}

# Opens a transfer whose callbacks only record what they are given. libcurl
# counts the time from the first round, which follows at once, so it is told
# what is left until `end`, the Sys.time() at which this session's time for the
# transfer is over.
#
# That is the machine's clock, the only one both processes have, and it is read
# here only. A clock set forward, or a computer that slept, ends the transfer
# early, as it does in the session (§2.7). One set back gives it no more than
# its whole time (helper_time_left()). From then on each side has a clock that
# does not go back: libcurl its own, and this session now() (R/binding.R), by
# which it ends the helper. So a transfer always has a limit.
helper_serve_open <- function(opts, end) {
  free_curl_pools()
  open <- helper_record()
  opts$timeout_ms <- helper_time_left(opts$timeout_ms, end)
  open$late <- isTRUE(opts$timeout_ms <= 0)
  if (!open$late) {
    open$transfer <- dep_curl_transfer_here(
      opts,
      open$on_body,
      open$debug,
      open$progress
    )
  }
  open
}

# The milliseconds until `end`, `ms` at most: a clock that was set back gives a
# transfer no more time than it had. NULL when it has no limit.
helper_time_left <- function(ms, end) {
  if (!is.null(ms)) {
    min(ms, ceiling(1000 * (end - as.numeric(Sys.time()))))
  }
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
# header is left out of that when it has not grown. The last round's answer has
# the `message` too, the bytes of libcurl's error text, if there is one.
#
# A transfer that has ended is closed at once, so this session needn't wait for
# that when it lets go of one. When it can't be closed, all that the answer
# says is that it is `unclosed`: such a transfer is not read, as in the session
# (service_transfer(), R/engine.R). One whose time was over before it could be
# opened is `late`.
helper_serve_round <- function(open) {
  if (open$late) {
    return(list(late = TRUE, wait = NA_real_))
  }
  wait <- open$transfer$round()
  if (!is_round_answer(wait)) {
    stop("the transfer gave no time for the next round")
  }
  result <- open$transfer$result()
  message <- NULL
  if (is.na(wait)) {
    message <- open$transfer$message()
    unclosed <- catch_error(
      {
        open$transfer$close()
        FALSE
      },
      function(cnd) TRUE
    )
    if (unclosed) {
      return(list(unclosed = TRUE, wait = NA_real_))
    }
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
  list(events = events, wait = wait, result = result, message = message)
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
# (§14.1). The third is where R makes its own temporary folder, and on Windows a
# file with the text of helper_boot. This session ends the helper before it can
# delete them, so they go where they are deleted with this session's. R's own
# check of packages names a startup file in R_TESTS, relative to a folder the
# helper is not in.
helper_environment <- function() {
  c(
    "current",
    if (on_macos()) c(OPENSSL_X509_TEA_DISABLE = "1"),
    if (on_windows()) c(CURL_SSL_BACKEND = "openssl"),
    TMPDIR = tempdir(),
    R_DEFAULT_PACKAGES = "NULL",
    R_TESTS = ""
  )
}

# Variables that TLS libraries and curl read, some of them only once. A helper
# that was started with other values than this session has now is not used.
# CURL_SSL_BACKEND counts too, though §14.1 doesn't list it yet.
helper_watched <- c(
  "CURL_CA_BUNDLE",
  "SSL_CERT_FILE",
  "SSL_CERT_DIR",
  "SSLKEYLOGFILE",
  "CURL_SSL_BACKEND"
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

# Starts a helper and answers it, without waiting for it to be ready
# (helper_started()), or fails. It is an environment:
#
#   process   the processx process
#   owner     the process that started it: a fork of this session has a copy of
#             this environment, but the helper isn't its own
#   watched   the values of helper_watched it started with
#   outbox    bytes still to be written, a list of pieces, and `inbox`, those
#             read that are no whole message yet
#   ask       the last question, a helper_new_ask()
#   started   when it was started
#   ssl       the TLS library it uses, as libcurl names it, NULL until it is
#             ready
#   lost      whether it is gone
#   busy      whether a hop has it
#   clean     whether its last transfer ended by itself and is closed, or there
#             was none. Only then may another hop have it
helper_start <- function() {
  helper <- new.env(parent = emptyenv())
  helper$started <- now()
  helper$owner <- Sys.getpid()
  helper$watched <- Sys.getenv(helper_watched, NA)
  helper$outbox <- list()
  helper$inbox <- raw()
  helper$ssl <- NULL
  helper$lost <- FALSE
  helper$busy <- FALSE
  helper$clean <- TRUE
  whole <- FALSE
  on.exit(if (!whole) helper_kill(helper))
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
  # What it says first, unasked.
  helper$ask <- helper_new_ask()
  suspendInterrupts(helper_write(helper, helper_frame(helper_code())))
  whole <- TRUE
  helper
}

# Whether `helper` is ready, after a wait of `ms` milliseconds at most. Fails
# when it took too long or is not as it should be.
helper_started <- function(helper, ms) {
  if (is.null(helper$ssl)) {
    if (!helper$ask$done) {
      suspendInterrupts(helper_exchange(helper, ms))
    }
    if (elapsed_since(helper$started) > helper_start_limit) {
      stop("the helper process did not start in time")
    }
    if (!helper$ask$done) {
      return(FALSE)
    }
    if (!helper_sound(helper$ask$answer)) {
      stop("the helper process does not use the TLS library it should")
    }
    helper$ssl <- helper$ask$answer$ssl
  }
  TRUE
}

# The TLS libraries a helper may use on macOS, as libcurl begins their names.
# Each judges a certificate by the CA file it is given and by what the server
# sent (§14.1). These are all that libcurl 8.24.0 has for macOS. R's curl from
# CRAN uses LibreSSL; those of Homebrew, conda, MacPorts and Nix use OpenSSL,
# and the last two offer others. Secure Transport, which CURL_SSL_BACKEND can
# choose, judges by more than that.
helper_tls_macos <- c(
  "OpenSSL",
  "LibreSSL",
  "BoringSSL",
  "AWS-LC",
  "quictls",
  "GnuTLS",
  "wolfSSL",
  "mbedTLS",
  "rustls-ffi"
)

# Whether the helper that says `hello` checks certificates as it should. A name
# in brackets is of a library that libcurl has but doesn't use. A version
# follows a name after a slash; BoringSSL may have none.
helper_sound <- function(hello) {
  if (!is_string(hello$ssl)) {
    return(FALSE)
  }
  used <- trimws(gsub("\\([^)]*\\)", "", hello$ssl, useBytes = TRUE))
  if (on_macos()) {
    return(sub("/.*", "", used, useBytes = TRUE) %in% helper_tls_macos)
  }
  !on_windows() || grepl("^(OpenSSL|LibreSSL)/", used, useBytes = TRUE)
}

# Ends a helper. An error of processx is dropped, so one that can't be ended
# keeps no other from being ended.
helper_kill <- function(helper) {
  helper$lost <- TRUE
  if (!is.null(helper$process) && helper$owner == Sys.getpid()) {
    suspendInterrupts(
      catch_error(helper$process$kill(), function(cnd) NULL)
    )
  }
  invisible()
}

# A question: `done` once its `answer` is there. There is one at a time.
helper_new_ask <- function() {
  ask <- new.env(parent = emptyenv())
  ask$done <- FALSE
  ask$answer <- NULL
  ask
}

# Asks the helper for a round of its transfer, and returns the question. The
# first one opens the transfer, with its options and the time it ends as `...`.
helper_ask <- function(helper, ...) {
  helper$ask <- helper_new_ask()
  helper_write(helper, helper_frame(list(...)))
  helper$ask
}

# In pieces, because a pipe takes some 64 KB at a time and R copies what is left
# of a piece each time. Copying all of a large request would take seconds.
helper_write <- function(helper, bytes) {
  starts <- seq(1, length(bytes), by = helper_piece_size)
  pieces <- lapply(starts, function(at) {
    bytes[at:min(at + helper_piece_size - 1, length(bytes))]
  })
  helper$outbox <- c(helper$outbox, pieces)
  helper_flush(helper)
}

helper_piece_size <- 65536

# processx gives the bytes it read or those left to write. Both processes
# check them before taking their length or putting them in a buffer.
helper_bytes <- function(x) {
  if (!is.raw(x) || !is_plain(x)) {
    stop("the pipe did not return plain bytes")
  }
  x
}

# Writes what the pipe takes without waiting.
helper_flush <- function(helper) {
  while (length(helper$outbox) && !helper$lost) {
    left <- catch_error(
      helper_bytes(processx::conn_write(
        helper$process$get_input_connection(),
        helper$outbox[[1L]]
      )),
      function(cnd) NULL
    )
    if (is.null(left)) {
      helper$lost <- TRUE
      return(invisible())
    }
    if (!length(left)) {
      helper$outbox <- helper$outbox[-1L]
    } else if (length(left) < length(helper$outbox[[1L]])) {
      helper$outbox[[1L]] <- left
    } else {
      return(invisible())
    }
  }
}

# Writes and reads what there is to, and waits up to `ms` milliseconds for
# something to read. An answer that is whole goes to its question.
helper_exchange <- function(helper, ms) {
  helper_flush(helper)
  if (helper$lost) {
    stop("the helper process is gone")
  }
  output <- helper$process$get_output_connection()
  # With bytes left to write, the helper has to read before it answers.
  processx::poll(list(output), if (length(helper$outbox)) min(ms, 1L) else ms)
  repeat {
    got <- helper_bytes(processx::conn_read_bytes(output, helper_read_size))
    if (!length(got)) {
      break
    }
    helper$inbox <- c(helper$inbox, got)
  }
  helper_deliver(helper)
  incomplete <- processx::conn_is_incomplete(output)
  if (!is_flag(incomplete)) {
    stop("the pipe did not report whether it is open")
  }
  if (!incomplete) {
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
    helper$ask$answer <- message$answer
    helper$ask$done <- TRUE
  }
}

# --- this session's side: which helper ----------------------------------------
# A helper serves one hop at a time, all its addresses included, and then the
# next. It goes on to another hop only when it is `clean`; otherwise it is
# ended, and with it whatever it had open. So nothing a hop does can reach
# another through its helper, and none has to wait for a helper to put
# something in order.
#
# A run of the engine has a pool of them, `helper_most` at the most. One is kept
# between calls, because starting one takes as long as several fetches.
#
#   idle    the one kept for the next run, or NULL
#   others  helpers of the process this one was forked from. They are held on
#           to, because processx ends a process that nothing refers to
helpers <- new.env(parent = emptyenv())
helpers$idle <- NULL
helpers$others <- list()

# Each takes about 55 MB, so a batch of 100 can't have one for each hop.
helper_most <- 10L

# The helpers of one run: `all` of them, starting, busy or free, and whether a
# start `failed`. A run that couldn't start one doesn't try again.
helper_pool <- function() {
  pool <- new.env(parent = emptyenv())
  pool$all <- list()
  pool$failed <- FALSE
  pool
}

# Whether `fetch` can start: its transfer needs no helper, or there is a list of
# trusted certificates and it has a helper that is ready. NA while its helper
# starts, or while it waits for another hop's; each call waits for a start `ms`
# milliseconds at most. A fetch's clock starts only after this said TRUE, so no
# hop pays for either, and those beside it go on. The list is looked for before
# a helper is taken, never after: a hop that is told FALSE has none.
helper_for <- function(fetch, pool, ms = 0L) {
  if (!needs_helper(fetch$binding$url)) {
    return(TRUE)
  }
  repeat {
    if (is.null(fetch$helper)) {
      if (!has_ca_file()) {
        return(FALSE)
      }
      fetch$helper <- helper_take(pool)
    }
    if (is.null(fetch$helper)) {
      # Another hop's may come free, if there is one.
      return(if (length(pool$all)) NA else FALSE)
    }
    started <- dep_call(helper_started, fetch$helper, ms, valid = is_flag)
    if (!is.null(started)) {
      return(if (started) TRUE else NA)
    }
    pool$failed <- TRUE
    fetch$helper$lost <- TRUE
    helper_give_back(fetch, pool)
  }
}

# Seconds until a fetch that was told NA asks again.
helper_look_again <- 0.005

# A helper for one hop: a free one of `pool`, the one kept from the last run, or
# a new one, which is not ready yet. NULL when there is none to be had now. No
# interrupt comes between getting one and its place in the pool, where the end
# of the run finds it.
helper_take <- function(pool) {
  suspendInterrupts({
    for (helper in pool$all) {
      if (!helper$busy) {
        if (helper_usable(helper)) {
          helper$busy <- TRUE
          return(helper)
        }
        helper_drop(pool, helper)
      }
    }
    if (length(pool$all) >= helper_most) {
      return(NULL)
    }
    helper <- helper_from_idle()
    if (is.null(helper) && !pool$failed) {
      helper <- dep_call(helper_start, valid = helper_whole)
      pool$failed <- is.null(helper)
    }
    if (!is.null(helper)) {
      helper$busy <- TRUE
      pool$all <- c(pool$all, list(helper))
    }
    helper
  })
}

# Whether `helper` is one that this process started, with the flags that say
# what may be done with it.
helper_whole <- function(helper) {
  is.environment(helper) &&
    identical(helper$owner, Sys.getpid()) &&
    is_flag(helper$lost) &&
    is_flag(helper$busy) &&
    is_flag(helper$clean)
}

# Takes the helper of a hop that needs it no more (service_fetch(), R/engine.R):
# another may have it, or it is ended. Nothing happens when the hop has none.
helper_give_back <- function(fetch, pool) {
  suspendInterrupts({
    helper <- fetch$helper
    if (!is.null(helper)) {
      fetch$helper <- NULL
      helper$busy <- FALSE
      if (!helper$clean || helper$lost) {
        helper_drop(pool, helper)
      }
    }
  })
}

helper_drop <- function(pool, helper) {
  pool$all <- Filter(function(x) !identical(x, helper), pool$all)
  helper_kill(helper)
}

# Ends a run's helpers, but for one that is free, when the run came to its
# regular end.
helper_end_pool <- function(pool, whole) {
  suspendInterrupts({
    for (helper in pool$all) {
      keep <- whole &&
        is.null(helpers$idle) &&
        !helper$busy &&
        helper_usable(helper)
      if (keep) {
        helpers$idle <- helper
      } else {
        helper_kill(helper)
      }
    }
    pool$all <- list()
  })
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
    helper$clean &&
    identical(helper$watched, Sys.getenv(helper_watched, NA)) &&
    isTRUE(dep_call(helper$process$is_alive, valid = is.logical))
}

# --- this session's side: one transfer ----------------------------------------

# Seconds a round may be late after the transfer's own time is over, before
# this session ends the helper. libcurl ends a transfer itself when its time is
# over, and says more about it.
helper_grace <- 0.25

# The list of trusted certificates. For macOS ssrfr brings Mozilla's
# (data-raw/update-cacert.R), because Apple's own file lacks the newer roots
# (#97). R for Windows comes with one, and from 4.2.0 names it in CURL_CA_BUNDLE
# itself when that is unset. It is always named, so that the same certificates
# count whichever libcurl there is (r-binding.md §5). NULL elsewhere: libcurl
# knows its own. "" when the package has lost its file: then there is none to
# name (has_ca_file()).
standard_ca_file <- function() {
  if (on_macos()) {
    system.file("cacert.pem", package = "ssrfr")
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

# `path` from the root on, also when nothing is there: normalizePath() leaves a
# relative one as it is then, and the helper would look in its own folder. A
# drive letter or a backslash begins a whole path on Windows only, and "~" only
# where R knows the folder it stands for.
whole_path <- function(path) {
  path <- path.expand(path)
  root <- if (on_windows()) "^([/\\\\]|[A-Za-z]:)" else "^/"
  if (nzchar(path) && !grepl(root, path)) {
    path <- file.path(getwd(), path)
  }
  normalizePath(path, "/", mustWork = FALSE)
}

# `opts` with the CA file by its whole path, since the helper may be in another
# folder: the one CURL_CA_BUNDLE names, as R's curl reads it, or the standard
# one. On macOS a folder of trusted certificates that libcurl was built with
# doesn't count beside it. On Windows R's curl would add the certificate stores
# when that variable is unset. libcurl then trusts every intermediate
# certificate in them by itself, so `ssl_options` is what R's curl sets
# otherwise.
helper_options <- function(opts) {
  bundle <- Sys.getenv("CURL_CA_BUNDLE")
  if (is.null(opts$cainfo) && nzchar(bundle)) {
    opts$cainfo <- bundle
  }
  if (is.null(opts$cainfo)) {
    opts$cainfo <- standard_ca_file()
  }
  if (!is.null(opts$cainfo)) {
    opts$cainfo <- whole_path(opts$cainfo)
  }
  if (on_macos()) {
    opts["capath"] <- list(NULL)
  }
  if (on_windows()) {
    opts$ssl_options <- 2L
  }
  opts
}

# dep_curl_transfer_here() in `helper`, the one the hop has. `remaining` is a
# function: the seconds of the hop's time that are left, by this session's
# clock. The time the transfer ends is always worked out from it on the spot,
# never from a number read before.
helper_transfer <- function(
  opts,
  on_body,
  debug,
  progress,
  helper,
  remaining
) {
  if (!is.environment(helper) || helper$lost || !helper$clean) {
    stop("no helper process is ready")
  }
  opts <- helper_options(opts)
  outcome <- dep_curl_transfer_outcome()
  play <- helper_player(outcome, on_body, debug, progress)
  # `asked` is the question for a round that has no answer yet, `due` when the
  # next one is, and `nap` the seconds until this session looks for an answer
  # again: beside others it looks less and less often, up to every 8 ms, as
  # dep_curl_transfer_pause() does, so that many hops leave the computer time.
  state <- new.env(parent = emptyenv())
  state$overdue <- FALSE
  state$due <- now()
  state$nap <- 0.001
  suspendInterrupts({
    helper$clean <- FALSE
    # The machine's clock first: a pause between the two readings can only make
    # the transfer end early.
    end <- as.numeric(Sys.time())
    end <- end + remaining()
    state$asked <- helper_ask(helper, opts = opts, end = end)
  })
  round <- function() {
    suspendInterrupts({
      # Before a round is asked for and before an answer is looked at: one that
      # was there in time but is read too late counts no more either.
      late <- function() remaining() <= -helper_grace
      if (!late()) {
        if (is.null(state$asked)) {
          early <- state$due - now()
          if (early > 0) {
            return(early)
          }
          state$asked <- helper_ask(helper)
        }
        # By itself, the transfer waits here for its answer. Beside others it
        # looks, and leaves the waiting to the engine.
        if (!state$asked$done) {
          helper_exchange(helper, if (helper$alone) 8L else 0L)
        }
      }
      asked <- state$asked
      if (late() || isTRUE(asked$answer$late)) {
        state$overdue <- TRUE
        return(NA_real_)
      }
      if (!asked$done) {
        # The pipe takes more as soon as the helper has read.
        if (length(helper$outbox)) {
          state$nap <- 0.001
        }
        nap <- state$nap
        state$nap <- min(2 * nap, 0.008)
        return(if (helper$alone) 0 else nap)
      }
      answer <- asked$answer
      state$asked <- NULL
      state$nap <- 0.001
      if (isTRUE(answer$unclosed)) {
        stop("the helper process could not close the transfer")
      }
      if (is.null(answer)) {
        stop("the helper process could not run the transfer")
      }
      wait <- answer[["wait"]]
      if (!is_round_answer(wait)) {
        stop("the helper process gave no time for the next round")
      }
      # It has ended by itself, and the helper has closed it.
      helper$clean <- is.na(wait)
      play$round(answer)
      if (outcome$stopped || is.na(wait)) {
        return(NA_real_)
      }
      state$due <- now() + wait
      wait
    })
  }
  # A transfer that is still open ends with its helper.
  close <- function() {
    if (!helper$clean) {
      helper_kill(helper)
    }
  }
  list(
    round = round,
    result = function() play$result(state$overdue),
    close = close,
    message = play$message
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
  seen$message <- NULL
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
      seen$message <- answer$message
      for (event in answer$events) {
        play(event)
        if (seen$cut) {
          return(invisible())
        }
      }
      seen$at <- length(seen$headers)
    },
    message = function() if (!seen$cut) seen$message,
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

# Every call ssrfr makes into rurl, libcurl's URL parser, raddr and the system
# resolver goes through one of the internal wrappers below (ssrfr-v1.md §4,
# §5.3, INV-11). A wrapper is the call and nothing else, so a test can replace
# it with testthat::local_mocked_bindings(); callers therefore look each
# wrapper up by name at call time (r-binding.md §7, Rules).
#
# No caller uses a wrapper's value directly. It goes through dep_call(), which
# turns an error, a NULL or a value of the wrong shape into NULL, and a hop
# reads NULL as a refusal: `parse` for a parser (§5.3), `malformed-address`
# for raddr (§6.5, §8 item 32), and the operational cause `unresolvable` for
# the resolver (§6.6). A policy that needed the value is an error, and a URL
# shown or recorded is withheld. Warnings and messages from a dependency are
# muffled: they are not refusals (r-binding.md §2.2), and their text can quote
# the URL, userinfo included, which ssrfr never relays (§2.3).

# pslr is reached only through rurl, so ssrfr calls none of it. The import
# below exists to enforce the floor in DESCRIPTION's Imports: pslr (>= 1.2.2)
# is the first release that loads the public suffix list under a Turkish or
# Azeri locale (SSRF-mspjpegk). Without a named import, R CMD check notes the
# Imports entry as unused.
#' @importFrom pslr psl_version
#' @noRd
NULL

# The fixed rurl bundle (r-binding.md §2.1). It is internal and not
# caller-configurable (INV-1): every argument is passed on every call that
# takes it, including those equal to today's defaults.
rurl_verdict_args <- list(
  url_standard = "whatwg",
  scheme_policy = "require",
  scheme_relative_handling = "error",
  scheme_acceptance = "web",
  protocol_handling = "keep"
)

rurl_parse_args <- c(
  rurl_verdict_args,
  list(
    www_handling = "none",
    index_page_handling = "keep",
    profile = NULL,
    host_encoding = "idna"
  )
)

# Calls `fn(...)` and returns its value when `valid()` accepts it, else NULL. A
# caller's time limit is no failure of the dependency and ends the call
# (catch_error()). One that a dependency catches itself is lost.
dep_call <- function(fn, ..., valid) {
  catch_error(
    {
      out <- withCallingHandlers(
        fn(...),
        warning = function(w) invokeRestart("muffleWarning"),
        message = function(m) invokeRestart("muffleMessage")
      )
      if (!is.null(out) && isTRUE(valid(out))) out else NULL
    },
    function(cnd) NULL
  )
}

is_string <- function(x) {
  is.character(x) && length(x) == 1L && !is.na(x)
}

# NULL, or a single string, for an optional component of curl_parse_url().
is_optional_string <- function(x) {
  is.null(x) || is_string(x)
}

# --- rurl -------------------------------------------------------------------

dep_rurl_verdicts <- function(url) {
  do.call(rurl::get_parse_verdicts, c(list(url), rurl_verdict_args))
}

dep_rurl_parse <- function(url) {
  do.call(rurl::safe_parse_url, c(list(url), rurl_parse_args))
}

dep_rurl_serialize <- function(url) {
  rurl::serialize_url(url, standard = "whatwg")
}

dep_rurl_resolve <- function(reference, base) {
  rurl::resolve_url(
    reference,
    base,
    url_standard = "whatwg",
    output = "serialized"
  )
}

dep_rurl_diagnostics <- function(url) {
  rurl::get_url_diagnostics(
    url,
    url_standard = "whatwg",
    scheme_policy = "require",
    scheme_acceptance = "web"
  )
}

# format_url() takes none of the fixed arguments.
dep_rurl_format <- function(url) {
  rurl::format_url(url)
}

# --- libcurl's parse ----------------------------------------------------------

dep_curl_parse <- function(url) {
  curl::curl_parse_url(url)
}

# --- raddr --------------------------------------------------------------------

dep_raddr_pton <- function(text) {
  raddr::addr_pton(text)
}

dep_raddr_reachability <- function(x) {
  raddr::addr_global_reachability(x)
}

dep_raddr_category <- function(x) {
  raddr::addr_category(x)
}

dep_raddr_family <- function(x) {
  raddr::addr_family(x)
}

dep_raddr_embeddings <- function(x) {
  raddr::addr_embeddings(x)
}

dep_raddr_within_any <- function(x, blocks) {
  raddr::addr_within_any(x, blocks)
}

dep_raddr_format <- function(x) {
  raddr::addr_format(x)
}

# The address as its 4 or 16 bytes, and back: a list with a raw vector for each
# address.
dep_raddr_bytes <- function(x) {
  raddr::addr_to_bytes(x)
}

dep_raddr_from_bytes <- function(bytes) {
  raddr::bytes_to_addr(bytes)
}

dep_raddr_nat64 <- function(x, prefix) {
  raddr::addr_nat64_embeddings(x, prefix)
}

# --- the system resolver ------------------------------------------------------
# The only DNS call in ssrfr (r-binding.md §3). `multiple = TRUE` keeps every
# address the one resolver call returns (INV-4). It is unexported and no
# function takes a resolver argument (INV-5); tests replace it with
# testthat::local_mocked_bindings().

dep_nslookup <- function(query) {
  curl::nslookup(query, ipv4_only = FALSE, multiple = TRUE, error = TRUE)
}

# --- the transport ------------------------------------------------------------
# Opens the transfer of one connection attempt: in this session, or on macOS
# and Windows, when a certificate has to be checked, in the helper process
# (R/helper-process.R). Both take the same first four arguments and answer in
# the same shape, described below. `helper` is the one the hop has, and
# `remaining` a function that says how many seconds of the hop's time are left.
dep_curl_transfer <- function(
  opts,
  on_body,
  debug,
  progress,
  helper = NULL,
  remaining = NULL
) {
  if (needs_helper(opts$url)) {
    helper_transfer(
      opts,
      on_body,
      debug,
      progress,
      helper = helper,
      remaining = remaining
    )
  } else {
    dep_curl_transfer_here(opts, on_body, debug, progress)
  }
}

# The only place ssrfr dials (r-binding.md §7, "One place dials"): one
# connection attempt of the guarded fetch (R/fetch.R, R/engine.R). `opts` is
# the option list transport_options() builds (R/transport.R), pin included;
# `on_body`, `debug` and `progress` are the per-delivery, trace and progress
# callbacks. `on_body(x, received)` gets each delivery of body bytes, and
# libcurl calls `progress(down, up, received)` as bytes arrive, the header's
# included, and whenever it waits; each answers TRUE to go on. `received` is a
# function returning the header buffer received so far: every header block,
# interim ones included, then a chunked body's trailer lines. Each attempt gets
# a new handle in a private pool, so no DNS cache, connection or cookie is
# shared with another attempt or with other curl users in the process
# (r-binding.md §4.1), and no pooled connection can carry even the first
# request. handle_reset() is never used.
#
# It starts the transfer and returns it open, so that several can overlap, as
# a list of four functions:
#
#   round()   runs one round of libcurl, which never waits, and returns the
#             seconds the caller may wait before the next one, or NA once the
#             transfer has ended
#   result()  what the ended transfer did, as below
#   close()   cancels the handle if it is still in the pool, which closes its
#             connection. Whoever holds the transfer calls it however the
#             transfer ends, an interrupt included; a start that fails has
#             called it already
#   message() libcurl's text about a transfer that failed, as raw bytes, or
#             NULL. It may quote the host, the server's certificate or response
#             bytes, so it is not in the result, and only a private fetch whose
#             caller asked for it calls this (§6.10)
#
# No R error is raised inside a curl callback: curl evaluates each callback
# as a top-level call, so an error there would run the user's
# options(error = ) hook, which may quit the process. Nor does ssrfr raise an
# interrupt of its own: libcurl reports a transfer a progress callback
# aborted as an abort by callback, which curl raises as an interrupt. So
# every stop takes one path. When `on_body` or `progress` answers anything but
# TRUE, or fails, or `debug` fails, this wrapper records the stop, a failure
# under the callback's name, and calls neither `on_body` nor `progress` again.
# The write callback then ends the transfer, on the delivery that stopped it
# or the first one after a stop elsewhere, by invoking R's `abort` restart.
# curl evaluates the write callback through R_tryEval(), so the jump ends
# there, with no condition signaled and no hook run, and curl returns a
# short write, which libcurl fails as a write error without reading further
# (design/evidence/2026-09-29-abort-post-stop-reads.txt). curl documents
# none of this, so a test with a quitting hook checks it. curl evaluates its
# final, empty delivery with Rf_eval(), where an abort would escape, so that
# one never aborts. A stop with no delivery after it ends in round(), which
# then cancels the transfer, within the round the stop came in. A round and
# each callback run with interrupts suspended: a top-level call would otherwise
# swallow a user's interrupt that R acted on inside it, or a time limit R raised
# there (catch_error(), R/utils.R). So R looks for neither until the round is
# over, in the caller's loop (run_round()), where both propagate and leave the
# caller to find the binding spent. Each callback suspends them itself as well,
# whatever calls it.
#
# result() returns a list: `aborted` (TRUE when a callback ended the
# transfer), `failed` (the labels of the callbacks that raised an error, in
# the order they first did, or NULL: "data" for `on_body`, "progress" and
# "debug"), `error` (the curl error class of a failed transfer, or NULL:
# `curl_error_write_error` when the write callback ended a stopped one),
# `multiple_location` (TRUE when that error is libcurl's refusal of a
# second, differing Location field; dep_curl_multiple_location()),
# `status`, `headers` (the raw response header bytes), `connect` (seconds
# until libcurl counted the connection as made; 0 when it never did, which it
# may not have in a TLS handshake, though TCP is open) and `times`.
dep_curl_transfer_here <- function(opts, on_body, debug, progress) {
  pool <- curl::new_pool(total_con = 1L, host_con = 1L, multiplex = FALSE)
  count_curl_pool(pool)
  close <- function() {
    for (h in curl::multi_list(pool)) {
      suspendInterrupts(curl::multi_cancel(h))
    }
  }
  started <- FALSE
  on.exit(if (!started) close(), add = TRUE)
  outcome <- dep_curl_transfer_outcome()
  handle <- curl::new_handle()
  received <- function() curl::handle_data(handle)$headers
  callbacks <- dep_curl_transfer_callbacks(
    outcome,
    on_body,
    debug,
    progress,
    received
  )
  curl::handle_setopt(handle, .list = opts)
  curl::handle_setopt(
    handle,
    verbose = TRUE,
    debugfunction = callbacks$trace,
    noprogress = 0L,
    xferinfofunction = callbacks$watch
  )
  curl::multi_add(
    handle,
    fail = function(msg) outcome$fail <- msg,
    data = callbacks$deliver,
    pool = pool
  )
  # One round of libcurl per multi_run(timeout = 0), then a check, so a stop
  # takes effect before libcurl reads again.
  round <- function() {
    events <- outcome$events
    suspendInterrupts({
      catch_error(
        curl::multi_run(timeout = 0, pool = pool),
        function(cnd) dep_curl_transfer_unworded(outcome, pool, cnd)
      )
      if (outcome$stopped) {
        curl::multi_cancel(handle)
      }
    })
    if (outcome$stopped || !length(curl::multi_list(pool))) {
      return(NA_real_)
    }
    dep_curl_transfer_pause(pool, outcome, outcome$events == events)
  }
  result <- function() {
    dep_curl_transfer_result(outcome, curl::handle_data(handle))
  }
  started <- TRUE
  list(
    round = round,
    result = result,
    close = close,
    message = function() dep_curl_transfer_message(outcome$fail)
  )
}

# What to make of `cnd`, an error that curl::multi_run() raised itself. curl
# takes a failed transfer out of the pool and then builds the text it hands to
# `fail`. libcurl 8.14.0 and later quote a server's bytes in theirs, and curl
# stops at bytes that are not text in a UTF-8 session (ssrfr#54). Such a
# transfer has ended and left its trace and timers, so only the kind of its
# failure is lost: `fail` becomes curl's own class for a code it has no name
# for, with no text. A transfer still in the pool has not ended, and the error
# goes on, to leave no result.
dep_curl_transfer_unworded <- function(outcome, pool, cnd) {
  if (length(curl::multi_list(pool))) {
    stop(cnd)
  }
  if (is.null(outcome$fail)) {
    outcome$fail <- structure(list(), class = "curl_error")
  }
}

# How many pools R has not freed yet. The pool of a transfer that has ended
# keeps 2 to 4 files open, by system, and at times its https connection
# (below), until R's garbage collector frees it: curl offers no way to close
# one. R collects by memory, not by files, so a long batch could leave hundreds
# behind. Once a process has no file left to open, libcurl can't connect, and
# the fetch fails as `pin-mismatch`
# (design/evidence/2026-12-24-batch-open-files.R).
#
# `made` and `freed` count up apart, each written in one place: a finalizer can
# run in the middle of any other expression, and one shared count would lose
# what it wrote there.
curl_pools <- new.env(parent = emptyenv())
curl_pools$made <- 0
curl_pools$freed <- 0

# The most pools held at one time: 100, the most a batch uses at once, and 50
# that wait to be freed. That is some 600 files, and 750 where libcurl keeps an
# https connection open until its pool is freed, waiting for the peer to end the
# TLS session. A process can often open 1,024.
most_curl_pools <- 150

count_curl_pool <- function(pool) {
  curl_pools$made <- curl_pools$made + 1
  # A function made here would hold `pool`, and so keep it alive.
  reg.finalizer(pool, count_freed_curl_pool)
}

count_freed_curl_pool <- function(pool) {
  curl_pools$freed <- curl_pools$freed + 1
}

curl_pools_held <- function() curl_pools$made - curl_pools$freed

# Makes room for one more pool. Freeing the others takes as long as R needs to
# go through its memory, so the engine calls this before a transfer's time is
# read (R/engine.R).
free_curl_pools <- function() {
  if (curl_pools_held() >= most_curl_pools) {
    gc(verbose = FALSE)
  }
  invisible()
}

# A transfer's shared state before its first round, which its callbacks and
# rounds record into: no stop, no failed callback, no event yet, and the
# shortest `nap`. curl's `fail` callback adds `fail`, the error of a failed
# transfer.
dep_curl_transfer_outcome <- function() {
  outcome <- new.env(parent = emptyenv())
  outcome$stopped <- FALSE
  outcome$failed <- NULL
  outcome$events <- 0L
  outcome$nap <- 0.001
  outcome
}

# The three callbacks of one transfer, as a list: `watch` (progress),
# `deliver` (body bytes) and `trace` (debug). Each records into `outcome`,
# the transfer's shared state, and decides whether the transfer goes on.
dep_curl_transfer_callbacks <- function(
  outcome,
  on_body,
  debug,
  progress,
  received
) {
  # Whether `answer()` is TRUE; an error is caught and recorded as a failure
  # of callback `name`, and never reaches curl.
  answers_true <- function(name, answer) {
    tryCatch(isTRUE(answer()), error = function(e) {
      outcome$failed <- union(outcome$failed, name)
      FALSE
    })
  }
  watch <- function(down, up) {
    if (!outcome$stopped) {
      suspendInterrupts({
        go <- answers_true("progress", function() progress(down, up, received))
        outcome$stopped <- !go
      })
    }
    TRUE
  }
  deliver <- dep_curl_transfer_callbacks_deliver(
    outcome,
    on_body,
    received,
    answers_true
  )
  # The trace is the pin's only evidence (R/fetch.R), so a `debug` that
  # fails stops the transfer as well.
  trace <- function(type, msg) {
    suspendInterrupts({
      outcome$events <- outcome$events + 1L
      traced <- answers_true("debug", function() {
        debug(type, msg)
        TRUE
      })
      if (!traced) {
        outcome$stopped <- TRUE
      }
    })
    NULL
  }
  list(watch = watch, deliver = deliver, trace = trace)
}

# The write callback of dep_curl_transfer_callbacks(), which hands each
# delivery to `on_body` through `answers_true` and ends a stopped transfer.
# Its `abort` restart is looked up when curl calls it, so the jump still
# ends at curl's R_tryEval() (see dep_curl_transfer_here()).
dep_curl_transfer_callbacks_deliver <- function(
  outcome,
  on_body,
  received,
  answers_true
) {
  function(x, final = FALSE) {
    # curl's final delivery carries no bytes and is not a write callback;
    # curl makes one after an abort as well, and it is never aborted.
    if (final) {
      return(invisible())
    }
    if (!outcome$stopped) {
      suspendInterrupts({
        outcome$events <- outcome$events + 1L
        # "data", curl's name for this callback, is the label a failure
        # records and detail$callback reports; it is not the parameter's
        # name.
        go <- answers_true("data", function() on_body(x, received))
        outcome$stopped <- !go
      })
    }
    # A stopped transfer ends here, a short write: libcurl fails it as a
    # write error and reads nothing more.
    if (outcome$stopped) {
      invokeRestart("abort")
    }
    invisible()
  }
}

# The seconds until a transfer's next round is due. curl's own wait returns
# only on a whole second, so the caller waits itself, and only when libcurl
# has nothing to do at once: 1 ms after a round that traced or delivered
# anything (`idle` FALSE), doubling while idle, up to 8 ms. `outcome` keeps
# the last nap.
dep_curl_transfer_pause <- function(pool, outcome, idle) {
  outcome$nap <- if (idle) min(2 * outcome$nap, 0.008) else 0.001
  due <- curl::multi_fdset(pool)$timeout
  if (due == 0) {
    0
  } else if (due < 0) {
    outcome$nap
  } else {
    min(due / 1000, outcome$nap)
  }
}

# The wrapper's answer from the transfer's recorded `outcome` and the handle's
# final `info` (curl::handle_data()).
dep_curl_transfer_result <- function(outcome, info) {
  error <- if (is.null(outcome$fail)) NULL else class(outcome$fail)[[1L]]
  list(
    aborted = outcome$stopped,
    failed = outcome$failed,
    error = error,
    multiple_location = identical(error, "curl_error_weird_server_reply") &&
      dep_curl_multiple_location(outcome$fail),
    status = info$status_code,
    headers = info$headers,
    connect = unname(info$times[["connect"]]),
    times = info$times
  )
}

# Whether `fail`, the error curl's `fail` callback handed over, carries
# libcurl's refusal of a second Location field that differs from the first
# (libcurl 8.17.0 and later, curl commit 9596c4a: failf(data, "Multiple
# Location headers") in lib/http.c). curl hands it a character string of
# class curl_error, its generic message and the host, then libcurl's own
# message on a line of its own (curl's raise_libcurl_error()); that last
# line, or a message alone, must be the refusal, byte for byte. Only this
# answer is in the wrapper's result, never the text: a curl message may quote
# response bytes (INV-12).
dep_curl_multiple_location <- function(fail) {
  text <- dep_curl_error_text(fail)
  if (is.null(text)) {
    return(FALSE)
  }
  lines <- strsplit(text, "\n", fixed = TRUE, useBytes = TRUE)[[1L]]
  length(lines) > 0L &&
    identical(lines[[length(lines)]], "Multiple Location headers")
}

# The bytes of what `fail` says, or NULL (§6.10).
dep_curl_transfer_message <- function(fail) {
  text <- dep_curl_error_text(fail)
  if (!is.null(text)) charToRaw(text)
}

# The text of `fail`, the error curl's `fail` callback handed over: a single
# string, or NULL for any other shape, a condition included whose message is
# not one. Nothing here errors.
dep_curl_error_text <- function(fail) {
  text <- catch_error(
    if (inherits(fail, "condition")) conditionMessage(fail) else unclass(fail),
    function(cnd) NULL
  )
  if (is.character(text) && length(text) == 1L && !is.na(text)) text
}

# libcurl's version and capabilities, for the option builder.
dep_curl_version <- function() {
  curl::curl_version()
}

dep_curl_options <- function() {
  names(curl::curl_options())
}

# --- guarded readings ---------------------------------------------------------
# Each returns the value in the shape ssrfr reads, or NULL.

read_verdicts <- function(url) {
  v <- dep_call(dep_rurl_verdicts, url, valid = function(v) {
    is.data.frame(v) &&
      nrow(v) == 1L &&
      is_string(v$layer1_syntax_verdict) &&
      is_string(v$layer2_policy_verdict)
  })
  if (is.null(v)) {
    return(NULL)
  }
  list(
    layer1 = v$layer1_syntax_verdict,
    layer2 = v$layer2_policy_verdict
  )
}

# rurl's parse of `url`: the host and whether it is an address, then the other
# components as rurl gives them, NA for an absent one. No shape is checked for
# those, so their readers (rule_host(), record_url()) check what they use.
read_rurl_parse <- function(url) {
  p <- dep_call(dep_rurl_parse, url, valid = function(p) {
    is.list(p) &&
      is.character(p$host) &&
      length(p$host) == 1L &&
      is.logical(p$is_ip_host) &&
      length(p$is_ip_host) == 1L
  })
  if (is.null(p)) {
    return(NULL)
  }
  c(
    list(host = p$host, is_ip = isTRUE(p$is_ip_host)),
    p[c("scheme", "port", "path", "user", "password", "query", "fragment")]
  )
}

# The display form of `url`, without userinfo, or NULL when rurl cannot parse
# it.
read_display_url <- function(url) {
  dep_call(dep_rurl_format, url, valid = is_string)
}

read_serialization <- function(url) {
  dep_call(dep_rurl_serialize, url, valid = is_string)
}

read_resolution <- function(reference, base) {
  dep_call(dep_rurl_resolve, reference, base, valid = is_string)
}

read_diagnostics <- function(url) {
  dep_call(dep_rurl_diagnostics, url, valid = function(d) {
    is.character(d) && !anyNA(d)
  })
}

read_curl_parse <- function(url) {
  p <- dep_call(dep_curl_parse, url, valid = read_curl_parse_valid)
  if (is.null(p)) {
    return(NULL)
  }
  p[c("scheme", "host", "port", "user", "password")]
}

# Whether curl_parse_url() answered in the shape ssrfr reads: a list with a
# scheme string, and NULL or a string for each optional component.
read_curl_parse_valid <- function(p) {
  is.list(p) && is_string(p$scheme) && read_curl_parse_valid_optional(p)
}

# Whether each optional component of the list `p` (host, port, user,
# password) is NULL or a string.
read_curl_parse_valid_optional <- function(p) {
  is_optional_string(p$host) &&
    is_optional_string(p$port) &&
    is_optional_string(p$user) &&
    is_optional_string(p$password)
}

# The resolver's answer set for one query: a character vector, possibly
# empty, or NULL when the resolver errors or returns anything else (§6.6).
read_answers <- function(query) {
  dep_call(dep_nslookup, query, valid = function(a) {
    is.character(a) && !anyNA(a)
  })
}

# One address, parsed from canonical text (r-binding.md §2.6). NULL when raddr
# errors, returns the wrong shape, or cannot read the text (NA).
read_address <- function(text) {
  dep_call(dep_raddr_pton, text, valid = function(a) {
    inherits(a, "raddr_address") && length(a) == 1L && !is.na(a)
  })
}

# Whether raddr reads one resolver answer as an address: TRUE, FALSE when it
# answers NA (the text is not an address), or NULL when the call fails. The
# two failures differ: an answer that is not an address is `unresolvable`
# (§6.6), a raddr call that fails is `malformed-address` (§8 item 32).
read_is_address <- function(text) {
  a <- read_pton(text)
  if (is.null(a)) NULL else pton_is_address(a)
}

# raddr's reading of one text, NA when it is not an address, or NULL when the
# call fails.
read_pton <- function(text) {
  dep_call(dep_raddr_pton, text, valid = function(a) {
    inherits(a, "raddr_address") && length(a) == 1L
  })
}

# Whether `a`, a read_pton() value, is an address: TRUE, FALSE when it is NA,
# or NULL when raddr can't say.
pton_is_address <- function(a) {
  missing <- catch_error(is.na(a), function(cnd) NULL)
  if (!is.logical(missing) || length(missing) != 1L || is.na(missing)) {
    return(NULL)
  }
  !missing
}

read_format <- function(x) {
  dep_call(dep_raddr_format, x, valid = is_string)
}

# The canonical text of the address `text` spells (r-binding.md §2.6): NULL
# when raddr answers that it is not an address, NA when a raddr call fails,
# the reading or the formatting (§6.5: `malformed-address`). A failure is
# never NULL, so no caller can take it for a name (INV-11).
canonical_address <- function(text) {
  addr <- read_pton(text)
  if (is.null(addr)) {
    return(NA_character_)
  }
  is_address <- pton_is_address(addr)
  if (isFALSE(is_address)) {
    return(NULL)
  }
  canonical <- if (isTRUE(is_address)) read_format(addr)
  if (is.null(canonical)) NA_character_ else canonical
}

read_reachability <- function(x, n = 1L) {
  dep_call(dep_raddr_reachability, x, valid = function(r) {
    is.logical(r) && length(r) == n
  })
}

read_category <- function(x) {
  out <- dep_call(dep_raddr_category, x, valid = function(k) {
    (is.factor(k) || is.character(k)) && length(k) == 1L && !is.na(k)
  })
  if (is.null(out)) NULL else as.character(out)
}

read_family <- function(x) {
  out <- dep_call(dep_raddr_family, x, valid = function(f) {
    (is.factor(f) || is.character(f)) && length(f) == 1L && !is.na(f)
  })
  if (is.null(out)) NULL else as.character(out)
}

# The embedding rows of one address as a data frame: kind, role, address (as
# canonical text) and reachability of the extracted address (§5.2). ssrfr
# reads raddr's extraction; it never extracts an embedding itself. A
# raddr_embedding is a record whose fields are kind, role, address and
# category.
read_embeddings <- function(x) {
  e <- dep_call(dep_raddr_embeddings, x, valid = read_embeddings_valid)
  if (is.null(e)) {
    return(NULL)
  }
  rows <- e[[1L]]
  n <- length(rows)
  fields <- catch_error(read_embeddings_fields(rows, n), function(cnd) NULL)
  if (is.null(fields) || anyNA(fields$address)) {
    return(NULL)
  }
  reach <- if (n) read_reachability(rows, n) else logical()
  if (is.null(reach)) {
    return(NULL)
  }
  data.frame(
    kind = fields$kind,
    role = fields$role,
    address = fields$address,
    reachability = reach
  )
}

# The bytes of one address, or NULL.
read_bytes <- function(x) {
  out <- dep_call(dep_raddr_bytes, x, valid = function(b) {
    is.list(b) && length(b) == 1L && is.raw(b[[1L]])
  })
  if (is.null(out)) NULL else out[[1L]]
}

# The IPv4 addresses, as text, that the IPv6 address of these 16 `bytes` carries
# under its own first bits as a NAT64 prefix (RFC 6052 §2.2), one for each of
# the prefix `lengths`, or NULL when raddr fails on any of them. raddr takes
# them out (§5.2). It refuses a 96-bit prefix whose bits 64-71 are not zero, and
# skips those bits in an address under a shorter one, so they are zeroed here:
# §5 reads none of them.
read_nat64_addresses <- function(bytes, lengths) {
  bytes[[9L]] <- as.raw(0L)
  prefixes <- lapply(lengths, function(length) {
    replace(bytes, seq(length / 8 + 1, 16), as.raw(0L))
  })
  n <- length(lengths) + 1L
  made <- dep_call(
    dep_raddr_from_bytes,
    c(list(bytes), prefixes),
    valid = function(x) inherits(x, "raddr_address") && length(x) == n
  )
  text <- if (!is.null(made)) {
    dep_call(dep_raddr_format, made, valid = function(x) {
      is.character(x) && length(x) == n && !anyNA(x)
    })
  }
  if (is.null(text)) {
    return(NULL)
  }
  out <- character()
  for (prefix in sprintf("%s/%d", text[-1L], lengths)) {
    address <- read_nat64_address(made[1L], prefix)
    if (is.null(address)) {
      return(NULL)
    }
    out <- c(out, address)
  }
  # Only text that raddr reads as an IPv4 address is an answer.
  if (all_ipv4(out)) out
}

# The address, as text, that raddr takes out of `address` under the NAT64
# `prefix`, or NULL.
read_nat64_address <- function(address, prefix) {
  rows <- dep_call(
    dep_raddr_nat64,
    address,
    prefix,
    valid = read_embeddings_valid
  )
  if (is.null(rows)) {
    return(NULL)
  }
  rows <- rows[[1L]]
  fields <- catch_error(
    read_embeddings_fields(rows, length(rows)),
    function(cnd) NULL
  )
  if (is_string(fields$address)) fields$address
}

# Whether raddr reads each of these `texts` as an IPv4 address. FALSE when a
# call fails.
all_ipv4 <- function(texts) {
  n <- length(texts)
  read <- dep_call(dep_raddr_pton, texts, valid = function(a) {
    parsed <- !is.na(a)
    inherits(a, "raddr_address") && length(a) == n && all(parsed)
  })
  if (is.null(read)) {
    return(FALSE)
  }
  family <- dep_call(dep_raddr_family, read, valid = function(f) {
    (is.factor(f) || is.character(f)) && length(f) == n && !anyNA(f)
  })
  !is.null(family) && all(as.character(family) == "v4")
}

# Whether addr_embeddings() answered with one raddr_embedding record.
read_embeddings_valid <- function(e) {
  is.list(e) && length(e) == 1L && inherits(e[[1L]], "raddr_embedding")
}

# The kind, role and address (as text) columns of the `n` embedding `rows`,
# or NULL when the record lacks a field, a field has the wrong length, or a
# kind is NA. The caller catches an error.
read_embeddings_fields <- function(rows, n) {
  f <- unclass(rows)
  if (read_embeddings_shaped(f, n)) {
    list(
      kind = as.character(f$kind),
      role = as.character(f$role),
      address = if (n) format(f$address) else character()
    )
  }
}

# Whether the unclassed record `f` has kind, role and address fields of
# length `n`, and no NA kind.
read_embeddings_shaped <- function(f, n) {
  is.list(f) &&
    all(c("kind", "role", "address") %in% names(f)) &&
    read_embeddings_lengths(f, n) &&
    !anyNA(f$kind)
}

# Whether the kind, role and address fields of the record `f` each have
# length `n`.
read_embeddings_lengths <- function(f, n) {
  length(f$kind) == n && length(f$role) == n && length(f$address) == n
}

# A transfer for `attempt`, a new_attempt(), opened through
# dep_curl_transfer() with the hop's `helper` and `remaining`, or NULL when the
# wrapper fails or answers in the wrong shape; one that can still be closed
# then is. An interrupt is not an error, here or below: it propagates, and the
# engine closes the transfer (R/engine.R).
open_transfer <- function(attempt, helper = NULL, remaining = NULL) {
  opened <- dep_call(
    dep_curl_transfer,
    attempt$opts,
    attempt$on_body,
    attempt$debug,
    attempt$progress,
    helper,
    remaining,
    valid = is.list
  )
  # The plain list, so that no method of a class runs outside dep_call(), and
  # exact names: `$` would take a longer one that starts the same.
  opened <- unclass(opened)
  parts <- lapply(c("round", "result", "close"), function(x) opened[[x]])
  if (all(vapply(parts, is.function, NA))) {
    return(opened)
  }
  if (is.function(opened[["close"]])) {
    close_transfer(opened)
  }
  NULL
}

# One round of an open transfer: the seconds until its next is due, NA once it
# has ended, or NULL when the wrapper fails. Only a plain NA says that it has
# ended, not NaN. A transfer that is `alone`, the only one of its run, has no
# other to make way for, so it runs, waits included, until it has ended: a
# large body takes hundreds of rounds, and one dep_call() then does for all.
#
# R looks at a time limit while it waits. After a round that leaves nothing to
# wait for it has to be asked to, or a server that keeps sending could hold the
# limit up for round after round (ssrfr#39).
run_round <- function(transfer, alone = FALSE) {
  run <- function() {
    repeat {
      wait <- transfer$round()
      if (!run_round_waits(wait)) {
        return(wait)
      }
      if (wait == 0) {
        look_at_limits()
      }
      if (!alone) {
        return(wait)
      }
      if (wait > 0) {
        wait_for(wait)
      }
    }
  }
  dep_call(run, valid = function(wait) {
    run_round_waits(wait) || identical(wait, NA_real_)
  })
}

# Whether `wait`, a round's answer, is a time until the next: a plain number,
# so that no method of a class answers for it.
run_round_waits <- function(wait) {
  !is.object(wait) &&
    is.numeric(wait) &&
    length(wait) == 1L &&
    is.finite(wait) &&
    wait >= 0
}

# What an ended transfer did, or NULL when the wrapper fails or answers in the
# wrong shape. It stays open.
read_transfer <- function(transfer) {
  dep_call(transfer$result, valid = read_transfer_valid)
}

# Closes a transfer, and says whether that worked. When it did not, it is tried
# once more so that the connection is freed, but the answer stays FALSE.
close_transfer <- function(transfer) {
  close <- function() {
    transfer$close()
    TRUE
  }
  closed <- isTRUE(dep_call(close, valid = isTRUE))
  if (!closed) {
    dep_call(close, valid = isTRUE)
  }
  closed
}

# Whether a transfer's result() has the shape read_transfer() promises:
# a list whose ending fields, then whose response fields, are well formed.
read_transfer_valid <- function(t) {
  is.list(t) && read_transfer_valid_ending(t) && read_transfer_valid_response(t)
}

# Whether the fields saying how the transfer ended are well formed: `aborted`
# a flag, `failed` NULL or callback labels, `error` NULL or a curl class,
# `multiple_location` NULL (read as FALSE) or a flag, never curl's message.
read_transfer_valid_ending <- function(t) {
  read_transfer_is_flag(t$aborted) &&
    (is.null(t$failed) || is.character(t$failed) && !anyNA(t$failed)) &&
    (is.null(t$error) || is_string(t$error)) &&
    read_transfer_is_optional_flag(t$multiple_location)
}

# Whether the fields read from the response are well formed: `status` and
# `connect` single numbers, `headers` raw bytes.
read_transfer_valid_response <- function(t) {
  read_transfer_is_number(t$status) &&
    is.raw(t$headers) &&
    read_transfer_is_number(t$connect)
}

# Whether `x` is a single, non-NA logical.
read_transfer_is_flag <- function(x) {
  is.logical(x) && length(x) == 1L && !is.na(x)
}

# Whether `x` is NULL or a single, non-NA logical.
read_transfer_is_optional_flag <- function(x) {
  is.null(x) || read_transfer_is_flag(x)
}

# Whether `x` is a single, non-NA number.
read_transfer_is_number <- function(x) {
  is.numeric(x) && length(x) == 1L && !is.na(x)
}

# What the option builder needs to know about libcurl: its version, and
# whether R's curl can set `protocols_str`. NULL when either call fails; the
# builder then falls back to the forms every supported libcurl accepts
# (R/transport.R).
read_curl_capabilities <- function() {
  v <- dep_call(dep_curl_version, valid = function(v) {
    is.list(v) && is_string(v$version)
  })
  o <- dep_call(dep_curl_options, valid = is.character)
  if (is.null(v) || is.null(o)) {
    return(NULL)
  }
  version <- catch_error(
    numeric_version(sub("[^0-9.].*$", "", v$version)),
    function(cnd) NULL
  )
  if (is.null(version)) {
    return(NULL)
  }
  list(
    version = version,
    protocols_str = "protocols_str" %in% o && "redir_protocols_str" %in% o
  )
}

# libcurl's capabilities cannot change within a session, so a fetch reads
# them once. Only a reading that succeeded is kept; a failed one is tried
# again on the next fetch.
curl_capabilities_cache <- new.env(parent = emptyenv())

session_curl_capabilities <- function() {
  if (is.null(curl_capabilities_cache$value)) {
    curl_capabilities_cache$value <- read_curl_capabilities()
  }
  curl_capabilities_cache$value
}

read_within_any <- function(x, blocks) {
  if (!length(blocks)) {
    return(FALSE)
  }
  dep_call(dep_raddr_within_any, x, blocks, valid = function(w) {
    is.logical(w) && length(w) == 1L && !is.na(w)
  })
}

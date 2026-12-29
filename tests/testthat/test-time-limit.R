# A time limit the caller set, with setTimeLimit() say, ends the call with R's
# error (ssrfr-v1.md §2.5, §2.7). R raises a plain error for it and lifts the
# limit, so a handler that takes it for any other error loses it.

# The error R raises for a limit, in the session's language.
raise_time_limit <- function(...) {
  stop(gettext("reached elapsed time limit", domain = "R"))
}

# The condition `expr` ends with, or its value.
ending_of <- function(expr) tryCatch(expr, error = identity)

# Runs `code()` in English, then in German when R has its German texts.
in_two_languages <- function(code) {
  withr::with_language("en", code())
  text <- "reached elapsed time limit"
  withr::with_language("de", {
    if (!identical(gettext(text, domain = "R"), text)) code()
  })
}

# A server for `n` clients that sends each a first chunk and nothing more, then
# writes the file `closed` once every client is gone.
silent_server <- function(n, closed, env = parent.frame()) {
  local_server_process(
    function(s, io, n, closed) {
      cons <- lapply(seq_len(n), function(i) {
        con <- socketAccept(s, blocking = TRUE, open = "r+b", timeout = 30)
        io$head(con)
        writeBin(
          charToRaw(paste0(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
            "5\r\nfirst\r\n"
          )),
          con
        )
        flush(con)
        con
      })
      ends <- vapply(cons, function(con) length(readBin(con, raw(), 1L)), 0L)
      file.create(closed)
      list(ends = ends, more = socketSelect(list(s), timeout = 0.5))
    },
    args = list(n = n, closed = closed),
    env = env
  )
}

# Whether the file `closed` is there within three seconds: at once, not when the
# garbage collector finds an abandoned handle.
closed_at_once <- function(closed) {
  t0 <- Sys.time()
  while (!file.exists(closed) && difftime(Sys.time(), t0, units = "secs") < 3) {
    Sys.sleep(0.05)
  }
  file.exists(closed)
}

# Hops to `server`, which would wait a minute for it.
silent_hops <- function(server, n) {
  policy <- loopback_policy(server$port, total_timeout = 60)
  lapply(seq_len(n), function(i) {
    ssrf_prepare_hop(pinned_url(server$port), policy, request = list())
  })
}

expect_ended_by_limit <- function(ended, hops) {
  expect_s3_class(ended, "simpleError")
  expect_identical(
    conditionMessage(ended),
    gettext("reached elapsed time limit", domain = "R")
  )
  for (hop in hops) {
    expect_error(ssrf_fetch(hop), class = "ssrfr_error_spent_binding")
    expect_null(hop$state$outcome)
  }
}

test_that("a time limit ends a fetch and closes its connection", {
  skip_on_cran()
  mock_answers("127.0.0.1")
  in_two_languages(function() {
    closed <- tempfile("closed-")
    server <- silent_server(1L, closed)
    hop <- silent_hops(server, 1L)[[1L]]
    ended <- ending_of({
      setTimeLimit(elapsed = 2, transient = TRUE)
      ssrf_fetch(hop)
    })
    setTimeLimit()
    expect_true(closed_at_once(closed))
    expect_ended_by_limit(ended, list(hop))
  })
})

test_that("a time limit ends a batch and closes every connection", {
  skip_on_cran()
  mock_answers("127.0.0.1")
  closed <- tempfile("closed-")
  server <- silent_server(3L, closed)
  # The fourth waits for a slot when the limit is reached.
  hops <- silent_hops(server, 4L)
  ended <- ending_of({
    setTimeLimit(elapsed = 2, transient = TRUE)
    ssrf_fetch_batch(hops, 3)
  })
  setTimeLimit()
  expect_true(closed_at_once(closed))
  expect_ended_by_limit(ended, hops)
  server$process$wait(25000)
  expect_identical(
    server$process$get_result(),
    list(ends = c(0L, 0L, 0L), more = FALSE)
  )
})

# curl evaluates a callback on its own, so an error R raised in or around one
# would be printed and lost.
test_that("R raises no limit while libcurl runs a round", {
  # The helper process has a curl of its own, which is not replaced.
  local_mocked_bindings(needs_helper = function(url) FALSE)
  run <- curl::multi_run
  seen <- new.env(parent = emptyenv())
  seen$rounds <- 0L
  local_mocked_bindings(
    multi_run = function(...) {
      seen$rounds <- seen$rounds + 1L
      setTimeLimit(elapsed = 0.01, transient = TRUE)
      # Time for the limit to pass, and enough evaluations for R to look.
      t0 <- Sys.time()
      while (difftime(Sys.time(), t0, units = "secs") < 0.1) {
        identity(seen$rounds)
      }
      on.exit(seen$rounds <- seen$rounds + 1L)
      run(...)
    },
    .package = "curl"
  )
  mock_answers("127.0.0.1")
  hop <- ssrf_prepare_hop(
    pinned_url(free_port()),
    ssrf_policy(allow_ranges = "127.0.0.0/8", allow_ports = 1:65535),
    request = list()
  )
  transfer <- open_transfer(new_attempt(
    hop,
    hop$validated[[1L]],
    function() 10,
    session_curl_capabilities()
  ))
  withr::defer(close_transfer(transfer))
  ended <- ending_of({
    transfer$round()
    # The round is over: now R looks.
    repeat {
      Sys.sleep(0.01)
    }
  })
  setTimeLimit()
  expect_identical(seen$rounds, 2L)
  expect_true(is_time_limit(ended))
})

# A server that keeps sending leaves nothing to wait for between two rounds.
test_that("a limit that passed in a round ends the call right after it", {
  seen <- new.env(parent = emptyenv())
  transfer <- list(round = function() {
    seen$rounds <- seen$rounds + 1L
    suspendInterrupts({
      setTimeLimit(elapsed = 0.01, transient = TRUE)
      Sys.sleep(0.05)
    })
    if (seen$rounds < 5L) 0 else NA_real_
  })
  # R's compiler, which works on a function that isn't compiled yet, loses a
  # limit that passes meanwhile. So the function has run before one is set.
  for (i in 1:3) {
    run_round(list(round = function() NA_real_))
    look_at_limits()
  }
  for (alone in c(TRUE, FALSE)) {
    seen$rounds <- 0L
    ended <- ending_of(run_round(transfer, alone))
    setTimeLimit()
    expect_true(is_time_limit(ended))
    expect_identical(seen$rounds, 1L)
  }
})

# A limit that strikes while a batch builds its fetches finds none to close.
test_that("a limit before the first fetch ends the call without a warning", {
  local_mocked_bindings(new_fetch = raise_time_limit)
  mock_answers("127.0.0.1")
  hop <- ssrf_prepare_hop("http://a.test/", loopback_policy(), request = list())
  expect_no_warning(ended <- ending_of(ssrf_fetch_batch(list(hop), 1)))
  expect_true(is_time_limit(ended))
  expect_error(ssrf_fetch(hop), class = "ssrfr_error_spent_binding")
})

test_that("no reading of a dependency takes a time limit for a failure", {
  skip_on_cran()
  policy <- ssrf_policy(allow_ranges = "127.0.0.0/8")
  prepare <- function() {
    curl_capabilities_cache$value <- NULL
    hop <- ssrf_prepare_hop("http://a.test/", policy, request = list())
    if (inherits(hop, "ssrfr_binding")) ssrf_fetch(hop) else hop
  }
  withr::defer(curl_capabilities_cache$value <- NULL)
  mock_answers("127.0.0.1")
  from <- ssrf_prepare_hop("http://a.test/", policy, request = list())
  local({
    local_fake_transfer(transfer_script(
      headers = charToRaw("HTTP/1.1 302 Found\r\nLocation: /next\r\n\r\n"),
      status = 302L
    ))
    ssrf_fetch(from)
  })
  redirect <- function() ssrf_prepare_hop("/next", policy, from = from)
  inspect <- function() ssrf_inspect_url("http://a.test/")
  carrying <- function() ssrf_inspect_url("http://[2600:1f00:64::a9fe:a9fe]/")
  reaches <- list(
    dep_rurl_verdicts = prepare,
    dep_rurl_parse = prepare,
    dep_rurl_diagnostics = inspect,
    dep_rurl_resolve = redirect,
    dep_rurl_serialize = prepare,
    dep_curl_parse = prepare,
    dep_raddr_pton = prepare,
    dep_raddr_reachability = prepare,
    dep_raddr_category = prepare,
    dep_raddr_family = prepare,
    dep_raddr_embeddings = prepare,
    dep_raddr_within_any = prepare,
    dep_raddr_bytes = carrying,
    dep_raddr_from_bytes = carrying,
    dep_raddr_nat64 = carrying,
    dep_nslookup = prepare,
    dep_curl_version = prepare,
    dep_curl_options = prepare
  )
  in_two_languages(function() {
    for (wrapper in names(reaches)) {
      local({
        do.call(
          local_mocked_bindings,
          c(
            stats::setNames(list(raise_time_limit), wrapper),
            .package = "ssrfr"
          )
        )
        ended <- ending_of(reaches[[wrapper]]())
        expect_true(inherits(ended, "error"), label = wrapper)
        expect_true(is_time_limit(ended), label = wrapper)
      })
    }
  })
})

test_that("each of R's four limits is told from any other error", {
  texts <- c(
    "reached elapsed time limit",
    "reached session elapsed time limit",
    "reached CPU time limit",
    "reached session CPU time limit"
  )
  caught <- function(cnd) "caught"
  in_two_languages(function() {
    for (text in gettext(texts, domain = "R")) {
      raise <- function() stop(text)
      expect_error(catch_error(raise(), caught), text, fixed = TRUE)
      expect_error(catch_condition(raise(), caught), text, fixed = TRUE)
    }
  })
  odd <- list(
    simpleError("reached the end"),
    structure(class = c("error", "condition"), list()),
    structure(class = c("error", "condition"), list(message = NA_character_)),
    structure(class = c("error", "condition"), list(message = texts)),
    structure(class = c("error", "condition"), list(message = 1))
  )
  for (cnd in odd) {
    raise <- function() stop(cnd)
    expect_identical(catch_error(raise(), caught), "caught")
  }
  expect_identical(catch_condition(warning("w"), function(cnd) "w"), "w")
  expect_identical(catch_condition(message("m"), function(cnd) "m"), "m")
  expect_identical(catch_condition(3, identity), 3)
})

# What only watches the hop must not keep a limit from it either.
test_that("no private reading keeps a time limit to itself", {
  obs <- new.env(parent = emptyenv())
  obs$complete <- TRUE
  readings <- list(
    function() observe(obs, raise_time_limit()),
    function() private_read(raise_time_limit()),
    function() measured(raise_time_limit())
  )
  for (reading in readings) {
    expect_true(is_time_limit(ending_of(reading())))
  }
  expect_true(obs$complete)
})

# Every handler of any error is catch_error()'s, except where a caller has
# suspended interrupts, and with them R's look at its limits.
test_that("no other handler of errors can meet a time limit", {
  handles_errors <- function(expr) {
    if (is.function(expr)) {
      expr <- body(expr)
    }
    if (!is.call(expr) && !is.pairlist(expr) && !is.expression(expr)) {
      return(FALSE)
    }
    own <- is.call(expr) &&
      (identical(expr[[1L]], quote(tryCatch)) &&
        any(c("error", "condition") %in% names(expr)) ||
        identical(expr[[1L]], quote(try)))
    own || any(vapply(as.list(expr), handles_errors, NA))
  }
  ns <- asNamespace("ssrfr")
  found <- Filter(
    function(name) {
      f <- get(name, envir = ns)
      is.function(f) && handles_errors(f)
    },
    ls(ns, all.names = TRUE)
  )
  suspended <- c(
    # The callbacks of a transfer, called in a round.
    "attempt_address_debug",
    "dep_curl_transfer_callbacks",
    # What opens R's gzip reader, and what reads it.
    "open_raw_connection",
    "restore_message_stream"
  )
  expect_setequal(found, c("catch_error", suspended))
})

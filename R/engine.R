# The engine of the guarded fetch (ssrfr-v1.md §2.5, §2.7; ADR 0009): the one
# loop that connects. It carries any number of fetches from their first
# attempt to their outcomes, each on the validated addresses of its own
# binding and each with a handle and a pool of its own. ssrf_fetch(),
# ssrf_fetch_diagnostic() and ssrf_fetch_private() run it with one fetch.
#
# A fetch goes through three steps, at three different times:
#
#   spend_binding()  the binding can no longer be fetched (§2.5). Its clock
#                    does not run yet
#   start_fetch()    the fetch has a slot: its clock starts, and so does its
#                    first attempt
#   end_fetch()      its outcome is known and its clock stops
#
# An attempt goes through three as well: start_attempt() opens its transfer,
# service_fetch() runs that transfer one round at a time, which never waits
# unless the fetch is `alone`, and finish_attempt() reads it. One that left a
# gzip body goes on: unpack_step() unpacks it one step at a time (R/unpack.R).
# conclude_attempt() ends either. What the attempt came to is an account
# (new_account(), R/fetch.R): an attempt returns facts, and only this file
# writes them into the binding's state.
#
# Failover (§2.5): the validated addresses are tried in resolver order, and
# the next is tried only after an attempt that ended before a connection was
# established. `pin-mismatch` ends the fetch at once. When every address has
# been tried, the cause is `timeout` if every attempt's connect timed out and
# `connect-failed` otherwise (§6.6). There are no retries: the request is sent
# at most once.

# A fetch of `binding` that has not started: an environment, so that what the
# engine knows of it survives an interrupt. `obs` and `private` are the
# private collectors of §6.9 and §6.10, or NULL; the transfer never sees them.
#
#   started       when its clock started, NULL before
#   helper        the helper process it has, or NULL (R/helper-process.R)
#   remaining     a function answering the seconds left of its total_timeout
#   capabilities  libcurl's, for the options of its attempts
#   endings       how each attempt ended, an account's `ending`, in order
#   attempt       the attempt under way, a new_attempt()
#   transfer      its open transfer, or NULL
#   ended         the result of its transfer, while its body is unpacked or
#                 waits to be, or NULL
#   result        the outcome, NULL until it is known
new_fetch <- function(binding, obs = NULL, private = NULL) {
  fetch <- new.env(parent = emptyenv())
  fetch$binding <- binding
  fetch$obs <- obs
  fetch$private <- private
  fetch$started <- NULL
  fetch$helper <- NULL
  fetch$remaining <- NULL
  fetch$capabilities <- NULL
  fetch$endings <- character()
  fetch$attempt <- NULL
  fetch$transfer <- NULL
  fetch$ended <- NULL
  fetch$result <- NULL
  fetch
}

# What the fetches of one run_fetches() call share: `alone`, `called`, the
# `pool` of helper processes, and the one body being unpacked. `unpacking` is
# the fetch it belongs to and `unpacker` its new_unpacker(), both NULL when
# there is none. One at a time bounds the connections and the memory unpacking
# takes, whatever the number of fetches, and a second would not end sooner
# beside it.
new_run <- function(alone, called) {
  run <- new.env(parent = emptyenv())
  run$alone <- alone
  run$called <- called
  run$pool <- helper_pool()
  run$unpacking <- NULL
  run$unpacker <- NULL
  run
}

# §2.5: a binding is fetched once, so this comes before anything can fail.
# Several that are fetched together are all spent before the first starts
# (§2.7).
spend_binding <- function(binding) {
  set_state(binding, fetchable = FALSE)
}

# Runs `fetches`, new_fetch()es whose bindings are spent, at most `slots` at a
# time, and returns their outcomes in the same order. A turn services each that
# is running once, then starts as many as there are free slots, so none waits
# for another's transfer or failover, or for a queue of others that end at
# once. A transfer's first round follows its opening at once: libcurl counts
# the time left, an option set when it opens, from that round. However the call
# ends, an interrupt or an R error included, no connection stays open.
#
# A fetch by itself is `alone`: with no other to make way or account for, it
# runs its transfer in one go, and an R error raised while it waits becomes its
# outcome, unless it is a time limit of the caller's (§2.5). ssrf_fetch_batch()
# says FALSE even for one hop, because any such error has to end a batch with no
# outcomes (§2.7). One that is not `alone` also reads less in a round
# (transport_options()).
#
# `called` is the now() at which the caller called the function that fetches,
# from which a binding's `started` counts.
run_fetches <- function(
  fetches,
  slots = length(fetches),
  alone = length(fetches) == 1L,
  called = now()
) {
  # Before abandon_fetches() could ask for them in a call that was cut short.
  force(fetches)
  run <- new_run(alone, called)
  whole <- FALSE
  # The helpers go even when closing something of this session's fails.
  tidy <- FALSE
  on.exit(tryCatch(
    {
      abandon_fetches(fetches, run)
      tidy <- TRUE
    },
    finally = helper_end_pool(run$pool, whole && tidy)
  ))
  # Each launch takes R a moment, so those that are needed at once come before
  # any clock runs.
  for (fetch in fetches[seq_len(min(slots, length(fetches)))]) {
    helper_for(fetch, run$pool)
  }
  active <- list()
  taken <- 0L
  while (length(active) || taken < length(fetches)) {
    turn <- if (!alone) now()
    wait <- Inf
    for (fetch in active) {
      wait <- min(wait, service_fetch(fetch, run))
    }
    free <- min(slots - length(active), length(fetches) - taken)
    started <- fetches[taken + seq_len(free)]
    taken <- taken + free
    for (fetch in started) {
      wait <- min(wait, service_fetch(fetch, run))
    }
    active <- c(active, started)
    if (wait == 0) {
      # Only now can one of them have ended.
      active <- Filter(function(fetch) is.null(fetch$result), active)
    }
    rest <- rest_of_wait(wait, turn)
    if (rest > 0) {
      wait_for(rest)
    }
  }
  results <- lapply(fetches, function(fetch) fetch$result)
  # Last of all: a call that is cut short before this keeps no helper.
  whole <- TRUE
  results
}

# The part of `wait`, the seconds until the first of the running fetches has
# something to do, that is left once the turn that began at `turn` is over.
# Others were serviced after that one, so the turn's own time is taken off.
# Without a `turn` nothing is.
rest_of_wait <- function(wait, turn) {
  if (wait > 0 && !is.null(turn)) wait - elapsed_since(turn) else wait
}

# Closes what is still open and stops the clocks still running, for a call
# that ended early; after one that ran to its end there is neither. No
# interrupt cuts it short. The transfers come first and the body being unpacked
# last: closing its connections can fail, when something else has closed them.
abandon_fetches <- function(fetches, run) {
  suspendInterrupts({
    for (fetch in fetches) {
      if (!is.null(fetch$transfer)) {
        close_transfer(fetch$transfer)
        fetch$transfer <- NULL
      }
    }
    for (fetch in fetches) {
      if (!is.null(fetch$started) && is.null(fetch$result)) {
        stop_clock(fetch)
      }
    }
    release_unpacker(run)
  })
}

# Starts the clock of a fetch that has a slot, and services it for the first
# time. The time before this is not the hop's (§2.7), nor is the wait for a
# helper process, for which its next turn looks again.
start_fetch <- function(fetch, run) {
  free_curl_pools()
  helped <- helper_for(fetch, run$pool, if (run$alone) 50L else 0L)
  if (is.na(helped)) {
    return(helper_look_again)
  }
  budget <- fetch$binding$budget
  left <- budget$total_timeout - budget$elapsed
  fetch$started <- now()
  set_state(fetch$binding, started = fetch$started - run$called)
  fetch$remaining <- function() left - elapsed_since(fetch$started)
  if (!helped) {
    end_fetch(
      fetch,
      fetch_failure(
        fetch,
        "pin-mismatch",
        NA_character_,
        step = 10L,
        check = "no-helper"
      )
    )
    return(0)
  }
  if (!is.null(fetch$helper)) {
    fetch$helper$alone <- run$alone
  }
  fetch$capabilities <- session_curl_capabilities()
  service_transfer(fetch, run)
}

# Starts the attempt at the next validated address. Interrupts wait until
# the open transfer is where abandon_fetches() finds it.
start_attempt <- function(fetch, alone) {
  # Before the time left is read: start_fetch() has just done it for a first
  # attempt, so here it can only delay a failover.
  free_curl_pools()
  # §6.6: no attempt is made once total_timeout is spent, the first included.
  if (fetch$remaining() <= 0) {
    last <- if (is.null(fetch$attempt)) NA_character_ else fetch$attempt$address
    end_fetch(fetch, total_timeout_failure(fetch, last, step = 10L))
    return(invisible(NULL))
  }
  binding <- fetch$binding
  fetch$attempt <- new_attempt(
    binding,
    binding$validated[[length(fetch$endings) + 1L]],
    fetch$remaining,
    fetch$capabilities,
    if (!is.null(fetch$obs)) new_delivery_counter(),
    beside = !alone
  )
  suspendInterrupts({
    fetch$transfer <- open_transfer(
      fetch$attempt,
      fetch$helper,
      fetch$remaining
    )
  })
  if (is.null(fetch$transfer)) {
    finish_attempt(fetch, NULL)
  }
}

# One turn of a fetch: starts it, or goes on with its transfer or with the body
# that this left packed. Returns the seconds until the fetch has something to
# do.
#
# This is the one place where a hop's helper is given back: as soon as no
# transfer of it is to come, whatever the turn did. A call that ends early ends
# all of its helpers instead (run_fetches()).
service_fetch <- function(fetch, run) {
  wait <- if (is.null(fetch$started)) {
    start_fetch(fetch, run)
  } else if (is.null(fetch$ended)) {
    service_transfer(fetch, run)
  } else {
    service_unpacking(fetch, run)
  }
  if (!is.null(fetch$ended) || !is.null(fetch$result)) {
    helper_give_back(fetch, run$pool)
  }
  wait
}

# One turn of a fetch that is connecting: starts its next attempt when none is
# under way, runs one round of its transfer, or all of them when it is `alone`,
# and finishes the attempt once that has ended.
service_transfer <- function(fetch, run) {
  if (is.null(fetch$transfer)) {
    start_attempt(fetch, run$alone)
    if (!is.null(fetch$result)) {
      return(0)
    }
  }
  wait <- run_round(fetch$transfer, run$alone)
  if (!is.null(wait) && !is.na(wait)) {
    return(wait)
  }
  # A round that failed leaves no result to read, and a transfer that can't be
  # closed is not read either.
  transfer <- if (!is.null(wait)) read_transfer(fetch$transfer)
  private_error(
    fetch$private,
    length(fetch$endings) + 1L,
    fetch$transfer,
    transfer
  )
  closed <- close_transfer(fetch$transfer)
  fetch$transfer <- NULL
  finish_attempt(fetch, if (closed) transfer)
  0
}

# The steps of unpacking one turn takes, unless the fetch is `alone`: enough
# that a large body does not need hundreds of turns, few enough that the fetches
# beside it are serviced every few milliseconds.
unpack_steps_a_turn <- 4L

# One turn of a fetch whose transfer left a packed body: unpacks some of it, or
# all when the fetch is `alone`, and concludes the attempt once there is no
# more to do. Returns 0, for there always is until then.
service_unpacking <- function(fetch, run) {
  left <- if (run$alone) Inf else unpack_steps_a_turn
  more <- TRUE
  while (more && left > 0) {
    more <- unpack_step(fetch, run)
    left <- left - 1
  }
  if (more) {
    return(0)
  }
  if (identical(run$unpacking, fetch)) {
    release_unpacker(run)
  }
  transfer <- fetch$ended
  fetch$ended <- NULL
  account <- attempt_connected(fetch$attempt, transfer, fetch$binding)
  conclude_attempt(fetch, transfer, account)
  0
}

# One step of unpacking the fetch's body, and whether there is more to do. What
# it comes to is in what the attempt has `seen`, as if a callback had left it
# there. The time is checked before every step, and while another body is being
# unpacked nothing else is done. When it runs out for a body that had passed its
# limit on the wire, that limit was reached first and stays the cause (§6.6).
# That R can't give a reader, for want of a connection, is no reason to blame
# the body, so it has a check of its own. Any other R error is a defect and ends
# the call (§2.7).
unpack_step <- function(fetch, run) {
  attempt <- fetch$attempt
  seen <- attempt$seen
  if (fetch$remaining() <= 0) {
    if (is.null(seen$abort)) {
      attempt_address_abort(seen, "timeout", "total", "total_timeout")
    }
    return(FALSE)
  }
  if (is.null(run$unpacking)) {
    run$unpacking <- fetch
  } else if (!identical(run$unpacking, fetch)) {
    return(TRUE)
  }
  tryCatch(
    {
      if (is.null(run$unpacker)) {
        suspendInterrupts(run$unpacker <- new_unpacker(body_take(seen$packed)))
      }
      attempt_address_unpack(attempt, run$unpacker, fetch$binding$policy)
    },
    ssrfr_no_reader = function(cnd) {
      attempt_address_give_up(seen, "unpack-error")
    }
  )
}

# Lets another body be unpacked.
release_unpacker <- function(run) {
  suspendInterrupts({
    unpacker <- run$unpacker
    run$unpacker <- NULL
    run$unpacking <- NULL
    if (!is.null(unpacker)) {
      close_unpacker(unpacker)
    }
  })
}

# Reads the ended attempt's `transfer`, NULL when the wrapper failed. One that
# is a response but for a packed body waits for that; any other is concluded.
finish_attempt <- function(fetch, transfer) {
  attempt <- fetch$attempt
  binding <- fetch$binding
  account <- attempt_unconnected(attempt, transfer, binding)
  if (is.null(account)) {
    # §6.10: the header is copied before anything parses it.
    private_headers(fetch$private, binding$policy, transfer)
    account <- attempt_connected(attempt, transfer, binding)
    private_extent(fetch$private, transfer, attempt$seen$header, account)
    if (account$packed) {
      fetch$ended <- transfer
      return(invisible(NULL))
    }
  }
  conclude_attempt(fetch, transfer, account)
}

# Records what the attempt came to and goes on as its `account` says: to the
# next address, or to the outcome.
conclude_attempt <- function(fetch, transfer, account) {
  attempt <- fetch$attempt
  binding <- fetch$binding
  fetch$endings <- c(fetch$endings, account$ending)
  observe_attempt(
    fetch$obs,
    length(fetch$endings),
    attempt,
    transfer,
    account
  )
  set_state(
    binding,
    attempts = c(
      binding$state$attempts,
      paste(attempt$address, account$ending)
    )
  )
  if (account$ending == "pin-mismatch") {
    end_fetch(fetch, attempt_failure(fetch, "pin-mismatch", account))
  } else if (account$ending == "connected") {
    end_fetch(fetch, connected_result(fetch, account))
  } else {
    fail_over(fetch)
  }
}

# Goes on after an attempt that ended before a connection was established. With
# an address left there is nothing to do: the fetch's next turn starts the
# attempt at it. Otherwise the fetch ends.
fail_over <- function(fetch) {
  if (length(fetch$endings) < length(fetch$binding$validated)) {
    return(invisible(NULL))
  }
  if (fetch$remaining() <= 0) {
    address <- fetch$attempt$address
    end_fetch(fetch, total_timeout_failure(fetch, address, step = 10L))
  } else {
    timed_out <- all(fetch$endings == "connect-timeout")
    end_fetch(
      fetch,
      fetch_failure(
        fetch,
        if (timed_out) "timeout" else "connect-failed",
        NA_character_,
        step = 10L,
        check = "failover-exhausted"
      )
    )
  }
}

# The outcome of an attempt that connected, which ends the failover: the
# redirect-limit refusal, the attempt's failure, a total_timeout spent while
# decoding, or the response.
connected_result <- function(fetch, account) {
  binding <- fetch$binding
  address <- fetch$attempt$address
  # §6.8: the Accept-Encoding is kept with the pin, once a connection opened
  # that the request could be sent on; the hop record reads it from here.
  set_state(
    binding,
    pin_used = address,
    accept_encoding = account$accept_encoding,
    status = account$status,
    location_count = account$location_count,
    location = account$location
  )
  result <- if (account$step == 13L) {
    # §12 step 13, decided at the status: the binding records the status it
    # observed, and no response, so it is never a `from`.
    redirect_limit_refusal(binding)
  } else if (!is.null(account$cause)) {
    attempt_failure(fetch, account$cause, account)
  } else if (fetch$remaining() <= 0) {
    # §5.3: elapsed time is re-checked once the body is whole, which the
    # transport's own timer does not cover.
    total_timeout_failure(fetch, address, step = 12L)
  } else {
    # The binding records a successful response only now (§2.3).
    set_state(binding, fetched = TRUE)
    account$response
  }
  private_result(
    fetch$private,
    length(fetch$endings),
    binding$policy,
    account,
    result
  )
  result
}

# Records the outcome and stops the clock. Nothing of the attempt is kept.
end_fetch <- function(fetch, result) {
  set_state(
    fetch$binding,
    outcome = if (inherits(result, "ssrfr_response")) {
      "response"
    } else if (inherits(result, "ssrfr_refusal")) {
      result$code
    } else {
      result$cause
    }
  )
  stop_clock(fetch)
  fetch$attempt <- NULL
  fetch$result <- result
}

# Charges the time since the fetch started to its chain (§2.5).
stop_clock <- function(fetch) {
  binding <- fetch$binding
  set_state(
    binding,
    elapsed = binding$budget$elapsed + elapsed_since(fetch$started)
  )
}

# The failure the attempt under way ended the fetch with, as its `account`
# says.
attempt_failure <- function(fetch, cause, account) {
  fetch_failure(
    fetch,
    cause,
    fetch$attempt$address,
    step = account$step,
    check = account$check,
    limit = account$limit,
    callback = account$callback,
    # Only at a check of the body does the failure carry the status, and only
    # at the decoded-bytes check the bytes reached (§6.6).
    status = if (isTRUE(account$check %in% body_checks)) account$status,
    observed_bytes = account$observed_bytes
  )
}

# §6.6: total_timeout elapsing is `timeout` wherever it happens; `address`
# is the one last attempted.
total_timeout_failure <- function(fetch, address, step) {
  fetch_failure(
    fetch,
    "timeout",
    address,
    step = step,
    check = "total",
    limit = "total_timeout"
  )
}

fetch_failure <- function(fetch, cause, address, step, ...) {
  binding <- fetch$binding
  detail <- c(list(step = as.integer(step)), Filter(Negate(is.null), list(...)))
  if (length(binding$state$attempts)) {
    detail$attempts <- binding$state$attempts
  }
  new_ssrf_failure(
    cause,
    binding$hop,
    host = binding$origin$host,
    address = address,
    url = binding$url,
    detail = detail
  )
}

# L1, resolved inspection (ssrfr-v1.md §1, §1.2): steps 7 and 8 of the
# request lifecycle (§12) for a hop whose host is a name. The name is
# resolved exactly once (INV-5), every address the one resolver call returns
# is kept (INV-4) and classified by address_gates() with each of its
# embeddings (§5, §5.2), and one refused address refuses the whole set. L1
# returns evidence, the answer set and each address's facts, not a roll-up
# (§1.2); it is not a defense.
#
# resolve_hop() is the internal step the guarded fetch (L2) reuses: it takes
# a hop parse_hop() and host_policy() (R/parse.R) passed and returns the
# validated addresses, the only ones a connection may use (INV-5), with
# per-address facts. The resolver is reached only through dep_nslookup()
# (R/dependencies.R), looked up by name at call time, so there is no public
# resolver argument and tests mock the seam (r-binding.md §3, §7).

# The resolver query for a host name (§5.0, "Names resolve as absolute"):
# libcurl's host with a single trailing root dot, so no DNS search suffix
# applies. The dot is on the query only; the host itself, and with it the
# Host header, SNI and the pin key, keeps libcurl's spelling.
absolute_query <- function(host) {
  paste0(sub("[.]$", "", host), ".")
}

# An operational failure found while inspecting a hop (§6.2, §6.6): a cause,
# never a reason code, with operator detail as new_finding() carries it.
new_cause_finding <- function(cause, step, host = NA_character_, ...) {
  list(
    cause = cause,
    host = host,
    address = NA_character_,
    detail = c(list(step = as.integer(step)), list(...))
  )
}

# The answers a hop checks whatever the time (§5.3). A name has fewer, so for
# real names the clock decides nothing here, and it never leaves out one of the
# rows the private observations keep (§6.9).
timeless_answers <- 64L

# `late` for a caller that has no time to keep.
never_late <- function() FALSE

# What `check` gives for each of the positions 1 to `n`, a list. It is shorter
# than `n` when `late()` said that the hop's time had run out. Whoever controls
# a name chooses how many addresses it has, thousands in one answer, and each
# takes a few milliseconds.
check_in_time <- function(n, check, late) {
  out <- vector("list", n)
  for (i in seq_len(n)) {
    if (i > timeless_answers && late()) {
      return(out[seq_len(i - 1L)])
    }
    out[i] <- list(check(i))
  }
  out
}

# Steps 7 and 8 for a hop whose host is a name and which steps 1-6 passed.
# `late` says whether the hop's time has run out. Returns a list:
#   query      the resolver query: the host, made absolute
#   answers    the resolver's answers as it returned them, in its order, or
#              NULL when the call failed
#   addresses  one record per answer checked, in the resolver's order, when
#              every answer is an address: `address` (the answer), `finding`
#              (the refusal gates 1-3 report for it, or NULL), `facts` (raddr's
#              facts, NULL when raddr failed) and `admission`, as
#              address_gates() returns them; NULL otherwise
#   readable   whether raddr reads each answer as an address, a list of
#              read_is_address()'s answers; NULL when there is no answer
#   seconds    how long the lookup took, one that failed included; NULL when
#              it could not be measured
#   finding    NULL, or the hop's outcome: the failure `unresolvable` when the
#              resolver errs, answers nothing, or answers something raddr
#              cannot read as an address (§6.6, INV-11); else the first
#              refusal in resolver order, which refuses the whole set (INV-4);
#              else the failure `timeout` when the time ran out before the last
#              answer was checked, so that none is used (§5.3, INV-4)
#   decided_by the position of the answer behind `finding`, the first that is
#              not an address or the first refused; NULL when no answer is
#   validated  the answers every gate passed, which alone a connection may
#              use: every answer when `finding` is NULL, character() otherwise
resolve_hop <- function(hop, policy, late = never_late) {
  # Step 7: one resolver call, every answer kept.
  query <- absolute_query(hop$host)
  started <- measured(now())
  answers <- read_answers(query)
  seconds <- if (!is.null(started)) measured(elapsed_since(started))
  out <- list(
    query = query,
    answers = answers,
    addresses = NULL,
    finding = NULL,
    validated = character(),
    seconds = seconds
  )
  if (is.null(answers)) {
    return(resolve_hop_failed(out, hop, "resolver-error"))
  }
  if (!length(answers)) {
    return(resolve_hop_failed(out, hop, "empty"))
  }
  out$readable <- check_in_time(
    length(answers),
    function(i) read_is_address(answers[[i]]),
    late
  )
  unreadable <- which(vapply(out$readable, isFALSE, logical(1L)))
  if (length(unreadable)) {
    out$decided_by <- unreadable[[1L]]
    return(resolve_hop_failed(out, hop, "unparseable"))
  }
  resolve_hop_classify(out, hop, policy, late)
}

# `expr`, a measurement only the private observations read, or NULL when it
# fails: measuring a lookup never stops the hop (§6.9).
measured <- function(expr) {
  catch_condition(expr, function(cnd) NULL)
}

# resolve_hop()'s failure: `out` so far, with the cause `unresolvable`.
resolve_hop_failed <- function(out, hop, check) {
  out$finding <- new_cause_finding(
    "unresolvable",
    7L,
    host = hop$host,
    check = check
  )
  out
}

# resolve_hop()'s failure when the hop's time ran out among the answers, as
# prepare_outcome() (R/binding.R) reports a lookup that took it all.
resolve_hop_late <- function(out, hop) {
  out$finding <- new_cause_finding(
    "timeout",
    7L,
    host = hop$host,
    check = "total",
    limit = "total_timeout"
  )
  out
}

# Step 8: gates 1-3 on every answer in `out`, each with its embeddings. An
# answer raddr fails on refuses as `malformed-address`: inside address_gates(),
# or here when the call that asked whether it is an address failed. That
# answer is not read a second time, so a reading that then succeeds cannot
# admit it (INV-11).
resolve_hop_classify <- function(out, hop, policy, late) {
  classify <- function(i) {
    text <- out$answers[[i]]
    gates <- if (is.null(out$readable[[i]])) {
      address_gates_malformed(text)
    } else {
      address_gates(text, policy)
    }
    list(
      address = text,
      finding = gates$finding,
      facts = gates$facts,
      admission = gates$admission
    )
  }
  # Where the time ran out in resolve_hop(), the answers read there are still
  # classified: one of them that is refused says more than `timeout` does.
  out$addresses <- check_in_time(length(out$readable), classify, late)
  names(out$addresses) <- names(out$answers)[seq_along(out$addresses)]
  for (i in seq_along(out$addresses)) {
    finding <- out$addresses[[i]]$finding
    if (!is.null(finding)) {
      out$decided_by <- i
      out$finding <- finding
      out$finding$host <- hop$host
      return(out)
    }
  }
  if (length(out$addresses) < length(out$answers)) {
    return(resolve_hop_late(out, hop))
  }
  out$validated <- out$answers
  out
}

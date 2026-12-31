# ssrf_fetch_batch() (ssrfr-v1.md §2.7, ADR 0009): several prepared hops
# fetched at once. This file checks the list and puts the outcomes in order;
# the engine (R/engine.R), which ssrf_fetch() runs on too, does the fetching.

#' Fetch several prepared hops at once
#'
#' Fetches a list of bindings from [ssrf_prepare_hop()], up to `max_active` at
#' a time, and returns when every one is done. Each hop is fetched as
#' [ssrf_fetch()] would fetch it alone, with the same checks and the same
#' limits, on a connection of its own pinned to an address its own binding
#' validated. A refusal, a failure or a limit reached in one hop does not stop
#' or change another.
#'
#' It is for an application that already has several URLs in hand, such as the
#' files a sitemap index lists. The application still prepares every hop
#' itself, so it decides about retries, pacing and what to log.
#' \itemize{
#'   \item **Lookups run one at a time.** [ssrf_prepare_hop()] resolves the
#'     names, before the batch, and each call waits for its answer. Only the
#'     fetches overlap.
#'   \item **A redirect waits for its batch.** It is returned, not followed.
#'     The next hop can be prepared once the whole batch has returned, and is
#'     fetched in a later one, as the example shows.
#'   \item **Every body is held in memory until the call returns**, each up to
#'     its policy's `max_response_size`, and a compressed one also as it came
#'     until it is unpacked. Keep batches modest: split a long list and deal
#'     with each part before the next.
#' }
#'
#' A hop's `total_timeout` runs from its own start to its own end. The time its
#' chain has already used, preparing this hop included, is taken off first.
#' Waiting for a slot is not charged, nor is waiting for the other hops to
#' finish once it has ended. The clock is wall time, so it includes the moments
#' R spends on the hops running beside it. Compressed bodies are unpacked one at
#' a time, and a hop's wait for its turn is charged too. A server can make those
#' moments longer: with a body in very many tiny pieces, or with a large
#' compressed one made slow to unpack, which can hold R for about two seconds
#' under the default `max_response_size` and as long again when the body is
#' checked, and for longer under a higher one or on a slow machine. Several such
#' servers at once can make the other hops time out. So fetch URLs from sources
#' that must not affect each other in batches of their own. Nothing limits the
#' time of the call as a whole.
#'
#' `max_active` limits the hops fetched at once in this call. It does not pace
#' requests to a host: an application that must be gentle with one spaces the
#' hops itself.
#'
#' On macOS and Windows, at most 10 `https` hops run at once, whatever
#' `max_active` says. Each needs a process of its own, about 55 MB, as
#' [ssrf_fetch()] explains. Further ones wait for a free process, which is not
#' charged either. `http` hops need none, but a hop that waits has a slot.
#'
#' The whole list is checked before any connection. Once it passes, every
#' binding in it is spent, those still waiting for a slot included. An
#' interrupt, or a time limit the caller set with [setTimeLimit()], closes every
#' open connection and returns no outcomes, and every binding stays spent.
#'
#' @section Open files:
#' Each hop being fetched needs about five open files, fewer on some systems.
#' Hops that have ended keep theirs until R's garbage collector runs; `ssrfr`
#' runs it when needed, so that the hops of a long list hold about 750 files at
#' the most. A process may open only so many (`ulimit -n`). When they run out,
#' libcurl cannot connect, and the hop fails as `"pin-mismatch"` with
#' `detail$check` `"absent"`, the same outcome as a connection that could not
#' be confirmed: `ssrfr` fails closed, and a shortage of files reads as a
#' failed security check. With libcurl 7.88 to 8.20, an `IPv6` address may then
#' count as one that could not be connected to, and a hop that has no other
#' fails as `"connect-failed"`. On macOS, libcurl usually stops before it gets
#' that far, and the hop fails as `"pin-mismatch"`. [ssrf_fetch()] does the
#' same. If several hops of a batch end in one of these ways, raise the
#' process's limit. A lower `max_active` helps only while the hops being fetched
#' are what holds the files. That `max_active` accepts 100 is no promise that
#' the process has the files for it.
#'
#' @param hops A list. Each element is a binding from [ssrf_prepare_hop()]
#'   that has not been fetched, or a refusal or failure that
#'   [ssrf_prepare_hop()] returned, so what `lapply()` over a set of URLs gives
#'   can be passed as it is. A refusal or failure comes back unchanged,
#'   connects to nothing and takes no slot.
#' @param max_active The most hops to fetch at one time, a whole number from 1
#'   to 100. It has no default: how much may run at once is the application's
#'   decision.
#'
#' @return A list with one outcome for each element of `hops`, in the same
#'   order and with the same names: the response, failure or refusal
#'   [ssrf_fetch()] describes. An empty list gives an empty list. The order in
#'   which the hops are fetched is not promised. Each binding's `state` records
#'   what fetching it did, as after [ssrf_fetch()]. Timing the call does not
#'   tell how long one hop took: that is `state$elapsed`, the seconds its
#'   chain has used, less `budget$elapsed`, those used before this fetch. When
#'   a hop started is `state$started`: the seconds from this call to the moment
#'   the hop got its slot and its `total_timeout` began to run. It is `NULL`
#'   for a hop that never started, because an interrupt, a time limit or an
#'   error ended the call. [ssrf_hop_record()] takes the binding with its
#'   outcome.
#'
#'   An application that spaces its requests to a host reads its own clock
#'   right before the call and adds one of these. The hop's request went out
#'   after `state$started`, once a connection was open, so counting from there
#'   the next one can follow it too soon, by the time that connection took. It
#'   went out before the hop's end, `state$started + state$elapsed -
#'   budget$elapsed`, so counting from there it can't, unless the machine's
#'   clock was set back meanwhile.
#'
#'   An element that is anything else, the same binding twice, or a bad
#'   `max_active` is an error of class `ssrfr_error_invalid_argument`. A
#'   binding that was already fetched is one of class
#'   `ssrfr_error_spent_binding`, also when something else is wrong too. No
#'   binding is spent by either.
#'
#' @seealso [ssrf_prepare_hop()], which makes the bindings; [ssrf_fetch()] for
#'   one hop, and what its limits and outcomes mean; [ssrf_public_reason()]
#'   before a refusal or failure reaches an untrusted party.
#'
#' @examples
#' policy <- ssrf_policy()
#'
#' # A URL the policy refuses can stay in the list: its refusal comes back.
#' urls <- c(admin = "http://127.0.0.1/admin", file = "file:///etc/passwd")
#' hops <- lapply(urls, ssrf_prepare_hop, policy = policy, request = list())
#' results <- ssrf_fetch_batch(hops, max_active = 8)
#' results$admin$code
#'
#' if (interactive()) {
#'   urls <- c("https://example.com/a.xml", "https://example.com/b.xml")
#'   results <- vector("list", length(urls))
#'   at <- seq_along(urls) # the URL each hop of the round belongs to
#'   hops <- lapply(urls, ssrf_prepare_hop, policy = policy, request = list())
#'   while (length(hops)) {
#'     round <- ssrf_fetch_batch(hops, max_active = 8)
#'     results[at] <- round
#'     # The redirects of this round are the next round's hops.
#'     followed <- mapply(
#'       function(hop, result) {
#'         inherits(result, "ssrfr_response") &&
#'           result$status %in% c(301, 302, 303, 307, 308) &&
#'           identical(hop$state$location_count, 1L)
#'       },
#'       hops,
#'       round
#'     )
#'     at <- at[followed]
#'     hops <- lapply(hops[followed], function(hop) {
#'       ssrf_prepare_hop(hop$state$location, policy, from = hop)
#'     })
#'   }
#' }
#'
#' @export
ssrf_fetch_batch <- function(hops, max_active) {
  # Before anything is evaluated: preparing the hops may be part of the call.
  called <- now()
  # Both arguments are evaluated before anything is checked: evaluating one
  # could spend a binding in the other.
  valid_cap <- !missing(max_active) && is_batch_cap(max_active)
  if (missing(hops) || !is.list(hops)) {
    batch_misuse("`hops` must be a list.")
  }
  # A plain list, with nothing kept but the names: a classed one could answer
  # `[[` differently each time.
  hops <- lapply(unclass(hops), identity)
  bound <- vapply(hops, is_binding, logical(1))
  check_batch(hops, bound, valid_cap)
  bindings <- hops[bound]
  # All of them or none: an interrupt waits.
  suspendInterrupts(
    for (binding in bindings) {
      spend_binding(binding)
    }
  )
  hops[bound] <- run_fetches(
    lapply(bindings, new_fetch),
    slots = max_active,
    alone = FALSE,
    called = called
  )
  hops
}

batch_misuse <- function(message, kind = "invalid_argument") {
  abort_ssrfr(kind, message, fn = "ssrf_fetch_batch")
}

# §2.7: the whole list is checked before any binding is spent. `bound` says
# which of `hops` are bindings. A spent one is reported first, as the more
# specific kind (§6.6). Nothing here runs a method of an element.
check_batch <- function(hops, bound, valid_cap) {
  spent <- bound
  spent[bound] <- !vapply(
    hops[bound],
    function(binding) isTRUE(binding_store(binding)$fetchable),
    logical(1)
  )
  if (any(spent)) {
    batch_misuse(
      paste0(
        batch_position(spent),
        " was already fetched; prepare the hop again."
      ),
      "spent_binding"
    )
  }
  if (!valid_cap) {
    batch_misuse("`max_active` must be one whole number from 1 to 100.")
  }
  other <- !bound
  other[other] <- !vapply(hops[other], is_prepare_outcome, logical(1))
  if (any(other)) {
    batch_misuse(paste0(
      batch_position(other),
      " is not a binding, refusal or failure from ssrf_prepare_hop()."
    ))
  }
  # duplicated() compares environments by identity. Two bindings that share a
  # store are one: whichever is fetched first spends both.
  twice <- bound
  twice[bound] <- duplicated(lapply(hops[bound], binding_store))
  if (any(twice)) {
    batch_misuse(paste0(
      batch_position(twice),
      " is a binding the list already holds; prepare the hop again."
    ))
  }
}

# How a message names the first element `at` marks: by position, never by a
# value or a name, which the caller chose (§2.3).
batch_position <- function(at) {
  paste0("`hops[[", which(at)[[1L]], "]]`")
}

# Whether `x` is a binding whose fields can be read and spent, so that
# spending a checked list can't stop halfway.
is_binding <- function(x) {
  inherits(x, "ssrfr_binding") &&
    is.environment(x) &&
    !is.null(binding_store(x))
}

# The store behind a binding's `state` (new_binding_state()), or NULL when
# there is none.
binding_store <- function(binding) {
  state <- .subset2(binding, "state")
  if (!is.environment(state) || identical(state, emptyenv())) {
    return(NULL)
  }
  store <- parent.env(state)
  if ("fetchable" %in% names(store)) store
}

# §2.7: `max_active` is one whole number from 1 to 100, integer or double.
is_batch_cap <- function(x) {
  typeof(x) %in%
    c("integer", "double") &&
    !is.object(x) &&
    length(x) == 1L &&
    x %in% 1:100
}

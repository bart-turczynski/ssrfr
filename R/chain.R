# The loop helper (ssrfr-v1.md §2.2, §8 items 25 and 35): ssrf_fetch_chain()
# follows a redirect chain for a caller without a loop of its own. It is
# built only on the public ssrf_prepare_hop(), ssrf_fetch() and, under
# `records = TRUE`, ssrf_hop_record() (R/record.R), calling them exactly as a
# caller's loop would, and adds no capability they lack (§1.3). Its body, and
# its steps at the end of this file, read nothing but those three, one another
# and base R, not even `followed_statuses` or abort_ssrfr(); test-chain.R walks
# them to hold that line. So its own argument checks build their misuse
# condition with base R, in the shape R/conditions.R gives every other.

#' Follow a redirect chain through the guard
#'
#' Fetches a URL through the guard and follows its redirects, hop by hop,
#' for a caller without a redirect loop of its own. It is the loop
#' documented under [ssrf_prepare_hop()], and nothing more: each hop is
#' prepared with [ssrf_prepare_hop()] and fetched with [ssrf_fetch()], so
#' every hop is checked from the start, resolved once and pinned, the
#' request plan is inherited and stripped across origins, and the chain's
#' budgets are its first hop's.
#'
#' Only a followed redirect is followed: a `301`, `302`, `303`, `307` or
#' `308` response with exactly one `Location` field. The next hop is
#' prepared with `from` set to the previous binding and `url` set to the
#' `Location` value that binding recorded, byte for byte. Any other response
#' ends the chain and is returned as it is, a `304` or a `302` without
#' `Location` included. Once the chain has followed the policy's
#' `max_redirects` redirects, [ssrf_fetch()] refuses the next `3xx` as
#' `"redirect-limit"`, which ends the chain too; the helper keeps no count
#' of its own. A redirect to another origin that keeps the method of a request
#' with a body ends it as `"redirect-body"`, as [ssrf_prepare_hop()] explains.
#'
#' Each hop looks its name up again. Over `http` nothing proves that the same
#' machine answers the next hop, even at the same origin, so send no secrets
#' over it.
#'
#' By default it returns only the last outcome. Under `records = TRUE` it
#' also returns the record of every hop it prepared, as [ssrf_hop_record()]
#' builds it, so an application can log every hop, as OWASP's "log all
#' accepted and blocked network flows" asks. The records hold network
#' facts, every hop's pin, attempts and URL, internal addresses included
#' where the policy's `allow_ranges` opened them: they are for the
#' operator, never for an untrusted party. A record's URL omits the query
#' unless `record_query = "include_sensitive"`; each hop is fetched with
#' its full URL either way. A misuse error raised partway through the
#' chain, such as a redirect hop's plan that its policy refuses, returns
#' nothing, so the records of the hops already sent are lost with it; a
#' caller that must log them runs its own loop with [ssrf_hop_record()].
#'
#' @param url The URL of the chain's first hop, a single absolute URL
#'   string.
#' @param policy The policy to decide every hop under, from
#'   [ssrf_policy()]. Its `max_redirects` and `total_timeout` bound the
#'   whole chain.
#' @param request The request plan for the first hop, a list as described
#'   under [ssrf_prepare_hop()]; `list()` is a plain `GET`. It has no
#'   default, as a first hop's plan has none. Later hops inherit it,
#'   transformed for each redirect.
#' @param records Whether to return the record of every hop beside the last
#'   outcome: `FALSE`, the default, or `TRUE`.
#' @param record_query Whether the records' URLs keep their query, under
#'   `records = TRUE`: `"omit"`, the default, drops it; `"include_sensitive"`
#'   keeps it, as [ssrf_hop_record()] describes. A record's `print()` never
#'   shows a query either way.
#'
#' @return Under the default `records = FALSE`, what the chain's last call
#'   returned, told apart by class: the final response, class
#'   `ssrfr_response`, as [ssrf_fetch()] describes it; the refusal that
#'   ended the chain, class `ssrfr_refusal`, such as `"redirect-limit"`,
#'   `"redirect-body"`, `"downgrade"` or an address refusal on any hop; or the
#'   operational failure that ended it, class `ssrfr_failure`. A refusal and a
#'   failure name the hop, and the host and address where they are known, for
#'   the operator; project them with [ssrf_public_reason()] before an untrusted
#'   party sees them. A misuse, such as a request plan that breaks a header
#'   rule, is the error [ssrf_prepare_hop()] raises.
#'
#'   Under `records = TRUE`, a list of class `ssrfr_chain_result` with two
#'   fields: `result`, that same last outcome, and `chain`, the hop records,
#'   first hop first, one for every hop prepared, each of class
#'   `ssrfr_hop_record`. Pass on `result` alone, projected with
#'   [ssrf_public_reason()] where it is a refusal or failure; never the
#'   chain or the whole list.
#'
#' @seealso [ssrf_prepare_hop()] and [ssrf_fetch()], the per-hop primitives
#'   it is built on, for a caller with its own loop; [ssrf_hop_record()] to
#'   record each hop of that loop.
#'
#' @examples
#' policy <- ssrf_policy()
#'
#' # Refused before any network I/O: the chain ends at its first hop.
#' refused <- ssrf_fetch_chain(
#'   "http://169.254.169.254/latest/",
#'   policy,
#'   request = list()
#' )
#' refused$code
#' ssrf_public_reason(refused)
#'
#' # The same chain with its record.
#' traced <- ssrf_fetch_chain(
#'   "http://169.254.169.254/latest/",
#'   policy,
#'   request = list(),
#'   records = TRUE
#' )
#' traced$chain[[1]]$code
#' traced
#'
#' if (interactive()) {
#'   result <- ssrf_fetch_chain(
#'     "https://example.com/start",
#'     ssrf_policy(max_redirects = 5),
#'     request = list(headers = c(Authorization = "Bearer secret"))
#'   )
#'   if (inherits(result, "ssrfr_response")) {
#'     print(result$status)
#'     writeLines(rawToChar(result$body))
#'   } else {
#'     # A refusal's code or a failure's cause, for the operator only.
#'     refused <- inherits(result, "ssrfr_refusal")
#'     print(if (refused) result$code else result$cause)
#'   }
#' }
#'
#' @export
ssrf_fetch_chain <- function(
  url,
  policy,
  request,
  records = FALSE,
  record_query = c("omit", "include_sensitive")
) {
  if (!isTRUE(records) && !isFALSE(records)) {
    fetch_chain_misuse("`records` must be TRUE or FALSE.")
  }
  record_query <- fetch_chain_query(record_query)
  chain <- list()
  # The plan is read where ssrf_prepare_hop() first needs it, after it has
  # checked `url` and `policy`.
  result <- ssrf_prepare_hop(
    url,
    policy,
    request = if (missing(request)) {
      fetch_chain_misuse(
        "`request` is required: the first hop's plan (`list()` is a plain GET)."
      )
    } else {
      request
    }
  )
  repeat {
    if (!inherits(result, "ssrfr_binding")) {
      # Refused or failed at prepare: the record has no binding (§6.8).
      if (records) {
        chain[[length(chain) + 1L]] <- ssrf_hop_record(
          NULL,
          result,
          record_query
        )
      }
      break
    }
    binding <- result
    result <- ssrf_fetch(binding)
    if (records) {
      chain[[length(chain) + 1L]] <- ssrf_hop_record(
        binding,
        result,
        record_query
      )
    }
    if (!fetch_chain_followed(binding, result)) {
      break
    }
    # §2.6: the Location as the binding recorded it, byte for byte.
    result <- ssrf_prepare_hop(binding$state$location, policy, from = binding)
  }
  if (!records) {
    return(result)
  }
  structure(list(result = result, chain = chain), class = "ssrfr_chain_result")
}

# ssrf_fetch_chain()'s misuse condition.
fetch_chain_misuse <- function(message) {
  stop(errorCondition(
    message,
    kind = "invalid_argument",
    class = c("ssrfr_error_invalid_argument", "ssrfr_error"),
    call = call("ssrf_fetch_chain")
  ))
}

# `record_query` checked, and its default resolved to the first choice.
fetch_chain_query <- function(record_query) {
  choices <- c("omit", "include_sensitive")
  if (identical(record_query, choices)) {
    record_query <- choices[[1L]]
  }
  if (
    !is.character(record_query) ||
      length(record_query) != 1L ||
      !record_query %in% choices
  ) {
    fetch_chain_misuse(
      "`record_query` must be \"omit\" or \"include_sensitive\"."
    )
  }
  record_query
}

# §2.3: a followed redirect is a 301, 302, 303, 307 or 308 response with
# exactly one Location field; anything else ends the chain.
fetch_chain_followed <- function(binding, result) {
  inherits(result, "ssrfr_response") &&
    result$status %in% c(301L, 302L, 303L, 307L, 308L) &&
    identical(binding$state$location_count, 1L)
}

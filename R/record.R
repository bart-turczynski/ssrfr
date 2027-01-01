# The hop record (ssrfr-v1.md §6.8): one standard, operator-side account of a
# hop, built by ssrf_hop_record() from a spent binding and its outcome, or
# from the outcome alone for a hop ssrf_prepare_hop() refused or failed.
# ssrf_fetch_chain(records = TRUE) (R/chain.R) builds its chain with it.
#
# A record is a plain list that holds no environment and no binding. Its
# field names are API (§6.1): test-record.R pins them at every level. It
# holds no body, no header value, no request-plan value and no operator
# detail but `check`. Its `url` has no userinfo or fragment, and no query
# unless the caller asked for it with record_query = "include_sensitive";
# even then the format() of a record or a chain result withholds the query
# text, with withhold_query() (R/outcome.R), as every ssrfr print method
# does, and the builder's errors quote no value (§2.2's print rule).

# The values of `record_query`, the default first.
record_query_choices <- c("omit", "include_sensitive")

# The field names of a record, in order (§6.8). test-record.R pins them.
hop_record_fields <- c(
  "hop",
  "url",
  "origin",
  "address",
  "pin_used",
  "attempts",
  "status",
  "redirect",
  "downgrade",
  "result",
  "code",
  "cause",
  "check",
  "accept_encoding"
)

#' Record one hop for an operator's log
#'
#' Builds the standard record of one hop of a redirect chain: where the hop
#' went, what the guard decided, the address it connected to and how it
#' ended. A caller with its own loop over [ssrf_prepare_hop()] and
#' [ssrf_fetch()] calls it once per hop; [ssrf_fetch_chain()] returns the
#' same records under `records = TRUE`. `ssrfr` logs nothing itself: the
#' record is the data an application's log is made from, as OWASP's "log
#' all accepted and blocked network flows" asks.
#'
#' Pass the hop's binding and the outcome [ssrf_fetch()] returned for it.
#' For a hop that [ssrf_prepare_hop()] refused or failed, which made no
#' binding, pass `binding = NULL` and that refusal or failure: the record
#' then has no connection facts, and its binding fields are `NA`.
#'
#' A record holds network facts: the address a refusal names, the address
#' the fetch connected to and every address tried. Like a refusal's detail,
#' it is for the operator: an untrusted party sees only the chain's final
#' outcome, projected with [ssrf_public_reason()], never a record.
#'
#' A record's `url` keeps the scheme, host, port and path, never userinfo or
#' a fragment, and by default no query either. A query can hold a secret,
#' such as an authorization code, the signature of a signed link or a
#' sign-in token, so it is kept only under
#' `record_query = "include_sensitive"`. The request
#' is made with the full URL either way. The path is always kept, so a
#' record is query-omitted, not free of secrets: a secret a server puts in
#' the path reaches it. The `print()` and `format()` of a record never show
#' a query, even one it keeps.
#'
#' @param binding The hop's binding, spent by [ssrf_fetch()]; or `NULL` for
#'   a hop [ssrf_prepare_hop()] refused or failed.
#' @param outcome What the hop ended with: the response, refusal or failure
#'   [ssrf_fetch()] returned for `binding`, or with `binding = NULL`, the
#'   refusal or failure [ssrf_prepare_hop()] returned.
#' @param record_query Whether the record's `url` keeps the query:
#'   `"omit"`, the default, drops it; `"include_sensitive"` keeps it.
#'
#' @return A list of class `ssrfr_hop_record` with the fields:
#'   \describe{
#'     \item{`hop`}{The hop index, 1 for the first hop.}
#'     \item{`url`}{The hop's URL, as above; `NA` when it cannot be parsed.}
#'     \item{`origin`}{A list of the binding's `scheme`, `host` and `port`;
#'       without a binding, the host the outcome names, and `NA` scheme and
#'       port.}
#'     \item{`address`}{The address a refusal or failure names; `NA` for a
#'       response or when it names none.}
#'     \item{`pin_used`}{The address the fetch connected to; `NA` when no
#'       connection to a validated address was confirmed.}
#'     \item{`attempts`}{Each connection attempt, as the address and how it
#'       ended; empty when none was made.}
#'     \item{`status`}{The status the transport observed, an integer; `NA`
#'       when none.}
#'     \item{`redirect`}{The binding's record of the redirect that led to
#'       the hop (`from_hop`, `status`, `cross_origin`, `method`,
#'       `body_dropped`, `dropped`), as [ssrf_prepare_hop()] describes it;
#'       `NULL` on a first hop and without a binding.}
#'     \item{`downgrade`}{`TRUE` when the hop was an `https` to `http`
#'       redirect that `allow_downgrade` admitted, `FALSE` otherwise, `NA`
#'       without a binding.}
#'     \item{`result`}{`"response"`, `"refusal"` or `"failure"`.}
#'     \item{`code`}{The refusal's reason code; `NA` otherwise.}
#'     \item{`cause`}{The failure's cause; `NA` otherwise.}
#'     \item{`check`}{The outcome's `detail$check`; `NA` when it has none.}
#'     \item{`accept_encoding`}{The `Accept-Encoding` value [ssrf_fetch()]
#'       asked libcurl to send for the hop's request, `"gzip"`, kept once its
#'       connection opened: what `ssrfr` asked for, not proof of what reached
#'       the wire. `NA` exactly when `pin_used` is: when no connection to a
#'       validated address was confirmed, and without a binding.}
#'   }
#'   A pair that does not belong together is an error of class
#'   `ssrfr_error_invalid_argument`: an outcome that is not a response,
#'   refusal or failure; a response, or a refusal or failure from
#'   [ssrf_fetch()], without its binding; a binding not yet fetched; a response
#'   with another status than the binding records; or, with a binding, a refusal
#'   or failure from [ssrf_prepare_hop()], or one with another hop index, code
#'   or cause than the binding records.
#'
#'   Nothing else is compared, so the result of another binding can pass, such
#'   as a response with the same status. The record then mixes two hops. Keep
#'   each binding together with its own result.
#'
#' @seealso [ssrf_fetch_chain()] with `records = TRUE` for the records of a
#'   whole chain.
#'
#' @examples
#' policy <- ssrf_policy()
#'
#' # A hop refused before any network I/O has no binding.
#' refused <- ssrf_prepare_hop(
#'   "http://169.254.169.254/latest/?token=not-logged",
#'   policy,
#'   request = list()
#' )
#' record <- ssrf_hop_record(NULL, refused)
#' record$code
#' record$url
#' record
#'
#' if (interactive()) {
#'   # In a caller's own loop, one record per hop.
#'   records <- list()
#'   url <- "https://example.com/"
#'   result <- ssrf_prepare_hop(url, policy, request = list())
#'   repeat {
#'     if (!inherits(result, "ssrfr_binding")) {
#'       # Refused or failed at prepare: there is no binding.
#'       records[[length(records) + 1L]] <- ssrf_hop_record(NULL, result)
#'       break
#'     }
#'     binding <- result
#'     result <- ssrf_fetch(binding)
#'     records[[length(records) + 1L]] <- ssrf_hop_record(binding, result)
#'     followed <- inherits(result, "ssrfr_response") &&
#'       result$status %in% c(301, 302, 303, 307, 308) &&
#'       identical(binding$state$location_count, 1L)
#'     if (!followed) {
#'       break
#'     }
#'     url <- binding$state$location
#'     result <- ssrf_prepare_hop(url, policy, from = binding)
#'   }
#' }
#'
#' @export
ssrf_hop_record <- function(
  binding,
  outcome,
  record_query = c("omit", "include_sensitive")
) {
  record_query <- check_record_query(record_query, "ssrf_hop_record")
  bad <- function(message) {
    abort_ssrfr("invalid_argument", message, fn = "ssrf_hop_record")
  }
  kind <- if (missing(outcome)) NA else hop_record_kind(outcome)
  if (is.na(kind)) {
    bad("`outcome` must be a response, a refusal or an operational failure.")
  }
  if (missing(binding)) {
    bad("`binding` must be a binding returned by ssrf_prepare_hop(), or NULL.")
  }
  if (is.null(binding)) {
    if (!is_prepare_outcome(outcome)) {
      bad(paste0(
        "`binding` is required for a response, and for a refusal or failure ",
        "ssrf_fetch() returned; only an outcome of ssrf_prepare_hop() has none."
      ))
    }
    return(hop_record_prepared(outcome, kind, record_query))
  }
  step <- if (kind == "response") NA_integer_ else outcome_step(outcome)
  check_hop_record_binding(binding, outcome, kind, step, bad)
  hop_record_fetched(binding, outcome, kind, record_query)
}

# `record_query` checked and matched against its choices, for the exported
# function `fn`. Not a string among them is `invalid_argument`.
check_record_query <- function(record_query, fn) {
  if (identical(record_query, record_query_choices)) {
    return(record_query_choices[[1L]])
  }
  if (!is_string(record_query) || !record_query %in% record_query_choices) {
    abort_ssrfr(
      "invalid_argument",
      "`record_query` must be \"omit\" or \"include_sensitive\".",
      fn = fn
    )
  }
  plain(record_query)
}

# "response", "refusal" or "failure" for an outcome, NA for anything else.
hop_record_kind <- function(outcome) {
  if (inherits(outcome, "ssrfr_response")) {
    "response"
  } else if (inherits(outcome, "ssrfr_refusal")) {
    "refusal"
  } else if (inherits(outcome, "ssrfr_failure")) {
    "failure"
  } else {
    NA_character_
  }
}

# The lifecycle step a refusal or failure names (§12), NA when it names none.
outcome_step <- function(outcome) {
  step <- outcome$detail$step
  if (is.numeric(step) && length(step) == 1L && !is.na(step)) {
    as.integer(step)
  } else {
    NA_integer_
  }
}

# Whether `x` is a refusal or failure ssrf_prepare_hop() returned: one that
# names a step from 1 to 8 (§6.8). It runs no method: `x` can be anything, and
# one for `$` could fetch a binding ssrf_fetch_batch() has already checked.
is_prepare_outcome <- function(x) {
  if (!hop_record_kind(x) %in% c("refusal", "failure") || !is.list(x)) {
    return(FALSE)
  }
  detail <- unclass(x)[["detail"]]
  if (!is.list(detail)) {
    return(FALSE)
  }
  step <- unclass(detail)[["step"]]
  !is.object(step) && is.numeric(step) && length(step) == 1L && step %in% 1:8
}

# Whether `step`, from outcome_step(), is one ssrf_fetch() takes (§12): 9 to 13.
is_fetch_step <- function(step) {
  !is.na(step) && step >= 9L && step <= 13L
}

# Checks that `outcome`, of `kind`, is what the spent `binding` records
# (§6.8): a response with its status, or a fetch-side refusal or failure of
# its hop with its code or cause. No message quotes a value.
check_hop_record_binding <- function(binding, outcome, kind, step, bad) {
  if (!inherits(binding, "ssrfr_binding") || !is.environment(binding)) {
    bad("`binding` must be a binding returned by ssrf_prepare_hop(), or NULL.")
  }
  state <- binding$state
  recorded <- state$outcome
  if (!identical(state$fetchable, FALSE) || !is_string(recorded)) {
    bad("`binding` records no fetch; pass it to ssrf_fetch() first.")
  }
  agrees <- if (kind == "response") {
    identical(recorded, "response") &&
      identical(as.integer(outcome$status), state$status)
  } else {
    token <- if (kind == "refusal") outcome$code else outcome$cause
    is_fetch_step(step) &&
      identical(as.integer(outcome$hop), as.integer(binding$hop)) &&
      identical(token, recorded)
  }
  if (!isTRUE(agrees)) {
    bad(paste0(
      "`outcome` is not what `binding` records: pass the outcome ssrf_fetch() ",
      "returned for this binding."
    ))
  }
  invisible()
}

# `outcome`, which ssrf_prepare_hop() ended a hop with, carrying the URL its
# record is made from: `url`, the one a binding would have held, as
# record_url() writes it with its query. The outcome's own `url` is a display
# form, with percent-escapes decoded and a hint after an internationalized
# host, so the exact URL cannot be read back from it (§6.8). NA when `url` is
# NULL or names no host.
with_record_url <- function(outcome, url) {
  attr(outcome, "record_url") <- record_url(url, "include_sensitive")
  outcome
}

# The record of a hop ssrf_prepare_hop() ended, built from the outcome
# alone: no connection facts, the binding fields NA (§6.8).
hop_record_prepared <- function(outcome, kind, record_query) {
  host <- outcome$host
  url <- default_if_null(attr(outcome, "record_url", TRUE), outcome$url)
  new_hop_record(
    hop = as.integer(outcome$hop),
    url = record_url(url, record_query),
    origin = list(
      scheme = NA_character_,
      host = if (is_string(host)) host else NA_character_,
      port = NA_integer_
    ),
    address = outcome_address(outcome),
    pin_used = NA_character_,
    attempts = character(),
    status = NA_integer_,
    redirect = NULL,
    downgrade = NA,
    accept_encoding = NA_character_,
    outcome = outcome,
    kind = kind
  )
}

# The record of a hop fetched through `binding`.
hop_record_fetched <- function(binding, outcome, kind, record_query) {
  state <- binding$state
  origin <- binding$origin
  status <- state$status
  pin <- state$pin_used
  # The value kept with the pin when the connection opened (R/engine.R),
  # never recomputed from the session's libcurl capabilities.
  sent <- state$accept_encoding
  new_hop_record(
    hop = as.integer(binding$hop),
    url = record_url(binding$url, record_query),
    origin = list(
      scheme = as.character(origin$scheme),
      host = as.character(origin$host),
      port = as.integer(origin$port)
    ),
    address = if (kind == "response") {
      NA_character_
    } else {
      outcome_address(outcome)
    },
    pin_used = if (is_string(pin)) pin else NA_character_,
    attempts = as.character(state$attempts),
    status = if (length(status) == 1L) as.integer(status) else NA_integer_,
    redirect = binding$redirect,
    downgrade = isTRUE(binding$downgrade),
    accept_encoding = if (is_string(sent)) sent else NA_character_,
    outcome = outcome,
    kind = kind
  )
}

outcome_address <- function(outcome) {
  address <- outcome$address
  if (is_string(address)) address else NA_character_
}

new_hop_record <- function(
  hop,
  url,
  origin,
  address,
  pin_used,
  attempts,
  status,
  redirect,
  downgrade,
  accept_encoding,
  outcome,
  kind
) {
  check <- if (kind == "response") NULL else outcome$detail$check
  structure(
    list(
      hop = hop,
      url = url,
      origin = origin,
      address = address,
      pin_used = pin_used,
      attempts = attempts,
      status = status,
      redirect = redirect,
      downgrade = downgrade,
      result = kind,
      code = if (kind == "refusal") outcome$code else NA_character_,
      cause = if (kind == "failure") outcome$cause else NA_character_,
      check = if (is_string(check)) check else NA_character_,
      accept_encoding = accept_encoding
    ),
    class = "ssrfr_hop_record"
  )
}

# A hop's URL for its record (§6.8): scheme, host, port and path from rurl's
# parse, never userinfo or a fragment, and the query only under
# "include_sensitive". NA when rurl cannot parse it, and for bytes that are no
# text, which no parser is given.
record_url <- function(url, record_query) {
  if (!is_string(url) || is_bytes(url)) {
    return(NA_character_)
  }
  parsed <- read_rurl_parse(url)
  if (!record_url_absolute(parsed)) {
    return(NA_character_)
  }
  port <- parsed$port
  path <- parsed$path
  query <- parsed$query
  paste0(
    parsed$scheme,
    "://",
    parsed$host,
    if (length(port) == 1L && !is.na(port)) paste0(":", port),
    if (is_string(path)) path else "/",
    if (record_query == "include_sensitive" && is_string(query)) {
      paste0("?", query)
    }
  )
}

# Whether read_rurl_parse()'s answer has a scheme and a host to show.
record_url_absolute <- function(parsed) {
  is_string(parsed$scheme) &&
    nzchar(parsed$scheme) &&
    is_string(parsed$host) &&
    nzchar(parsed$host)
}

#' @export
format.ssrfr_hop_record <- function(x, ...) {
  line <- function(label, value) {
    if (length(value) != 1L || is.na(value)) {
      NULL
    } else {
      paste0("  ", label, ": ", value)
    }
  }
  origin <- x$origin
  shown_origin <- if (is.na(origin$scheme)) {
    origin$host
  } else {
    paste0(origin$scheme, "://", origin$host, ":", origin$port)
  }
  c(
    paste0("<ssrfr_hop_record> (hop ", x$hop, ", ", x$result, ")"),
    line("code", x$code),
    line("cause", x$cause),
    line("check", x$check),
    line("status", x$status),
    line("url", withhold_query(x$url)),
    line("origin", shown_origin),
    line("address", x$address),
    line("pin", x$pin_used),
    if (length(x$attempts)) paste0("  attempts: ", toString(x$attempts)),
    line("downgrade", x$downgrade),
    format_ssrfr_binding_redirect(x$redirect),
    line("accept-encoding", x$accept_encoding)
  )
}

#' @export
format.ssrfr_chain_result <- function(x, ...) {
  # The result's own format() already withholds its URL's query (§2.2).
  result <- format(x$result)
  hops <- vapply(
    x$chain,
    function(record) {
      ended <- switch(
        record$result,
        response = "response",
        refusal = paste("refusal", record$code),
        failure = paste("failure", record$cause)
      )
      paste0(
        "    hop ",
        record$hop,
        ": ",
        ended,
        if (!is.na(record$status)) paste0(", status ", record$status),
        if (!is.na(record$url)) paste0(", ", withhold_query(record$url))
      )
    },
    character(1)
  )
  c(
    paste0(
      "<ssrfr_chain_result> (",
      length(x$chain),
      if (length(x$chain) == 1L) " hop)" else " hops)"
    ),
    "  result:",
    paste0("  ", result),
    "  chain:",
    hops
  )
}

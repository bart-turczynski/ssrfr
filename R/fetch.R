# ssrf_fetch() (ssrfr-v1.md §2.2, §2.5, §12 steps 9-13, §14): consumes a
# binding, connects only to its validated addresses through a `connect_to`
# pin, checks the pin held, reads the whole response within the limits, and
# refuses a 3xx past the chain's redirect budget (step 13, R/redirect.R).
#
# Failover (§2.5): the validated addresses are tried in resolver order, and
# the next is tried only after an attempt that ended before a connection was
# established. `pin-mismatch` ends the fetch at once. When every address has
# been tried, the cause is `timeout` if every attempt's connect timed out and
# `connect-failed` otherwise (§6.6). There are no retries: the request is sent
# at most once.

# Causes of an attempt that established a connection, by curl error class.
# Every TLS failure is `tls-failed`; a class not listed is `protocol-error`.
# A size limit is never libcurl's: ssrfr's own callbacks count the header
# and the decoded body, and record the limit they reached.
curl_error_causes <- c(
  curl_error_operation_timedout = "timeout",
  curl_error_peer_failed_verification = "tls-failed",
  curl_error_use_ssl_failed = "tls-failed"
)

connected_cause <- function(error) {
  if (startsWith(error, "curl_error_ssl_")) {
    return("tls-failed")
  }
  cause <- curl_error_causes[error]
  if (is.na(cause)) "protocol-error" else unname(cause)
}

#' Fetch through a guarded binding
#'
#' Makes the request a binding from [ssrf_prepare_hop()] describes, connecting
#' only to an address that binding validated. The name is never resolved
#' again: the connection is pinned to the validated address while TLS, the
#' `Host` header and certificate verification stay bound to the hostname.
#' Certificate verification is never weakened, no proxy is used whatever the
#' environment says, redirects are not followed, and the request goes over
#' HTTP/1.1 on a new connection that is closed when the fetch returns.
#'
#' A binding is single-use. `ssrf_fetch()` spends it on entry, so a second
#' call with the same binding is an error of class
#' `ssrfr_error_spent_binding`, even when the first was interrupted. The
#' spent binding stays readable: its `state` records the response status,
#' the `Location` field, the address the connection was pinned to, the
#' `Accept-Encoding` value `ssrfr` asked libcurl to send on that connection
#' (`accept_encoding`) and each address tried. A recorded status alone does
#' not mean the fetch succeeded: a size-limit failure and a
#' `"redirect-limit"` refusal record one too.
#'
#' When a name resolved to several addresses, they are tried in the order
#' the resolver returned them, moving on only when a connection could not be
#' established; a request is never sent twice. After connecting, `ssrfr`
#' confirms from libcurl's trace that the connection went to the pinned
#' address; if it cannot, the fetch fails as `"pin-mismatch"` without trying
#' another address.
#'
#' The whole response is read before `ssrf_fetch()` returns, within the
#' policy's limits: `max_response_size` counts the body's bytes after any
#' `gzip` or `deflate` decoding, as they arrive, so a compressed body cannot
#' exceed it; `max_header_bytes` and `max_header_fields` bound the header,
#' including any interim `1xx` responses and the trailer fields of a chunked
#' body, as it arrives;
#' `connect_timeout` bounds each connection attempt and `total_timeout` the
#' time spent in `ssrfr` for the chain, decoding included. Under the policy's
#' `truncate_body = TRUE`, a `2xx` body over `max_response_size` is the one
#' exception to a whole body: the transfer still stops at the limit, and
#' the response keeps the body's first `max_response_size` decoded bytes.
#'
#' A redirect is returned, not followed: its status and `Location` are in the
#' response, and the next hop is prepared with
#' `ssrf_prepare_hop(location, policy, from = binding)`. A caller that wants
#' the whole chain followed calls [ssrf_fetch_chain()] from the first hop,
#' in place of [ssrf_prepare_hop()] and `ssrf_fetch()`; it cannot take over
#' a redirect already in hand. Once the chain has followed the policy's
#' `max_redirects` redirects, a `3xx` response is refused as
#' `"redirect-limit"` instead, with or without `Location`; under
#' `max_redirects = 0` every `3xx` is. The refusal is decided at the status
#' line and the transfer stopped there, so nothing after it changes it: not
#' a second `Location`, nor a body over the limits or one that stalls.
#' `ssrfr` guards only requests made
#' through a binding. R's own
#' `download.file()`, `url()`, `readLines()` on a URL, direct `curl` calls,
#' and the packages that read URLs through them, such as
#' `jsonlite::fromJSON(url)`, `data.table::fread(url)` and
#' `xml2::read_xml(url)`, stay unguarded, as does the `curl` command-line
#' tool.
#'
#' @section Testing against a local server:
#' A loopback server is a refused destination, so a test that fetches one
#' through the guard reopens loopback in its own policy, with
#' `ssrf_policy(allow_ranges = "127.0.0.0/8", allow_ports = <port>)`. `ssrfr`
#' has no test mode and no switch that turns the guard off; keep such a
#' policy out of production code.
#'
#' @param binding A binding from [ssrf_prepare_hop()] that has not been
#'   fetched.
#'
#' @return A response, class `ssrfr_response`; an operational failure, class
#'   `ssrfr_failure`; or, for a `3xx` response past the chain's redirect
#'   budget, a refusal, class `ssrfr_refusal`, with code
#'   `"redirect-limit"`.
#'
#'   A response is a plain list that owns no handle, connection or file:
#'   `status` (the HTTP status code), `headers` (the final response's header
#'   fields, a character vector named by lowercase field name, without the
#'   trailer fields of a chunked body; a value that is not valid UTF-8 is
#'   kept byte for byte and marked `"bytes"`) and `body` (the decoded
#'   body, a raw vector; `rawToChar(response$body)` reads text). Its
#'   `print()` and `format()` show only the status, the media type and the
#'   body size, never the body or another header value.
#'
#'   Under a policy with `truncate_body = TRUE`, a response also carries
#'   `truncated`, `TRUE` when `body` holds only the first
#'   `max_response_size` decoded bytes of a longer `2xx` body, and
#'   `observed_bytes`, the decoded body bytes reached: for a truncated body,
#'   the bytes up to the end of the delivery that exceeded the limit, so
#'   more than `max_response_size` but not the full size, which is never
#'   read; otherwise the body's size. The cut falls at a byte, so text may
#'   end inside a multi-byte character. Under the default policy a response
#'   has neither field.
#'
#'   A failure carries `cause`, from `ssrf_vocabulary("causes")`:
#'   `"connect-failed"`, `"timeout"`, `"tls-failed"`, `"pin-mismatch"`,
#'   `"response-too-large"` or `"protocol-error"`. Its `detail` lists each
#'   address tried and how the attempt ended, and names the limit that was
#'   reached. A `"response-too-large"` failure whose `detail$check` is
#'   `"decoded-bytes"` (the body exceeded `max_response_size`) also carries
#'   `detail$status`, the final response's status, which
#'   `binding$state$status` records too, and `detail$observed_bytes`, the
#'   decoded body bytes reached, the delivery that exceeded the limit
#'   included. So a `404` with a large body stays distinguishable from a
#'   large `200`. The status is left out when libcurl's and the status
#'   line's disagree, and a header limit (`"header"`) records none. Such a
#'   binding records no response and no `Location`, so it is never a `from`.
#'
#' @seealso [ssrf_prepare_hop()], which makes the binding;
#'   [ssrf_public_reason()] before a failure reaches an untrusted party.
#'
#' @examples
#' binding <- ssrf_prepare_hop(
#'   "https://93.184.216.34/",
#'   ssrf_policy(),
#'   request = list()
#' )
#' \dontrun{
#' response <- ssrf_fetch(binding)
#' response
#' response$status
#' rawToChar(response$body)
#'
#' # A binding is spent on first use.
#' try(ssrf_fetch(binding))
#' binding$state$status
#' }
#'
#' # In a test, reach a local server by reopening loopback in the policy:
#' test_policy <- ssrf_policy(allow_ranges = "127.0.0.0/8", allow_ports = 8080)
#' ssrf_prepare_hop("http://127.0.0.1:8080/", test_policy, request = list())
#'
#' @export
ssrf_fetch <- function(binding) {
  fetch_entry(binding, NULL)
}

fetch_entry <- function(binding, obs, private = NULL) {
  if (!inherits(binding, "ssrfr_binding")) {
    abort_ssrfr(
      "invalid_argument",
      "`binding` must be a binding returned by ssrf_prepare_hop().",
      fn = "ssrf_fetch"
    )
  }
  if (!isTRUE(binding$state$fetchable)) {
    abort_ssrfr(
      "spent_binding",
      "This binding was already fetched; prepare the hop again.",
      fn = "ssrf_fetch"
    )
  }
  # §2.5: fetchability is spent on entry, before anything can fail.
  set_state(binding, fetchable = FALSE)
  started <- now()
  on.exit(
    set_state(
      binding,
      elapsed = binding$budget$elapsed + elapsed_since(started)
    ),
    add = TRUE
  )
  # A 3xx past the chain's redirect budget comes back as the redirect-limit
  # refusal (§12 step 13), decided in the attempt at its status line.
  result <- guarded_transfer(binding, started, obs, private)
  set_state(
    binding,
    outcome = if (inherits(result, "ssrfr_response")) {
      "response"
    } else if (inherits(result, "ssrfr_refusal")) {
      result$code
    } else {
      result$cause
    }
  )
  result
}

# Steps 9-13 over the validated addresses, in resolver order.
guarded_transfer <- function(binding, started, obs = NULL, private = NULL) {
  budget <- binding$budget$total_timeout - binding$budget$elapsed
  remaining <- function() budget - elapsed_since(started)
  capabilities <- session_curl_capabilities()
  endings <- character()
  # §6.6: no attempt is made once total_timeout is spent, the first
  # included; the check after a failed attempt below covers each later one.
  if (remaining() <= 0) {
    return(total_timeout_failure(binding, NA_character_, endings, step = 10L))
  }
  for (address in binding$validated) {
    account <- attempt_address(
      binding,
      address,
      remaining,
      capabilities,
      length(endings) + 1L,
      obs,
      private
    )
    endings <- c(endings, paste(address, account$ending))
    set_state(binding, attempts = endings)
    if (account$ending == "pin-mismatch") {
      return(attempt_failure(
        binding,
        "pin-mismatch",
        address,
        endings,
        account
      ))
    }
    if (account$ending %in% c("connect-failed", "connect-timeout")) {
      if (remaining() <= 0) {
        return(total_timeout_failure(binding, address, endings, step = 10L))
      }
      next
    }
    result <- guarded_transfer_connected(
      binding,
      account,
      address,
      endings,
      remaining
    )
    private_result(private, length(endings), binding$policy, account, result)
    return(result)
  }
  timed_out <- all(endsWith(endings, " connect-timeout"))
  fetch_failure(
    binding,
    if (timed_out) "timeout" else "connect-failed",
    NA_character_,
    endings,
    step = 10L,
    check = "failover-exhausted"
  )
}

# What the fetch returns once an attempt at `address` connected, which ends
# the failover: the redirect-limit refusal, the attempt's failure, a
# total_timeout spent while decoding, or the response.
guarded_transfer_connected <- function(
  binding,
  account,
  address,
  endings,
  remaining
) {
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
  # §12 step 13, decided at the status: the binding records the status it
  # observed, and no response, so it is never a `from`.
  if (account$step == 13L) {
    return(redirect_limit_refusal(binding))
  }
  if (!is.null(account$cause)) {
    return(attempt_failure(binding, account$cause, address, endings, account))
  }
  # §5.3: elapsed time is re-checked after decoding, which the transport's
  # own timer does not preempt.
  if (remaining() <= 0) {
    return(total_timeout_failure(binding, address, endings, step = 12L))
  }
  # The binding records a successful response only now (§2.3).
  set_state(binding, fetched = TRUE)
  account$response
}

# The failure the attempt at `address` ended the fetch with, as its `account`
# says.
attempt_failure <- function(binding, cause, address, endings, account) {
  fetch_failure(
    binding,
    cause,
    address,
    endings,
    step = account$step,
    check = account$check,
    limit = account$limit,
    callback = account$callback,
    # At the decoded-body check alone the failure carries the status, beside
    # the bytes reached (§6.6).
    status = if (!is.null(account$observed_bytes)) account$status,
    observed_bytes = account$observed_bytes
  )
}

# §6.6: total_timeout elapsing is `timeout` wherever it happens; `address`
# is the one last attempted.
total_timeout_failure <- function(binding, address, endings, step) {
  fetch_failure(
    binding,
    "timeout",
    address,
    endings,
    step = step,
    check = "total",
    limit = "total_timeout"
  )
}

fetch_failure <- function(binding, cause, address, endings, step, ...) {
  detail <- c(list(step = as.integer(step)), Filter(Negate(is.null), list(...)))
  if (length(endings)) {
    detail$attempts <- endings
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

# --- the account of one attempt -----------------------------------------------
# What one connection attempt came to, decided once, when its transfer has
# ended. The binding's state, the outcome, the row of §6.9 and the private
# capture (§6.10) all read it, and nothing else decides any of it again. A
# list, always of these fields, each NULL when it does not apply:
#
#   ending    "pin-mismatch", "connect-failed", "connect-timeout" or
#             "connected"
#   step      the lifecycle step it ended in (§12): 10, 11, 12, or 13 for a
#             3xx past the redirect budget
#   cause     why a connected attempt failed (§6.6)
#   check, limit  the check and the limit that ended it
#   callback  every callback that failed, in the order they first did
#   status, location_count, location  what the binding records (§2.3)
#   response  the response, which a connected attempt has when it has no
#             `cause` and did not end in step 13
#   observed_bytes  at the decoded-body check, the decoded bytes reached
#   accepted  the decoded bytes accepted, a body_accepted()
#   cut_short whether libcurl, a callback or a limit ended the transfer
#             before its end
#   accept_encoding  the value the attempt's options asked libcurl to send
new_account <- function(
  ending,
  step,
  cause = NULL,
  check = NULL,
  limit = NULL,
  callback = NULL,
  status = NULL,
  location_count = NULL,
  location = NULL,
  response = NULL,
  observed_bytes = NULL
) {
  list(
    ending = ending,
    step = step,
    cause = cause,
    check = check,
    limit = limit,
    callback = callback,
    status = status,
    location_count = location_count,
    location = location,
    response = response,
    observed_bytes = observed_bytes,
    accepted = NULL,
    cut_short = NULL,
    accept_encoding = NULL
  )
}

# One connection attempt at `address`, the fetch's number `i`, from its start
# to its account.
attempt_address <- function(
  binding,
  address,
  remaining,
  capabilities,
  i,
  obs = NULL,
  private = NULL
) {
  counter <- if (!is.null(obs)) new_delivery_counter()
  attempt <- new_attempt(binding, address, remaining, capabilities, counter)
  transfer <- read_transfer(
    attempt$opts,
    attempt$on_body,
    attempt$debug,
    attempt$progress
  )
  account <- attempt_unconnected(attempt, transfer, binding)
  if (is.null(account)) {
    # §6.10: the header is copied before anything parses it.
    private_headers(private, binding$policy, transfer)
    account <- attempt_connected(attempt, transfer, binding)
    private_extent(private, transfer, attempt$seen$header, account)
  }
  observe_attempt(obs, i, attempt, transfer, account)
  account
}

# An attempt at `address` that is ready to start: its options, what its
# callbacks will have `seen`, and the callbacks. `remaining` is a function
# answering the seconds the fetch has left. `counter`, for a fetch with
# observations, counts the decoded bytes that arrive (§6.9).
new_attempt <- function(
  binding,
  address,
  remaining,
  capabilities,
  counter = NULL
) {
  policy <- binding$policy
  opts <- transport_options(binding, address, remaining(), capabilities)
  seen <- attempt_address_seen()
  header_check <- attempt_address_header_check(seen, policy, binding)
  list(
    address = address,
    opts = opts,
    seen = seen,
    counter = counter,
    on_body = attempt_address_on_body(
      seen,
      policy,
      remaining,
      header_check,
      counter
    ),
    debug = attempt_address_debug(seen),
    progress = attempt_address_progress(seen, header_check)
  )
}

# The account of an attempt whose peer was not confirmed, or whose connection
# never opened, or NULL for one that connected to its pin. `transfer` is NULL
# when the wrapper failed.
attempt_unconnected <- function(attempt, transfer, binding) {
  if (is.null(transfer)) {
    return(new_account("pin-mismatch", 11L, check = "no-transfer"))
  }
  mismatch <- attempt_address_pin(
    attempt$seen,
    transfer,
    attempt$address,
    binding
  )
  if (is.null(mismatch)) {
    attempt_address_unconnected(attempt$seen, transfer)
  } else {
    mismatch
  }
}

# The account of an attempt that connected to its pin.
attempt_connected <- function(attempt, transfer, binding) {
  seen <- attempt$seen
  account <- attempt_address_recorded(seen, transfer, binding)
  if (is.null(account)) {
    account <- attempt_address_completed(seen, transfer, binding)
  }
  account$accepted <- body_accepted(
    seen$body,
    confirmed = !is.null(account$response),
    stored = !"data" %in% transfer$failed
  )
  account$cut_short <- transfer$aborted ||
    !is.null(transfer$error) ||
    !is.null(seen$abort)
  account$accept_encoding <- attempt$opts$accept_encoding
  account
}

# --- the body -----------------------------------------------------------------
# The decoded body as the guard accepts it, and the one place that says which
# bytes it accepted. An environment: `chunks`, the deliveries kept; `bytes`,
# their sum; and, once a delivery passed max_response_size (§5.3), `before_cut`,
# the sum before it, `reached`, the sum with it, and `cut`, whether the part of
# it up to the limit was kept (truncate_body). That part is provisional: only
# the status libcurl reports, known once the transfer has ended, makes the cut
# body a response (attempt_address_recorded()).
new_body <- function() {
  body <- new.env(parent = emptyenv())
  body$chunks <- list()
  body$bytes <- 0
  body$before_cut <- NULL
  body$reached <- NULL
  body$cut <- FALSE
  body
}

body_keep <- function(body, x) {
  body$bytes <- body$bytes + length(x)
  body$chunks[[length(body$chunks) + 1L]] <- x
}

# Records that delivery `x` passed the limit. It comes before body_keep_cut(),
# so the accepted boundary stands even if staging the cut fails.
body_pass_limit <- function(body, x) {
  body$before_cut <- body$bytes
  body$reached <- body$bytes + length(x)
}

# Keeps the part of delivery `x` up to `limit` bytes in all, cut at a byte.
body_keep_cut <- function(body, x, limit) {
  keep <- limit - body$bytes
  body$chunks[[length(body$chunks) + 1L]] <- x[seq_len(keep)]
  body$bytes <- body$bytes + keep
  body$cut <- TRUE
}

# The bytes accepted, once the transfer has ended: a list of `chunks` and
# `size`, the first `size` bytes of which were accepted. `confirmed` says the
# attempt is a response, which owns all that was kept; otherwise a cut's
# provisional part is left out. `stored` is FALSE when the write callback
# failed, perhaps between counting a delivery and keeping it: then the chunks
# themselves are measured, and `size` is NULL when they cannot be.
body_accepted <- function(body, confirmed, stored) {
  size <- if (confirmed) {
    body$bytes
  } else if (!is.null(body$before_cut)) {
    body$before_cut
  } else if (stored) {
    body$bytes
  } else {
    body_measured(body$chunks)
  }
  list(chunks = body$chunks, size = size)
}

body_measured <- function(chunks) {
  size <- 0
  for (chunk in chunks) {
    if (!is.raw(chunk) || is.object(chunk)) {
      return(NULL)
    }
    size <- size + length(chunk)
  }
  size
}

# --- the callbacks ------------------------------------------------------------

# What the callbacks of one attempt record, before any has run.
attempt_address_seen <- function() {
  seen <- new.env(parent = emptyenv())
  seen$trace <- character()
  seen$header <- new_header()
  seen$body <- new_body()
  seen$body_started <- FALSE
  seen$body_since_progress <- FALSE
  seen$abort <- NULL
  seen
}

# Records the limit reached and answers FALSE, which ends the transfer:
# the transport wrapper cancels it within the round (R/dependencies.R).
attempt_address_abort <- function(seen, cause, check, limit) {
  seen$abort <- list(cause = cause, check = check, limit = limit)
  FALSE
}

# The header check: reads the header buffer and answers FALSE, through the
# same record as attempt_address_abort(), when what it holds ends the
# transfer: a header limit, or a 3xx past the chain's redirect budget
# (header_stop()). Answers TRUE to go on. The decision reads only the header,
# so a buffer that has not grown since the last one, which went on, is not
# decided again; every buffer that has grown is.
attempt_address_header_check <- function(seen, policy, binding) {
  function(buffer) {
    if (!header_read(seen$header, buffer)) {
      return(TRUE)
    }
    stop <- header_stop(seen$header, policy, binding)
    if (is.null(stop)) {
      return(TRUE)
    }
    seen$abort <- stop
    FALSE
  }
}

# The debug callback, which keeps the trace's `Trying` and `Connected to`
# lines. Every text match here is byte by byte: a trace line may carry
# obs-text, and a failed translation would warn with the line's bytes
# (INV-12).
attempt_address_debug <- function(seen) {
  function(type, msg) {
    if (type == 0L) {
      text <- tryCatch(rawToChar(msg), error = function(e) "")
      lines <- strsplit(text, "\n", fixed = TRUE, useBytes = TRUE)[[1L]]
      lines <- gsub("^[ \t\r]+|[ \t\r]+$", "", lines, useBytes = TRUE)
      seen$trace <- c(
        seen$trace,
        grep("^(Trying|Connected to) ", lines, value = TRUE, useBytes = TRUE)
      )
    }
    NULL
  }
}

# The write callback, which answers TRUE to go on. The header is complete
# when the first body byte arrives, so a header over its limits, or a 3xx
# past the redirect budget, ends the transfer there, before any body byte is
# counted (§6.6, §12 step 13). `received` is the transport wrapper's header
# buffer reader. `counter` counts every delivery first, whatever the guard
# makes of it, and changes nothing here (§6.9).
attempt_address_on_body <- function(
  seen,
  policy,
  remaining,
  header_check,
  counter = NULL
) {
  function(x, received) {
    if (!length(x)) {
      return(TRUE)
    }
    count_delivery(counter, x)
    seen$body_since_progress <- TRUE
    if (!seen$body_started) {
      seen$body_started <- TRUE
      if (!header_check(received())) {
        return(FALSE)
      }
    }
    if (remaining() <= 0) {
      return(attempt_address_abort(seen, "timeout", "total", "total_timeout"))
    }
    # §5.3: decoded bytes, counted on each delivery; the delivery that passes
    # the limit is not kept, but the bytes it reached are (§6.6). The
    # transfer ends here either way. Under truncate_body, a 2xx body keeps
    # the part of that delivery up to the limit; attempt_address_recorded()
    # decides once libcurl's status is known.
    if (seen$body$bytes + length(x) > policy$max_response_size) {
      body_pass_limit(seen$body, x)
      status <- header_ended_status(seen$header)
      if (isTRUE(policy$truncate_body) && is_success(status)) {
        body_keep_cut(seen$body, x, policy$max_response_size)
      }
      return(attempt_address_abort(
        seen,
        "response-too-large",
        "decoded-bytes",
        "max_response_size"
      ))
    }
    body_keep(seen$body, x)
    TRUE
  }
}

# The progress callback. §14: the header limits hold while the header
# arrives, not only once a body does. libcurl calls this after each read and
# whenever it waits, so a header that never ends, a run of 1xx blocks, or an
# endless header on a response with no body stops at its limit, not at
# total_timeout. A chunked body's trailer lines count against the same
# limits as they arrive. Both are measured from one source, libcurl's header
# buffer (`received()`), never from the trace, which a build may not write
# for every read. The buffer grows only while no body byte is delivered:
# before the body, and after it as trailers. So it is read only on a call
# that no delivery preceded, which keeps a body in flight from paying for
# it, and scanned only when it has grown, so an idle wait pays for no scan
# and each scan costs at most the header limit plus one read. The same check
# stops a 3xx past the redirect budget once its status line is in the
# buffer, so a body that stalls before its first byte does not run the
# transfer to total_timeout (§12 step 13). Answers TRUE to go on.
attempt_address_progress <- function(seen, header_check) {
  function(down, up, received) {
    if (!is.null(seen$abort)) {
      return(FALSE)
    }
    if (!seen$body_since_progress && !header_check(received())) {
      return(FALSE)
    }
    seen$body_since_progress <- FALSE
    TRUE
  }
}

# --- how an attempt ended ------------------------------------------------------

# The account of a transfer's pin mismatch, or NULL when the trace confirms the
# pin. INV-5: the detector runs on every attempt, whatever its outcome.
# Absent or unreadable evidence is a mismatch (§6.6), and so is a trace
# whose callback failed: evidence it may have missed cannot confirm the pin.
# The mismatch names every callback that failed (`transfer$failed`, which
# the wrapper caught: a defect, never a limit), in the order they first
# failed, whatever the check: which one cut the trace short is not inferred,
# since whether libcurl traces `Trying` before its first progress call is
# the build's.
attempt_address_pin <- function(seen, transfer, address, binding) {
  failed <- transfer$failed
  pin <- pin_check(seen$trace, address, binding$origin$port)
  traced <- !"debug" %in% failed
  if (pin == "match" && !traced) {
    pin <- "trace-error"
  }
  if (pin != "match") {
    return(new_account("pin-mismatch", 11L, check = pin, callback = failed))
  }
  NULL
}

# The account of a transfer that libcurl ended before a connection was
# established, `connect-timeout` or `connect-failed`, or NULL. A transfer a
# callback stopped (`transfer$aborted`) is never one: it leaves a record,
# the limit reached (`seen$abort`) or the callback's failure
# (`transfer$failed`), which attempt_address_recorded() reads.
attempt_address_unconnected <- function(seen, transfer) {
  connected <- transfer$connect > 0 ||
    any(startsWith(seen$trace, "Connected to "))
  if (!transfer$aborted && !is.null(transfer$error) && !connected) {
    timed_out <- transfer$error == "curl_error_operation_timedout"
    return(new_account(
      if (timed_out) "connect-timeout" else "connect-failed",
      10L
    ))
  }
  NULL
}

# The account of a connected attempt that failed with `cause`; `...` are
# further fields of it.
attempt_address_ended <- function(cause, step, check, limit = NULL, ...) {
  new_account(
    "connected",
    step,
    cause = cause,
    check = check,
    limit = limit,
    ...
  )
}

# A limit record, left by header_stop() or a callback, as the attempt's
# account; `...` are further fields of it.
attempt_address_ended_at_limit <- function(record, ...) {
  attempt_address_ended(record$cause, 12L, record$check, record$limit, ...)
}

# The account a callback's record decides, or NULL. The record a callback
# left decides, unless it is a 3xx past the redirect budget: one recorded in
# flight is decided once more by attempt_address_completed(), with a
# completed transfer's, now that libcurl's status is known (§2.3), so the
# same bytes end the same way whenever the transfer stopped. The ending is a
# failure, with one exception: under truncate_body, a decoded-bytes record
# whose kept body is a 2xx's, on libcurl's status too, ends as the response
# (§5.3). It is the only transfer a callback stopped that is ever one.
attempt_address_recorded <- function(seen, transfer, binding) {
  record <- seen$abort
  if (is.null(record)) {
    # A callback that failed ends the transfer, and fails closed. No
    # cause names a defect of ssrfr's own (§6.6); the closest is
    # `protocol-error`, the check says what happened, and the callback names
    # every callback that failed, in that order. The condition itself is not
    # kept: its message may quote response bytes (INV-12).
    if (length(transfer$failed)) {
      return(attempt_address_ended(
        "protocol-error",
        12L,
        "callback-error",
        callback = transfer$failed
      ))
    }
    # INV-11: a transfer the wrapper reports stopped, with neither record,
    # is never a response, however whole its header looks.
    if (transfer$aborted) {
      return(attempt_address_ended("protocol-error", 12L, "aborted"))
    }
    return(NULL)
  }
  if (!is.null(record$redirect_limit)) {
    return(NULL)
  }
  # A limit a callback reached ends the transfer, which the wrapper
  # cancels, as that record says. At the decoded-body check the header was
  # whole and passed its limits, so the failure carries the final status,
  # which the binding records too, and the decoded bytes reached (§6.6).
  # The binding still records no response (§2.3), unless truncate_body kept
  # a 2xx body's first max_response_size bytes and the status libcurl
  # reports is that 2xx: then the cut body is the response (§5.3).
  if (identical(record$check, "decoded-bytes")) {
    status <- observed_status(seen$header, transfer$status)
    if (seen$body$cut && is_success(status)) {
      return(attempt_address_response(seen, transfer, binding))
    }
    return(attempt_address_ended_at_limit(
      record,
      status = status,
      observed_bytes = seen$body$reached
    ))
  }
  attempt_address_ended_at_limit(record)
}

# The account of a transfer no callback's record decided, read once it has
# completed: a header limit or a 3xx past the redirect budget, a transport
# error, a stopped transfer, or the parsed response.
attempt_address_completed <- function(seen, transfer, binding) {
  # The header is complete before libcurl ends a transfer on its own limits,
  # so a header limit it passed was the first limit reached (§6.6), and a
  # 3xx past the redirect budget was decided at its status line, before
  # anything libcurl did afterwards (§12 step 13), unless libcurl reports
  # another status (header_stop()). The buffer is read once more here,
  # before any response is recorded, for header and trailer lines that
  # arrived after the last progress call.
  header_read(seen$header, transfer$headers)
  stop <- header_stop(seen$header, binding$policy, binding, transfer$status)
  if (!is.null(stop)) {
    # A 3xx past the redirect budget carries its status (§12 step 13).
    if (!is.null(stop$redirect_limit)) {
      return(new_account("connected", 13L, status = stop$redirect_limit))
    }
    return(attempt_address_ended_at_limit(stop))
  }
  if (!is.null(transfer$error)) {
    refused <- attempt_address_location_refused(seen, transfer)
    if (!is.null(refused)) {
      return(refused)
    }
    cause <- connected_cause(transfer$error)
    limit <- if (cause == "timeout") "total_timeout"
    step <- if (cause == "tls-failed") 10L else 12L
    return(attempt_address_ended(cause, step, "transport", limit))
  }
  # INV-11: a transfer the wrapper reports stopped is never a response here,
  # and `stopped` alone decides that, whatever the parse would read: a
  # stopped transfer is never parsed, and ends here before a status or a
  # response is recorded. The one stopped transfer that is a response, a
  # 2xx body truncate_body cut at max_response_size (§5.3), never gets here:
  # attempt_address_recorded() decided it from its record, and only on
  # libcurl's status agreeing. Only one stopped at a 3xx past the redirect
  # budget gets here, and only when libcurl reports a status other than the
  # status line's, so step 13 decided nothing (§12): it ends as any transfer
  # whose two statuses disagree.
  if (transfer$aborted) {
    return(attempt_address_ended("protocol-error", 12L, "header"))
  }
  attempt_address_response(seen, transfer, binding)
}

# The account of a completed transfer: its response, or the `protocol-error`
# its header block makes it.
attempt_address_response <- function(seen, transfer, binding) {
  # The status libcurl reports and the header block ssrfr reads must be the
  # same response's: the status is transport-observed (§2.3), and a
  # disagreement records neither.
  parsed <- header_response(header_of(transfer$headers, seen$header))
  if (
    is.null(parsed) || !isTRUE(status_agrees(parsed$status, transfer$status))
  ) {
    return(attempt_address_ended("protocol-error", 12L, "header"))
  }
  headers <- parsed$headers
  status <- as.integer(transfer$status)
  locations <- header_locations(headers)
  # §2.3, §6.6: more than one Location field line. The binding records the
  # status and the count, and no target.
  if (length(locations) > 1L) {
    return(attempt_address_ended(
      "protocol-error",
      12L,
      "location",
      status = status,
      location_count = length(locations)
    ))
  }
  chunks <- seen$body$chunks
  body <- if (length(chunks)) do.call(c, chunks) else raw()
  response <- new_ssrf_response(status, headers, body)
  # Under truncate_body, every response says whether its body was cut, and
  # the decoded bytes reached (§5.3); the default response is unchanged.
  if (isTRUE(binding$policy$truncate_body)) {
    response$truncated <- seen$body$cut
    response$observed_bytes <- if (seen$body$cut) {
      seen$body$reached
    } else {
      as.numeric(length(body))
    }
  }
  new_account(
    "connected",
    12L,
    status = status,
    location_count = length(locations),
    location = if (length(locations)) locations,
    response = response
  )
}

# libcurl 8.17.0 and later fail a transfer at a second Location field that
# differs from the first (CURLE_WEIRD_SERVER_REPLY, "Multiple Location
# headers"; curl commit 9596c4a), before writing that line to the header
# buffer, where older libcurl let attempt_address_response() refuse it
# (§2.3, §6.6). The account of that refusal, the same `location` check, or
# NULL. Both facts are required: the wrapper's `multiple_location`, its
# reading of libcurl's message, and a buffer whose final header block, not
# yet ended, has a 3xx status line and at least one Location field already.
# The status is recorded only when libcurl reports the status line's
# (transport-observed, §2.3). No Location and no count is: ssrfr read one
# Location line, and libcurl refused the second, which ssrfr never saw.
attempt_address_location_refused <- function(seen, transfer) {
  if (
    !isTRUE(transfer$multiple_location) ||
      !identical(transfer$error, "curl_error_weird_server_reply")
  ) {
    return(NULL)
  }
  status <- refused_location_status(header_of(transfer$headers, seen$header))
  if (is.null(status)) {
    return(NULL)
  }
  attempt_address_ended(
    "protocol-error",
    12L,
    "location",
    status = if (isTRUE(status_agrees(status, transfer$status))) status
  )
}

# The 3xx status of `header`'s final block when that block is not yet ended
# and already holds a Location field, or NULL. The block is read as
# attempt_address_response() reads it: a NUL byte reads as no header, and
# every line after the status line must be a header field line.
refused_location_status <- function(header) {
  final <- header_final(header)
  if (is.null(final) || final$ended || !is_3xx(final$status)) {
    return(NULL)
  }
  if (length(header_locations(header_fields(header)))) final$status
}

# What `header`, as far as it has arrived, ends the transfer with, or NULL: a
# header limit (§5.3), as an abort record, or, once the final response's
# status line is a 3xx and the chain's redirect budget is spent,
# `redirect_limit`, that status (§2.3, §12 step 13, §8 item 33). The status
# line decides: a header limit that the bytes up to its end passed, in interim
# 1xx blocks or in the line itself, was reached first and wins (§6.6), and
# nothing after it (its fields, a second Location, the body, trailers, a stall
# or an error of libcurl's) changes the outcome, unless libcurl reports
# another status: then step 13 decides nothing, and a step 12 limit or a
# transport error that came first decides (`reported`, below; §12). It decides
# whether or not its block has ended; libcurl writes whole lines to the
# buffer.
#
# `reported` is the status libcurl reports, NULL while it is not known (in
# flight), or 0 when libcurl reports none. The status step 13 records is
# transport-observed (§2.3): when libcurl reports one that is not the
# status line's, step 13 decides nothing, and the transfer ends as any
# other whose two statuses disagree: a header limit reached first, here,
# else the transport's error or `protocol-error` (attempt_address()).
header_stop <- function(header, policy, binding, reported = NULL) {
  final <- header_final(header)
  if (!is.null(final) && is_3xx(final$status) && budget_spent(binding)) {
    stop <- header_stop_redirect(header, policy, final$status, reported)
    if (!is.null(stop)) {
      return(stop)
    }
  }
  header_limit_stop(header_size(header), policy)
}

# What the final status line, whose `status` is a 3xx past the redirect
# budget, decides for header_stop(): a header limit passed through that line,
# else `redirect_limit`, its status, or NULL when libcurl reports another
# status, so step 13 decides nothing.
header_stop_redirect <- function(header, policy, status, reported) {
  # The bytes and fields through the status line, which count before the
  # decision (§6.6: a limit the line itself passes was reached first), by
  # the rule the whole buffer is counted by.
  over <- header_limit_stop(header_size(header, to_status = TRUE), policy)
  if (!is.null(over)) {
    return(over)
  }
  if (!isFALSE(status_agrees(status, reported))) {
    list(redirect_limit = status)
  }
}

# The final status of a transfer a body limit ended (§6.6), or NULL: the
# status libcurl reports, when it is the status line of `header`'s ended final
# block, which had arrived whole once a body byte did. The status is
# transport-observed (§2.3): when the two disagree, or libcurl reports none,
# none is recorded.
observed_status <- function(header, reported) {
  status <- header_ended_status(header)
  if (!is.null(status) && isTRUE(status_agrees(status, reported))) {
    as.integer(status)
  }
}

# Whether `status` is a 2xx; NULL, an unknown status, is not.
is_success <- function(status) {
  !is.null(status) && status >= 200L && status <= 299L
}

# Whether `status` is a 3xx.
is_3xx <- function(status) {
  status >= 300L && status <= 399L
}

# The abort record of the header limit that `size`, a header_size(), has
# passed (§5.3), or NULL. A chunked body's trailer fields count against the
# same limits as the header.
header_limit_stop <- function(size, policy) {
  limit <- if (size$bytes > policy$max_header_bytes) {
    "max_header_bytes"
  } else if (size$fields > policy$max_header_fields) {
    "max_header_fields"
  }
  if (!is.null(limit)) {
    list(cause = "response-too-large", check = "header", limit = limit)
  }
}

new_ssrf_response <- function(status, headers, body) {
  structure(
    list(status = as.integer(status), headers = headers, body = body),
    class = "ssrfr_response"
  )
}

#' @export
format.ssrfr_response <- function(x, ...) {
  type <- display_media_type(unname(x$headers[
    names(x$headers) == "content-type"
  ]))
  c(
    "<ssrfr_response>",
    paste0("  status: ", x$status),
    paste0("  type: ", if (is.na(type)) "none" else type),
    paste0("  body: ", length(x$body), " bytes (read it with $body)")
  )
}

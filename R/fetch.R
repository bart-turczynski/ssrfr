# ssrf_fetch() (ssrfr-v1.md §2.2, §2.5, §12 steps 9-13, §14) and the one
# connection attempt it is made of: the callbacks that enforce the limits while
# a transfer runs, and the account of what it came to once it has ended. The
# attempt connects only to a validated address through a `connect_to` pin,
# checks the pin held, reads the whole response within the limits, and refuses
# a 3xx past the chain's redirect budget (step 13, R/redirect.R). The loop that
# starts the attempts, services them and records what they came to is the
# engine (R/engine.R).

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
#' HTTP/1.1 on a new connection that no other request uses. It is closed when
#' the fetch returns, except that some versions of libcurl keep an `https`
#' connection open until R's garbage collector runs. Since no proxy is used, a
#' `Proxy-Authorization` field goes to the server itself. Leave it out.
#'
#' A binding is single-use. `ssrf_fetch()` spends it on entry, so a second
#' call with the same binding is an error of class
#' `ssrfr_error_spent_binding`, even when the first was interrupted. A time
#' limit the caller set with [setTimeLimit()] ends the call with R's error, as
#' an interrupt does, and closes the connection.
#'
#' The spent binding stays readable: its `state` records the response status,
#' the `Location` field and how many of them there were (`location_count`), the
#' address the connection was pinned to, the
#' `Accept-Encoding` value `ssrfr` asked libcurl to send on that connection
#' (`accept_encoding`), each address tried, when the fetch `started` and the
#' seconds its chain has used (`elapsed`): in lookups and fetches,
#' `budget$elapsed` of them before this fetch. `started` counts the seconds
#' from the call that fetched the binding, so it is near 0 unless the hop was
#' prepared inside that call or waited in [ssrf_fetch_batch()], and `NULL`
#' before. A recorded status alone does not mean the fetch succeeded: a
#' `"redirect-limit"` refusal records one too, and so does a body that was too
#' large or could not be unpacked. A fetch that ran out of time records one only
#' when the whole response had arrived by then.
#'
#' When a name resolved to several addresses, they are tried in the order
#' the resolver returned them, moving on only when a connection could not be
#' established; a request is never sent twice. After connecting, `ssrfr`
#' confirms from libcurl's trace that the connection went to the pinned
#' address; if it cannot, the fetch fails as `"pin-mismatch"` without trying
#' another address. An attempt that ran out of time before libcurl began to
#' connect has nothing to confirm, and counts as a connection that timed out.
#' An `IPv6` address for which the system gives libcurl no socket, as on a
#' system without `IPv6`, counts as one that could not be connected to. libcurl
#' says enough to tell the first case apart before version 8.21, and the second
#' from 7.88 to 8.20. With other versions, such a fetch fails as
#' `"pin-mismatch"` too. So does one whose URL has `%00` in its user name or
#' password, under a policy with `allow_userinfo = TRUE`: libcurl refuses such
#' a login before it connects, and nothing is sent.
#'
#' The whole response is read before `ssrf_fetch()` returns, within the
#' policy's limits: `max_response_size` counts the body's decoded bytes, so a
#' compressed body cannot exceed it; `max_header_bytes` and
#' `max_header_fields` bound the header, including any interim `1xx` responses
#' and the trailer fields of a chunked body, as it arrives; `connect_timeout`
#' bounds each connection attempt and `total_timeout` the time spent in
#' `ssrfr` for the chain, decoding included. Under the policy's
#' `truncate_body = TRUE`, a `2xx` body over `max_response_size` is the one
#' exception to a whole body: the response keeps the body's first
#' `max_response_size` decoded bytes.
#'
#' `ssrfr` asks for `gzip` and accepts one layer of it. A body with any other
#' coding, or one that is damaged or breaks off, fails as `"protocol-error"`. A
#' compressed body is downloaded first and unpacked afterwards, in steps between
#' which the limits are checked, so one that unpacks to more than
#' `max_response_size` is found too large only then. The download itself stops a
#' little above `max_response_size`. A step can't be interrupted. One takes
#' milliseconds, but a body made slow to unpack can hold R for about two seconds
#' past `total_timeout` under the default `max_response_size`, and for longer
#' under a higher one or on a slow machine.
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
#' @section Certificates:
#' A server's certificate is accepted when it leads to a trusted one through the
#' certificates the server sent, and names the host. A server that leaves out an
#' intermediate certificate fails as `"tls-failed"`, even if a browser opens the
#' site.
#'
#' On macOS, the trusted certificates are the root certificates that Mozilla
#' trusts for websites, in a list that comes with `ssrfr`:
#' `system.file("cacert.pem", package = "ssrfr")`. On Windows they are those in
#' the file `etc/curl-ca-bundle.crt`, which comes with R. A certificate that was
#' only added to the Mac's keychain or to the Windows certificate store, such as
#' a company's own, is not among them. On Linux they are those of the system's
#' libcurl.
#'
#' The list for macOS is as old as the installed version of `ssrfr`, which never
#' fetches another. So a site with a newer root certificate can fail as
#' `"tls-failed"`, and a root that Mozilla has stopped trusting since then still
#' counts. Install the newest version, or download the newest list from
#' <https://curl.se/docs/caextract.html> and name it in `CURL_CA_BUNDLE`.
#'
#' The environment variable `CURL_CA_BUNDLE` can name another file of trusted
#' certificates. On macOS and Windows it replaces the standard list, so the
#' file must also hold the public certificates that you need, not only a
#' company's own. On Linux, libcurl may have been built with a folder of
#' trusted certificates, as Debian's is. That folder still counts, so a named
#' file does not narrow what is trusted there. From version 4.2.0, R for Windows
#' sets the variable to R's own file when it is unset. R 4.1 for Windows
#' replaces a value that it finds at its start, so set the variable in the
#' session there.
#'
#' On a network that inspects `https` traffic with a company's certificate,
#' every `https` fetch on macOS and Windows fails as `"tls-failed"` until
#' `CURL_CA_BUNDLE` names a file with that certificate.
#'
#' @section The helper process on macOS and Windows:
#' On macOS and Windows, `https` connections are made in a second R process,
#' which starts with the first one and is kept for the next. It ends after a
#' call that was cut short, when your session had to stop its transfer, for
#' example at `max_response_size`, and at the latest with the R session or, if a
#' process forked from that still runs then, with that process.
#' [ssrf_fetch_batch()] uses up to 10 of them. It only connects: what may be
#' fetched, how much of it and for how long is decided in your session. What the
#' two exchange goes through pipes, never through a file. It starts in a
#' fraction of a second, which counts towards neither `connect_timeout` nor
#' `total_timeout`. When none can be started, the one that started would not
#' check certificates as it has to, or there is no list of trusted certificates,
#' the fetch fails as `"pin-mismatch"` with the `detail$check` `"no-helper"`,
#' and nothing has been sent. On macOS that happens when the environment
#' variable `CURL_SSL_BACKEND` chooses Secure Transport, which `ssrfr`
#' doesn't support: unset it with `Sys.unsetenv("CURL_SSL_BACKEND")`
#' and fetch again.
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
#'   body size, never the body or another header value. In a list column of a
#'   data frame, base R prints the fields of a response, a refusal or a failure
#'   itself and withholds nothing.
#'
#'   Under a policy with `truncate_body = TRUE`, a response also carries
#'   `truncated`, `TRUE` when `body` holds only the first
#'   `max_response_size` decoded bytes of a longer `2xx` body, and
#'   `observed_bytes`, the decoded body bytes reached. For a truncated body,
#'   those are the bytes read when it passed the limit: more than
#'   `max_response_size`, and a lower bound of the full size, which they may
#'   equal. Otherwise they are the body's size. The cut falls at a byte, so text
#'   may end inside a multi-byte character. Under the default policy a response
#'   has neither field.
#'
#'   A failure carries `cause`, from `ssrf_vocabulary("causes")`:
#'   `"connect-failed"`, `"timeout"`, `"tls-failed"`, `"pin-mismatch"`,
#'   `"response-too-large"` or `"protocol-error"`. Its `detail` lists each
#'   address tried and how the attempt ended. `detail$check` names the check
#'   that ended the fetch, and `detail$limit` the limit that was reached, as the
#'   argument of [ssrf_policy()] that sets it. When each address could not be
#'   connected to or ran into `connect_timeout`, before `total_timeout` was
#'   over, `detail$check` is `"failover-exhausted"` and no limit is named.
#'   `detail$callback` is there only when a function of `ssrfr`'s own, which
#'   libcurl calls during the transfer, failed, and names each that did. A
#'   `"response-too-large"` failure whose `detail$check` is `"decoded-bytes"`
#'   (the body exceeded `max_response_size`) also carries `detail$status`, the
#'   final response's status, which `binding$state$status` records too, and
#'   `detail$observed_bytes`, the decoded body bytes read when it passed the
#'   limit. So a `404` with a large body stays distinguishable from a large
#'   `200`. A compressed body stopped for its size on the wire before `ssrfr`
#'   found more than `max_response_size` decoded bytes in it
#'   (`"compressed-bytes"`) carries the status alone.
#'
#'   A `"pin-mismatch"` whose `detail$check` is `"no-transfer"` or `"no-helper"`
#'   says nothing about the server. `"no-transfer"`: the transfer could not be
#'   opened, run or read, the end of its helper process included. `"no-helper"`:
#'   the hop needs a helper process (see below) and none could be started, the
#'   one that started would not check certificates as it has to, or there is no
#'   list of trusted certificates; then nothing was sent.
#'
#'   A `"protocol-error"` whose `detail$check` is `"header"` is a response whose
#'   header is not valid HTTP. So is one that does not say plainly where its
#'   body ends, since a body cut short could then look whole: its
#'   `Content-Length` values differ, are no number or are too large, or a
#'   `Content-Length` or `Transfer-Encoding` goes on in a second line. From
#'   version 8.18 on, libcurl joins such lines, and only the joined value
#'   counts. A response also fails so when libcurl reports no status, or another
#'   than the status line's. The value of `Content-Length` does not matter in a
#'   response that never has a body: one to a `HEAD`, a `204` or a `304`. Any
#'   other error that libcurl reports once connected, such as a header it
#'   refuses or a transfer that breaks off, is a `"protocol-error"` too, with
#'   `detail$check` `"transport"`. Exceptions are a TLS failure and a timeout,
#'   which have a `cause` of their own, and a second `Location` (below). Newer
#'   versions refuse more: from 8.17 on, a `200` to a `HEAD` whose
#'   `Content-Length` is `5abc` or `5, 10`, for example.
#'
#'   A `"protocol-error"` whose `detail$check` is `"location"` is a response
#'   with more than one `Location` field, even with equal values: a `3xx`, or
#'   one with another status. The failure names no status;
#'   `binding$state$status` has it.
#'
#'   A `"protocol-error"` whose `detail$check` is `"content-coding"` is a body
#'   with a coding that `ssrfr` does not take, or a `gzip` body that is damaged,
#'   breaks off or has more after it. With `"unpack-error"` the body is not at
#'   fault: R could not open the connections `ssrfr` unpacks with, because all
#'   it has were in use, or this version of R does not report the checksum
#'   `ssrfr` compares. Both carry the status too: a `404` stays a `404` when its
#'   body can't be read.
#'
#'   The status is left out when libcurl reports none, or another than the
#'   status line's. A header limit (`"header"`) records none. A binding whose
#'   fetch failed records no response and, at these checks, no `Location`, so it
#'   is never a `from`.
#'
#'   These fields of `detail` keep their name and what they report: `step`,
#'   `check`, `limit`, `callback`, `attempts`, `status`, `observed_bytes`,
#'   `endpoint`, `prefix_length`, `gate` and `tier`. A `check` value that the
#'   help names keeps its spelling and meaning; new ones can appear. `step` is 1
#'   to 8 while a request is prepared and 9 to 13 while it is fetched. The
#'   values of `gate` and `tier`, the names in `callback`, the wording in
#'   `attempts` and all other fields can change in any version. The same holds
#'   for the `detail` of a refusal.
#'
#' @seealso [ssrf_prepare_hop()], which makes the binding;
#'   [ssrf_public_reason()] before a failure reaches an untrusted party.
#'
#' @examples
#' if (interactive()) {
#'   binding <- ssrf_prepare_hop(
#'     "https://example.com/",
#'     ssrf_policy(),
#'     request = list()
#'   )
#'   # Without a network this is a failure, which can't be fetched.
#'   if (inherits(binding, "ssrfr_binding")) {
#'     response <- ssrf_fetch(binding)
#'     print(response)
#'     if (inherits(response, "ssrfr_response")) {
#'       writeLines(rawToChar(response$body))
#'     }
#'
#'     # A binding is spent on first use.
#'     try(ssrf_fetch(binding))
#'     print(binding$state$status)
#'   }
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

# `fn` is the exported function an error names.
fetch_entry <- function(binding, obs, private = NULL, fn = "ssrf_fetch") {
  # Before `binding` is evaluated: preparing it is part of the call.
  called <- now()
  if (missing(binding) || !inherits(binding, "ssrfr_binding")) {
    abort_ssrfr(
      "invalid_argument",
      "`binding` must be a binding returned by ssrf_prepare_hop().",
      fn = fn
    )
  }
  if (!isTRUE(binding$state$fetchable)) {
    abort_ssrfr(
      "spent_binding",
      "This binding was already fetched; prepare the hop again.",
      fn = fn
    )
  }
  spend_binding(binding)
  run_fetches(list(new_fetch(binding, obs, private)), called = called)[[1L]]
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
#   observed_bytes  at the decoded-bytes check, the decoded bytes reached
#   pin       what the pin check found: "match", why it is a mismatch, or
#             "absent" when no connection was begun
#   accepted  the decoded bytes accepted, a body_accepted()
#   cut_short whether libcurl, a callback or a limit ended the transfer, or
#             the unpacking, before its end
#   unread    whether the body was coded and not unpacked to its end
#   packed    whether nothing is wrong so far but the body still has to be
#             unpacked, so that this account is not the attempt's last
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
  observed_bytes = NULL,
  pin = if (ending == "pin-mismatch") check else "match"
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
    pin = pin,
    accepted = NULL,
    cut_short = NULL,
    unread = FALSE,
    packed = FALSE,
    accept_encoding = NULL
  )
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
  counter = NULL,
  beside = FALSE
) {
  policy <- binding$policy
  opts <- transport_options(
    binding,
    address,
    remaining(),
    capabilities,
    beside
  )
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

# The account of an attempt that connected to its pin. An attempt with a packed
# body gets two: one when the transfer has ended, which decides whether the
# body is worth unpacking, and this again once it is unpacked.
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
    length(transfer$failed) > 0L ||
    !is.null(transfer$error) ||
    !is.null(seen$abort)
  account$unread <- !is.null(seen$packed) && !seen$unpacked
  account$packed <- attempt_address_packed(seen, transfer, account)
  account$accept_encoding <- attempt$opts$accept_encoding
  account
}

# --- the body -----------------------------------------------------------------
# The decoded body as the guard accepts it, and the one place that says which
# bytes it accepted. A packed body waits in another of these until it is
# unpacked (attempt_address_take_packed()). An environment: `chunks` and then
# `recent`, the deliveries kept, which body_chunks() reads as one list;
# `bytes`, their sum; and, once a delivery passed max_response_size (§5.3),
# `before_cut`, the sum before it, `reached`, the sum with it, and `cut`,
# whether the part of it up to the limit was kept (truncate_body). That part is
# provisional: only the status libcurl reports, known once the transfer has
# ended, makes the cut body a response (attempt_address_recorded()).
#
# A server chooses how many deliveries a body takes, down to one for each byte.
# R copies a list held in an environment whenever it grows, so with a single
# list a body in tiny deliveries kept R busy for as long as the server liked,
# and the hops beside it in a batch timed out (§2.7). So `recent` stays short:
# once full, it becomes one chunk.
new_body <- function() {
  body <- new.env(parent = emptyenv())
  body$chunks <- list()
  body$recent <- list()
  body$bytes <- 0
  body$before_cut <- NULL
  body$reached <- NULL
  body$cut <- FALSE
  body
}

body_keep <- function(body, x) {
  body$bytes <- body$bytes + length(x)
  body_append(body, x)
}

# The most deliveries `recent` holds.
most_recent_chunks <- 256L

# Appends before it merges, so a merge that fails has kept `x`. No step between
# the two assignments can fail, so nothing is held twice.
body_append <- function(body, x) {
  body$recent[[length(body$recent) + 1L]] <- x
  if (length(body$recent) >= most_recent_chunks) {
    body$chunks <- c(body$chunks, list(do.call(c, body$recent)))
    body$recent <- NULL
  }
}

body_chunks <- function(body) c(body$chunks, body$recent)

# Records that delivery `x` passed the limit. It comes before body_keep_cut(),
# so the accepted boundary stands even if staging the cut fails.
body_pass_limit <- function(body, x) {
  body$before_cut <- body$bytes
  body$reached <- body$bytes + length(x)
}

# Keeps the part of delivery `x` up to `limit` bytes in all, cut at a byte.
body_keep_cut <- function(body, x, limit) {
  keep <- limit - body$bytes
  body_append(body, x[seq_len(keep)])
  body$bytes <- body$bytes + keep
  body$cut <- TRUE
}

# All of `body`, which is then empty: a packed body is held once, not twice.
body_take <- function(body) {
  bytes <- do.call(c, body_chunks(body))
  body$chunks <- list()
  body$recent <- list()
  bytes
}

# The bytes accepted, once the transfer has ended: a list of `chunks` and
# `size`, the first `size` bytes of which were accepted. `confirmed` says the
# attempt is a response, which owns all that was kept; otherwise a cut's
# provisional part is left out. `stored` is FALSE when the write callback
# failed, perhaps between counting a delivery and keeping it: then the chunks
# themselves are measured, and `size` is NULL when they cannot be.
body_accepted <- function(body, confirmed, stored) {
  chunks <- body_chunks(body)
  size <- if (confirmed) {
    body$bytes
  } else if (!is.null(body$before_cut)) {
    body$before_cut
  } else if (stored) {
    body$bytes
  } else {
    body_measured(chunks)
  }
  list(chunks = chunks, size = size)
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

# What the callbacks of one attempt record, before any has run. `sent` says that
# the trace showed a byte of the request leaving. `said` has libcurl's own first
# lines, whatever they say, up to most_said of them. `body` is the
# decoded body, and `packed`, NULL for a body with no coding, the bytes of one
# that has any, as the server sent them. `plain` says that the header was read
# and names none, and `unpacked` that all of `packed` was unpacked and found
# whole.
attempt_address_seen <- function() {
  seen <- new.env(parent = emptyenv())
  seen$trace <- character()
  seen$taken <- character()
  seen$sent <- FALSE
  seen$said <- character()
  seen$header <- new_header()
  seen$body <- new_body()
  seen$packed <- NULL
  seen$plain <- FALSE
  seen$unpacked <- FALSE
  seen$body_started <- FALSE
  seen$body_since_progress <- FALSE
  seen$abort <- NULL
  seen
}

# Records the limit reached, or what else is wrong, and answers FALSE, which
# ends the transfer: the transport wrapper cancels it within the round
# (R/dependencies.R). For a body being unpacked it ends that (unpack_step(),
# R/engine.R).
attempt_address_abort <- function(seen, cause, check, limit = NULL) {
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
# lines, and those that say what libcurl took in place of the host
# (pin_taken()). It also keeps the first lines whatever they say, for
# no_socket_said(), and a text that can't be read as an empty line, which that
# doesn't know. Only type 0 is libcurl's own text; headers and data have
# others, 2 and 4 when they are the request's. Every text match here is byte by
# byte: a trace line may carry obs-text, and a failed translation would warn
# with the line's bytes (INV-12).
attempt_address_debug <- function(seen) {
  function(type, msg) {
    if (type %in% c(2L, 4L)) {
      seen$sent <- TRUE
    }
    if (type == 0L) {
      text <- tryCatch(rawToChar(msg), error = function(e) "")
      lines <- strsplit(text, "\n", fixed = TRUE, useBytes = TRUE)[[1L]]
      lines <- gsub("^[ \t\r]+|[ \t\r]+$", "", lines, useBytes = TRUE)
      seen$trace <- c(
        seen$trace,
        grep("^(Trying|Connected to) ", lines, value = TRUE, useBytes = TRUE)
      )
      if (length(seen$said) < most_said) {
        seen$said <- c(seen$said, if (length(lines)) lines else "")
      }
      # Kept whole: one of several lines may quote something, and pin_taken()
      # takes none from it.
      if (any(grepl("^Connecting to ", lines, useBytes = TRUE))) {
        seen$taken <- c(seen$taken, paste(lines, collapse = "\n"))
      }
    }
    NULL
  }
}

# As many lines as this are more than no_socket_said() takes.
most_said <- 10L

# The write callback, which answers TRUE to go on. The header is complete
# when the first body byte arrives, so a header over its limits, or a 3xx
# past the redirect budget, ends the transfer there, before any body byte is
# counted (§6.6, §12 step 13), and so does a content coding ssrfr doesn't
# take. `received` is the transport wrapper's header buffer reader. `counter`
# counts every delivery of decoded bytes, whatever the guard makes of it, and
# changes nothing here (§6.9). It does so last, however the call ends, because
# only the header says whether the bytes are decoded.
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
    on.exit(if (seen$plain) count_delivery(counter, x))
    seen$body_since_progress <- TRUE
    if (!attempt_address_body_start(seen, header_check, received)) {
      return(FALSE)
    }
    if (remaining() <= 0) {
      return(attempt_address_abort(seen, "timeout", "total", "total_timeout"))
    }
    if (is.null(seen$packed)) {
      attempt_address_take(seen, policy, x)
    } else {
      attempt_address_take_packed(seen, policy, x)
    }
  }
}

# What the first delivery decides, TRUE to go on: the header check, then the
# body's coding. The coding is read even when the header check ends the
# transfer, because only it says whether the delivery is of decoded bytes.
attempt_address_body_start <- function(seen, header_check, received) {
  if (seen$body_started) {
    return(TRUE)
  }
  seen$body_started <- TRUE
  passed <- header_check(received())
  wrong <- attempt_address_coding(seen)
  seen$plain <- is.null(seen$packed)
  if (passed && !is.null(wrong)) {
    return(attempt_address_abort(seen, "protocol-error", wrong))
  }
  passed
}

# Reads from the header, whole by now, how the body is coded: a coded one is
# kept in `packed`, never counted or accepted as it is. Answers the check it
# fails, or NULL. §5.3: ssrfr takes a body with no content coding and one with
# a single layer of gzip, which RFC 9110 §8.4.1.3 has a recipient accept as
# `x-gzip` too. `identity` names no coding, nor does `none`, as libcurl reads
# it. A header whose fields don't parse makes no response, whatever follows
# (attempt_address_response()), so the transfer can end there when the body may
# be coded.
attempt_address_coding <- function(seen) {
  fields <- header_fields(seen$header)
  if (is.null(fields)) {
    if (!header_hints_coding(seen$header)) {
      return(NULL)
    }
    seen$packed <- new_body()
    return("header")
  }
  codings <- header_codings(fields, "content-encoding")
  codings <- codings[!codings %in% c("identity", "none")]
  framed <- attempt_address_framed(fields)
  if (!length(codings) && framed) {
    return(NULL)
  }
  seen$packed <- new_body()
  gzip <- length(codings) == 1L && codings %in% c("gzip", "x-gzip")
  if (!gzip || !framed) "content-coding"
}

# Whether libcurl has taken off all that Transfer-Encoding put on: it names
# `chunked`, or `identity`, which is nothing, and never both. ssrfr asks for no
# other. libcurl refuses one itself since 8.14.0, and before that it hands the
# body over still coded. From 8.1.0 to 8.13.0 it stops at the first name that is
# not `chunked`, so a body that names `identity` first keeps its chunk sizes.
attempt_address_framed <- function(fields) {
  transfer <- header_codings(fields, "transfer-encoding")
  all(transfer == "chunked") || all(transfer == "identity")
}

# Takes the decoded bytes `x`, a delivery or a step of unpacking, and answers
# TRUE to go on. §5.3: decoded bytes are what max_response_size counts; the
# part that passes the limit is not kept, but the bytes it reached are (§6.6).
# The body ends here either way. Under truncate_body, a 2xx body keeps `x` up
# to the limit; attempt_address_recorded() decides once libcurl's status is
# known.
attempt_address_take <- function(seen, policy, x) {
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

# Takes `x`, a delivery of a packed body, and answers TRUE to go on. Its
# decoded size is not known before it is unpacked, so what ends the transfer is
# packed_limit(). The bytes up to it are kept: almost always they unpack to more
# than max_response_size, and then that is the outcome (§5.3).
attempt_address_take_packed <- function(seen, policy, x) {
  packed <- seen$packed
  limit <- packed_limit(policy$max_response_size)
  if (packed$bytes + length(x) > limit) {
    body_keep_cut(packed, x, floor(limit))
    return(attempt_address_abort(
      seen,
      "response-too-large",
      "compressed-bytes",
      "max_response_size"
    ))
  }
  body_keep(packed, x)
  TRUE
}

# Whether the transfer left a packed body to unpack: it ran to its end and is
# a response in all else, or it stopped at packed_limit(). Anything else is
# decided without unpacking a byte.
attempt_address_packed <- function(seen, transfer, account) {
  !is.null(seen$packed) &&
    (!is.null(account$response) ||
      identical(account$check, "compressed-bytes") && !length(transfer$failed))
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

# --- how an attempt ended -----------------------------------------------------

# The account of a transfer's pin mismatch, or NULL when the trace confirms the
# pin or there was no peer to confirm (attempt_address_never_began(),
# attempt_address_no_socket()). INV-5: the detector runs on every attempt,
# whatever its outcome.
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
  port <- binding$origin$port
  undialed <- pin == "absent" &&
    (attempt_address_never_began(seen, transfer, address) ||
      attempt_address_no_socket(seen, transfer, address, port))
  if (undialed) {
    return(NULL)
  }
  if (pin != "match") {
    return(new_account("pin-mismatch", 11L, check = pin, callback = failed))
  }
  NULL
}

# Whether an attempt ran out of time before libcurl began to connect, so that no
# peer was ever dialed (INV-5, §6.6). The process may stand still between the
# start of a transfer and libcurl's first turn at it, or start one with a few
# milliseconds left. libcurl then gives up without a `Trying` line. All of this
# has to hold: libcurl's timeout, its timers unset, its word that it took the
# pinned `address` in place of the host, no line that names a peer, no byte of a
# response, and no callback of ssrfr's that failed or stopped the transfer. Any
# other attempt without evidence is a mismatch. Without that word libcurl may
# have looked the host up itself, and the time may have run out on that: a pin
# that did not hold. The timers don't depend on the wording of the trace.
# libcurl sets `namelookup` before it dials, `connect` when a connection is
# made, though not always before the TLS handshake, and `pretransfer` before it
# sends a request, over a connection it found open too.
attempt_address_never_began <- function(seen, transfer, address) {
  timers <- attempt_times(transfer)[c("namelookup", "connect", "pretransfer")]
  all(
    identical(transfer$error, "curl_error_operation_timedout"),
    identical(unname(timers), c(0, 0, 0)),
    pin_taken(seen$taken, address),
    !length(seen$trace),
    !length(transfer$headers),
    isFALSE(seen$body_started),
    isFALSE(transfer$aborted),
    !length(transfer$failed)
  )
}

# Whether the system gave libcurl no socket for an IPv6 address, as on a kernel
# without IPv6, so that no peer was ever dialed (INV-5, §6.6; #61). libcurl
# opens the socket, names the peer in a `Trying` line and then dials, in this
# order. All of this has to hold: libcurl's word that it couldn't connect, no
# connection and no request ready by its timers, its word that it took the
# pinned `address` in place of the host, no line that names a peer, nothing else
# said than no_socket_said() takes, no byte sent or received, and no callback of
# ssrfr's that failed or stopped the transfer. Any doubt is a mismatch. So is an
# IPv4 address without a socket: as a rule, the process has no file left to open
# then, and the next address would get none either.
attempt_address_no_socket <- function(seen, transfer, address, port) {
  timers <- attempt_times(transfer)[c("connect", "pretransfer")]
  version <- session_curl_capabilities()$version
  all(
    grepl(":", address, fixed = TRUE),
    identical(transfer$error, "curl_error_couldnt_connect"),
    identical(unname(timers), c(0, 0)),
    isTRUE(transfer$connect == 0),
    pin_taken(seen$taken, address),
    !length(seen$trace),
    length(seen$said) < most_said,
    no_socket_said(seen$said, address, port, version),
    isFALSE(seen$sent),
    !length(transfer$headers),
    isFALSE(seen$body_started),
    isFALSE(transfer$aborted),
    !length(transfer$failed)
  )
}

# The account of a transfer that libcurl ended before a connection was
# established, `connect-timeout` or `connect-failed`, or NULL. A transfer a
# callback stopped (`transfer$aborted`) is never one: it leaves a record,
# the limit reached (`seen$abort`) or the callback's failure
# (`transfer$failed`), which attempt_address_recorded() reads.
attempt_address_unconnected <- function(seen, transfer) {
  if (transfer$aborted || is.null(transfer$error)) {
    return(NULL)
  }
  timed_out <- transfer$error == "curl_error_operation_timedout"
  opened <- transfer$connect > 0 ||
    any(startsWith(seen$trace, "Connected to "))
  if (opened && !(timed_out && attempt_address_unsent(seen, transfer))) {
    return(NULL)
  }
  new_account(
    if (timed_out) "connect-timeout" else "connect-failed",
    10L,
    pin = if (length(seen$trace)) "match" else "absent"
  )
}

# Whether nothing of the request left on a connection that was opened, so that
# another address may still be tried (§2.5). A peer can accept the connection
# and then not answer the TLS handshake. libcurl gives that up at the connect
# timeout, and most versions report the connection as made (ssrfr#51). libcurl
# sets `pretransfer` before it sends a request and traces what it has sent;
# both have to say that it sent nothing, and no byte of a response may be there.
attempt_address_unsent <- function(seen, transfer) {
  isTRUE(attempt_times(transfer)[["pretransfer"]] == 0) &&
    !seen$sent &&
    !length(transfer$headers) &&
    !seen$body_started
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

# A record left by header_stop(), a callback or a step of unpacking, as the
# attempt's account; `...` are further fields of it.
attempt_address_ended_at_limit <- function(record, ...) {
  attempt_address_ended(record$cause, 12L, record$check, record$limit, ...)
}

# The account a callback's record decides, or NULL. The record a callback, or
# a step of unpacking, left decides, unless it is a 3xx past the redirect
# budget: one recorded in flight is decided once more by
# attempt_address_completed(), with a completed transfer's, now that libcurl's
# status is known (§2.3), so the same bytes end the same way whenever the
# transfer stopped. The ending is a failure, with one exception: under
# truncate_body, a decoded-bytes record whose kept body is a 2xx's, on
# libcurl's status too, ends as the response (§5.3). It is the only transfer a
# callback stopped that is ever one.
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
  # cancels, as that record says.
  if (record$check %in% body_checks) {
    attempt_address_body_ended(record, seen, transfer, binding)
  } else {
    attempt_address_ended_at_limit(record)
  }
}

# The account of an attempt whose `record` is of a check of its body. The
# header was whole then and passed its limits, so the failure carries the final
# status, which the binding records too (§6.6). The binding still records no
# response (§2.3), unless truncate_body kept a 2xx body's first
# max_response_size bytes and the status libcurl reports is that 2xx: then the
# cut body is the response (§5.3).
attempt_address_body_ended <- function(record, seen, transfer, binding) {
  status <- observed_status(seen$header, transfer$status)
  if (!identical(record$check, "decoded-bytes")) {
    return(attempt_address_ended_at_limit(record, status = status))
  }
  if (seen$body$cut && is_success(status)) {
    return(attempt_address_response(seen, transfer, binding))
  }
  attempt_address_ended_at_limit(
    record,
    status = status,
    observed_bytes = seen$body$reached
  )
}

# The checks that end a body: too many decoded bytes, too many on the wire, a
# coding ssrfr doesn't take or a gzip body that isn't one whole layer, and no
# reader to unpack with (§5.3, §6.6). None is reached before the final header
# block has arrived whole and within its limits.
body_checks <- c(
  "decoded-bytes",
  "compressed-bytes",
  "content-coding",
  "unpack-error"
)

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
  # A response that never has a body needs no length (RFC 9112 §6.3).
  bodiless <- binding$request$method == "HEAD" || status %in% c(204L, 304L)
  if (!bodiless && !header_length_sound(headers)) {
    return(attempt_address_ended("protocol-error", 12L, "header"))
  }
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
  chunks <- body_chunks(seen$body)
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
# else the transport's error or `protocol-error`
# (attempt_address_completed()).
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

# The final status of a transfer that a check of its body ended (§6.6), or
# NULL: the status libcurl reports, when it is the status line of `header`'s
# ended final block, which had arrived whole once a body byte did. The status
# is transport-observed (§2.3): when the two disagree, or libcurl reports
# none, none is recorded.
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
    paste0(
      "  body: ",
      if (isTRUE(x$truncated)) "the first ",
      length(x$body),
      " bytes",
      if (isTRUE(x$truncated)) " of a larger one",
      " (read it with $body)"
    )
  )
}

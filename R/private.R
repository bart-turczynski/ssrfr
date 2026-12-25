#' Retain sensitive response evidence from one guarded hop
#'
#' For trusted operators only. Spends the binding once, like
#' [ssrf_fetch_diagnostic()]. Nothing carries over to the next hop.
#' Extraction is deliberate, not access control. Inspection and serialization
#' can disclose cookies, credentials, query secrets and arbitrary binary data.
#' Restrict storage, set retention and deletion limits and keep private results
#' out of logs and public archives. For any negative outcome pass only
#' [ssrf_public_reason()] across a trust boundary.
#'
#' @param binding An unspent binding from [ssrf_prepare_hop()].
#' @param header_bytes Whole number from 0 to 65536. Copy at most this many
#'   bytes of the final libcurl header buffer, including interim blocks and
#'   trailers when present. This is not a wire transcript.
#' @param failure_bytes Whole number from 0 to 1048576. Only on operational
#'   failure, copy at most this many accepted decoded bytes. Rejected
#'   deliveries and unconfirmed cuts are excluded. Never treat this prefix
#'   as a complete representation. Both budgets default to off and are also
#'   bounded by the corresponding policy byte limits.
#' @param reports Single logical. Request effective method and HTTP version
#'   reports independently of content. Both remain unavailable on all builds
#'   pending verification. Planned settings and unused handle defaults are
#'   insufficient evidence. HTTP/1.1 cannot establish HTTP/2 support.
#'   Transfer counters are excluded because their semantics are unverified.
#' @param errors Single logical. Keep what libcurl said of each attempt it
#'   ended with an error, those that failed over included. The text is for
#'   people: it differs between versions of libcurl and its TLS libraries, and
#'   it can hold the host, the pinned address, and words the server chose, such
#'   as a name from its certificate. Never decide anything from it.
#' @param result A private result from `ssrf_fetch_private()`.
#' @param component Exactly one of `"headers"`, `"failure_prefix"`,
#'   `"reported_method"`, `"reported_http_version"` or `"errors"`.
#' @return A private result with `diagnostic` (the unchanged pair) and
#'   `capture`. The latter identifies the connected, pin-checked `attempt`
#'   by original index, or `NULL` if none. Pin mismatch withholds everything.
#'   Extraction invisibly returns one component with `state` (disabled,
#'   not-applicable, unavailable, available or withheld). Available content
#'   has raw `bytes`, `source_bytes`, `kept_bytes`, `capped` (copy loss) and
#'   `extent` (complete, incomplete or unknown source). Even an incomplete
#'   source can be capped or empty. See the matching diagnostic row for
#'   observed and retained decoded counts. Copying costs elapsed time.
#'
#'   Available `"errors"` have `attempts` instead, one list for each attempt,
#'   at most 64 (the first 63 and the last), and `omitted`, how many were left
#'   out. Each has the original index of the `attempt`, the `class` of curl's
#'   error, and its `message` as raw bytes, at most 1024, with `source_bytes`,
#'   `kept_bytes` and `capped`. An attempt `ssrfr` itself stopped has none.
#'   `class` is `NA` for an error `ssrfr` has no name for, and a `message` it
#'   can't read is `NULL`, with `NA` for the other three.
#' @examples
#' b <- ssrf_prepare_hop("http://127.0.0.1/", ssrf_policy(), list())
#' if (inherits(b, "ssrfr_binding")) {
#'   result <- ssrf_fetch_private(b, header_bytes = 1024)
#'   headers <- ssrf_extract_sensitive(result, "headers")
#' }
#' @export
ssrf_fetch_private <- function(
  binding,
  header_bytes = 0,
  failure_bytes = 0,
  reports = FALSE,
  errors = FALSE
) {
  if (
    !private_budget(header_bytes, 65536) ||
      !private_budget(failure_bytes, 1048576) ||
      !private_switch(reports) ||
      !private_switch(errors)
  ) {
    abort_ssrfr(
      "invalid_argument",
      "Invalid private fetch options.",
      fn = "ssrf_fetch_private"
    )
  }
  private <- new.env(parent = emptyenv())
  private$header_bytes <- header_bytes
  private$failure_bytes <- failure_bytes
  private$errors <- errors
  private$error_rows <- list()
  private$error_count <- 0L
  private$error_lost <- FALSE
  obs <- new_observations()
  obs$attempts <- list()
  value <- fetch_entry(binding, obs, private)
  capture <- private_capture(private, value, reports)
  structure(
    list(diagnostic = private_pair(value, obs), capture = capture),
    class = "ssrfr_private"
  )
}

# Whether `x` is TRUE or FALSE, with no class or other attribute.
private_switch <- function(x) {
  is.null(attributes(x)) && (isTRUE(x) || isFALSE(x))
}

# Whether `x` is a byte budget: a plain whole number from 0 to `limit`.
private_budget <- function(x, limit) {
  private_number(x) && x >= 0 && x <= limit && x == floor(x)
}

# Whether `x` is one finite number with no class or other attribute.
private_number <- function(x) {
  is.null(attributes(x)) &&
    typeof(x) %in% c("integer", "double") &&
    length(x) == 1L &&
    is.finite(x)
}

#' @rdname ssrf_fetch_private
#' @export
ssrf_extract_sensitive <- function(result, component) {
  if (
    !inherits(result, "ssrfr_private") ||
      !is.null(attributes(component)) ||
      !private_component_name(component)
  ) {
    abort_ssrfr(
      "invalid_argument",
      "Expected a private result and component.",
      fn = "ssrf_extract_sensitive"
    )
  }
  capture <- result$capture
  if (identical(capture$state, "withheld")) {
    return(invisible(private_component("withheld")))
  }
  invisible(capture[[component]])
}

# Whether `x`, with no attributes, names a component a caller can extract.
private_component_name <- function(x) {
  is.character(x) &&
    length(x) == 1L &&
    x %in%
      c(
        "headers",
        "failure_prefix",
        "reported_method",
        "reported_http_version",
        "errors"
      )
}

private_component <- function(state, ...) {
  structure(list(state = state, ...), class = "ssrfr_sensitive")
}

private_capture <- function(private, value, reports) {
  if (
    inherits(value, "ssrfr_failure") && identical(value$cause, "pin-mismatch")
  ) {
    return(structure(list(state = "withheld"), class = "ssrfr_capture"))
  }
  selected <- !is.null(private$attempt)
  component <- function(enabled, eligible = selected, data = NULL) {
    if (!enabled) {
      return(private_component("disabled"))
    }
    if (!eligible) {
      return(private_component("not-applicable"))
    }
    default_if_null(data, private_component("unavailable"))
  }
  # §6.10 qualifies no handle_data() combination for either report. Until
  # there is source and fixture evidence, discard even plausible readings.
  structure(
    list(
      attempt = private$attempt,
      headers = component(private$header_bytes > 0, data = private$headers),
      failure_prefix = component(
        private$failure_bytes > 0,
        selected && inherits(value, "ssrfr_failure"),
        private$prefix
      ),
      reported_method = component(reports),
      reported_http_version = component(reports),
      errors = component(
        private$errors,
        private$error_count > 0L,
        private_errors(private)
      )
    ),
    class = "ssrfr_capture"
  )
}

# The rows private_error() kept, as a component, or NULL when one was lost.
private_errors <- function(private) {
  if (!private$error_lost) {
    private_component(
      "available",
      attempts = private$error_rows,
      omitted = max(0L, private$error_count - 64L)
    )
  }
}

# Only capture expressions belong inside this boundary. In particular,
# never force the guard's decision or read a handle here.
private_read <- function(expr) {
  lost <- function(cnd) NULL
  tryCatch(force(expr), error = lost, warning = lost, message = lost)
}

# Keeps what libcurl said of attempt number `i`, when its open transfer, `open`,
# ended as `transfer` says in an error of libcurl's own. Where a callback of
# ssrfr's stopped the transfer, the error describes the stop, so there is no
# row. The rows are chosen as keep_attempt() chooses them: the first 63 and the
# last. The text is read here alone, and nothing decides anything from it.
private_error <- function(private, i, open, transfer) {
  if (
    is.null(private) ||
      !private$errors ||
      is.null(transfer$error) ||
      transfer$aborted
  ) {
    return(invisible(NULL))
  }
  row <- private_read(private_error_row(i, transfer$error, open[["message"]]()))
  private$error_count <- private$error_count + 1L
  if (is.null(row)) {
    private$error_lost <- TRUE
  } else {
    private$error_rows[[min(private$error_count, 64L)]] <- row
  }
}

# One attempt's row: a class that doesn't look like one of curl's is NA, and so
# are the counts of a `text` that is missing or not plain bytes, which leaves
# no message.
private_error_row <- function(i, class, text) {
  known <- is_string(class) &&
    grepl("\\Acurl_error_[a-z0-9_]{1,64}\\z", class, perl = TRUE)
  size <- if (private_plain_raw(text)) as.numeric(length(text)) else NA_real_
  keep <- min(size, 1024)
  list(
    attempt = i,
    class = if (known) class else NA_character_,
    message = if (!is.na(size)) private_copy_bytes(list(text), keep),
    source_bytes = size,
    kept_bytes = keep,
    capped = size > keep
  )
}

private_headers <- function(private, policy, transfer) {
  if (!is.null(private) && private$header_bytes > 0) {
    private$headers <- private_read({
      buffer <- transfer[["headers"]]
      if (private_plain_raw(buffer)) {
        cap <- min(private$header_bytes, policy$max_header_bytes)
        private_copy(list(buffer), length(buffer), cap, "unknown")
      }
    })
  }
}

# Whether `x` is raw bytes with no class, whose methods a copy would run.
private_plain_raw <- function(x) {
  is.raw(x) && !is.object(x)
}

# Copy before parsing, then reuse the guard's final reading, `header`, and
# the attempt's `account`. A status alone does not establish that the last
# header block ended.
private_extent <- function(private, transfer, header, account) {
  if (is.null(private)) {
    return(invisible(NULL))
  }
  private$extent <- private_read(private_extent_of(transfer, header, account))
  if (!is.null(private$headers)) {
    private$headers <- private_read({
      if (!is.null(private$extent)) {
        headers <- private$headers
        headers$extent <- private$extent
        headers
      }
    })
  }
}

# "incomplete" for a transfer that did not run to its end, else whether the
# final block ended. "unknown" when these bytes show no final status line, when
# libcurl reports no final status, and when they are not the bytes measured.
private_extent_of <- function(transfer, header, account) {
  if (account$cut_short) {
    return("incomplete")
  }
  final <- header_final(header)
  if (
    transfer$status < 200 ||
      is.null(final) ||
      !header_is_of(header, transfer$headers)
  ) {
    return("unknown")
  }
  if (final$ended) "complete" else "incomplete"
}

# What the fetch's `result` leaves for the capture, once attempt number `i`,
# whose `account` this is, connected and so ended the failover: its number,
# and on a failure the bytes the body accepted. The last deadline check can
# turn a validated response into a failure too; the accepted bytes are then
# that response's, a confirmed cut included. A body that was not unpacked to its
# end is incomplete though its transfer, and so the header, was whole.
private_result <- function(private, i, policy, account, result) {
  if (is.null(private)) {
    return(invisible(NULL))
  }
  private$attempt <- i
  if (inherits(result, "ssrfr_failure") && private$failure_bytes > 0) {
    private$prefix <- private_read({
      accepted <- account$accepted
      cap <- min(private$failure_bytes, policy$max_response_size)
      extent <- private$extent
      if (!is.null(extent) && (account$cut_short || account$unread)) {
        extent <- "incomplete"
      }
      private_copy(accepted$chunks, accepted$size, cap, extent)
    })
  }
}

# The first `cap` bytes of `chunks`, `size` bytes in all, as an available
# component, or NULL when they can't be copied whole.
private_copy <- function(chunks, size, cap, extent) {
  if (is.null(extent) || is.null(size)) {
    return(NULL)
  }
  keep <- min(size, cap)
  bytes <- private_copy_bytes(chunks, keep)
  if (is.null(bytes)) {
    return(NULL)
  }
  private_component(
    "available",
    bytes = bytes,
    source_bytes = as.numeric(size),
    kept_bytes = as.numeric(keep),
    capped = size > keep,
    extent = extent
  )
}

# The first `keep` bytes of `chunks`, or NULL when there are fewer or a chunk
# is not plain raw bytes. Allocate the result once. Bound temporary subsetting
# even for a single large delivery and stop walking chunks as soon as the copy
# is full.
private_copy_bytes <- function(chunks, keep) {
  bytes <- raw(keep)
  filled <- 0L
  for (chunk in chunks) {
    if (filled == keep) {
      break
    }
    if (!private_plain_raw(chunk)) {
      return(NULL)
    }
    take <- min(length(chunk), keep - filled)
    if (take == length(chunk) && take <= 4096L) {
      bytes[filled + seq_len(take)] <- chunk
      filled <- filled + take
      next
    }
    offset <- 0L
    while (offset < take) {
      n <- min(4096L, take - offset)
      bytes[filled + seq_len(n)] <- .subset(chunk, offset + seq_len(n))
      filled <- filled + n
      offset <- offset + n
    }
  }
  if (filled == keep) bytes
}

#' @export
format.ssrfr_private <- function(x, ...) "<private fetch>"
#' @export
format.ssrfr_capture <- function(x, ...) "<private capture>"
#' @export
format.ssrfr_sensitive <- function(x, ...) "<sensitive component>"

#' @export
print.ssrfr_private <- function(x, ...) print_formatted(x, ...)
#' @export
print.ssrfr_capture <- function(x, ...) print_formatted(x, ...)
#' @export
print.ssrfr_sensitive <- function(x, ...) print_formatted(x, ...)

#' @exportS3Method utils::str
str.ssrfr_private <- function(object, ...) cat(format(object), "\n")
#' @exportS3Method utils::str
str.ssrfr_capture <- str.ssrfr_private
#' @exportS3Method utils::str
str.ssrfr_sensitive <- str.ssrfr_private

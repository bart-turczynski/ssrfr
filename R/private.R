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
#' @param result A private result from `ssrf_fetch_private()`.
#' @param component Exactly one of `"headers"`, `"failure_prefix"`,
#'   `"reported_method"` or `"reported_http_version"`.
#' @return A private result with `diagnostic` (the unchanged pair) and
#'   `capture`. The latter identifies the connected, pin-checked `attempt`
#'   by original index, or `NULL` if none. Pin mismatch withholds everything.
#'   Extraction invisibly returns one component with `state` (disabled,
#'   not-applicable, unavailable, available or withheld). Available content
#'   has raw `bytes`, `source_bytes`, `kept_bytes`, `capped` (copy loss) and
#'   `extent` (complete, incomplete or unknown source). Even an incomplete
#'   source can be capped or empty. See the matching diagnostic row for
#'   observed and retained decoded counts. Copying costs elapsed time.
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
  reports = FALSE
) {
  if (
    !private_budget(header_bytes, 65536) ||
      !private_budget(failure_bytes, 1048576) ||
      !is.null(attributes(reports)) ||
      !(isTRUE(reports) || isFALSE(reports))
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
  obs <- new_observations()
  obs$attempts <- list()
  value <- fetch_entry(binding, obs, private)
  capture <- private_capture(private, value, reports)
  structure(
    list(diagnostic = private_pair(value, obs), capture = capture),
    class = "ssrfr_private"
  )
}

private_budget <- function(x, limit) {
  is.null(attributes(x)) &&
    typeof(x) %in% c("integer", "double") &&
    length(x) == 1L &&
    is.finite(x) &&
    x >= 0 &&
    x <= limit &&
    x == floor(x)
}

#' @rdname ssrf_fetch_private
#' @export
ssrf_extract_sensitive <- function(result, component) {
  if (
    !inherits(result, "ssrfr_private") ||
      !is.null(attributes(component)) ||
      !is.character(component) ||
      length(component) != 1L ||
      !component %in%
        c(
          "headers",
          "failure_prefix",
          "reported_method",
          "reported_http_version"
        )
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
      reported_http_version = component(reports)
    ),
    class = "ssrfr_capture"
  )
}

# Only capture expressions belong inside this boundary. In particular,
# never force the guard's decision or read a handle here.
private_read <- function(expr) {
  lost <- function(cnd) NULL
  tryCatch(force(expr), error = lost, warning = lost, message = lost)
}

private_headers <- function(private, policy, transfer) {
  if (private$header_bytes > 0) {
    private$headers <- private_read({
      buffer <- transfer[["headers"]]
      if (is.raw(buffer) && !is.object(buffer)) {
        cap <- min(private$header_bytes, policy$max_header_bytes)
        private_copy(list(buffer), length(buffer), cap, "unknown")
      }
    })
  }
}

# Copy before parsing, then reuse the guard's final reading. A status
# alone does not establish that the last header block ended.
private_extent <- function(private, transfer, seen) {
  private$extent <- private_read(private_extent_of(transfer, seen))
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
private_extent_of <- function(transfer, seen) {
  if (private_cut_short(transfer, seen)) {
    return("incomplete")
  }
  final <- header_final(seen$header)
  if (
    transfer$status < 200 ||
      is.null(final) ||
      !header_is_of(seen$header, transfer$headers)
  ) {
    return("unknown")
  }
  if (final$ended) "complete" else "incomplete"
}

# Whether libcurl, a callback or the guard ended the transfer early.
private_cut_short <- function(transfer, seen) {
  transfer$aborted ||
    length(transfer$failed) ||
    !is.null(transfer$error) ||
    !is.null(seen$abort)
}

# Only forced inside private_read() for a failure without a response.
# A data callback can fail between advancing the counter and storing a
# delivery. In that case measure the actual chunks, even beyond the cap.
private_accepted_size <- function(seen, transfer) {
  if (!is.null(seen$before_cut)) {
    return(seen$before_cut)
  }
  size <- seen$bytes
  if ("data" %in% transfer$failed) {
    size <- 0
    for (chunk in seen$body) {
      if (!is.raw(chunk) || is.object(chunk)) {
        return(NULL)
      }
      size <- size + length(chunk)
    }
  }
  size
}

private_prefix <- function(private, policy, chunks, size) {
  if (private$failure_bytes > 0) {
    private$prefix <- private_read({
      cap <- min(private$failure_bytes, policy$max_response_size)
      private_copy(chunks, size, cap, private$extent)
    })
  }
}

# Allocate the result once. Bound temporary subsetting even for a single
# large delivery and stop walking chunks as soon as the copy is full.
private_copy <- function(chunks, size, cap, extent) {
  if (is.null(extent) || is.null(size)) {
    return(NULL)
  }
  keep <- min(size, cap)
  bytes <- raw(keep)
  filled <- 0L
  for (chunk in chunks) {
    if (filled == keep) {
      break
    }
    if (!is.raw(chunk) || is.object(chunk)) {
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
  if (filled != keep) {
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

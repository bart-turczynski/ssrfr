# The request plan (ssrfr-v1.md §2.3): the method, header fields and body the
# caller asks for on the first hop. It enters at prepare, never at fetch, and
# the binding carries it sanitized: validated here, with nothing added or
# rewritten, so the plan the binding records is the plan the transport sends.
#
# A plan of the wrong type or shape is `ssrfr_error_invalid_argument`; one
# that breaks a header or body rule of §2.3 is `ssrfr_error_invalid_request`
# (§6.6). Neither message quotes a header name, value or body (§2.3): an entry
# is named by its position, in the plan the caller can read: `request` on a
# first hop, and on a redirect hop `from$request`, the plan inherited through
# `from` (plan_label()).

request_fields <- c("method", "headers", "body", "carry")

# RFC 9110 §5.6.2 token, one or more tchar: the syntax of a method, of a
# field name (R/header.R too), and of a media type's type and subtype
# (R/transport.R).
http_tchars <- "[!#$%&'*+.^_`|~0-9A-Za-z-]+"
http_token <- paste0("^", http_tchars, "$")

# Whether each string of `x` is a token, read byte by byte, so any string will
# do.
is_token <- function(x) grepl(http_token, x, useBytes = TRUE)

# Field names a caller may not supply (§2.3), matched case-insensitively:
# transport-controlled routing and framing, plus any HTTP/2 or HTTP/3
# pseudo-header (a name beginning with `:`, which is not a token anyway).
# `user-agent` is transport-owned too: the policy's `user_agent` sets it
# (§5.3), and a caller field would silently replace it. So is `expect`:
# under 100-continue, libcurl answers a 417 by sending the request a second
# time within one fetch (§2.5), so the transport suppresses it on every body.
transport_owned_fields <- c(
  "host",
  "connection",
  "proxy-connection",
  "keep-alive",
  "transfer-encoding",
  "te",
  "trailer",
  "upgrade",
  "content-length",
  "accept-encoding",
  "user-agent",
  "expect"
)

# Fields that are never carryable across an origin, whatever the plan
# nominates (§2.3, INV-8).
never_carryable_fields <- c("authorization", "proxy-authorization", "cookie")

request_error <- function(message) {
  abort_ssrfr("invalid_request", message, fn = "ssrf_prepare_hop")
}

request_argument_error <- function(message) {
  abort_ssrfr("invalid_argument", message, fn = "ssrf_prepare_hop")
}

# How a message names the plan, a field of it or an entry of a field: as
# the R expression that reads it, rooted at `root`. `index` maps an entry's
# position in the plan checked to its position in the plan named.
plan_label <- function(root, index = function(field, i) i) {
  function(field = NULL, i = NULL) {
    if (!is.null(i)) {
      i <- index(field, i)
    }
    paste0(
      "`",
      root,
      if (!is.null(field)) paste0("$", field),
      if (!is.null(i)) paste0("[", i, "]"),
      "`"
    )
  }
}

# Validates a plan and returns it sanitized: `method` (a string), `headers`
# (a character vector named by field name, as given), `body` (a raw vector,
# or NULL) and `carry` (the nominated field names, lowercase). `label` names
# the plan in a message: the first hop's `request` by default.
check_request <- function(request, policy, label = plan_label("request")) {
  if (!is.list(request) || is.data.frame(request) || is.object(request)) {
    request_argument_error(paste0(
      label(),
      " must be a list of `method`, `headers`, `body` and `carry`."
    ))
  }
  given <- names(request)
  if (length(request) && (is.null(given) || !all(given %in% request_fields))) {
    request_argument_error(paste0(
      label(),
      " may hold only `method`, `headers`, `body` and `carry`, each named."
    ))
  }
  if (anyDuplicated(given)) {
    request_argument_error(paste0(label(), " names a field more than once."))
  }
  method <- check_method(default_if_null(request$method, "GET"), label)
  headers <- check_headers(request$headers, policy, label)
  body <- check_body(request$body, method, label)
  carry <- check_carry(request$carry, headers, label)
  list(method = method, headers = headers, body = body, carry = carry)
}

check_method <- function(method, label) {
  if (!is_string(method)) {
    request_argument_error(paste0(label("method"), " must be a single string."))
  }
  if (!is_token(method)) {
    request_error(paste0(
      label("method"),
      " is not a valid HTTP method token."
    ))
  }
  plain(method)
}

# Header fields: a named character vector or a named list of single strings.
check_headers <- function(headers, policy, label) {
  if (is.null(headers) || !length(headers)) {
    return(stats::setNames(character(), character()))
  }
  headers <- check_headers_shape(headers, label)
  fields <- names(headers)
  text <- is_text(headers) | is_bytes(headers)
  headers <- as_utf8(headers)
  markers <- ascii_lower(domain_metadata_headers()$header)
  for (i in seq_along(headers)) {
    check_headers_entry(
      fields[[i]],
      headers[[i]],
      text[[i]],
      markers,
      policy,
      label("headers", i)
    )
  }
  headers
}

# Checks the shape of a non-empty `headers`, a named character vector with no
# NA or a named list of single strings, and returns it as the vector.
check_headers_shape <- function(headers, label) {
  if (is.list(headers)) {
    ok <- all(vapply(headers, is_string, logical(1L)))
    if (!ok) {
      request_argument_error(paste0(
        "Each entry of a list ",
        label("headers"),
        " must be a single string."
      ))
    }
    headers <- stats::setNames(
      unlist(headers, use.names = FALSE),
      names(headers)
    )
  }
  if (!is.character(headers) || anyNA(headers)) {
    request_argument_error(paste0(
      label("headers"),
      " must be a named character vector with no NA."
    ))
  }
  fields <- names(headers)
  if (is.null(fields) || anyNA(fields) || !all(nzchar(fields))) {
    request_argument_error(paste0(
      "Every entry of ",
      label("headers"),
      " must be named."
    ))
  }
  # A plain vector, so that no method of a class answers for what is sent.
  stats::setNames(plain(headers), fields)
}

# The rules on one header field, in order (\u00a72.3): a token name, not a
# transport-owned field, a value check_headers_value() admits, and no
# metadata-service marker unless the policy reopens a provider endpoint. `text`
# says whether the value is text; `entry` names the field in a message.
check_headers_entry <- function(field, value, text, markers, policy, entry) {
  if (!is_token(field)) {
    request_error(paste0(
      entry,
      " has a field name that is not a valid token (RFC 9110 \u00a75.1)."
    ))
  }
  lower <- ascii_lower(field)
  if (lower %in% transport_owned_fields) {
    request_error(paste0(
      entry,
      " names a field the transport owns; it cannot be supplied."
    ))
  }
  check_headers_value(value, text, entry)
  if (lower %in% markers && !length(policy$allow_provider_endpoints)) {
    request_error(paste0(
      entry,
      " is a metadata-service request marker; it is refused unless the ",
      "policy's `allow_provider_endpoints` names a provider endpoint."
    ))
  }
}

# The rules on one field value (\u00a72.3): no CR or LF, and text in the
# encoding it is marked with, or bytes the caller marked as such. CR and LF are
# looked for byte by byte: R's regular expressions can't search a string that is
# not text, and warn with the value in the message.
check_headers_value <- function(value, text, entry) {
  if (grepl("[\r\n]", value, useBytes = TRUE)) {
    request_error(paste0(
      entry,
      " has a value containing CR or LF; it is refused, never sanitized."
    ))
  }
  if (!text) {
    request_error(paste0(
      entry,
      " has a value that is not valid text in the encoding it is marked with, ",
      "or the session's when it has no mark."
    ))
  }
}

# A body: NULL, a raw vector, or a single string sent as its UTF-8 bytes, or as
# the bytes it has when it is not text.
check_body <- function(body, method, label) {
  if (is.null(body)) {
    return(NULL)
  }
  if (is_string(body)) {
    body <- charToRaw(as_utf8(body))
  }
  if (!is.raw(body)) {
    request_argument_error(paste0(
      label("body"),
      " must be NULL, a raw vector or a single string."
    ))
  }
  if (identical(method, "HEAD")) {
    request_error(paste0(
      label("body"),
      " must be NULL for HEAD, which libcurl sends without one."
    ))
  }
  plain(body)
}

# Fields the plan nominates as safe to carry across an origin (§2.3): names of
# fields the plan holds, never a permanently non-carryable one.
check_carry <- function(carry, headers, label) {
  if (is.null(carry) || !length(carry)) {
    return(character())
  }
  if (!is.character(carry) || anyNA(carry)) {
    request_argument_error(paste0(
      label("carry"),
      " must be a character vector of field names."
    ))
  }
  carry <- plain(carry)
  # What is not a token names no field, and R may not be able to lowercase it.
  carry[!is_token(carry)] <- ""
  carry <- ascii_lower(carry)
  for (i in seq_along(carry)) {
    if (carry[[i]] %in% never_carryable_fields) {
      request_error(paste0(
        label("carry", i),
        " nominates Authorization, Proxy-Authorization or Cookie, which never ",
        "cross an origin."
      ))
    }
    if (!carry[[i]] %in% ascii_lower(names(headers))) {
      request_error(paste0(
        label("carry", i),
        " nominates a field ",
        label("headers"),
        " does not hold."
      ))
    }
  }
  unique(carry)
}

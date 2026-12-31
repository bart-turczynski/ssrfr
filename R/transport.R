# The transport of the guarded fetch (ssrfr-v1.md §12 steps 9-12, §14,
# INV-5, INV-6, INV-9, INV-10; r-binding.md §4-§6). Everything here is pure:
# the option list a connection attempt is made with, the reading of libcurl's
# trace that checks the pin held, and the media type a print shows. The
# response header is read in R/header.R. The attempt itself is
# dep_curl_transfer() (R/dependencies.R), what it came to is read in
# R/fetch.R, and the lifecycle around it is the engine's (R/engine.R).

# The options every attempt carries, whatever the hop (r-binding.md §5).
# ssrfr never relies on a default of curl's new_handle(): each row that the
# package sets is overridden here.
#
# `accept_encoding` is the one coding asked for. `http_content_decoding` off
# leaves the body as the server sent it: ssrfr unpacks gzip itself, in steps
# it can stop between, and refuses any other coding (§5.3; R/unpack.R).
fixed_transport_options <- list(
  accept_encoding = "gzip",
  http_content_decoding = 0L,
  followlocation = 0L,
  forbid_reuse = 1L,
  dns_cache_timeout = 0L,
  dns_shuffle_addresses = 0L,
  proxy = "",
  noproxy = "*",
  unrestricted_auth = 0L,
  # CURLAUTH_BASIC: URL credentials (allow_userinfo) go out with the one
  # request. The package default, CURLAUTH_ANY, first sends the request
  # without them and answers a 401 challenge by sending it again, a second
  # request within one fetch (§2.5).
  httpauth = 1L,
  # CURL_HTTP_VERSION_1_1: over HTTP/2 libcurl sends the request again when
  # the server refuses its stream (RST_STREAM REFUSED_STREAM), a second
  # request within one fetch (§2.5); one request gains nothing from HTTP/2.
  http_version = 2L,
  netrc = 0L,
  cookiefile = NULL,
  path_as_is = 1L,
  ssl_verifypeer = 1L,
  ssl_verifyhost = 2L
)

# Options that no attempt may carry, and that nothing in ssrfr sets
# (r-binding.md §5, "never set"): each would move the connection off the pin,
# widen what is reachable, or read ambient state.
never_set_options <- c(
  "resolve",
  "cookiejar",
  "altsvc",
  "altsvc_ctrl",
  "hsts",
  "hsts_ctrl",
  "unix_socket_path",
  "abstract_unix_socket",
  "doh_url",
  "interface",
  "localport",
  "localportrange",
  "share",
  "proxyport",
  "proxytype",
  "preproxy",
  "netrc_file",
  "default_protocol",
  "ssl_options"
)

# libcurl 7.85 added the string forms of the protocol restriction. Below it,
# or where R's curl does not list them, the bitmasks restrict to the same two
# schemes: CURLPROTO_HTTP (1) and CURLPROTO_HTTPS (2) (r-binding.md §5,
# "Minimum libcurl"). A string, not a numeric_version: cyclocomp walks a
# top-level numeric_version without end (gaborcsardi/cyclocomp#33).
protocols_str_since <- "7.85.0"
curlproto_http_https <- 3L

protocol_options <- function(capabilities) {
  modern <- !is.null(capabilities) &&
    isTRUE(capabilities$protocols_str) &&
    capabilities$version >= numeric_version(protocols_str_since)
  if (modern) {
    list(protocols_str = "http,https", redir_protocols_str = "http,https")
  } else {
    list(
      protocols = curlproto_http_https,
      redir_protocols = curlproto_http_https
    )
  }
}

# An address as the target of a connect_to entry: an IPv6 address bracketed.
pin_target <- function(address) {
  if (grepl(":", address, fixed = TRUE)) paste0("[", address, "]") else address
}

# The connect_to entry (r-binding.md §4.2): "HOST::IP:". HOST is libcurl's own
# parse of the wire string, verbatim, so the key names the host libcurl
# requests (INV-6, §4.2); the port fields are empty, so no port key can
# mismatch and the request's own port is kept; the trailing colon keeps the
# port from being rewritten.
pin_entry <- function(host, address) {
  key <- if (grepl(":", host, fixed = TRUE) && !startsWith(host, "[")) {
    paste0("[", host, "]")
  } else {
    host
  }
  paste0(key, "::", pin_target(address), ":")
}

# Bytes; libcurl's own size is 16 KiB. Smaller ones bound a round tighter, but
# cost a large body several times the CPU.
beside_buffer_size <- 4096L

# Milliseconds for a libcurl timeout option: at least 1, at most what an R
# integer holds.
as_timeout_ms <- function(seconds) {
  ms <- ceiling(seconds * 1000)
  as.integer(max(1, min(ms, .Machine$integer.max)))
}

# The request plan as libcurl options (§2.3): the method, the body and the
# caller's header fields. The User-Agent is the policy's (§5.3).
request_options <- function(request, policy) {
  body <- request$body
  method <- request$method
  lines <- request_options_header_lines(request$headers, body, method)
  opts <- list(useragent = policy$user_agent)
  if (length(lines)) {
    opts$httpheader <- lines
  }
  request_options_method(opts, body, method)
}

# The header lines the request is sent with: the plan's fields, then the
# suppression of each field libcurl would add on its own.
request_options_header_lines <- function(headers, body, method) {
  # libcurl would drop a field whose value is only spaces and tabs. Such a value
  # is an empty one (RFC 9110 §5.5), and "Name;" sends it.
  lines <- if (length(headers)) {
    ifelse(
      nzchar(trim_ows(headers)),
      paste0(names(headers), ": ", headers),
      paste0(names(headers), ";")
    )
  } else {
    character()
  }
  # A field libcurl adds on its own is suppressed, an empty "Name:" line,
  # unless the plan carries it (§2.3): Accept (*/*) on every request, and
  # Content-Type (application/x-www-form-urlencoded) on every POST and on
  # every request with a body.
  carried <- ascii_lower(names(headers))
  if (!"accept" %in% carried) {
    lines <- c(lines, "Accept:")
  }
  if ((!is.null(body) || method == "POST") && !"content-type" %in% carried) {
    lines <- c(lines, "Content-Type:")
  }
  # Expect is suppressed on every body, whatever a plan says, and prepare
  # refuses it in a plan (R/request.R). libcurl adds 100-continue to a large
  # body, and answers a 417 to it by sending the request again within one
  # fetch; the request is sent at most once (§2.5).
  if (!is.null(body)) {
    lines <- c(lines, "Expect:")
  }
  lines
}

# `opts` with the options that send the method and the body.
request_options_method <- function(opts, body, method) {
  if (!is.null(body)) {
    opts$postfields <- body
    opts$postfieldsize_large <- length(body)
    if (method != "POST") {
      opts$customrequest <- method
    }
  } else if (method == "GET") {
    opts$httpget <- 1L
  } else if (method == "HEAD") {
    opts$nobody <- 1L
  } else if (method == "POST") {
    opts$postfields <- raw()
    opts$postfieldsize_large <- 0
  } else {
    opts$customrequest <- method
  }
  opts
}

# The option list for one attempt at `address` (r-binding.md §5): the pin,
# the protocol restriction, the fixed hardening, the limits and the request.
# `remaining` is the chain's time budget left, in seconds. Pure: every
# attempt's options come from here, so one test checks them all.
#
# `maxfilesize` is never set. libcurl compares it with the declared
# Content-Length and the wire bytes, so it refuses responses whose decoded
# body is within `max_response_size`: a HEAD, which has no body, and a
# compressed body larger on the wire than decoded. The limits are the counts
# attempt_address_take() and attempt_address_take_packed() keep (§5.3;
# R/fetch.R).
#
# An attempt that is `beside` others gets a small receive buffer as well. In
# one round libcurl reads several buffers full before it returns, and every
# delivery it makes from them costs R time the hops beside it are charged for
# (§2.7), so a server that sends a body in tiny chunks could take seconds of
# it. A fetch by itself keeps libcurl's size, which is faster for a large body.
transport_options <- function(
  binding,
  address,
  remaining,
  capabilities,
  beside = FALSE
) {
  policy <- binding$policy
  c(
    list(
      url = binding$url,
      connect_to = pin_entry(binding$origin$host, address)
    ),
    protocol_options(capabilities),
    fixed_transport_options,
    list(
      connecttimeout_ms = as_timeout_ms(min(policy$connect_timeout, remaining)),
      timeout_ms = as_timeout_ms(remaining)
    ),
    if (beside) list(buffersize = beside_buffer_size),
    request_options(binding$request, policy)
  )
}

# --- the audit seam: libcurl's trace (INV-5; r-binding.md §6) -----------------
# The trace is observational and cannot veto: by the time libcurl writes
# `Trying`, connect() has been issued. It is a detector; the pin is the
# control. Matching fails safe: no `Trying` line, a line that cannot be read,
# or one naming another address or port is `pin-mismatch` (§6.6). Two kinds of
# attempt without a line are not: attempt_address_never_began() and
# attempt_address_no_socket() (R/fetch.R).

# Whether `lines`, the trace's texts that begin with `Connecting to`, say that
# libcurl took `address` (canonical text) in place of the host. It does so when
# the pin's entry matches the request, before anything is looked up or dialed,
# and names a port only for an entry that has one, which the pin's never has
# (pin_entry()). So only a single text will do, one that names this address,
# compared as a raddr value (INV-3); a libcurl that words it otherwise gives
# none.
pin_taken <- function(lines, address) {
  shape <- "^Connecting to hostname: (\\[[0-9A-Fa-f:.]+\\]|[0-9A-Fa-f:.]+)$"
  if (length(lines) != 1L || !grepl(shape, lines, useBytes = TRUE)) {
    return(FALSE)
  }
  got <- canonical_address(unbracket(sub(shape, "\\1", lines)))
  is_string(got) && identical(got, canonical_address(address))
}

# The versions of libcurl whose words no_socket_said() knows, from the first up
# to but not including the last, and the first that says why it has no socket.
# Before 7.88.0, libcurl doesn't say that it failed to connect. From 8.21.0 on,
# it doesn't say that it took the pin (pin_taken()). A later version that says
# so again has to be read before it is let in here.
no_socket_versions <- c(from = "7.88.0", reason = "8.17.0", until = "8.21.0")

# Whether `lines`, all that libcurl `version` said during one attempt, say that
# it failed to connect to `address` and `port` because it got no socket, and
# nothing else. From 8.17.0 on libcurl gives that reason, so it has to be
# there. Before, a missing socket is the only cause that leaves just these
# lines: a dial writes a `Trying` line first, and one that fails nearly always
# another, whatever the words. A proxy is named in the line that says what
# failed. A version that isn't known, or isn't in no_socket_versions, says
# nothing.
no_socket_said <- function(lines, address, port, version) {
  within <- !is.null(version) &&
    version >= no_socket_versions[["from"]] &&
    version < no_socket_versions[["until"]]
  if (!within) {
    return(FALSE)
  }
  gives_reason <- version >= no_socket_versions[["reason"]]
  says <- function(shape) grepl(shape, lines, useBytes = TRUE)
  failed <- paste0(
    "^Failed to connect to ([^ ]+) port ([0-9]{1,5}) ",
    "after [0-9]+ ms: .*$"
  )
  gave_up <- says(failed)
  reason <- gives_reason & says("^failed to open socket: ")
  other <- says("^Connecting to hostname: ") |
    says("^[Cc]losing connection( #?-?[0-9]+)?$") |
    # Some versions try to read the cookie file "" that curl's handles have.
    says("^WARNING: failed to open cookie file \"\"$") |
    # libcurl 8.20, of the socket it never had: it names no address.
    gives_reason & says("^connect to  port 0 from  port 0 failed: ")
  if (!all(gave_up | reason | other) || sum(gave_up) != 1L) {
    return(FALSE)
  }
  if (sum(reason) != as.integer(gives_reason)) {
    return(FALSE)
  }
  line <- lines[gave_up]
  got <- canonical_address(unbracket(sub(failed, "\\1", line, useBytes = TRUE)))
  is_string(got) &&
    identical(got, canonical_address(address)) &&
    as.integer(sub(failed, "\\2", line, useBytes = TRUE)) == port
}

# Whether every `Trying` line in `lines` names `address` (canonical text) and
# `port`, compared as raddr values (INV-3). Returns "match", or the reason it
# is not: "absent", "garbled" or "other-address".
pin_check <- function(lines, address, port) {
  trying <- grep("^Trying ", lines, value = TRUE, useBytes = TRUE)
  if (!length(trying)) {
    return("absent")
  }
  want <- canonical_address(address)
  if (!is_string(want)) {
    return("garbled")
  }
  for (line in trying) {
    verdict <- pin_check_line(line, want, port)
    if (verdict != "match") {
      return(verdict)
    }
  }
  "match"
}

# Whether one `Trying` line names `want` (canonical text) and `port`:
# "match", "garbled" or "other-address", as pin_check() reads them.
pin_check_line <- function(line, want, port) {
  dialed <- sub("^Trying ", "", sub("[.]{3}$", "", line))
  shape <- "^(\\[[0-9A-Fa-f:.]+\\]|[0-9A-Fa-f:.]+):([0-9]{1,5})$"
  if (!grepl(shape, dialed)) {
    return("garbled")
  }
  host <- unbracket(sub(shape, "\\1", dialed))
  got <- canonical_address(host)
  if (!is_string(got)) {
    return("garbled")
  }
  if (!identical(got, want) || as.integer(sub(shape, "\\2", dialed)) != port) {
    return("other-address")
  }
  "match"
}

# The media type of a Content-Type value for display, without parameters, or
# NA when there is none. A value that is not `type/subtype` in token
# characters is withheld: the header is attacker-chosen and could carry
# terminal control sequences (§2.2).
display_media_type <- function(value) {
  if (!length(value) || is.na(value[[1L]])) {
    return(NA_character_)
  }
  # Byte by byte: the value may not be text (header_response()).
  type <- trim_ows(sub(";.*$", "", value[[1L]], useBytes = TRUE))
  media_type <- paste0("^", http_tchars, "/", http_tchars, "$")
  if (grepl(media_type, type, useBytes = TRUE)) {
    ascii_lower(type)
  } else {
    "<withheld>"
  }
}

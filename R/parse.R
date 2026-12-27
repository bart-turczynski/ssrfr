# The parse boundary: steps 1-5 of the request lifecycle (ssrfr-v1.md §12),
# with §3's input contract and §4.1-§4.2's parse gate.
#
# rurl parses the string the hop received, under WHATWG, with ssrfr's fixed
# bundle (R/dependencies.R). Its layered verdict is the gate: layer 1 `fail`
# refuses as `parse`, layer 2 other than `admitted` as `scheme` (§6.5); a rurl
# warning or parse_status never refuses (r-binding.md §2.2). Then rurl's
# diagnostics of the same string: a host carrying an `xn--` label that is not
# a genuine A-label, or an empty label, refuses as `parse` (§5.0), as does a
# failed reading. rurl's serialization, with the fragment removed (§2.3), is
# the wire string libcurl is handed, and its host is the A-label (§4.1). That
# string, and the host curl_parse_url() returns from it, must be printable
# ASCII, or the hop refuses as `parse` (§4.1). curl_parse_url() of that exact
# string supplies the host the transport dials and the scheme, userinfo and
# port that steps 3-5 read (§12). The two parsers' hosts must be one value,
# addresses compared as raddr values and names as lowercase A-labels, or the
# hop refuses as `parse` (§4.1, INV-1, INV-2).

# rurl's numeric-literal shape diagnostics (r-binding.md §2.3): any of them on
# the host the hop received refuses as `numeric-literal` (§12 step 6).
numeric_literal_shapes <- c(
  "ipv4-octal",
  "ipv4-non-dotted",
  "ipv4-short-form",
  "ipv4-non-decimal",
  "ipv4-leading-zero",
  "ipv4-number-form"
)

# rurl's diagnostic for a label beginning `xn--`, in any ASCII case, that is
# not a genuine A-label: its Punycode decode fails, is empty or all ASCII, or
# fails the UTS #46 §4.1 Validity Criteria under WHATWG's non-strict flags,
# each label read alone. rurl documents it as complete for that predicate
# (rurl 3.1.0, ruling RUL-023), so its absence admits (§5.0).
ace_label_failure <- "domain-invalid-ace-label"

# rurl's diagnostic for a host with an empty label, such as `a..b`; one
# trailing root dot is not one. A URL host carrying it refuses as `parse`
# (§5.0), and so does a hostname rule (§5.3).
empty_label_diagnostic <- "domain-empty-label"

# Every token rurl's help page of get_url_diagnostics() documents, in 3.1.0 and
# in the versions after it: the last five are newer than 3.1.0. A token missing
# here makes the private observations of a URL that has it incomplete (§6.9), so
# a test compares the list with the installed rurl's. With ssrfr's fixed bundle
# rurl never supplies a scheme, so no URL ssrfr accepts gets "scheme-inferred".
rurl_diagnostics <- c(
  numeric_literal_shapes,
  "ipv4-out-of-range",
  ace_label_failure,
  empty_label_diagnostic,
  "domain-hyphen-violation",
  "domain-label-too-long",
  "domain-name-too-long",
  "domain-std3-violation",
  "host-charset-shimmed",
  "explicit-default-port",
  "non-default-port",
  "encoded-dot-segment",
  "encoded-reserved-path-byte",
  "invalid-reverse-solidus",
  "control-char-stripped",
  "leading-trailing-stripped",
  "invalid-URL-unit",
  "invalid-credentials",
  "unicode-outside-rfc3986-uri",
  "transform-skipped-ineligible-scheme",
  "ws-fragment-forbidden",
  "ws-userinfo-forbidden",
  "mailto-fragment-discouraged",
  "tel-missing-phone-context",
  "data-missing-comma",
  "file-non-absolute-path",
  "file-userinfo-extension",
  "file-component-outside-rfc8089",
  "ipv6-non-canonical",
  "ipv6-embedded-ipv4",
  "port-out-of-integer-range",
  "host-depends-on-parser",
  "scheme-inferred"
)

default_ports <- c(http = 80L, https = 443L)

# Steps 1-5 for one hop. `url` is the string the hop received, from as_utf8(),
# so that one marked "bytes" is not text and refuses; `base`, the
# previous hop's URL, or NULL on the first hop; `base_scheme`, the scheme
# libcurl read from `base` when the caller already has it, as a redirect
# hop's `from` does, so `base` is not parsed again. Returns a list whose
# `finding` is NULL when steps 1-5 pass, with what the parse established:
#   received  the string the hop received, as given
#   url       the absolute URL parsed: `url`, or `url` resolved against `base`
#   within_base  whether the string received names no host although it has a
#             scheme (names_no_host())
#   wire      the string libcurl is handed: rurl's serialization of `url`,
#             without its fragment
#   scheme, host, port, userinfo
#             libcurl's parse of `wire`: the host as libcurl spells it, the
#             effective port as an integer, and whether userinfo is present
#   host_kind "name", "ipv4" or "ipv6"
#   name      for a name, its matching form (§5.0)
#   address   for an address literal, its text without brackets
#   readings  what parse_boundary() read of `url`, on a refusal too
# Fields the hop did not reach are NULL. `$` reads a field that is missing from
# one whose name begins the same way, so none that is there may have such a
# name.
parse_hop <- function(url, policy, base = NULL, base_scheme = NULL) {
  hop <- list(received = url, finding = NULL)

  # Step 1: the length limit and reference resolution.
  start <- parse_hop_start(url, policy, base, base_scheme)
  if (!is.null(start$finding)) {
    hop$finding <- start$finding
    return(hop)
  }
  hop$url <- start$url
  hop$within_base <- names_no_host(url, start$base_scheme)

  # Steps 1-2: both parsers, and their agreement.
  parsed <- parse_boundary(start$url)
  if (!is.null(parsed$finding)) {
    hop$finding <- parsed$finding
    hop$readings <- parsed$readings
    return(hop)
  }
  hop <- c(hop, parsed[setdiff(names(parsed), "finding")])

  # Steps 3-5: the scheme, userinfo and port under the policy.
  finding <- parse_hop_policy(hop, policy, start$base_scheme)
  if (!is.null(finding)) {
    hop$finding <- finding
  }
  hop
}

# Step 1 for parse_hop(): the length limit, before either parser runs
# (§5.3), then reference resolution against the previous hop (§3.2, §3.3).
# Returns a list: `finding`, a step-1 `parse` finding or NULL, and when it is
# NULL, `url`, the absolute URL to parse, and `base_scheme`, the scheme
# libcurl read from `base` (NULL on a first hop).
parse_hop_start <- function(url, policy, base, base_scheme) {
  refuse <- function(...) {
    list(finding = new_finding("parse", 1L, ...))
  }
  octets <- catch_error(nchar(url, type = "bytes"), function(cnd) NA)
  if (is.na(octets) || octets > policy$max_url_length) {
    return(refuse(check = "length", limit = "max_url_length"))
  }
  if (!is.null(base)) {
    if (is.null(base_scheme)) {
      prior <- parse_boundary(base)
      if (!is.null(prior$finding)) {
        return(refuse(check = "base"))
      }
      base_scheme <- prior$scheme
    }
    url <- if (!is_bytes(url)) read_resolution(url, base)
    if (is.null(url)) {
      return(refuse(check = "resolution"))
    }
  }
  list(finding = NULL, url = url, base_scheme = base_scheme)
}

# Whether `reference` repeats the scheme of its base, `base_scheme`, with fewer
# than two slashes behind it. WHATWG reads such a one against the base, as if
# the scheme were not there: `https:/2024/05/a` on an https page is a path on
# the page's own host. Read on its own it would name the host `2024`. Without
# a base, or with another scheme, it does. Leading controls and spaces, tabs
# and newlines are dropped, as WHATWG does, and `\\` is a slash.
names_no_host <- function(reference, base_scheme) {
  if (is.null(base_scheme)) {
    return(FALSE)
  }
  text <- sub("^[\\x01-\\x20]+", "", reference, perl = TRUE, useBytes = TRUE)
  text <- gsub("[\t\n\r]", "", text, useBytes = TRUE)
  one_slash <- paste0("^(?i)", base_scheme, ":(?![/\\\\]{2})")
  grepl(one_slash, text, perl = TRUE, useBytes = TRUE)
}

# Steps 3-5 for parse_hop() on a hop that parsed: the first finding among the
# scheme, the https-to-http downgrade, userinfo and the port, or NULL.
parse_hop_policy <- function(hop, policy, base_scheme) {
  # Step 3: the scheme libcurl read, then no https-to-http redirect unless
  # the policy opts in.
  if (!hop$scheme %in% policy$allow_schemes) {
    return(new_finding("scheme", 3L, host = hop$host))
  }
  if (parse_hop_downgrade(hop, policy, base_scheme)) {
    return(new_finding("downgrade", 3L, host = hop$host))
  }

  # Step 4: userinfo, as libcurl read it.
  if (hop$userinfo && !policy$allow_userinfo) {
    return(new_finding("userinfo", 4L, host = hop$host))
  }

  # Step 5: the effective port against the allowlist.
  if (!hop$port %in% policy$allow_ports) {
    return(new_finding("port", 5L, host = hop$host))
  }
  NULL
}

# Whether the hop goes from https to http without the policy's leave.
parse_hop_downgrade <- function(hop, policy, base_scheme) {
  identical(base_scheme, "https") &&
    identical(hop$scheme, "http") &&
    !isTRUE(policy$allow_downgrade)
}

# Parses one absolute URL at the boundary (§4.1, §4.2, §5.0), with no policy.
# Returns a list: `finding` (a `parse` or `scheme` finding, or NULL) and, when
# it is NULL, `wire`, `scheme`, `host`, `port`, `userinfo`, `host_kind`,
# `name` and `address` as parse_hop() describes them. `readings` holds, on a
# refusal too, what the parsers answered, for the private observations
# (observe_parse(), R/diagnostic.R; §6.9). Each is there once it was read, and
# NULL when the reading failed:
#   verdicts  read_verdicts() of `url`
#   input     rurl's diagnostics of `url`
#   is_ip     whether rurl read the host as an address
#   wire      rurl's diagnostics of the serialization
#   agree     hosts_agree(): TRUE, FALSE, or NA when it cannot be decided
#   hosts     a list of the host each parser read, rurl's first
# They hold text of the URL, so no ordinary value carries them (INV-12).
parse_boundary <- function(url) {
  input <- parse_boundary_verdicts(url)
  if (!is.null(input$finding)) {
    return(input)
  }
  readings <- input$readings
  ours <- read_rurl_parse(url)
  readings["is_ip"] <- list(ours$is_ip)
  wire <- read_serialization(url)
  if (is.null(ours) || is.null(wire)) {
    return(parse_boundary_refuse("parse", "syntax", readings))
  }
  # The target URI carries no fragment (§2.3). In a WHATWG serialization every
  # other `#` is percent-encoded; a host rurl left holding one (RURL-crsrkcoh)
  # is cut short here and then fails the agreement check below.
  wire <- sub("#.*$", "", wire, useBytes = TRUE)
  parse_boundary_wire(url, wire, ours, readings)
}

# parse_boundary() from the string libcurl is handed: `wire`, rurl's
# serialization of `url`, and `ours`, rurl's parse of `url`. `readings` are
# those made so far.
parse_boundary_wire <- function(url, wire, ours, readings) {
  # §5.0: UTS #46 mapping deletes ignored code points, so a label holding only
  # those is empty in the serialization alone (`evil.example.­.` becomes
  # `evil.example..`). The wire's diagnostics are read as well as the input's.
  diagnostics <- diagnostics_of(wire, url, readings$input)
  readings["wire"] <- list(diagnostics)
  check <- parse_boundary_wire_check(wire, diagnostics)
  if (!is.null(check)) {
    return(parse_boundary_refuse("parse", check, readings))
  }
  theirs <- read_curl_parse(wire)
  if (is.null(theirs)) {
    return(parse_boundary_refuse("parse", "transport-parse", readings))
  }
  # The two parsers' agreement on the host (§4.2).
  agree <- hosts_agree(ours$host, theirs$host)
  readings$agree <- agree
  readings$hosts <- list(ours$host, theirs$host)
  if (is.na(agree)) {
    return(parse_boundary_refuse("malformed-address", "agreement", readings))
  }
  if (!agree) {
    return(parse_boundary_refuse("parse", "agreement", readings))
  }
  parse_boundary_fields(wire, ours, theirs, readings)
}

# The checks on the serialization `wire` before libcurl sees it (§5.0, §4.1):
# the check that refuses when its `diagnostics` could not be read, a label is
# empty or it is not printable ASCII; NULL when it may be handed to libcurl.
parse_boundary_wire_check <- function(wire, diagnostics) {
  if (is.null(diagnostics)) {
    return("diagnostics")
  }
  if (empty_label_diagnostic %in% diagnostics) {
    return("empty-label")
  }
  # §4.1: the string libcurl is handed must be printable ASCII, read before
  # curl_parse_url() sees it. A U-label reaching libcurl can defeat the
  # connect_to pin even when libcurl's parse returns the A-label (INV-6).
  if (!printable_ascii(wire)) {
    return("wire-ascii")
  }
  NULL
}

# A parse_boundary() refusal: the finding, at step 3 for `scheme` and step 2
# for every other code, and the readings made before it.
parse_boundary_refuse <- function(code, check, readings) {
  step <- if (code == "scheme") 3L else 2L
  list(finding = new_finding(code, step, check = check), readings = readings)
}

# rurl's verdicts and diagnostics of `url` (§4.2, §5.0): a list of `readings`
# and, as a parse_boundary() refusal, `finding` when layer 1 fails, layer 2
# does not admit, the diagnostics cannot be read, or a label is a false
# A-label or empty.
parse_boundary_verdicts <- function(url) {
  # A string that is not text is no URL, whatever rurl would make of it.
  verdicts <- if (!is_bytes(url)) read_verdicts(url)
  readings <- list(verdicts = verdicts)
  if (is.null(verdicts) || verdicts$layer1 != "pass") {
    return(parse_boundary_refuse("parse", "syntax", readings))
  }
  if (verdicts$layer2 != "admitted") {
    return(parse_boundary_refuse("scheme", "scheme-verdict", readings))
  }
  # §5.0: a host carrying an `xn--` label that is not a genuine A-label has no
  # A-label, and its input spelling must not stand in for one. rurl's
  # diagnostic is the signal; ssrfr decodes no label itself (§4).
  diagnostics <- read_diagnostics(url)
  readings["input"] <- list(diagnostics)
  if (is.null(diagnostics)) {
    return(parse_boundary_refuse("parse", "diagnostics", readings))
  }
  if (ace_label_failure %in% diagnostics) {
    return(parse_boundary_refuse("parse", "ace-label", readings))
  }
  # §5.0: an empty label would otherwise reach hostname matching unmatched,
  # since only one trailing root dot is removed (SSRF-qopriinc).
  if (empty_label_diagnostic %in% diagnostics) {
    return(parse_boundary_refuse("parse", "empty-label", readings))
  }
  list(readings = readings)
}

# What parse_boundary() established once the two parsers agree: the fields
# parse_hop() describes, read from libcurl's parse `theirs` of `wire`, or a
# `transport-parse` refusal when an http(s) URL has no host or no valid port.
parse_boundary_fields <- function(wire, ours, theirs, readings) {
  host <- theirs$host
  scheme <- ascii_lower(theirs$scheme)
  web <- scheme %in% names(default_ports)
  port <- parse_boundary_port(theirs$port, scheme)
  if (web && (is.null(host) || !nzchar(host) || is.na(port))) {
    return(parse_boundary_refuse("parse", "transport-parse", readings))
  }
  kind <- parse_boundary_host_kind(host, ours$is_ip)
  list(
    finding = NULL,
    wire = wire,
    scheme = scheme,
    host = host,
    port = port,
    userinfo = nzchar(default_if_null(theirs$user, "")) ||
      nzchar(default_if_null(theirs$password, "")),
    host_kind = kind,
    name = if (identical(kind, "name")) normalize_host_name(host),
    address = if (!is.na(kind) && kind != "name") unbracket(host),
    readings = readings
  )
}

# The effective port: libcurl's port as an integer (NA when it is not one),
# or, when libcurl read none, the scheme's default, NA for a scheme without
# one.
parse_boundary_port <- function(port, scheme) {
  if (!is.null(port)) {
    return(suppressWarnings(as.integer(port)))
  }
  if (scheme %in% names(default_ports)) default_ports[[scheme]] else NA_integer_
}

# The host's kind: "ipv6" for a bracketed literal, "ipv4" for one rurl read
# as an address, "name" otherwise, NA when libcurl read no host.
parse_boundary_host_kind <- function(host, is_ip) {
  if (is.null(host)) {
    NA_character_
  } else if (grepl("^\\[.*\\]$", host)) {
    "ipv6"
  } else if (is_ip) {
    "ipv4"
  } else {
    "name"
  }
}

# Whether `x` is printable ASCII, U+0021 to U+007E (§4.1). Read as bytes, so
# a string that is not valid UTF-8 gives FALSE rather than an error; any error
# still gives FALSE, a refusal (INV-11).
printable_ascii <- function(x) {
  is_string(x) &&
    isTRUE(catch_error(
      !grepl("[^\\x21-\\x7e]", x, perl = TRUE, useBytes = TRUE),
      function(cnd) FALSE
    ))
}

unbracket <- function(host) {
  sub("^\\[(.*)\\]$", "\\1", host)
}

# Whether rurl's host and libcurl's host are one value (§4.1): both absent;
# both addresses equal as raddr values; or both the same name, compared as
# lowercase strings. rurl's host is the A-label, so a name that is not
# printable ASCII has no A-label and never agrees: the wire string must carry
# the A-label (§4.1, §5.0). The ASCII test on libcurl's host is the second
# half of §4.1's printable-ASCII rule, the first being parse_boundary()'s on
# the wire string: libcurl percent-decodes the host, so an ASCII string can
# still parse to a host that is not. NA when a raddr call failed on either
# (§6.5: `malformed-address`).
hosts_agree <- function(ours, theirs) {
  if (hosts_agree_absent(ours) || hosts_agree_absent(theirs)) {
    return(hosts_agree_absent(ours) && hosts_agree_absent(theirs))
  }
  if (!printable_ascii(ours) || !printable_ascii(theirs)) {
    return(FALSE)
  }
  hosts_agree_values(ours, theirs)
}

# Whether a parser left the host absent: NULL, NA or empty.
hosts_agree_absent <- function(h) {
  is.null(h) || is.na(h) || !nzchar(h)
}

# hosts_agree() for two present, printable ASCII hosts: NA when a raddr call
# failed on either, which leaves open what that host is (INV-11), equal raddr
# values when both are addresses, equal lowercase strings when both are names,
# FALSE otherwise.
hosts_agree_values <- function(ours, theirs) {
  a <- canonical_address(unbracket(ours))
  b <- canonical_address(unbracket(theirs))
  if (anyNA(c(a, b))) {
    return(NA)
  }
  if (!is.null(a) && !is.null(b)) {
    return(identical(a, b))
  }
  is.null(a) && is.null(b) && identical(ascii_lower(ours), ascii_lower(theirs))
}

# Step 6 (§12): a non-canonical numeric spelling of the host the hop received
# refuses as `numeric-literal`; then the hostname dimension of §5.0 for a
# name. Returns a list: `finding` or NULL, and `received`, rurl's diagnostics
# of the string the hop received, NULL when they could not be read.
host_policy <- function(hop, policy) {
  received <- read_received_diagnostics(hop)
  finding <- if (is.null(received)) {
    new_finding("parse", 6L, host = hop$host, check = "diagnostics")
  } else if (any(received %in% numeric_literal_shapes)) {
    new_finding("numeric-literal", 6L, host = hop$host)
  } else if (identical(hop$host_kind, "name")) {
    hostname_gates(hop$name, policy)
  }
  list(finding = finding, received = received)
}

# rurl's diagnostics of the string the hop received, or NULL. A reference that
# starts with two slashes names its own host and takes the base's scheme, so
# it is read with that scheme written in front. On its own it is no URL under
# WHATWG: rurl 4.0.0 reports nothing about its host, and rurl 3.1.0 reports on
# `//host` but not on `\\host`, `/\host` or `///host` (ssrfr#25). Only such a
# reference is changed, and a hop with no base never gets here with one, since
# step 2 refuses it. The scheme is the hop's, which is the base's here. The two
# slashes are found as WHATWG reads them: past leading controls and spaces, `\`
# as `/`, tabs and newlines between them ignored.
# The scheme goes in after those controls and spaces, as bytes, so the rest of
# the string reaches rurl as it was received, in any encoding. A hop refused
# before its scheme was read, which only an inspection asks about, has none to
# put there, and so no answer. A reference that names no host is not read on
# its own at all: the URL it resolved to answers for it (names_no_host()).
read_received_diagnostics <- function(hop) {
  received <- if (hop$within_base) hop$url else hop$received
  slashes <- "^[\\x01-\\x20]*(?=[/\\\\][\\t\\n\\r]*[/\\\\])"
  found <- regexpr(slashes, received, perl = TRUE, useBytes = TRUE)
  if (found == 1L) {
    if (is.null(hop$scheme)) {
      return(NULL)
    }
    bytes <- charToRaw(received)
    before <- seq_along(bytes) <= attr(found, "match.length")
    encoding <- Encoding(received)
    received <- rawToChar(
      c(bytes[before], charToRaw(paste0(hop$scheme, ":")), bytes[!before])
    )
    Encoding(received) <- encoding
  }
  diagnostics_of(received, hop$url, hop$readings$input)
}

# rurl's diagnostics of `text`. A hop asks for those of three strings: the URL
# it parsed, that URL's serialization and the string it received (§5.0, §12
# step 6). When `text` is `url`, whose diagnostics `known` this hop has already
# read, they are the answer; every other string is read on its own, and so is
# one whose reading failed.
diagnostics_of <- function(text, url, known) {
  if (!is.null(known) && same_string(text, url)) {
    return(known)
  }
  read_diagnostics(text)
}

# Whether two strings are the same bytes in the same encoding: identical() may
# call two strings in different encodings equal.
same_string <- function(a, b) {
  identical(charToRaw(a), charToRaw(b)) && identical(Encoding(a), Encoding(b))
}

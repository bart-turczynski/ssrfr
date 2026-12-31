#' Build a guard policy
#'
#' Builds the policy a guarded hop is evaluated under. Every field has a
#' finite, conservative default, so `ssrf_policy()` alone is a complete
#' policy. The policy is validated when it is built: an entry that could
#' silently match nothing, or a limit that is not a usable number, is an error
#' of class `ssrfr_error_invalid_policy`, never a policy that quietly admits or
#' refuses more than it says.
#'
#' Allow fields are exceptions to the built-in refusals, not a destination
#' allowlist: `allow_ranges` reopens addresses the built-in rules refuse,
#' `allow_hosts` reopens names the built-in metadata hostname list refuses, and
#' `allow_provider_endpoints` reopens provider endpoints, the addresses of a
#' cloud's metadata service, which no range reopens. A caller deny rule always
#' wins over a caller allow rule.
#'
#' Hostname rules match the host's normalized form: IDNA A-label,
#' ASCII-lowercased, one trailing root dot removed. A rule matches that name
#' exactly, unless it begins with `.`, in which case it matches every proper
#' subdomain and not the bare name: `".corp"` matches `api.corp`, not `corp`.
#' No other wildcard exists. An address literal is not a hostname rule; write
#' it as a range. A rule with an empty label (`"a..b"`) or an `xn--` label that
#' is not a genuine A-label is an error. So is one whose normalized form has
#' anything but letters, digits, `-`, `_` and `.` in it, such as `"com%2cru"`,
#' which is `com,ru`. The policy stores the normalized rules.
#'
#' Ranges are CIDR blocks read by `raddr`, such as `"10.0.0.0/8"` or
#' `"2001:db8::/32"`. A single address is a `/32` or `/128`, and a block with
#' host bits set is an error.
#'
#' Every limit is finite, and `ssrfr` sets no ceiling on it. `0` means zero,
#' never unlimited, and only `max_redirects` accepts it. libcurl has ceilings of
#' its own for a response header: 100 KB for one line and, in recent versions,
#' 300 KB and 5,000 fields in all. Beyond them a fetch fails as
#' `"protocol-error"`, however high `max_header_bytes` and `max_header_fields`
#' are.
#'
#' `NULL` for `deny_hosts`, `allow_hosts`, `deny_ranges`, `allow_ranges` or
#' `allow_provider_endpoints` means none, as `character()` does. To change a
#' policy, build a new one. One edited by hand, as with [utils::modifyList()],
#' is not checked again, and a rule put into it may match nothing.
#'
#' @section What the address check cannot see:
#' An `IPv6` address may carry an `IPv4` address, and `ssrfr` checks both. It
#' knows the forms that show in the address itself, such as `64:ff9b::/96` for
#' NAT64. A network operator can choose another prefix for NAT64, which looks
#' like any other address. If your network has one, name it in `deny_ranges`.
#'
#' For provider endpoints `ssrfr` needs no such entry. It refuses the `IPv4`
#' address of one wherever NAT64 can put it in an `IPv6` address (RFC 6052),
#' whatever the prefix is: `2001:db8::a9fe:a9fe` carries `169.254.169.254`, for
#' example. The code is `"cloud-metadata"`, unless the address is refused for
#' the form it has already, as `"isatap"` for example. No range and no entry of
#' `allow_provider_endpoints` reopens such an address, only the endpoint itself.
#' By chance, about one address in 89 million is refused for this. When only
#' this search finds the endpoint, `detail$endpoint` and `detail$prefix_length`
#' say what was found; one that `ssrfr` finds by a prefix it knows, such as
#' `64:ff9b::/96`, is refused without them.
#'
#' The range `64:ff9b:1::/48`, for NAT64 inside one network, is refused unless
#' `allow_ranges` opens it. `ssrfr` reads the `IPv4` address in it as for a
#' prefix of 48 bits. If your network uses a longer one, `ssrfr` reads the wrong
#' address, and allowing this range can open every `IPv4` address behind it, one
#' in `deny_ranges` too, but not a provider endpoint.
#'
#' Whether an address is reachable follows IANA's registries. They call two
#' blocks globally reachable whose addresses are not meant to be routed, so
#' `ssrfr` admits them: ORCHIDv2, `2001:20::/28` (RFC 7343), and the tags of
#' drones, `2001:30::/28` (RFC 9374). Name them in `deny_ranges` to refuse them.
#'
#' @param allow_schemes Schemes a URL may use, a subset of `"http"` and
#'   `"https"`.
#' @param allow_ports Ports a URL may use, whatever its scheme: an allowlist,
#'   never a denylist.
#' @param deny_hosts Hostname rules that refuse a host.
#' @param allow_hosts Hostname rules that override the built-in metadata
#'   hostname list for the matched name only.
#' @param deny_ranges Address ranges that refuse an address, in any of the forms
#'   `ssrfr` knows (see "What the address check cannot see").
#' @param allow_ranges Address ranges that override the determinate built-in
#'   address refusals for the matched addresses only. An `IPv4` range does not
#'   allow an `IPv6` address that carries one of its addresses, and no range
#'   allows an address in which `ssrfr` finds a refused one. A range never
#'   reopens a provider endpoint, so a `/32` or `/128` entry equal to one is an
#'   error that points to `allow_provider_endpoints`.
#' @param allow_userinfo Whether a URL may carry embedded credentials
#'   (`user:password@`). `TRUE` or `FALSE`. This holds for the URL of a
#'   redirect too, so under `TRUE` a server can choose the credentials of the
#'   next request.
#' @param max_redirects Redirects a chain may follow. `0` refuses every `3xx`
#'   response, one that is no redirect too, such as a `304`.
#' @param connect_timeout Seconds allowed for each connection attempt.
#' @param total_timeout Seconds allowed for the whole redirect chain. A name
#'   lookup is not cut short: the time is checked when it returns, and again
#'   while the addresses of a very long answer are checked. Unpacking a
#'   body can run a little over it too (see [ssrf_fetch()]).
#' @param max_response_size Bytes of decoded response body allowed per hop. A
#'   compressed body may be a little larger than that on the wire.
#' @param max_header_bytes Bytes of response header allowed per hop.
#' @param max_header_fields Response header fields allowed per hop.
#' @param max_url_length Octets of URL string allowed per hop.
#' @param user_agent The `User-Agent` header value. The default names the
#'   package version and repository. It must be a valid HTTP field value;
#'   CR, LF and other control characters are refused, never stripped.
#' @param truncate_body What a `2xx` response does with a body over
#'   `max_response_size`. `FALSE`, the default, fails the hop whole as
#'   `"response-too-large"`, with no body. `TRUE` returns the response with
#'   the body's first `max_response_size` decoded bytes, cut at a byte even
#'   inside a multi-byte character, and marks it `truncated` (see
#'   [ssrf_fetch()]). No more of the body is decoded either way, and a body
#'   over the limit under any other status still fails whole.
#' @param allow_downgrade Whether a redirect from an `https` hop may go to an
#'   `http` URL. `FALSE`, the default, refuses it as `"downgrade"`. `TRUE`
#'   admits it as any other hop: every other check still applies, and
#'   `Authorization`, `Cookie` and every field not nominated in `carry` are
#'   still dropped, since the hop always crosses an origin. The request,
#'   with the fields of `carry` that may cross one (see [ssrf_prepare_hop()]),
#'   and the response then travel in plaintext, with no confidentiality or
#'   integrity protection.
#' @param allow_provider_endpoints Provider endpoints to reopen: addresses of
#'   `ssrf_vocabulary("provider_endpoints")`, such as `"169.254.169.254"`,
#'   written without a prefix length. Only this field reopens one, not an
#'   `IPv6` address that carries it, and a caller deny range still wins. When
#'   it names any endpoint, a request plan may also carry the metadata-service
#'   request markers of
#'   `ssrf_vocabulary("metadata_headers")`. Empty by default: a guard for
#'   untrusted URLs rarely has reason to reach a metadata service.
#'
#' @return An object of class `ssrfr_policy`: a list holding every field above,
#'   with hostname rules normalized and ports and limits as numbers.
#'
#' @examples
#' ssrf_policy()
#'
#' # Reach one internal service: authorize its address, not the whole network.
#' ssrf_policy(allow_ranges = "10.0.0.5/32", deny_hosts = ".corp")
#'
#' # A malformed entry is an error, not a rule that matches nothing.
#' try(ssrf_policy(deny_hosts = "com, ru"))
#'
#' @export
ssrf_policy <- function(
  allow_schemes = c("http", "https"),
  allow_ports = c(80, 443),
  deny_hosts = character(),
  allow_hosts = character(),
  deny_ranges = character(),
  allow_ranges = character(),
  allow_userinfo = FALSE,
  max_redirects = 20,
  connect_timeout = 3,
  total_timeout = 30,
  max_response_size = 10 * 1024^2,
  max_header_bytes = 16 * 1024,
  max_header_fields = 128,
  max_url_length = 8000,
  user_agent = default_user_agent(),
  truncate_body = FALSE,
  allow_downgrade = FALSE,
  allow_provider_endpoints = character()
) {
  structure(
    list(
      allow_schemes = check_schemes(allow_schemes),
      allow_ports = check_ports(allow_ports),
      deny_hosts = check_host_rules(deny_hosts, "deny_hosts"),
      allow_hosts = check_host_rules(allow_hosts, "allow_hosts"),
      deny_ranges = check_ranges(deny_ranges, "deny_ranges"),
      allow_ranges = check_allow_ranges(allow_ranges),
      allow_userinfo = check_flag(allow_userinfo, "allow_userinfo"),
      max_redirects = check_limit(max_redirects, "max_redirects", zero = TRUE),
      connect_timeout = check_limit(connect_timeout, "connect_timeout"),
      total_timeout = check_limit(total_timeout, "total_timeout"),
      max_response_size = check_limit(max_response_size, "max_response_size"),
      max_header_bytes = check_limit(max_header_bytes, "max_header_bytes"),
      max_header_fields = check_limit(max_header_fields, "max_header_fields"),
      max_url_length = check_limit(max_url_length, "max_url_length"),
      user_agent = check_user_agent(user_agent),
      truncate_body = check_flag(truncate_body, "truncate_body"),
      allow_downgrade = check_flag(allow_downgrade, "allow_downgrade"),
      allow_provider_endpoints = check_provider_endpoints(
        allow_provider_endpoints
      )
    ),
    class = "ssrfr_policy"
  )
}

# "ssrfr/<version> (+<repository>)", assembled from DESCRIPTION at run time
# (§5.3). The repository is the URL entry that BugReports extends; failing
# that, the first URL entry.
default_user_agent <- function() {
  desc <- utils::packageDescription("ssrfr")
  urls <- strsplit(default_if_null(desc$URL, ""), "[,[:space:]]+")[[1L]]
  urls <- urls[nzchar(urls)]
  bugs <- default_if_null(desc$BugReports, "")
  repo <- urls[startsWith(bugs, paste0(urls, "/"))]
  repo <- if (length(repo)) repo[[1L]] else urls[1L]
  paste0("ssrfr/", desc$Version, " (+", repo, ")")
}

policy_error <- function(message) {
  abort_ssrfr("invalid_policy", message, fn = "ssrf_policy")
}

# The label for entry `i` of `field` in a message: the position, never the
# value (R/conditions.R).
entry_label <- function(field, i) {
  paste0("`", field, "[", i, "]`")
}

# The entry checks every string list shares (§5.3): an entry that is missing
# or empty, carries leading or trailing whitespace, or joins several values in
# one string (`"com, ru"`), or is not text (is_text()). Returns the entries as
# UTF-8.
check_entries <- function(x, field) {
  if (is.null(x)) {
    x <- character()
  }
  if (!is.character(x)) {
    policy_error(paste0("`", field, "` must be a character vector."))
  }
  x <- as_utf8(plain(x))
  for (i in seq_along(x)) {
    entry <- x[[i]]
    if (is.na(entry) || !nzchar(entry)) {
      policy_error(paste0(entry_label(field, i), " is missing or empty."))
    }
    if (is_bytes(entry)) {
      policy_error(paste0(
        entry_label(field, i),
        " is not valid text in the encoding it is marked with, ",
        "or the session's when it has no mark."
      ))
    }
    if (grepl("^[\\h\\v]|[\\h\\v]$", entry, perl = TRUE)) {
      policy_error(paste0(
        entry_label(field, i),
        " has leading or trailing whitespace."
      ))
    }
    if (grepl("[,;\\h\\v]", entry, perl = TRUE)) {
      policy_error(paste0(
        entry_label(field, i),
        " joins several values in one string; give each its own entry."
      ))
    }
  }
  x
}

check_schemes <- function(x) {
  x <- check_entries(x, "allow_schemes")
  if (!length(x)) {
    policy_error("`allow_schemes` must name at least one scheme.")
  }
  bad <- which(!x %in% c("http", "https"))
  if (length(bad)) {
    policy_error(paste0(
      entry_label("allow_schemes", bad[[1L]]),
      " is not \"http\" or \"https\", the schemes the transport speaks."
    ))
  }
  x
}

check_ports <- function(x) {
  if (!is.numeric(x) || !length(x)) {
    policy_error("`allow_ports` must be a non-empty numeric vector.")
  }
  for (i in seq_along(x)) {
    if (check_ports_invalid(x[[i]])) {
      policy_error(paste0(
        entry_label("allow_ports", i),
        " is not a port number from 1 to 65535."
      ))
    }
  }
  as.integer(unname(x))
}

# Whether one allow_ports entry is not a port number: NA, non-finite, not a
# whole number, or outside 1 to 65535.
check_ports_invalid <- function(port) {
  is.na(port) ||
    !is.finite(port) ||
    port != trunc(port) ||
    port < 1 ||
    port > 65535
}

check_flag <- function(x, field) {
  if (!is.logical(x) || length(x) != 1L || is.na(x)) {
    policy_error(paste0("`", field, "` must be TRUE or FALSE."))
  }
  plain(x)
}

# A limit that is missing, NA, negative, non-finite or not a whole number is a
# construction error, and so is 0 except for max_redirects (§5.3).
check_limit <- function(x, field, zero = FALSE) {
  if (!is.numeric(x) || length(x) != 1L) {
    policy_error(paste0("`", field, "` must be a single number."))
  }
  if (is.na(x) || !is.finite(x)) {
    policy_error(paste0("`", field, "` must be finite."))
  }
  if (x != trunc(x)) {
    policy_error(paste0("`", field, "` must be a whole number."))
  }
  if (x < 0 || (!zero && x == 0)) {
    policy_error(paste0(
      "`",
      field,
      "` must be ",
      if (zero) "zero or more." else "one or more; 0 never means unlimited."
    ))
  }
  as.numeric(x)
}

# A valid field value (RFC 9110 §5.5): visible ASCII, obs-text, and SP or
# HTAB between them, never at either end. CR, LF, NUL and every other control
# are refused, never stripped. An empty value is refused too: a User-Agent
# names at least one product (RFC 9110 §10.1.5). The bytes are those of the
# string as it is, which is what the policy keeps.
check_user_agent <- function(x) {
  if (!is.character(x) || length(x) != 1L || is.na(x)) {
    policy_error("`user_agent` must be a single string.")
  }
  bytes <- as.integer(charToRaw(x))
  n <- length(bytes)
  if (!n) {
    policy_error("`user_agent` must not be empty.")
  }
  ok <- bytes == 0x09L | (bytes >= 0x20L & bytes != 0x7FL)
  edge <- bytes[c(1L, n)] %in% c(0x09L, 0x20L)
  if (!all(ok) || any(edge)) {
    policy_error(paste0(
      "`user_agent` is not a valid HTTP field value: it contains a control ",
      "character, or starts or ends with whitespace."
    ))
  }
  plain(x)
}

# Hostname rules (§5.0): a name, or `.` and a name for its proper subdomains.
# The name must be exactly one host that rurl's WHATWG parse admits as a
# domain, never an address literal, with no empty label and no `xn--` label
# that is not a genuine A-label, and it is stored normalized: IDNA A-label,
# ASCII-lowercased, one trailing root dot removed. Such a rule could match no
# host, a fail-open for a deny list (§5). rurl does the parsing, the IDNA
# mapping and the label diagnostics; ssrfr only reads the result.
#
# The rules are checked one by one, so the error names the first wrong one.
# What rurl says about them is read ahead for the whole list (read_rules()).
check_host_rules <- function(x, field) {
  x <- check_entries(x, field)
  known <- read_rules(x)
  vapply(
    seq_along(x),
    function(i) {
      normalize_host_rule(x[[i]], entry_label(field, i), known[[i]])
    },
    character(1)
  )
}

# rurl's readings of the probes of all `rules`, for the checks of each rule: a
# list with, for each rule, `urls`, the probe of its name and that of its
# normalized form, `parse` and `verdicts` of the first, and `diagnostics` of
# both. The checks take a reading only for the very URL they ask about, and read
# one that is NULL or not here themselves, as they do for a single rule. So this
# decides nothing: it only saves calls.
read_rules <- function(rules) {
  n <- length(rules)
  if (n < 2L) {
    return(vector("list", n))
  }
  probes <- rule_probe(vapply(rules, rule_name, "", USE.NAMES = FALSE))
  parses <- read_rurl_parses(probes)
  verdicts <- read_verdicts_each(probes)
  hosts <- vapply(
    parses,
    function(p) if (is.null(p)) NA_character_ else p$host,
    ""
  )
  # A rule whose host wasn't read has no normalized form to ask about.
  hosts[is.na(hosts)] <- "a.invalid"
  normalized <- rule_probe(normalize_host_name(hosts))
  diagnostics <- read_diagnostics_each(c(probes, normalized))
  lapply(seq_len(n), function(i) {
    list(
      urls = c(probes[[i]], normalized[[i]]),
      parse = parses[[i]],
      verdicts = verdicts[[i]],
      diagnostics = diagnostics[c(i, n + i)]
    )
  })
}

# The name in a rule: what is left without the `.` that widens it.
rule_name <- function(rule) {
  if (startsWith(rule, ".")) substring(rule, 2L) else rule
}

# The URL that has rurl read `name` as a host.
rule_probe <- function(name) {
  paste0("http://", name, ":1/")
}

# `known`, here and below, is what read_rules() read about this rule, or NULL.
normalize_host_rule <- function(rule, label, known = NULL) {
  invalid <- function(why) {
    policy_error(paste0(label, " is not a valid hostname rule: ", why))
  }
  no_star <- function(x) {
    if (grepl("*", x, fixed = TRUE)) {
      invalid("only a leading `.` may widen a rule; there are no wildcards.")
    }
  }
  no_star(rule)
  subdomains <- startsWith(rule, ".")
  name <- rule_name(rule)
  if (!nzchar(name)) {
    invalid("it names no host.")
  }
  host <- rule_host(name, known)
  if (is.null(host)) {
    invalid("it is not a single hostname.")
  }
  if (isTRUE(host$is_ip)) {
    invalid("it is an address literal; write it as a range instead.")
  }
  normalized <- normalize_host_name(host$a_label)
  # A percent-encoded or fullwidth star is one only now.
  no_star(normalized)
  if (!nzchar(normalized) || grepl("[^\\x21-\\x7e]", normalized, perl = TRUE)) {
    invalid("it has no IDNA A-label form.")
  }
  # What WHATWG admits in a host is wider than what a name can have, and an
  # encoded or fullwidth separator is one only now. `_` is in real names.
  if (grepl("[^a-z0-9._-]", normalized, perl = TRUE)) {
    invalid("it has a character that no hostname has.")
  }
  # Both the name as written and its normalized A-label: IDNA mapping drops
  # ignored code points, so `a.<U+00AD>.b` becomes `a..b` and a first label of
  # them turns `<U+00AD>.internal` into the subdomain rule `.internal`.
  for (url in c(host$url, rule_probe(normalized))) {
    why <- rule_label_problem(url, known)
    if (!is.null(why)) {
      invalid(why)
    }
  }
  if (subdomains) paste0(".", normalized) else normalized
}

# Why rurl's diagnostics of a rule's probe `url` make it no valid rule: an
# empty label, or an `xn--` label that is not a genuine A-label (§5.0); NULL
# when they report neither. Diagnostics that cannot be read fail closed.
rule_label_problem <- function(url, known = NULL) {
  at <- match(url, known$urls)
  diagnostics <- if (!is.na(at)) known$diagnostics[[at]]
  if (is.null(diagnostics)) {
    diagnostics <- read_diagnostics(url)
  }
  if (is.null(diagnostics)) {
    return("its labels could not be checked.")
  }
  if (empty_label_diagnostic %in% diagnostics) {
    return("it has an empty label.")
  }
  if (ace_label_failure %in% diagnostics) {
    return("it has an `xn--` label that is not a genuine A-label.")
  }
  NULL
}

# Parses `http://<name>:1/` with rurl under WHATWG and returns that probe URL
# with the host as an A-label, or NULL unless the whole of `name` is the host:
# the probe port and the empty path must survive, and no userinfo, query or
# fragment may appear. A reading that fails is a NULL too.
rule_host <- function(name, known = NULL) {
  url <- rule_probe(name)
  if (!identical(url, known$urls[1L])) {
    known <- NULL
  }
  p <- known$parse
  if (is.null(p)) {
    p <- read_rurl_parse(url)
  }
  verdicts <- known$verdicts
  if (is.null(verdicts)) {
    verdicts <- read_verdicts(url)
  }
  if (is.null(p) || !rule_host_whole(p, verdicts)) {
    return(NULL)
  }
  list(url = url, a_label = p$host, is_ip = p$is_ip)
}

# Whether rule_host()'s probe parsed with the whole name as its host: the
# syntax verdict passed, the scheme and a host were read, the probe port and the
# empty path survived, and no userinfo, query or fragment appeared.
rule_host_whole <- function(p, verdicts) {
  identical(verdicts$layer1, "pass") &&
    identical(p$scheme, "http") &&
    !is.na(p$host) &&
    identical(as.character(p$port), "1") &&
    identical(p$path, "/") &&
    rule_host_bare(p)
}

# Whether the probe's parse holds no userinfo, query or fragment. rurl gives
# NA for an absent component; anything else is not one.
rule_host_bare <- function(p) {
  absent <- function(x) length(x) == 1L && is.na(x)
  absent(p$user) &&
    absent(p$password) &&
    absent(p$query) &&
    absent(p$fragment)
}

# Locale-independent ASCII case folding (§5.0).
ascii_lower <- function(x) {
  chartr("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz", x)
}

# Ranges: the block must be one raddr can parse. raddr raises for a block it
# cannot read (a missing prefix length, host bits set, a non-RFC spelling), and
# ssrfr asks it rather than reading the block itself. raddr's message is not
# relayed, because it quotes the block.
check_ranges <- function(x, field) {
  x <- check_entries(x, field)
  if (!length(x)) {
    return(x)
  }
  probe <- read_address("0.0.0.0")
  if (is.null(probe)) {
    policy_error(paste0("`", field, "` could not be checked with raddr."))
  }
  for (i in seq_along(x)) {
    if (is.null(read_within_any(probe, x[[i]]))) {
      policy_error(paste0(
        entry_label(field, i),
        " is not a range raddr can parse: write an address and a prefix ",
        "length, such as 10.0.0.0/8 or 2001:db8::/32, with no host bits set."
      ))
    }
  }
  x
}

# allow_ranges (§5.0): ranges, none of them a /32 or /128 equal to a
# provider endpoint. allow_ranges never reopens one, so such an entry would
# do nothing it says; the error names the field that does.
check_allow_ranges <- function(x) {
  field <- "allow_ranges"
  x <- check_ranges(x, field)
  for (i in seq_along(x)) {
    # The prefix length as a number, so "/032" is a host route too (INV-3).
    parts <- regmatches(x[[i]], regexec("^(.*)/([0-9]+)$", x[[i]]))[[1L]]
    if (!length(parts) || !as.integer(parts[[3L]]) %in% c(32L, 128L)) {
      next
    }
    row <- endpoint_row_of(parts[[2L]])
    if (is.null(row)) {
      policy_error(paste0(
        entry_label(field, i),
        " could not be checked against the provider-endpoint list."
      ))
    }
    host_route <- if (grepl(":", row, fixed = TRUE)) 128L else 32L
    if (!is.na(row) && as.integer(parts[[3L]]) == host_route) {
      policy_error(paste0(
        entry_label(field, i),
        " is ",
        row,
        ", an address on the provider-endpoint list ",
        "(ssrf_vocabulary(\"provider_endpoints\")), which `allow_ranges` ",
        "never reopens. To reach it, name it in `allow_provider_endpoints`."
      ))
    }
  }
  x
}

# allow_provider_endpoints (§5.0): addresses of gate 2's table, in any
# spelling raddr reads, stored as the table's rows.
check_provider_endpoints <- function(x) {
  field <- "allow_provider_endpoints"
  x <- check_entries(x, field)
  out <- character(length(x))
  for (i in seq_along(x)) {
    row <- endpoint_row_of(x[[i]])
    if (is.null(row) || is.na(row)) {
      policy_error(paste0(
        entry_label(field, i),
        " is not an address on the provider-endpoint list; see ",
        "ssrf_vocabulary(\"provider_endpoints\"). Write the address alone, ",
        "with no prefix length."
      ))
    }
    out[[i]] <- row
  }
  unique(out)
}

# The provider-endpoint row that an address text names: the row,
# NA_character_ when the text is no address or names no row, or NULL when
# raddr fails, which a caller refuses (INV-11).
endpoint_row_of <- function(text) {
  is_address <- read_is_address(text)
  if (is.null(is_address)) {
    return(NULL)
  }
  if (!is_address) {
    return(NA_character_)
  }
  addr <- read_address(text)
  family <- if (is.null(addr)) NULL else read_family(addr)
  if (is.null(family)) NULL else provider_endpoint_of(addr, family)
}

#' @export
format.ssrfr_policy <- function(x, ...) {
  show <- function(v) {
    if (!length(v)) {
      return("(none)")
    }
    v <- if (is.character(v)) {
      encodeString(v, quote = "\"")
    } else {
      vapply(v, format, character(1), scientific = FALSE)
    }
    toString(v)
  }
  fields <- names(x)
  c(
    "<ssrfr_policy>",
    paste0("  ", format(fields), "  ", vapply(x, show, character(1)))
  )
}

# Inspection (ssrfr-v1.md §1, §1.1, §1.2): the facts a URL carries under a
# policy. Inspection reports; it is not a gate and not a defense, and only
# L2's guarded fetch is one (S2).
#
# L0, structural, does no I/O. It runs steps 1-6 of the request lifecycle
# (§12) and, for an address-literal host, gates 1-3 (§5), which need no
# resolution. L1, resolved, adds steps 7 and 8 for a name: resolve_hop()
# (R/resolve.R) resolves it once and classifies every answer.
#
# The internal steps are separate so later layers reuse them without parsing
# again: parse_hop() (R/parse.R) for steps 1-5, and check_hop() (R/checks.R)
# for steps 6-8, which the guarded hop runs too.

inspection_layers <- c("L0", "L1")

# rurl's token for a URL in which another parser can read another host: a `\`
# ends the host, and an `@` follows it.
host_doubt <- "host-depends-on-parser"

# Steps 1-6, gates 1-3 for an address literal and, when `resolve` is TRUE,
# steps 7 and 8 for a name. Returns parse_hop()'s list with `finding` set by
# the first step that refuses or fails, `address_facts` for an address
# literal that reached the address gates, `resolution`, resolve_hop()'s list,
# for a name that was resolved, and `depends`, the answer of
# host_depends_on_parser().
inspect_hop <- function(url, policy, base = NULL, resolve = FALSE) {
  hop <- parse_hop(url, policy, base)
  checks <- NULL
  if (is.null(hop$finding)) {
    checks <- check_hop(hop, policy, resolve)
    hop$finding <- checks$finding
    hop$address_facts <- checks$literal$facts
    hop$resolution <- checks$resolution
  }
  hop$depends <- host_depends_on_parser(hop, checks$received)
  hop
}

# Whether rurl says that another parser can read another host in the string the
# hop received: TRUE, FALSE, or NA when that is not known, because rurl did not
# parse the URL or can't tell. `received` is what rurl reported about the
# string, NULL when no step has asked. Nothing decides anything from the answer:
# ssrfr checks the host rurl reads, and hands libcurl a string that names it
# (§4.1).
host_depends_on_parser <- function(hop, received) {
  if (!identical(hop$readings$verdicts$layer1, "pass")) {
    return(NA)
  }
  if (is.null(received)) {
    received <- read_received_diagnostics(hop)
  }
  if (host_doubt %in% received) {
    TRUE
  } else if (is.null(received) || !rurl_tells_host_doubt()) {
    NA
  } else {
    FALSE
  }
}

# Whether the installed rurl can report that, which rurl 3.1 can't. It is asked
# about a URL that has it, once a session, since no answer can change. Only a
# reading that succeeded is kept.
rurl_tells_host_doubt <- function() {
  if (is.null(host_doubt_cache$value)) {
    known <- read_diagnostics("http://a.example\\@b.example/")
    if (is.null(known)) {
      return(FALSE)
    }
    host_doubt_cache$value <- host_doubt %in% known
  }
  host_doubt_cache$value
}

host_doubt_cache <- new.env(parent = emptyenv())

#' Inspect a URL without fetching it
#'
#' Reports what a URL is under a policy, without fetching it: whether it parses
#' without ambiguity, what scheme, host and port the transport would act on, how
#' an address host is classified and, at layer `"L1"`, every address a name
#' resolves to and how each is classified. Inspection checks only the URL you
#' give it. It does not contact the server, so it cannot see where the URL
#' redirects. Use [ssrf_fetch_chain()] to follow redirects with every hop
#' checked. Inspection is a pre-filter and a way to lint a configuration, **not
#' a defense**: what a name resolves to can change the moment this returns, so a
#' URL it finds nothing wrong with may still be refused when fetched. Only the
#' guarded fetch protects a request.
#'
#' The URL is parsed as the guarded fetch parses it: `rurl` under the WHATWG
#' URL Standard, then libcurl's own parser on the string libcurl would be
#' handed. A URL the two parsers read differently is reported as `"parse"`.
#' So is a host with an `xn--` label that is not a genuine A-label, such as
#' `xn--a.example`, which `rurl` reports with its `domain-invalid-ace-label`
#' diagnostic. So is a host with an empty label, such as `evil.example..`,
#' which `rurl` reports with its `domain-empty-label` diagnostic, on the URL
#' or on its serialization; a single trailing root dot is no empty label.
#' Checks run in the order of a guarded hop, and the first one that applies
#' names the reason code: the length limit and the parse, the scheme, embedded
#' credentials, the port, an ambiguous numeric host spelling, the hostname
#' rules, and the address rules. A scheme other than `http` and `https` comes
#' before the two checks of the labels, so `ftp://evil.example../` is
#' `"scheme"`; one that only the policy leaves out comes after them.
#' A relative reference, such as a redirect's `Location`, is resolved against
#' `base` first.
#'
#' Layer `"L0"`, the default, is structural and does no network I/O: it
#' resolves no name, so for a name it reports no address. Layer `"L1"` also
#' asks the system resolver, once, for every address of a name that passed
#' the earlier checks, and classifies each one with its embedded addresses.
#' The name is looked up as absolute, with a trailing root dot, so no DNS
#' search domain is appended: `http://intranet/` is never looked up as
#' `intranet.corp.example`. On Linux, a name that only the hosts file has is not
#' found this way. One refused address refuses the whole set. A
#' resolver error, an empty answer or an answer that is not an address is
#' the operational cause `"unresolvable"`. An address host, or a URL an
#' earlier check refuses, is never resolved. The policy's `total_timeout` does
#' not apply: an answer with thousands of addresses takes half a minute.
#'
#' `rurl` remembers the URLs it parsed. To inspect many in one session, see
#' "Memory in a long session" in [ssrf_prepare_hop()].
#'
#' @param url The URL, a single string. One whose bytes are not valid text in
#'   the encoding it is marked with ([Encoding()]), the session's when it has
#'   no mark, is reported as `"parse"`.
#' @param policy The policy to inspect it under, from [ssrf_policy()].
#' @param base The URL of the previous hop, a single string, when `url` came
#'   from a redirect: `url` may then be a relative reference, and an `https`
#'   `base` makes an `http` `url` a `"downgrade"` unless the policy sets
#'   `allow_downgrade`. `NULL`, the default, for a
#'   first hop, which must be an absolute URL.
#' @param layer `"L0"` (the default) for structural inspection with no
#'   network I/O, or `"L1"` to also resolve a name and classify every
#'   address it resolves to.
#'
#' @return An object of class `ssrfr_inspection`, a list of facts:
#'   \describe{
#'     \item{`code`}{The reason code (see `ssrf_vocabulary("reason_codes")`)
#'       that the first applicable check reports, or `NA`. It is derived
#'       from the facts below, not a verdict: `NA` is not an approval. At
#'       L0 a name is still to be resolved; at L1 the addresses may differ
#'       by the time a fetch resolves the name again.}
#'     \item{`cause`}{The operational cause (see
#'       `ssrf_vocabulary("causes")`), `"unresolvable"`, when resolution
#'       failed at L1, or `NA`. A URL carries a `code` or a `cause`, never
#'       both.}
#'     \item{`step`}{The step of a guarded hop that reported `code` or
#'       `cause`, from 1 (parse) to 7 (resolution) and 8 (address
#'       classification), or `NA`.}
#'     \item{`detail`}{Operator detail for `code` or `cause`: the address
#'       category, embedding kind or provider-endpoint kind behind a code, or
#'       which resolution failure. For a provider endpoint that only the search
#'       under every NAT64 prefix finds (see [ssrf_policy()]), `endpoint` is its
#'       address and `prefix_length` the length of the prefix in front of it.
#'       `gate` names the check that refused and `tier` its rank, a lower one
#'       winning, as `ssrfr`'s design specification numbers them.}
#'     \item{`layer`}{`"L0"` or `"L1"`, the layer inspected.}
#'     \item{`url`}{The URL for display, as `rurl` writes it, without
#'       userinfo. The inspection prints it with its query as
#'       `?<query withheld>`.}
#'     \item{`scheme`, `host`, `port`}{The scheme, host and effective port
#'       libcurl reads, or `NA` when the URL did not parse that far.}
#'     \item{`userinfo`}{Whether the URL carries credentials. `FALSE` too when
#'       the URL is refused before they are read, as `"parse"` or for its
#'       scheme: `ftp://user:password@files.example/` has `FALSE`.}
#'     \item{`host_kind`}{`"name"`, `"ipv4"` or `"ipv6"`, or `NA`.}
#'     \item{`address`}{For an address literal, a list of `address` (the
#'       literal as libcurl writes it) and `raddr`'s facts about it: family,
#'       reachability, category, embedded addresses and provider-endpoint row.
#'       libcurl versions can write the same address differently, so compare
#'       by value: `raddr::addr_pton(a) == raddr::addr_pton(b)`. `NULL` for a
#'       name, or when the URL is refused before the address is checked.}
#'     \item{`answers`}{At L1, for a name that was resolved, the addresses
#'       the resolver returned, in its order; `character(0)` for an empty
#'       answer. `NULL` when nothing was resolved or the resolver failed.}
#'     \item{`addresses`}{At L1, when every answer is an address, one entry
#'       per answer in the resolver's order: a list of `address` (the
#'       answer), `code` (the reason code gates report for it, or `NA`),
#'       `detail` and `facts` (`raddr`'s facts, as in `address`). `NULL`
#'       otherwise.}
#'     \item{`host_depends_on_parser`}{Whether another program can read
#'       another host in the URL you gave, which `url` above no longer shows:
#'       `TRUE` when a `\` ends the host and an `@` follows it before the next
#'       `/`, `?` or `#`, as in `http://good.example\@evil.example/`. The
#'       WHATWG URL Standard reads `good.example` there, and curl
#'       `evil.example`. It is a fact about the URL, not a reason to refuse
#'       it: `ssrfr` checks `good.example` and hands curl a rewritten URL that
#'       names only that host. `FALSE` says that `rurl` reports no such thing,
#'       not that every program reads the same host. `NA` is not known: the URL
#'       did not parse, or the installed `rurl` can't tell, as version 3.1
#'       can't. A `url` that names no host although it has a scheme, such as
#'       `https:/a/b` with an `https` `base`, is judged by the URL it resolves
#'       to.}
#'   }
#'
#' @seealso [ssrf_policy()] for the rules; [ssrf_vocabulary()] for the reason
#'   codes, the causes, the provider endpoints and the metadata hostnames.
#'
#' @examples
#' ssrf_inspect_url("http://127.0.0.1/admin")$code
#' ssrf_inspect_url("http://0177.0.0.1/")$code
#' ssrf_inspect_url("http://[::ffff:169.254.169.254]/")$code
#'
#' # A name is not resolved at L0: nothing applies at this layer.
#' ssrf_inspect_url("https://example.com/")
#'
#' # Lint a policy: does it reopen what it should, and nothing more?
#' policy <- ssrf_policy(allow_ranges = "10.0.0.5/32", deny_hosts = ".corp")
#' ssrf_inspect_url("http://10.0.0.5/", policy)$code
#' ssrf_inspect_url("http://10.0.0.6/", policy)$code
#' ssrf_inspect_url("http://api.corp/", policy)$code
#'
#' # A redirect's Location, resolved against the previous hop.
#' ssrf_inspect_url("//169.254.169.254/", base = "http://example.com/a")$code
#'
#' # At L1 a URL refused before resolution is never looked up.
#' ssrf_inspect_url("ftp://files.example/", layer = "L1")$code
#' ssrf_inspect_url("http://example.com:6379/", layer = "L1")$code
#'
#' @export
ssrf_inspect_url <- function(
  url,
  policy = ssrf_policy(),
  base = NULL,
  layer = "L0"
) {
  bad <- function(message) {
    abort_ssrfr("invalid_argument", message, fn = "ssrf_inspect_url")
  }
  if (missing(url) || !is_string(url)) {
    bad("`url` must be a single string.")
  }
  if (!inherits(policy, "ssrfr_policy")) {
    bad("`policy` must be a policy built by ssrf_policy().")
  }
  if (!is.null(base) && !is_string(base)) {
    bad("`base` must be a single string, or NULL for a first hop.")
  }
  if (!is_string(layer) || !layer %in% inspection_layers) {
    bad("`layer` must be \"L0\" or \"L1\".")
  }
  url <- as_utf8(plain(url))
  layer <- plain(layer)
  hop <- inspect_hop(
    url,
    policy,
    base = if (!is.null(base)) as_utf8(plain(base)),
    resolve = layer == "L1"
  )
  finding <- hop$finding
  structure(
    list(
      code = default_if_null(finding$code, NA_character_),
      cause = default_if_null(finding$cause, NA_character_),
      step = if (is.null(finding)) NA_integer_ else finding$detail$step,
      detail = if (is.null(finding)) list() else finding$detail[-1L],
      layer = layer,
      url = redact_url(if (isTRUE(hop$within_base)) hop$url else url),
      scheme = default_if_null(hop$scheme, NA_character_),
      host = default_if_null(hop$host, NA_character_),
      port = default_if_null(hop$port, NA_integer_),
      userinfo = isTRUE(hop$userinfo),
      host_kind = default_if_null(hop$host_kind, NA_character_),
      address = hop$address_facts,
      answers = hop$resolution$answers,
      addresses = address_records(hop$resolution$addresses),
      host_depends_on_parser = hop$depends
    ),
    class = "ssrfr_inspection"
  )
}

# The public form of resolve_hop()'s per-address records, or NULL.
address_records <- function(records) {
  if (is.null(records)) {
    return(NULL)
  }
  lapply(records, function(r) {
    list(
      address = r$address,
      code = if (is.null(r$finding)) NA_character_ else r$finding$code,
      detail = if (is.null(r$finding)) list() else r$finding$detail[-1L],
      facts = r$facts
    )
  })
}

#' @export
format.ssrfr_inspection <- function(x, ...) {
  line <- format_ssrfr_inspection_line
  detail <- format_ssrfr_inspection_detail(x$detail)
  outcome <- format_ssrfr_inspection_outcome(x)
  answers <- format_ssrfr_inspection_answers(x$answers)
  addresses <- format_ssrfr_inspection_addresses(x$addresses)
  c(
    paste0("<ssrfr_inspection> (", x$layer, ": facts, not a defense)"),
    outcome,
    line("step", x$step),
    if (length(detail)) c("  detail:", detail),
    line("url", withhold_query(x$url)),
    line("scheme", x$scheme),
    line("host", x$host),
    line("host kind", x$host_kind),
    line("port", x$port),
    if (x$userinfo) "  userinfo: present (withheld)",
    answers,
    if (length(addresses)) c("  addresses:", addresses),
    if (isTRUE(x$host_depends_on_parser)) {
      "  note: another program can read another host in the URL as it was given"
    }
  )
}

# One `label: value` line of an inspection, or NULL when the value is absent:
# not a single value, or NA.
format_ssrfr_inspection_line <- function(label, value) {
  if (length(value) != 1L || is.na(value)) {
    NULL
  } else {
    paste0("  ", label, ": ", value)
  }
}

# The detail lines an inspection shows: only the keys in
# `display_detail_keys`, in the order the detail holds them, or NULL.
format_ssrfr_inspection_detail <- function(detail) {
  lines <- NULL
  for (key in intersect(names(detail), display_detail_keys)) {
    lines <- c(
      lines,
      paste0(
        "    ",
        key,
        ": ",
        toString(format(detail[[key]], trim = TRUE, justify = "none"))
      )
    )
  }
  lines
}

# The outcome line: the cause of a failure, else the reason code, or `none
# at` the layer the inspection reached.
format_ssrfr_inspection_outcome <- function(x) {
  if (is.na(x$cause)) {
    paste0("  code: ", if (is.na(x$code)) paste("none at", x$layer) else x$code)
  } else {
    paste0("  cause: ", x$cause)
  }
}

# The answers line: NULL when no resolution ran, `none` for an empty answer.
format_ssrfr_inspection_answers <- function(answers) {
  if (!is.null(answers)) {
    shown <- if (length(answers)) toString(answers) else "none"
    paste0("  answers: ", shown)
  }
}

# One line per resolved address with its reason code or `none`, or NULL.
format_ssrfr_inspection_addresses <- function(addresses) {
  lines <- NULL
  for (r in addresses) {
    lines <- c(
      lines,
      paste0("    ", r$address, ": ", if (is.na(r$code)) "none" else r$code)
    )
  }
  lines
}

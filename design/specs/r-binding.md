---
status: draft
version: 0.2.0-draft
date: 2026-09-24
tracking: SSRF-ibxdyzcy
---

# `ssrfr` — R binding notes

Evidence, not policy. This file records how each requirement in
[`ssrfr-v1.md`](ssrfr-v1.md) is met in R and libcurl, and the empirical findings
that constrain the implementation. Where it and the spec disagree, the spec wins
and this file has a defect.

**Environments for [verified] claims.** macOS unless a claim carries a
platform tag. The transport findings of §4–§6 were re-run on Linux on
2026-09-25 and on Windows on 2026-09-29 (`ssrfr-v1.md` §8 item 6,
`SSRF-fjgfnaaq`).

| Date | Environment | Evidence |
|---|---|---|
| 2026-07-25 | R 4.6.0, `curl` 7.1.0, libcurl 8.14.1 (LibreSSL 3.3.6), macOS / Darwin 25.4.0 | re-run on 2026-09-24 by the transport scripts in §9; the July output is kept in them where it differs |
| 2026-09-24 | R 4.6.0, `curl` 8.0.0, libcurl 8.14.1 (LibreSSL 3.3.6, IDN off), `rurl` 3.0.1.9000, `raddr` 0.1.2.9000, macOS / Darwin 25.6.0 | [`../evidence/`](../evidence/), listed in §9 |
| 2026-09-25 | **The matrix**: the macOS build above, and in Docker (arm64) with `curl` 8.0.0 built against the distro libcurl: Ubuntu 22.04, R 4.4.1, libcurl 7.81.0 (OpenSSL 3.0.2, IDN on); Ubuntu 24.04, R 4.6.1, libcurl 8.5.0 (OpenSSL 3.0.13, IDN on); Rocky 9.3, R 4.6.1 from EPEL, libcurl 7.76.1 (OpenSSL 3.5.8) both as `libcurl-minimal` (the image default: `file ftp ftps http https`, IDN off) and as the full `libcurl` (IDN on). The rocker images run under `en_US.UTF-8`, the Rocky images under the C locale | [`2026-09-25-platform-transport-probes.R`](../evidence/2026-09-25-platform-transport-probes.R), run by [`2026-09-25-linux-transport-matrix.sh`](../evidence/2026-09-25-linux-transport-matrix.sh); output in [`2026-09-25-linux-transport-results.txt`](../evidence/2026-09-25-linux-transport-results.txt) |
| 2026-09-29 | **Windows**, through R-hub (`windows`, GitHub's `windows-latest`, image `win25-vs2026`, Windows Server build 26100): R-devel 4.7.0 (r90591, UCRT), `curl` 8.0.0 (the CRAN binary), libcurl 8.14.1 (multi-SSL, IDN on through WinIDN), `webfakes` 1.5.0, `httpuv` 1.6.17, under `English_United States.utf8`. Run twice: with the default TLS backend, Schannel, and with `CURL_SSL_BACKEND=openssl` (OpenSSL 3.5.0); `CURL_CA_BUNDLE` was set | the same probe scripts inside `R CMD check`, run by [`2026-09-29-windows-transport-wrapper.R`](../evidence/2026-09-29-windows-transport-wrapper.R); output in [`2026-09-29-windows-transport-results.txt`](../evidence/2026-09-29-windows-transport-results.txt) |

A claim tagged **(matrix)** reproduced on every build of the matrix, and
**(matrix, Windows)** on the Windows build too, under both TLS backends;
otherwise the tag names the builds. Probe numbers such as "probe 3e" are the
rows of the 2026-09-25 results.

---

## 1. Dependency position

```
ssrfr  ->  raddr   address parse + classify, offline       (spec §5)
       ->  rurl    URL parse, reference resolution, IDNA    (spec §3, §4)
       ->  curl    transport, and libcurl's own URL parse   (spec §4.1, INV-1)
```

All three are hard dependencies (ADR 0002). The July plan to start with a
vendored, zero-dependency base-R core and adopt `raddr` later is withdrawn, and
with it the release-order hazard: `rurl` 3.0.1 (2026-09-09) and `raddr` 0.1.2
(2026-09-21) are both on CRAN **[verified]**.

Measured transitive weight: `raddr` → `rlang`, `vctrs`; `rurl` → `stringi`,
`punycoder` (Rcpp, C++), `pslr` (cpp11, C++, also `digest`). `rurl` is the heavy
one, which inverts the July assumption. `rurl` no longer imports `curl` (§2).

---

## 2. Parsing — INV-1, INV-2

### 2.1 What changed in `rurl` 3.0

Until `rurl` 3.0.0 its `whatwg` mode handed `http`/`https` to
`curl::curl_parse_url()`, and ssrfr's INV-1 argument rested on that. **`rurl`
3.0.0 removed `curl` from its imports and parses those schemes in-tree**
(`rurl/R/parse-web.R`) **[verified]**. The swap was checked against
`curl_parse_url()` on 106,898 inputs with zero component differences at the time;
`rurl`'s own source notes that its serialized `url` field differs from libcurl's
re-serialization in about 20% of a 53k corpus. The July result — 16/16 agreement
with what libcurl dials across the obfuscation corpus, including
`010.0.0.1 → 8.0.0.1` — predates the change. `rurl` still normalizes the same
way on its side (`0177.0.0.1`, `0x7f.1`, `2130706433`, `127.1` → `127.0.0.1`;
`010.0.0.1` → `8.0.0.1`) **[verified]**; the libcurl dial side was not re-run.

The spec replaced its old INV-1 argument with libcurl's own parse as the pin
host (`ssrfr-v1.md` §4.1–§4.2). The R mechanics:

```r
v    <- rurl::get_parse_verdicts(url, <bundle>)                    # gate
p    <- rurl::safe_parse_url(url, <bundle>, host_encoding = "idna") # A-label host
wire <- serialized_sanitized_url                                   # what libcurl gets
host <- curl::curl_parse_url(wire)$host                            # the pin key
```

**The bundle is fixed internally and MUST NOT be exposed.** `ssrfr` passes
every argument below on every call that accepts it, including those equal to
today's default, so a later `rurl` default cannot change the parse. Each row is
**[verified]** on `rurl` 3.0.1:

| Argument | Value | Without it |
|---|---|---|
| `url_standard` | `"whatwg"` | `NULL`, the default of `get_parse_verdicts()`, `safe_parse_url()` and `resolve_url()`, selects `rurl`'s legacy parse (its ADR 0007): `http://0177.0.0.1/` returns `NULL` and fails layer 1. Only `get_url_diagnostics()` and `get_host_type()` refuse to run without it |
| `scheme_policy` | `"require"` | the default `"infer"` grades `h.example/x` `pass`/`admitted`, and `safe_parse_url()` infers `http`: no `parse` refusal for a schemeless first hop (spec §2.6, §3.2) |
| `scheme_relative_handling` | `"error"` | `//h.example/x` grades `admitted-scheme-relative`, refused as `scheme` rather than `parse` |
| `scheme_acceptance` | `"web"` | today's default |
| `protocol_handling` | `"keep"` | `"https"` rewrites the `scheme` column |
| `www_handling` | `"none"` | `"strip"` rewrites the `host` column |
| `index_page_handling` | `"keep"` | `"strip"` rewrites the `path` column |
| `profile` | `NULL` | `"seo"` rewrites `scheme`, `host` and `path` |

`case_handling` and `path_normalization` are left out: under `"whatwg"` the
standard governs them, and `rurl` errors on an explicit `path_normalization`.
`resolve_url()` also takes `output = "serialized"`: its default `"clean"`
resolves `../x?q=1` against `http://h.example:8080/a/b/c` to
`http://h.example/a/x`, without the port or the query. `serialize_url()` names
its argument `standard`, not `url_standard`.

**Never fetch `clean_url`.** It is `rurl`'s lossy policy projection (its ADR
0017): under the defaults
`http://User:pw@www.example.com:8080/A/b//index.html?z=1&a=2#frag` cleans to
`http://www.example.com/A/b//index.html`, without the port, query, fragment and
userinfo, and other cleaning knobs rewrite host and path **[verified]**.
Fetching it requests a different port and resource than the ones validated. If
`rurl` supplies the wire string, it comes from a call that keeps them:
`serialize_url(standard = "whatwg")`, which also emits the A-label host, or
`resolve_url(output = "serialized")` **[verified]**.

### 2.2 The gate is the layered verdict, not `parse_status`

**[verified]** `parse_status` carries Public Suffix List annotations as well as
syntax: `internal-api.corp` returns `warning-invalid-tld` and `localhost`
returns `warning-no-tld`. Blocking on `parse_status != "ok"` would refuse the
internal hosts `allow_ranges` exists to reach. `get_parse_verdicts()` separates
the layers. The resulting codes are `ssrfr-v1.md` §6.5's mapping:

| Column | Blocks when | Code |
|---|---|---|
| `layer1_syntax_verdict` | `"fail"` | `parse` |
| `layer2_policy_verdict` | anything but `"admitted"` (e.g. `"rejected-scheme"` for `gopher:`) | `scheme` |
| `layer3_annotation_state` | never — PSL annotation only | — |

`rfc3986` mode returns the **un-normalized** host (`0177.0.0.1` stays literal),
and that string is what reproduces the silent bypass. It is correct for its own
purpose and unsafe for this one.

### 2.3 Host handling details **[verified]**

- **IDN.** libcurl's IDN support is build-optional and is off in the 2026-09-24
  build: `curl_parse_url("http://bücher.example/")` returns the U-label unchanged.
  `rurl`'s default `host_encoding = "keep"` also returns U-labels. Pass
  `host_encoding = "idna"` and hand libcurl the A-label URL.
- **IPv6 spelling.** `curl_parse_url()` now compresses `fd00:0ec2::254` to
  `[fd00:ec2::254]` (the July note said it did not); it leaves
  `[::ffff:127.0.0.1]` unconverted, where `rurl` gives `[::ffff:7f00:1]`.
  Compare addresses as `raddr` values, never as strings.
- **Brackets.** Both parsers keep IPv6 brackets. `raddr::addr_whatwg("[::1]")`
  silently returns `NA`, so strip brackets, and only when the host type is IPv6.
- **Trailing root dot.** Both keep it; hostname matching strips one
  (`ssrfr-v1.md` §5.0). Under a DNS search list, `nslookup("svc.")` gets no
  answer where `nslookup("svc")` resolves through the list **[verified]**
  (Ubuntu 22.04, Ubuntu 24.04 and Rocky 9, glibc, Docker `--dns-search`;
  `2026-09-25-search-domain-probe.R`). When libcurl itself resolves
  `http://svc./`, 7.76.1 and 7.81.0 drop the dot and the search list applies;
  8.5.0 keeps it **[verified]** (same run). Under a pin libcurl resolves
  nothing (§4.2).
- **`file://` with a host.** libcurl accepts a file URL's host only when it is
  empty, `localhost` or `127.0.0.1`, except on Windows, where it reads any
  other host as a UNC path (`lib/urlapi.c`, the `_WIN32` branch of the
  file-URL host check) **[sourced]**. So `file://93.184.216.34/` fails
  `curl_parse_url()` and refuses at spec §12 step 2 as `parse` on macOS, and
  parses on Windows and refuses at step 3 as `scheme` **[verified]** (macOS;
  Windows, verdict vector V0453 in
  [`2026-09-29-windows-schannel-ca-results.txt`](../evidence/2026-09-29-windows-schannel-ca-results.txt)).
  Either way it refuses at L0 with no network call; only the reason code
  differs by platform. The Windows branch also rejects a host that contains
  `:` **[sourced]**, so `file://93.184.216.34:21/` fails the parse everywhere
  (verdict vector V0538, which replaces V0453).
- **Scalar vs vector.** `safe_parse_url()` is scalar; vectors need
  `safe_parse_urls()`. A hop and a single hostname rule use the scalar. A list
  of rules is read ahead in one call to each `rurl` function, whose fixed cost
  per call is high, and a rule whose row isn't sound is read again alone
  (ssrfr#94).
- **Userinfo.** Exposed as the `user` and `password` columns plus the
  `invalid-credentials` diagnostic. `credential_handling = "reject"` only affects
  the cleaned URL; `parse_status` stays `ok`. Userinfo refusal is ssrfr's step 4.
- **Numeric literals.** `rurl` reports the shape (`ipv4-octal`,
  `ipv4-non-dotted`, `ipv4-short-form`, `ipv4-non-decimal`, `ipv4-leading-zero`,
  …) as diagnostics, which can drive the published `numeric-literal` code without
  a separate raw-host argument. The inherited signature's vestigial `is_ip_host`
  argument is dropped (ADR 0001 §2.4).
  A redirect reference that starts with two slashes is read with the base's
  scheme written in front, because under WHATWG a bare `//host` is no URL and
  `rurl` 4.0.0 reports nothing about it. *Amended 2026-12-24* (was the
  reference as received; ssrfr#25).

### 2.4 Reference resolution

`curl` cannot resolve a relative reference: `curl_modify_url()` substitutes
components without merging dot segments, and `curl_parse_url()` rejects a bare
relative reference **[verified]**. `rurl::resolve_url()` performs the RFC 3986
§5.2 merge, and since 3.0.0 parses the reference under the selected standard
first, so `//evil.example/x` resolves to `http://evil.example/x`. The merged URL
is then re-parsed like any other input (`ssrfr-v1.md` §3.2–§3.3).

### 2.5 Never parse addresses with `ipaddress`

**[verified]** `ip_address("0177.0.0.1")` returns `177.0.0.1`, which classifies
as global, so the guard allows — and curl connects to `127.0.0.1`. Confirmed end
to end: `curl -v http://0177.0.0.1/` → `Trying 127.0.0.1:80`.

### 2.6 `raddr` needs a reading

`raddr` classifies a `raddr_address`, not a string or a four-reading
`raddr_parse`. Resolved addresses from `nslookup()` are canonical text: parse them
with `addr_pton()`. Host literals come from libcurl's parse and are parsed the same
way after bracket stripping. `raddr::addr_curl()` is not a substitute for the URL
parse: `rurl`'s ADR 0018 measured it regressing 7 of 18 hosts.

---

## 3. Resolution — INV-4, INV-5

```r
addrs <- curl::nslookup(host, ipv4_only = FALSE, multiple = TRUE)
```

`multiple = TRUE` returns every address the system resolver call yields
**[verified]** (`localhost` → `::1`, `127.0.0.1`). That set is shaped by the hosts
file, the name-service configuration and address-selection filtering; it is the
set the guard validates and the only set the pin draws from (INV-4).

Called through a **3-line internal, unexported wrapper** so tests can mock the
seam (§7). There is **no public resolver argument** (`ssrfr-v1.md` INV-5); R's
mocking facilities need no public seam.

`nslookup()` takes no timeout argument and blocks in the system resolver
**[assumption]**. `total_timeout` therefore cannot bound resolution unless the
implementation finds a way to; this is part of `ssrfr-v1.md` §8 item 3.

**`dns_servers` is listed by `curl_options()` but FAILS at `setopt`**
**[verified]** — it requires a c-ares build. Do not design around it. This also
means the guard cannot pin its own resolver, so a compromised system resolver is
out of scope (spec §11.2).

---

## 4. Pinning — INV-5, INV-6

### 4.1 The primitive: `connect_to`, not `resolve`

Both preserve the hostname for TLS and `Host`. They fail differently.

| Property | `resolve` | `connect_to` |
|---|---|---|
| Multi-address failover in one entry | yes **[verified]** (matrix, Windows, probe 5a) | no — first match wins **[verified]** (matrix, Windows, 5b) |
| Survives connection reuse | **no** **[verified]** (matrix, Windows, 7a–7c) | yes **[verified]** (matrix, Windows, 7d–7f) |
| Leaks into other handles' lookups | **yes** — the shared DNS cache **[verified]** (matrix, Windows, 7g) | no **[verified]** (matrix, Windows, 7h) |
| Port-key mismatch | fails open **[verified]** (matrix, Windows, 2b) | fails open **[verified]** (matrix, Windows, 2d, 2k) |
| Host-key mismatch | — | fails open **[verified]** (matrix, Windows, §4.2) |
| Empty-field wildcard form | — | yes **[verified]** (matrix, Windows, 2e–2j) |

libcurl's connection-reuse check runs *before* DNS and is hostname-based; only
`CONNECT_TO` sets the connect-to host and port that check compares. **A
`resolve` pin is never consulted when a pooled connection matches** — a silent
bypass on the second
request to a host, even from a fresh handle, because R's `curl` shares one
connection pool across synchronous fetches. **[verified]** (matrix, Windows,
probes 7a–7b), and `forbid_reuse` closes it (7c); a changed `connect_to` pin on the
same or a fresh handle opens a new connection to the new address (7d–7f). The
`lib/url.c` reading behind it was done at tag `curl-8_14_1`.

**Every hop gets a new handle, and `handle_reset()` is never used.** R's `curl`
runs synchronous fetches in one process-wide multi handle (under the default
`curl_interrupt = TRUE`), and a multi handle owns the DNS cache and connection
pool of every easy handle added to it **[sourced]**. Those caches are shared
with every other `curl`-based client in the process, whichever handle each
uses.

- `handle_reset()` is `curl_easy_reset()`, which keeps live connections, the
  DNS cache, cookies and the alt-svc cache **[sourced]**, followed by the
  package defaults (§5): `followlocation = 1` comes back, and so does netrc when
  `getOption("netrc")` is set **[verified]**. `curl`'s own documentation
  recommends a separate handle per independent request.
- `resolve` writes into the shared DNS cache, and an entry without the `+`
  prefix never expires **[sourced]**. A `resolve` pin set on one handle answered
  the lookup of a later fresh, unpinned handle with `dns_cache_timeout = 0`; the
  same test with `connect_to`, or with `curl_interrupt = FALSE` (a private multi
  per handle), fails with `Could not resolve host` **[verified]** (the
  `resolve` and `connect_to` halves: matrix, Windows, probes 7g–7h). This is a
  second reason for `connect_to`, independent of reuse: a `resolve` pin would
  also steer later requests made by other code in the process.

A failover retry (§4.3) changes the pin, so it takes a new handle too.

### 4.2 The fail-open, and the form that removes it

**[verified]** (matrix, Windows, probes 2a–2d, 2k) Both primitives discard the pin and
perform a real, unvalidated resolution when the key's port does not match the
request's port — silently:

```r
connect_to = "h.invalid:443:127.0.0.1:443"   # request on :80
#> Could not resolve host: h.invalid          # pin IGNORED

connect_to = "h.invalid:80:127.0.0.1:80"     # request on :80
#> Trying 127.0.0.1:80...                     # pin honored
```

`connect_to`'s syntax is `HOST:PORT:CONNECT-TO-HOST:CONNECT-TO-PORT`, and an
empty field means "match anything / keep original" **[verified]** (matrix,
Windows, probes 2e–2j, the default `http` and `https` ports included):

```r
connect_to = "h.invalid::127.0.0.1:80"   # request :8080 -> Trying 127.0.0.1:80
connect_to = "h.invalid::127.0.0.1:"     # request :8080 -> Trying 127.0.0.1:8080
```

> **Use `"HOST::IP:"`.** There is no port key, so INV-6's mismatch cannot occur —
> the hazard is designed out rather than guarded against.

Always emit the trailing colon: `"HOST::IP:80"` silently rewrites the port too.

Never leave `HOST` empty: `"::IP:"` matches every host **[verified]** (matrix,
Windows, probe 2g), so the key would stop naming the host that was validated, and INV-6
requires it to be libcurl's parse of the requested URL.

The `HOST` field is matched, case-insensitively, against libcurl's own host
for the request. A host key spelled differently disengages the pin the same
way a port mismatch does: the name is resolved, or an IP-literal host is
dialed as written **[verified]** (matrix, Windows, probes 3b–3s):

| Request host | Key that fails open | Key that engages everywhere |
|---|---|---|
| `xn--bcher-kva.invalid` | the U-label `bücher.invalid` (3b) | the A-label, as `curl_parse_url()` returns it (3a, 3e2) |
| `dot.invalid.` / `dot.invalid` | the other spelling of the root dot (3h, 3i) | the same spelling (3g) |
| `[::1]` | `[0:0:0:0:0:0:0:1]` (3k) | `[::1]` (3j) |
| `[0:0:0:0:0:0:0:1]` | `[0:0:0:0:0:0:0:1]` on libcurl 7.81 and later; `[::1]` on Rocky 9's 7.76.1 (3l, 3m) | `curl_parse_url()`'s host (3n) |
| `[::ffff:127.0.0.1]` | `rurl`'s `[::ffff:7f00:1]` (3o) | `curl_parse_url()`'s host (3p) |
| `0177.0.0.1`, `2130706433` | the literal on 7.81 and later; `127.0.0.1` on 7.76.1, whose URL API keeps the literal (3q, 3r) | `curl_parse_url()`'s host (3s) |

Only the verbatim `curl_parse_url()` host engages on every build; a key
rebuilt from a normalized address string engages on some builds and fails open
on others. This is the case for taking the key from `curl_parse_url()`
(`ssrfr-v1.md` §4.2), with one exception, below.

**A U-label URL can defeat a `curl_parse_url()` key** **[verified]** (probes
3c–3e, and the locale pass of the results file). On Ubuntu 22.04 (7.81.0) and
24.04 (8.5.0), both built with IDN, and on Windows (8.14.1, IDN through
WinIDN, both TLS backends), under a UTF-8 locale, libcurl converts a
U-label host to its A-label before it matches `connect_to`, while
`curl_parse_url()` still returns the U-label: the key taken from it fails open
and libcurl resolves `xn--bcher-kva.invalid` itself. The same URL behaves
three other ways elsewhere: the key engages on the builds without IDN (macOS
8.14.1, Rocky 9 `libcurl-minimal`) and on Rocky 9's full 7.76.1 under
`C.UTF-8`; under the C locale, 8.5.0 and the full 7.76.1 refuse the URL (`URL
using bad/illegal format`). A URL whose host is already the A-label, which
`ssrfr-v1.md` §4.1 says the binding hands libcurl, engages on every build and
locale run (3a, 3e2). `ssrfr-v1.md` §4.1 refuses as `parse` a wire string, or
the host `curl_parse_url()` returns from it, that is not printable ASCII (§8
item 34).

### 4.3 Failover

`connect_to` does not fail over, so failover is implemented in R by retrying with
the next address from the already-validated set. We own the redirect loop anyway,
so a per-address retry costs little. This matters: through 1.5.0 the reference
Ruby implementation pinned one *randomly sampled* address with no fallback, and a
user measured ~60% of dual-stack fetches failing from an IPv4-only host. 1.6.0
(September 2026) retries the other validated addresses.

`dns_shuffle_addresses` stays off so ordering remains ours.

### 4.4 IPv6

A bracketed literal in the empty-field form, `"HOST::[::1]:"`, pins over IPv6:
the trace reads `Trying [::1]:PORT…` and the app sees the hostname in `Host:`
**[verified]** (matrix, Windows, probes 4b and 4e; the port-keyed failure
form 4d resolves the name instead). libcurl 7.81.0 and 7.76.1 write the trace line
without brackets, `Trying ::1:PORT…` (§6). The test server is `httpuv`,
because `webfakes` cannot bind `::1` (§7). `httpuv` leaves `REMOTE_ADDR` empty
for a `::1` client, so the dialed address comes from the `debugfunction` trace
(§6), not from the server.

---

## 5. Handle configuration — spec §14

| Option | Value | Requirement met |
|---|---|---|
| `connect_to` | `"HOST::IP:"` | INV-5, INV-6 |
| `protocols_str` | `"http,https"` | scheme enforcement at the transport |
| `redir_protocols_str` | `"http,https"` | removes `ftp`/`ftps` from redirect hops |
| `followlocation` | `0L` | INV-7 |
| `forbid_reuse` | `1L` | reuse must not outlive the pin |
| `http_version` | `2L` (`CURL_HTTP_VERSION_1_1`) | spec §2.5, the request sent at most once — see below |
| `dns_cache_timeout` | `0L` | libcurl caches DNS 60 s by default |
| `proxy` | `""` | INV-10 |
| `noproxy` | `"*"` | INV-10 — see the warning below |
| `unrestricted_auth` | `0L` | partial INV-8 — see below |
| `netrc` | `0L` | INV-8, INV-10 — see below |
| `cookiefile` | `NULL` | stops the cookie engine the `curl` package starts — see below |
| `cookiejar` | never set | it writes received cookies to disk at cleanup |
| `connecttimeout`, `timeout` | finite | libcurl's `timeout` default is **0 = never** |
| `maxfilesize` | never set | see below |
| `buffersize` | `4096L` in a batch, else libcurl's 16 KiB | bounds what one round of a hop costs the hops beside it (spec §2.7): libcurl fills its buffer several times a round and calls R for every chunk of the body, down to one a byte |
| `path_as_is` | `1L` | libcurl removes no dot segments; `rurl`'s WHATWG serialization has already removed them, `%2e` forms included (`design/evidence/2026-09-25-dot-segments.R`), so this only makes the serialized path the one sent (`ssrfr-v1.md` §8 item 24). It does not make the whole request line equal the recorded URL |
| `altsvc`, `hsts` | never set | INV-10 |
| `unix_socket_path`, `abstract_unix_socket` | never set | container control planes |
| `doh_url`, `interface`, `localport`, `localportrange` | never set | see below |
| `dns_shuffle_addresses` | `0L` | ordering stays ours |
| `accept_encoding` | `"gzip"` | the one coding `ssrfr` unpacks (spec §5.3); the package default is build-dependent — see below |
| `http_content_decoding` | `0L` | libcurl hands the body over as sent; what it decodes cannot be stopped — see below |

Left at their defaults on purpose: `ipresolve` — a literal `connect_to`
target overrides it **[verified]**; `maxage_conn` — under `forbid_reuse` nothing idles in the pool;
`low_speed_limit`/`low_speed_time` — the package's 1 byte/s over 600 s is
inside the finite `timeout` anyway.

### What a new handle already carries

`curl`'s `new_handle()` — and `handle_reset()`, which re-applies the same
function — sets these before `ssrfr` sets anything **[sourced]**:

| Package default | `ssrfr` |
|---|---|
| `followlocation = 1`, `maxredirs = 10` | overridden (`followlocation = 0L`) |
| `accept_encoding = ""`, every built-in encoding: `deflate, gzip` on the evidence build **[verified]** | overridden |
| `cookiefile = ""`, an in-memory cookie engine **[verified]** | overridden (`NULL`) |
| `netrc = CURL_NETRC_OPTIONAL` and `netrc_file`, only when `getOption("netrc")` is set (`curl` ≥ 7.0.0) **[verified]** | overridden (`0L`) |
| `useragent` from `getOption("HTTPUserAgent")` | overridden (spec §5.3 `user_agent`) |
| `connecttimeout = 10` | overridden (`connect_timeout`) |
| `low_speed_limit = 1`, `low_speed_time = 600` | left — inside the finite `timeout` |
| `httpauth = CURLAUTH_ANY` | overridden (`1L`, `CURLAUTH_BASIC`). Not inert under `allow_userinfo = TRUE`: URL userinfo is a credential, and a `401` challenge made libcurl send the request a second time within one transfer, against spec §2.5. A regression test pins it (`tests/testthat/test-fetch.R`, "an auth challenge never makes the request a second time"; `SSRF-rgcijatt`); no probe under `../evidence/` yet, so it carries no evidence tag. Basic sends the credentials on the first request, with no challenge round-trip |
| `pipewait = 1` | left — inert under `forbid_reuse` |
| Windows only: `ssl_options = CURLSSLOPT_NO_REVOKE` **[verified]** (Windows, Schannel: the default handle accepts a revoked certificate, as `ssl_options = 2L` does, and `0L` refuses it with `CRYPT_E_REVOKED`), plus `CURLSSLOPT_NATIVE_CA` under OpenSSL when `CURL_CA_BUNDLE` is unset **[sourced]** | left for `http`; the helper sets 2 for `https` since #59 (below) — revocation is outside INV-9 (spec §13). The flag affects Schannel only, and libcurl checks neither OCSP stapling nor a CRL unless asked **[sourced]**, so no platform checks revocation (Windows under OpenSSL accepted the revoked certificate with every `ssl_options` value **[verified]**). Overriding `ssl_options` would also drop `NATIVE_CA`. `NATIVE_CA` is unverified: the Windows run had `CURL_CA_BUNDLE` set. |

`ssrfr` never relies on a package default for any row of the table above.

**Windows, Schannel: a CA file is never used.** The Rtools build of libcurl,
which the CRAN `curl` binary links, has carried a patch since 2019 that stops
`CURLOPT_CAINFO` from switching Schannel to manual validation against the file
(`mingw-w64-curl/disable-cainfo-for-schannel.patch` in
`r-windows/rtools-packages`: "disabled by jeroen: does not work well")
**[sourced]**. Schannel then trusts the Windows certificate store alone. On
libcurl 8.14.1 a fetch naming a CA file failed with `SEC_E_UNTRUSTED_ROOT`
exactly as one naming none, whatever the file's line endings, path form or
TLS version, and passed under `CURL_SSL_BACKEND=openssl` **[verified]**
(Windows;
[`2026-09-29-windows-schannel-ca-results.txt`](../evidence/2026-09-29-windows-schannel-ca-results.txt)).
Since #59, `https` on Windows runs in the helper process, which starts under
`CURL_SSL_BACKEND=openssl` (spec §14.1, ADR 0011), so a file that `CURL_CA_BUNDLE`
names is used there too **[verified]** (Windows 11, libcurl 8.14.1, 2026-12-26;
recorded on the issue). A test shows it: `test-helper-process.R`, "https works
through the helper on every system".

**The helper always names a CA file.** It sets `cainfo` to the file of
`CURL_CA_BUNDLE`, or else to the standard list.

- macOS: `cacert.pem` in the folder of the installed `ssrfr`, Mozilla's list as
  curl.se publishes it (#97). `inst/NOTICE` has its date and hash, and
  `data-raw/update-cacert.R` replaces it. A libcurl from elsewhere, such as
  Homebrew's, is given the same file. Apple's own list, `/etc/ssl/cert.pem`, which
  the system's libcurl uses by default, is too old. On macOS 26.7.5, 12 of its 123
  certificates have expired, the newest is from December 2019, and 55 of the 113
  in Mozilla's list are not in it **[verified]** (2027-01-01). With it 5 of 35
  public sites ended as `tls-failed`, `https://example.com/` among them. With
  Mozilla's list all 35 open. Without the roots of `letsencrypt.org` in the named
  file, that site is refused, though plain curl on the same Mac opens it: the
  keychain's roots don't count **[verified]** (2027-01-01; recorded on the issue).
  The helper also clears `capath`: a libcurl can be built with a folder of trusted
  certificates, which would count beside the file. Neither Apple's nor Homebrew's is.
- Windows: `etc/curl-ca-bundle.crt` under `R.home()`. R's binary for Windows
  points `CURL_CA_BUNDLE` to it at its start when the variable is unset
  **[verified]** (R 4.6.2 and R-devel; `?download.file`; from 4.2.0 on: R 4.1 does
  so only when the variable is set, and so replaces its value
  **[sourced]**, `src/library/profile/Rprofile.windows`), so the "unset" row of the
  table above is not what a user of that binary has. The file is in the installers of
  R 4.1.0, 4.6.2 and R-devel **[verified]** (unpacked, 2026-12-26). The helper sets `ssl_options`
  to 2 (`NO_REVOKE`), R's curl's own value for a named file. `NATIVE_CA` would
  also load the store of intermediate certificates, each trusted by itself
  **[sourced]** (libcurl 8.14.1, `lib/vtls/openssl.c`, `storeNames` and
  `X509_V_FLAG_PARTIAL_CHAIN`).

On Linux the variable's file goes to `cainfo` through R's curl, and the folder that
libcurl was built with stays in use: `CApath: /etc/ssl/certs` in the trace of
Ubuntu's 8.5.0, `CApath: none` in that of macOS **[verified]** (2026-12-26).

### Minimum libcurl

`protocols_str` and `redir_protocols_str` need libcurl 7.85. Below that, `ssrfr`
sets the older `protocols` and `redir_protocols` bitmasks to HTTP and HTTPS
instead. On libcurl 7.81.0 and 7.76.1 R's `curl` does not list the `_str`
options and `handle_setopt()` fails with `Unknown option: protocols_str`,
while the bitmasks (`3L`) refuse every other compiled-in scheme on the first
hop and on a followed redirect and leave `http` and `https` working; on 8.5.0
and 8.14.1 both forms do **[verified]** (matrix, Windows, probes 6b and 6d). The
supported floor is the `curl` package's own, libcurl 7.73; below it
the package builds against a bundled static libcurl. Ubuntu 22.04 ships 7.81 and
RHEL 9 ships 7.76.1 **[sourced]**, and on Linux R's `curl` links the system
libcurl. Below 7.77, libcurl's URL API does not normalize numeric IPv4 hosts
(**[verified]** on Rocky 9's 7.76.1: `curl_parse_url()` returns `0177.0.0.1`
and `2130706433` as written, and does not compress `[0:0:0:0:0:0:0:1]`, probe
3); the `rurl`-versus-libcurl disagreement refusal (spec §4.1) keeps that case
fail-closed, and a test must show it. That test needs `ssrfr` code and was not
run. The floor is conditional on the Linux matrix (spec §8 items 6 and 16): if
the protocol restriction or the pin fails on Ubuntu 22.04 or Rocky 9, the floor
becomes 7.85. What the matrix found is in spec §8 item 6.

### Traps in this table

- **`noproxy = ""` means the opposite of `proxy = ""`.** Empty `noproxy` proxies
  *everything* and overrides a protective ambient `NO_PROXY`. Want `proxy = ""`
  **and** `noproxy = "*"`.
- **`unrestricted_auth = 0` covers libcurl's own auth only**, not
  caller-supplied `Authorization` headers or bodies. INV-8 must be implemented in
  our redirect loop.
- **`forbid_reuse`, not `fresh_connect`.** `fresh_connect` only stops the next
  transfer taking a pooled connection, libcurl ignores it on a follow-up
  request — a redirect it follows, or an authentication round — and it leaves
  the connection it opened in the shared pool (§4.1) **[sourced]**.
  `forbid_reuse` closes the connection when the transfer ends, so no pinned
  connection outlives its hop (spec §14; **[verified]**, §4.1). The other
  direction needs no option: libcurl never gives a `connect_to` transfer a
  connection opened without a connect-to host, or with a different one
  **[sourced]**. Nor can a pooled connection carry a transfer's first
  request, because `dep_curl_transfer()` runs each transfer in a pool of its
  own (`curl::new_pool()`), so its initial connection is always fresh and
  libcurl's retry of a request that a reused connection answered with
  nothing (`Curl_retry_request()`, `lib/transfer.c` at `curl-8_14_1`) never
  applies **[sourced]**; a regression test pins the fresh connection
  (`tests/testthat/test-fetch-limits.R`, "every fetch opens a fresh
  connection"; `SSRF-rgcijatt`), with no probe under `../evidence/` yet.
- **`http_version` is pinned to HTTP/1.1.** Over HTTP/2, a stream the server
  resets with `REFUSED_STREAM` makes libcurl close the connection and send
  the request again on a new one within the same transfer, up to five times
  (`lib/http2.c` sets `refused_stream`, which `Curl_retry_request()` in
  `lib/transfer.c` retries, at `curl-8_14_1`) **[sourced]**, against spec
  §2.5's at-most-once. One request per transfer gains nothing from HTTP/2,
  and libcurl 8.14.1 reuses a connection only for the same host name and
  port, so HTTP/2 would coalesce nothing anyway **[sourced]**. HTTP/3 is
  not in the evidence build (`http_version = 30L` fails at `setopt`
  **[verified]**). The pin also takes `h2` out of the TLS ALPN offer; a
  regression test pins that (`tests/testthat/test-fetch.R`, "HTTP/2 is never
  offered, even over TLS"; `SSRF-rgcijatt`), with no probe under
  `../evidence/` yet.
- **netrc is on whenever `getOption("netrc")` is set.** R 4.6.0 added the
  option for `download.file()`, and `curl` 7.0.0 applies it to every new handle
  as `CURL_NETRC_OPTIONAL` **[sourced]**; libcurl's own default ignores netrc.
  With a `default` entry, libcurl answers a `401` Basic challenge with the
  file's credentials inside one transfer, `followlocation = 0` and
  `unrestricted_auth = 0` notwithstanding **[verified]**: any host the policy
  admits can collect the operator's password, and a `machine` entry
  authenticates the fetch to that host. `netrc = 0L` stops it **[verified]**.
  netrc plus redirects is also a recurring libcurl CVE class
  (`CVE-2024-11053`; `CVE-2026-3783`, whose range includes 8.14.1 but which
  needs libcurl to follow the redirect with an OAuth2 bearer token)
  **[sourced]**.
- **The cookie engine is already on.** `new_handle()` sets `cookiefile = ""`,
  so a handle replays a `Set-Cookie` it received on its next request
  **[verified]** — to the same host, or across origins within the cookie's
  `Domain`. A fresh handle per hop (§4.1) starts empty **[verified]**, and
  `cookiefile = NULL` turns the engine off **[verified]**, so the only `Cookie`
  sent is the request plan's (spec §2.3). A `cookiefile` naming a file would
  read ambient cookies (INV-10); `cookiejar` writes the received ones out when
  the handle is cleaned up **[sourced]**.
- **`maxfilesize` is advisory**: before libcurl 8.4.0 it is a no-op without
  `Content-Length`; from 8.4.0 it also aborts a transfer mid-stream
  (**[verified]** with a 250,000-byte chunked response and a 1,000-byte cap:
  delivered in full on 7.76.1 and 7.81.0, aborted on 8.5.0 and 8.14.1, macOS
  and Windows; a `Content-Length` over the cap aborts on all of them; matrix,
  Windows, probes 8a–8b).
  Either way it counts
  wire bytes, so a compressed bomb passes. A real cap needs a write-callback byte
  counter. It also refuses a `HEAD` whose `Content-Length` is over the cap, and a
  compressed body whose wire size is over the cap while its decoded size is
  within it (pinned by `tests/testthat/test-fetch-limits.R`, `SSRF-rgcijatt`; no probe
  under `../evidence/` yet), so
  `ssrfr` never sets it: its own decoded-byte counter is the limit (spec §5.3).
- **`accept_encoding` sets what is advertised, not what is decoded.** With any
  non-`NULL` value libcurl decodes every encoding it was built with that the
  response names in `Content-Encoding`, in as many layers as it names: `"gzip"`
  and `"identity"` both decode a `deflate` response **[verified]**
  (`lib/http.c`, `lib/content_encoding.c` **[sourced]**). `NULL` disables
  decoding but sends no field **[verified]**. The package default `""` asks for
  every built-in encoding, which differs by build — `deflate, gzip` on the
  evidence build **[verified]**. The value the connected
  attempt's options carry is kept in the binding's `state$accept_encoding`
  beside `pin_used`, once that connection opened, and the hop record reports it
  (spec §6.8, `SSRF-odvnbocc`): what `ssrfr` asked libcurl to send, not
  proof of what reached the wire.
- **`http_content_decoding = 0L` sends the field and decodes nothing.** libcurl
  decodes all it has read before it calls back, so with decoding on a body
  compressed several times over runs past every limit: 1,998 bytes took 2.8 s,
  7,890 bytes 11.2 s (#36), and more on a busy machine, with no byte of either
  delivered **[verified]**
  ([`2026-12-25-nested-gzip.txt`](../evidence/2026-12-25-nested-gzip.txt)).
  `ssrfr` unpacks one layer of gzip itself, once the transfer has ended
  (`R/unpack.R`, ADR 0010).
- **It also keeps libcurl from unpacking a `Transfer-Encoding`.** Nobody asks for
  one but `chunked`, which is framing and is always taken off. With content
  decoding on, libcurl before 8.1 unpacks the others too, in as many layers as
  named. With it off, 7.81.0 and 7.88.1 hand such a body over still coded, and
  `ssrfr` refuses it; 8.14.1 refuses it itself, as the response arrives
  **[verified]** (the same output; both since 8.14.0, `lib/content_encoding.c`
  **[sourced]**).
- **`gzcon()` is the reader, within bounds.** Over a `rawConnection()` it reads a
  body in steps. Before R 4.6 a gzip header with a file name or a comment that
  never ends keeps it busy for good, so `ssrfr` parses the header and hands it a
  plain one. It leaves the size to its caller, and says nothing when the data
  breaks off or makes no sense. A wrong CRC it reports only on R's message
  stream, with the CRC it read and the one it computed, in the session's language:
  on R 4.1.3 a German session reads `Checksummenfehler`, a Chinese one two sums
  with no space between. So `ssrfr` holds that stream during a step and reads a
  body twice: first as the server sent it, which gives the bytes, and then with a
  mark in place of its CRC, to hear the reader name the mark and the CRC it
  computed. Before each body, two empty ones show how the line looks. A reader
  called again after such a line goes on with the bytes that follow, so no step of
  the second reading ends where one of the first did. R keeps a finalizer's
  warning from the handlers around a step, but not its messages from the stream.
  `memDecompress()` can run without end on a body that breaks off or states a
  size too small, so nothing uses it. All **[verified]** on R 4.1.3 and 4.6.2
  ([`2026-12-25-gzip-reader.txt`](../evidence/2026-12-25-gzip-reader.txt)).
- **`redir_protocols_str` is less load-bearing than it looks**: libcurl already
  restricts redirect hops to `http https ftp ftps` **[verified]** (matrix,
  Windows: `file`, `gopher` and `dict` refused, `ftp` followed, probe 6c), so
  redirect-to-`file://` is already blocked. The exposure is the **first** hop.
- **Four options move resolution or the source of a connection.** `doh_url`
  turns lookups into extra HTTPS requests to its server, whose own name the
  system resolver answers, under verification settings of their own
  **[sourced]**; with a literal pin there is nothing to resolve. `interface`
  and `localport` choose the source address and port, which no policy field
  governs, and a hostname `interface` is resolved outside the pin
  **[sourced]**. `share` would extend DNS, connection and cookie sharing across
  handles **[sourced]**; R's `curl` has no share-handle API and types the option
  as a string **[verified]**, and the sharing that matters already happens in
  the multi handle (§4.1).
- **libcurl 8.17.0 and later refuse a second `Location` themselves.** A
  `Location` field whose value differs from an earlier one in the same
  response fails the transfer with `CURLE_WEIRD_SERVER_REPLY` and the message
  `Multiple Location headers`; an empty value or an exact repeat is ignored
  (`lib/http.c` at `curl-8_17_0` and `curl-8_18_0`, curl commits 9596c4a
  and 4be9db7) **[sourced]**. libcurl fails before it writes the second line
  to the header buffer, after it has recorded the status line's code, so
  `ssrfr` never sees that line, and spec §2.3's count of `Location` lines
  cannot be read. Older libcurl (8.5.0, 8.14.1) delivers both lines, and
  `ssrfr`'s own check refuses them. To keep one refusal on every libcurl,
  `dep_curl_transfer()` reduces curl's message to a flag; only a private fetch
  that asks for the message itself can read it (INV-12, spec §6.10). `ssrfr`
  reads that flag, the curl class and a header buffer whose final block, not
  yet ended, has a `3xx` status line and already a `Location` as its own `protocol-error` with check `location`; it
  records the status only when libcurl reports the status line's, and no
  `Location` or count (`R/fetch.R`, `attempt_address_location_refused()`;
  `SSRF-xhobpkza`). The mocked-transfer cases run on every libcurl
  (`tests/testthat/test-fetch.R`); the wire test (`test-fetch-limits.R`,
  "a redirect is returned with Location; two are a protocol error") proves
  the mapping only where libcurl is 8.17.0 or later, which the fleet's
  R-devel image carries (8.18.0) and the evidence build (8.14.1) does not.

### Protocol exposure — the motivating vulnerability

**[verified]** 24 protocols are compiled in and reachable on the first hop:

```
dict file ftp ftps gopher gophers http https imap imaps ldap ldaps mqtt
pop3 pop3s rtsp smb smbs smtp smtps telnet tftp ws wss
```

That list is the macOS build's. The Linux builds differ **[verified]** (probe
6): Ubuntu 22.04 compiles in 25 (adding `rtmp`, `scp`, `sftp`, without `ws` or
`wss`), Ubuntu 24.04 30 (the `rtmp` family, `scp`, `sftp`), Rocky 9's full
`libcurl` 24 (`scp` and `sftp` in place of `ws` and `wss`) and its default
`libcurl-minimal` five (`file ftp ftps http https`); Windows compiles in 26
(adding `scp` and `sftp`). On every one, each compiled-in scheme is
attempted on the first hop without a restriction (matrix, Windows, 6a).

`curl::curl_fetch_memory("file:///etc/passwd")` reads the file **[verified]**
(matrix, Windows, 6a, with a temporary file), as do `httr2`, `httr`, base
`readLines()`, and `download.file()`. `gopher://` is
present and libcurl percent-decodes the gopher selector, so `%0d%0a` becomes real
CRLF — the SSRF→Redis-RCE chain, live in R today.

Base `download.file()` and `url()` cannot be guarded by this package; document
them as dangerous primitives (spec §9).

---

## 6. The audit seam — INV-5 verification

`handle_data()` exposes **no peer IP** **[verified]** (matrix, Windows, probe 1c), and R's
`curl` exposes no `CURLINFO_PRIMARY_IP`. But **`debugfunction` accepts an R
closure and fires** **[verified]** (matrix, Windows, 1a–1b), unlike `prereqfunction`,
`opensocketfunction`, and `sockoptfunction`:

```r
log <- character()
h <- curl::new_handle(connecttimeout = 2, timeout = 3)
curl::handle_setopt(h, verbose = TRUE,
  debugfunction = function(type, msg) { log <<- c(log, rawToChar(msg)); NULL })
try(curl::curl_fetch_memory("http://127.0.0.1:1/", handle = h), silent = TRUE)
log
#> "  Trying 127.0.0.1:1..."
#> "connect to 127.0.0.1 port 1 from 127.0.0.1 port 50518 failed: Connection refused"
```

This is the only way to observe the dialed address from R. It enables INV-5's
verification requirement and the offline pinning proofs in §7.

> **It is observational and cannot veto.** By the time the callback reports
> `Trying …`, `connect()` has been issued. It is a **detector, never the gate** —
> the pin is the control. A reviewer who mistakes this for a gate will build
> something unsafe.

The trace is human-readable diagnostic output, not an API, and it is not
stable across libcurl versions **[verified]** (matrix, Windows, probes 1, 4
and 9).
Every build writes a `Trying ADDRESS:PORT...` line before the connect, but
7.76.1 and 7.81.0 write an IPv6 address without brackets (`Trying ::1:1...`,
where 8.x writes `Trying [::1]:1...`), 7.81.0 writes `Connected to (nil)
(127.0.0.1)` under a `connect_to` pin, and the failure, closing and
connection-reuse lines are worded differently on each (`Re-using existing
connection! (#70) with host` on 7.x, `Re-using existing connection with host`
on 8.5.0, `Re-using existing http: connection with host` on 8.14.1). The
same text can differ by platform: on Windows, 8.14.1 traces a dial to a
closed loopback port as `Connection timed out after 2002 milliseconds`
under a 2-second connect timeout, where macOS and Linux trace `Connection
refused` (probes 1 and 4; its `Trying` line is macOS's).
Matching MUST fail safe:
absence of an expected line, or a line that cannot be read, is the operational
cause `pin-mismatch` (`ssrfr-v1.md` §6.6), never evidence of a correct
connection, with two exceptions. The first is a connect timeout: when the time to connect
is over before libcurl gets to run, it fails the transfer as timed out with no
`Trying` line and a connect time of 0. Its first line of text is then still
`Connecting to hostname: 127.0.0.1`, which it writes when the pin's entry matches
and only then: when the entry does not match, and the time runs out on a lookup of
libcurl's own, everything else is the same and that line is missing. So it has to
be there, on its own and with the pinned address. The timers `namelookup` and
`pretransfer` have to be 0 as well: they don't depend on the trace's wording, and
in a TLS handshake that gets no answer, or on a connection that was open already,
the connect time can be 0 although a peer was reached **[verified]**
([`2026-12-25-stall-before-connect.R`](../evidence/2026-12-25-stall-before-connect.R),
whose output names the systems and the versions of libcurl;
`ssrfr-v1.md` §6.6, *amended 2026-12-25*, #33). A libcurl that words it
differently gives `pin-mismatch`. libcurl 8.21.0 and later no longer write that
line, nor another that says the same (the sources of 8.20.0, 8.21.0 and 8.24.0,
read 2026-12-26; #55), so an attempt that ends like this gives `pin-mismatch` there.
It takes more for one to end like this: 8.24.0 dialed after the same pause, and the
fetch ended as a timeout with its peer named.

The second exception is a connection that failed for want of a socket, for an IPv6
address alone. libcurl opens the socket, then writes `Trying`, then dials, so
without that line it has not dialed. On a kernel without IPv6 it gets no socket,
and with no file left to open it gets none either. On macOS a shortage of files
usually stops libcurl earlier: there it looks up even an address in digits, fails
to start that, and never asks for a socket, which stays `pin-mismatch` (8.14.1).
What proves a missing socket differs by version **[verified]** (sources of each
minor version from 7.88.0 to 8.21.0; run on Ubuntu 24.04 with IPv6 sockets refused
and every `connect()` logged: 7.87.0, 7.88.1, 8.5.0, 8.16.0, 8.17.0, 8.20.0 and
8.21.0):

| libcurl | What its text says of a missing socket | `ssrfr` |
|---|---|---|
| before 7.88.0 | nothing: no `Failed to connect` line | `pin-mismatch` |
| 7.88.0 to 8.16.0 | `Failed to connect to ADDRESS port PORT`, and nothing about a dial | `connect-failed` |
| 8.17.0 to 8.20.0 | `failed to open socket: REASON` as well, which is then required | `connect-failed` |
| from 8.21.0 on | no line that the pin was taken (#55) | `pin-mismatch` |

`no_socket_said()` (`R/transport.R`) accepts only these lines, the one that the pin
was taken, `closing connection`, the warning of some versions about a cookie file
with no name and, from 8.17.0 on, `connect to  port 0 from  port 0 failed`, which
8.20.0 writes about the socket it never had. Any other line, one that can't be
read, or ten lines or more, is `pin-mismatch`. So is an unknown version, and one
outside the table's two middle rows, whatever it says. One limit is left. Up to
8.16.0 the proof rests on the missing lines of a dial. A failed dial nearly always
writes a second line beside `Trying`, `connect to ADDRESS port PORT … failed` or
`Immediate connect fail`, but the first of them only when libcurl knows the
system's error. So a libcurl of these versions that somebody changed to drop
`Trying` alone could, in that case, pass for one without a socket after it dialed
the pinned address. Every fetch that connects would be refused with it. An IPv4
address without a socket stays `pin-mismatch` (`ssrfr-v1.md` §6.6, *amended
and ratified 2026-12-31*, #61). Prefer
confirming the address we pinned appears over extracting an arbitrary address
from prose.

**Not settable** (fail with "unknown or unsupported type") **[verified]**:
`prereqfunction`, `opensocketfunction`, `sockoptfunction`. `opensocketfunction`
is what `safeurl-python` uses via pycurl to validate at socket open, and
`prereqfunction` is the one that also sees reused connections, after connect and
before the request. `sockoptfunction` never sees the address. Reaching either
from R would mean C code in `ssrfr` linking libcurl — the coupling that killed
`advocate`. Escalation path, not a plan.

---

## 7. Testing architecture

These L0–L4 are **test layers**, not the guard layers of the spec. Demonstrated
working in a throwaway package: 9/9 expectations pass.

| Layer | Technique | CRAN |
|---|---|---|
| **L0** | golden tables — verdicts and reason strings as pure functions | always |
| **L1** | `testthat::local_mocked_bindings()` on the internal `nslookup` wrapper; a **counting mock asserting exactly one call** proves INV-5's resolve-once | always |
| **L2** | pin `http://pinned.example.invalid:PORT/` to a loopback `webfakes` app; assert arrival **and** that `Host:` is still the hostname | guard `skip_if_not_installed("webfakes")`, cap threads at 2 |
| **L3** | `base::serverSocket()` + `socketAccept()` — read exact wire bytes, zero dependencies | always |
| **L4** | env-gated `SSRFR_INTEGRATION_TESTS` — real DNS, TLS chains, IPv6 pinning, live rebinding, against public hosts; every test in `test-integration.R` ("Running L4", below) | never |

### CRAN's core

CRAN asks for a check of a few minutes at most, on machines slower than the
fleet's, and it runs the suite on more than ten of them. So CRAN's run, which
leaves `NOT_CRAN` unset, is a small part of the suite. The gate, the weekly run
and the release checks set `NOT_CRAN=true` and run all of it. *Added 2026-12-26*
(#47).

- **What stays.** Every part of the address check, on fewer cases: of the verdict
  vectors, the first row of each layer, group, verdict and code (`cran_rows()`,
  `helper-corpus.R`), through the guard alone and not again through
  `ssrf_inspect_url()`, every third parse vector, every L2 vector and, for text
  that is not text, five strings of sixteen (`odd_strings()`, `helper-text.R`).
  Of an argument with a name or a class, two forms of five. One test
  or more of each behavior of the guarded fetch stays too, but for a user's
  interrupt, `Alt-Svc` and the fresh connection, whose options `test-transport.R`
  still checks.
- **What `skip_on_cran()` leaves out.** Tests that wait on a clock or a slow
  server, that repeat a rule over many cases, that start another R process, or
  that check a helper of the suite.
- **The column "On CRAN" below** says what a test needs in order to run there,
  not that every case of its row does.

Run as CRAN does, one file at a time, the tests should take under 90 s on a fleet
server. On 2027-01-01 they took 155 to 190 s before the core was cut, and about
87 s after, more on a busy server. Before a test gets `skip_on_cran()`, break the
check it is about: another test has to fail without `NOT_CRAN`. If none does, keep
one case of it.

A new test that takes more than about a second belongs in the second group. Time
the run with `NOT_CRAN` unset before a release
([`release-deltas.md`](../release-deltas.md), step 5). Whoever runs `ssrfr`'s
tests to check another package against them has to set `NOT_CRAN=true`: the core
alone shows little of what a change in a dependency does.

### Behavior to test layer

Test layers, as in the table above; the spec's corpus names guard layers.

| Behavior | Spec | Layer | Technique | On CRAN |
|---|---|---|---|---|
| Verdicts and reason codes | §5, §6.5 | L0 | golden table | runs; a pending row is held to what the installed `rurl` reads |
| Guard host equals transport host, by value | INV-1, INV-2 | L0 | parse-vector corpus | runs; the check that a pending row still differs `skip_on_cran()` |
| Parser disagreement refuses as `parse` (a MUST-test): the four fullwidth separators in a host (`design/evidence/2026-09-25-fullwidth-separators.R`), with the refusal asserted whatever `rurl`'s verdict | §4.1 | L0 | named test, beside the corpus rows | runs |
| A wire string or parsed host that is not printable ASCII refuses as `parse` (a MUST-test): a U-label serialization refuses even when a mocked `curl_parse_url()` returns the A-label, before any resolver call; a mocked serialization `http://b%C3%BCcher.invalid/` refuses through the real `curl_parse_url()` (`design/evidence/2026-09-29-wire-ascii.R`) | §4.1, INV-6 | L0 | named test, beside the disagreement test | runs |
| A host with an `xn--` label that is not a genuine A-label refuses as `parse` at the parse boundary, check `ace-label`, before any resolver call: an `xn--` prefix in either case whose label is empty, undecodable or fails validity, in the hop's own URL, through `base`, and on the guarded hop, read from `rurl`'s `domain-invalid-ace-label` diagnostic (`rurl` 3.1.0); neither `rurl`'s layer-1 verdict nor the disagreement check refuses these hosts | §5.0 | L1 | named test with a counting resolver mock, beside corpus rows P0060–P0062 | runs |
| A host with an empty label refuses as `parse` at the parse boundary, check `empty-label`, before any resolver call: two trailing dots, an inner or a leading empty label, and two ideographic or fullwidth full stops, under a matching `deny_hosts` rule, on the guarded hop and through `base`, read from `rurl`'s `domain-empty-label` diagnostic (`rurl` 3.1.0); a single trailing root dot still meets the deny rule | §5.0 | L1 | named test with a recording resolver mock, beside corpus rows P0121–P0126 and V0553–V0558 | runs |
| A failing dependency refuses: `get_parse_verdicts`, `safe_parse_url`, `curl_parse_url` and each `raddr` call, through their internal wrappers, made to `stop()` or return `NULL` or a wrong shape | INV-11, §5.3 | L1 + L3 | mocked wrappers; honeypot listener sees no connection | runs |
| The wrappers in the dependency answer table check the type, length, class, dimensions and missing values of the answers and fields ssrfr reads. Readers take plain fields from rurl's data frames and plain labels and elements from raddr's factors and typed lists. Only raddr's records keep their class. The tests vary one answer at a time and then all calls, including a field under a longer name, a warning beside a wrong answer and a dependency error. They also check the range of curl's port, libcurl's version numbers, the wait between rounds in both processes and that a refused transfer with a close function is closed. The hop refuses or fails with the documented code, a policy raises its own error, a recorded URL is `NA` and a shown one is withheld. No warning or other error gets out. Without libcurl's version or option names the fetch uses the option forms every libcurl has. Unreadable private error text is left out (§6.10). The table covers shapes, not whether a plausible value is true. Body chunks and the helper's other messages are outside this table (#88) | INV-11, §5.3, §6.5, §6.6 | L1 | mocked wrappers and scripted transfers | runs |
| Minimized projection and redaction | INV-12, §2.2, §2.3, §6.4 | L0 | one projected value for every code and cause; `print`, `format` and conditions searched for planted userinfo, header value, body and proxy value; a URL query holding a secret is in no `print` or `format` of a binding, refusal, failure or inspection, which show `?<query withheld>` while the `url` field keeps it, and in no message, print or call of any exported condition class raised by a call given that URL (`test-binding.R`, `test-outcome.R`, `test-inspect.R`, `test-conditions.R`) | runs; the condition test if `webfakes` |
| Trace matcher fails safe | INV-5, §6.6 | L0 | synthetic `debugfunction` traces (this file §6): none, garbled, another address → `pin-mismatch`, but none in an attempt that ran out of time after libcurl took the pin and before it began to connect → a connect timeout, and only then: each condition broken alone, a pin that was not taken and a lookup that outlasts the time included, is `pin-mismatch` and ends the fetch, also with a real pause before `Trying` (L3); none in an attempt at an IPv6 address that got no socket → `connect-failed` and the next address, only in the words of libcurl 7.88.0 to 8.20.0 and with each condition broken alone `pin-mismatch`, also with a real refused dial whose `Trying` line is missing (L3), and, for one missing socket and one dial in other words, through the helper process's recording and replay; the pinned address → match, an IPv6 compared as a `raddr` value (INV-3) | runs |
| Every spelling, same verdict | INV-3 | L0 | inherited spelling tables | runs |
| L0 makes no network call | §1 | L0 | both seams mocked to `stop()` | `skip_on_cran()` |
| Every handle carries the pin; TLS never weakened; §5 "never set" options absent | INV-6, INV-9, §14 | L0 | option-list builder | runs |
| One place dials | INV-5, §14 | L0 | namespace walk | runs |
| One file, `R/dependencies.R`, calls `rurl`, `raddr` and `curl` | §4, §5.3 | L0 | namespace walk | runs |
| The helper process (`https` on macOS and Windows): the same outcome as in the session for the same exchange; no hop without it where one is needed; it gets every function it calls; one hop at a time has it, and at most 10 hops of a batch have one; it ends with a call that is cut short, with a transfer that the session stops, when it doesn't answer in time or when the trust settings change; it opens nothing once the time is over; a forked process starts its own | §14.1 | L0 + L3 | `test-helper-process.R`, the helper forced on every system | the L0 part runs; what starts a helper or waits `skip_on_cran()` |
| One bad address refuses the set | INV-4 | L1 | mock returns mixed sets | runs |
| Empty answer or resolver error refuses as `unresolvable` | INV-11, §6.6 | L1 | mock returns `character(0)` or errors | runs |
| One resolution per hop | INV-5, INV-7 | L1 | counting mock: calls == hops | runs |
| Scheme and port refused before resolution | §12 | L1 | counting mock: zero calls | runs |
| A changed second answer is never used | INV-5 | L1 + L2 | mock flips on the second call; request still lands on the pinned app | if `webfakes` |
| Pin is load-bearing; `Host:` kept | INV-5, INV-6 | L2 | `.invalid` host, `webfakes` app | if `webfakes` |
| Explicit, default and non-default ports | INV-6 | L2 | the same, per port form | if `webfakes` |
| A refusal makes no connection | INV-11 | L3 | honeypot listener | runs |
| Every dimension revalidated per hop | INV-7 | L2 | `webfakes` redirect chain whose second redirect names a target refused on one dimension each: address, provider name, scheme, port, host rule, userinfo, numeric spelling, `downgrade` (`test-redirect.R`); the corpus's redirect rows decided through `from` (`test-corpus.R`) | if `webfakes` |
| Redirect budget refuses as `redirect-limit` | §2.5, §12 | L2 | self-redirecting app under `max_redirects` 0, 3 and 20, counting requests; a `304`, a `Location`-less `302` and a `300` once the budget is spent (`test-redirect.R`) | if `webfakes` |
| Past the budget, a `3xx` is decided at its status line: the header measure reads the final block's status as soon as the status line is in libcurl's header buffer, in the progress or write callback, and records the stop the way a limit is recorded, so the transfer is canceled between rounds; a completed transfer is decided the same way, ahead of libcurl's own error, the header parse and the `Location` count. The status is transport-observed (§2.3): once the transfer has ended, stopped or completed, libcurl's status is known, and when it reports one (not 0) other than the status line's, step 13 decided nothing, and the transfer ends as any other whose two statuses disagree: `protocol-error` with no status recorded, unless a step 12 limit or a transport error came first. So a second `Location`, a body over `max_response_size`, a body that stalls, or one that never starts, is `redirect-limit`, not `protocol-error`, `response-too-large` or `timeout`. A header limit that the bytes up to the end of the status line passed, in interim `1xx` blocks or in the status line itself, was reached first and wins (the status line is not a field); the pin check (step 11) runs before, so `pin-mismatch` wins too. The refusal records the pinned address | §2.3, §6.6, §12 | L3; L0 for the decision on scripted header buffers | raw server per case under `max_redirects = 0`, asserting the wrapper reports the transfer stopped and not timed out; a mocked pin check; a mocked transfer, stopped in flight or completed, whose status disagrees with its header buffer (`test-redirect.R`) | runs |
| Failover in resolver order | §2.5, §6.6 | L1 + L3 | mock returns two addresses, the first with nothing listening on the port (`::1` against a listener bound to `127.0.0.1` only; macOS configures no `127.0.0.2`), the second the listener; assert the order of `Trying` lines and arrival at the second | runs |
| Exhausted failover cause | §6.6 | L1 | mocked attempt outcomes: every attempt `connect_timeout` → `timeout`; mixed → `connect-failed`; `pin-mismatch` stops at once | runs |
| Credentials absent after a cross-origin hop | INV-8 | L3 | raw request bytes after a cross-origin `307` of a request without a body and a `302` of one with a body (`test-redirect.R`); `ssrfr-v1.md` §2.3's status table on the wire, per status, origin and method, through a `webfakes` echo | runs; the table if `webfakes` |
| One address in other forms: for each embedding kind `raddr` reports, with a public and a private address inside, what every mix of a deny range on the inner address and an allow range on the inner or the outer one gives; a zone, a percent-encoded or a fullwidth digit takes no address out of a range; an answer `raddr` does not know refuses; each as the URL's host, a resolver's answer and a redirect (`test-address-forms.R`) | §5 gate 3, INV-11, INV-13, INV-14 | L0 + L1 | mocked answers, a binding set as fetched | runs |
| Provider endpoints reopened by name: `allow_provider_endpoints` takes table addresses in any spelling; an `allow_ranges` entry equal to an endpoint is a policy error; only the named endpoint opens, a deny range still wins, an embedded endpoint still refuses, a metadata hostname also needs `allow_hosts`; the §2.3 markers follow the field (`test-provider-endpoints-ntxhdswq.R`, `test-request.R`) | §2.3, §5.0, §5.3 | L0 + L1 | `ssrf_policy()`, `ssrf_inspect_url()`, mocked answers | runs |
| A provider endpoint under any NAT64 prefix (*ratified 2026-12-29*, #80): each IPv4 address of the table at each of the six positions, with bits 64–71 and the suffix zero and set, refuses as `cloud-metadata` and names the endpoint and the length; addresses one octet away are admitted; no allow rule reopens one; a table row is judged as itself; a failing `raddr` reading refuses (`test-nat64-endpoints.R`) | §5 gate 2, §5.0, INV-11 | L0 + L1 | `ssrf_inspect_url()`, mocked answers, a binding set as fetched | runs |
| A body that cannot go along (*ratified 2026-12-29*, #77): every status, method, body and origin of §2.3's table gives a binding or `redirect-body`, which looks up nothing, comes after every other check without a lookup and leaves `from` referenceable (`test-redirect.R`) | §2.3, §6.5, §12 | L0 + L1 | mocked answers, a binding set as fetched | runs |
| A trailing dot makes another origin (*ratified 2026-12-29*, #76): both ways, and written `%2E` or `。`; the DNS question and the hostname rules read both names as one (`test-redirect.R`) | §2.3, INV-8 | L0 + L1 | mocked answers, a binding set as fetched | runs |
| Opt-in downgrade under `allow_downgrade`: an `https` hop's redirect to `http` is refused as `downgrade` by default and returns a binding under the flag; `ssrf_fetch_chain()` then follows it to the `http` response with `Authorization` dropped; `allow_schemes`, userinfo, port and address checks still refuse (`test-downgrade-euaruryp.R`) | §5.3, §12, INV-8 | L0 + L3 | `ssrf_inspect_url()` with a base; TLS and plain `webfakes` servers | runs; the hop and chain tests if `webfakes` |
| Hop records (`ssrfr-v1.md` §6.8, ratified 2026-11-19). Under the default, `ssrf_fetch_chain()`'s return is `identical()` to the last outcome, with no attribute of its own, whatever `record_query` says. A three-hop chain (a cross-origin `302`, a `301`, a `200`) under `records = TRUE` returns `result` and `chain`, three records whose hop indexes, URLs, connected pins, attempts, statuses and redirect records match the bindings, and a caller's loop calling `ssrf_hop_record()` per hop builds the same list; a refusal on hop 2 at `prepare` ends the chain with a record built from the outcome alone, in exactly §6.8's binding-less shape (`origin` with the refusal's host and `NA` scheme and port, `pin_used` and `status` `NA`, `attempts` `character(0)`, `redirect` `NULL`, `downgrade` `NA`); a failure on hop 2 records its cause and check; `https` → `http` → `https` under `allow_downgrade` flags hop 2 only, and the binding's `downgrade` likewise; the builder raises `ssrfr_error_invalid_argument` for a non-outcome, a response or a fetch-side outcome without its binding, an unfetched binding, an outcome of another hop, code, cause, step or status, and a bad `record_query`, in messages that quote no value; the field names are pinned at every level; a fetched hop's `accept_encoding` is the field the server received, kept once the connection opened, so a record built after the session's capabilities change is unchanged, kept by the connection a failover reached, and `NA` exactly when `pin_used` is: a hop `prepare` ended, one whose `total_timeout` was spent before any attempt, one whose connection never opened, and a `no-transfer` pin mismatch (`SSRF-odvnbocc`; `test-fetch.R` too); the helper's body reads no export but the two primitives and the builder (`test-chain.R`, `test-record.R`). Query: omitted by default, kept under `record_query = "include_sensitive"` on both entry points, while the binding keeps the full URL. Redaction: userinfo under `allow_userinfo` and a fragment are in no record; a caller `Authorization` header and a body are in no record; no query text, kept or not, is in the `print` or `format` of a record or chain result | §2.2, §2.5, §6.8, INV-12 | L0 + L2 | `webfakes` redirect apps; the record builder on scripted bindings and outcomes | runs; the chain tests if `webfakes` |
| Verification bound to the hostname | INV-9 | L2 | `.invalid` over TLS | `skip_on_cran()` |
| SNI carries the hostname | INV-9 | L2 | two-vhost `s_server` | `skip_on_cran()`; needs `openssl` |
| Proxy variables and CONNECT | INV-10 | L2 + L3 | dead port; listener as proxy | `skip_on_cran()`, but for one `https` fetch with a proxy variable set (`test-fetch-tls.R`) |
| `Alt-Svc` has no effect | INV-10 | L2 | served header | `skip_on_cran()` |
| Timeouts; byte cap on a chunked body | §5.3, §14 | L2 | `res$delay()`, `res$send_chunk()` | if `webfakes`; wide margins |
| Compression bomb: a `gzip` body under `max_response_size` on the wire and over it decoded → `response-too-large`, from `ssrfr`'s own counter, never `maxfilesize`; `total_timeout` re-checked once the body is whole | §5.3, §14 | L2 | served pre-compressed body | if `webfakes` |
| Content codings (`test-unpack.R`): `gzip` and `x-gzip`, in any case, once, beside `identity` or empty list elements, are unpacked; `deflate`, `br`, `zstd`, two layers in one field or two, a name that is no token, and a `Transfer-Encoding` other than `chunked` end the transfer at the first body byte as `protocol-error`, check `content-coding`, and keep the response's status; a response with no body is not judged | §5.3, §6.6 | L2 | the scripted fake transfer | runs |
| A `gzip` body must be whole: every optional header part is read, a header part that never ends returns at once, and a wrong CRC or size, a missing end, data that makes no sense, bytes before the CRC, bytes or a member after the end are `content-coding`; no single flipped bit of five bodies gives another body; a body may have any CRC and hold any bytes, the marks included; the mark is never part of a body, a cut or a count; no two other sums are taken for the mark and the stated CRC, with or without a space between them; R's line about the CRC is known in every language and is not printed, whatever else reached the message stream is and changes nothing, and a caller's `sink()` is back in place | §5.3, §6.9, §6.10 | L1, L2 | the reader alone; the scripted fake transfer | runs |
| libcurl's text about a failed transfer leaves the wrapper only for a private fetch that asked for it: a marker in it is in no outcome, binding, hop record, observation, condition or print, `pin-mismatch` withholds it for the earlier attempts too, and a fault while it is kept loses that component alone | §6.10 (#29), INV-12 | L0, L2 | the scripted fake transfer; certificates and broken answers on loopback (`test-private.R`) | runs; the second if `webfakes` |
| Unpacking stops: `total_timeout` before each 64 KiB step of both readings, `max_response_size` one byte past it whatever size the body states, the wire limit during the download (`compressed-bytes`); each keeps the status but `total_timeout`; an interrupt leaves no connection open; no connection to be had, or no line from R about the CRC, is `unpack-error`, and any other R error ends the call; in a batch one body is unpacked at a time, four steps a turn, and the other hops go on | §5.3, §2.7 | L2 | the scripted fake transfer, a clock that each step moves | runs |
| The two bodies of #36, 1,998 and 7,890 bytes compressed three times over, end as `content-coding`, in under a second of CPU alone and under two in a batch of nine whose other hops succeed; named in `Transfer-Encoding` they end as `protocol-error` too | §5.3, §14 | L2 | served from a fixture | if `webfakes` |
| Truncation under `truncate_body`: a `2xx` body over `max_response_size`, identity or `gzip`, stops at the limit as by default and comes back cut at exactly the limit in decoded bytes, marked `truncated` with `observed_bytes`; within the limit, `truncated` false; under the default, the whole refusal and no extra response fields; a `404` or a `301` with budget left over the limit still fails whole; a status line of `200` that libcurl reports as `404` or as none keeps no body; a `200` after a `100 Continue` is cut; a cut inside a UTF-8 character is left as is (`test-truncate-pnzhhlve.R`) | §5.3, §6.6 | L3 | raw server per case, with a mocked transfer that rewrites libcurl's reported status | runs |
| Accepted residual, reading after a stop in the progress callback; since 2026-12-25 libcurl decodes nothing (#36, ADR 0010), so what is left of it is the reading, and the figures below are from before. A stop in the write callback ends the transfer in that callback (row below), and libcurl then reads and decodes nothing more: against a 404,282-byte `gzip` bomb stopped at 100,000 decoded bytes, 0 bytes on libcurl 8.14.1 (macOS), 8.5.0, 7.81.0 and 7.76.1, where recording the stop alone left 178 MB decoded and dropped on 8.14.1, macOS and Windows alike (10 reads of 16 KiB), about 400 MB on 8.5.0 (the whole body) and 16 MB on 7.81.0 and 7.76.1 (the rest of the read in hand) **[verified]** ([`2026-09-29-abort-post-stop-reads.txt`](../evidence/2026-09-29-abort-post-stop-reads.txt); the record-only figures first in [`2026-09-26-post-stop-reads.txt`](../evidence/2026-09-26-post-stop-reads.txt), Windows in [`2026-09-29-windows-transport-results.txt`](../evidence/2026-09-29-windows-transport-results.txt)); the abort is not yet run on Windows. A stop in the progress callback, which may not abort (row below), takes effect at the next delivery, which aborts, or when the libcurl round it came in ends; until then libcurl may go on reading and decoding what arrives, and `ssrfr` drops it, never keeps or counts it, so the response and its limits hold, but the work is done. The probe's progress stop, at 20,000 wire bytes, saw no delivery after it on any build, so that abort is **[assumption]**: the loop canceled first, or, on 8.5.0, the whole body had arrived before the progress call that stopped it ([`2026-09-29-abort-post-stop-reads.txt`](../evidence/2026-09-29-abort-post-stop-reads.txt)). Declined: refusing compressed responses, which costs every caller the bandwidth compression saves (maintainer, 2026-09-26). `curl` has no documented way for a callback to end a transfer without an R error; asked upstream and answered on 2026-12-28 (row below) | §5.3, §14 | — | none: a measured residual | — |
| An interrupt mid-transfer leaves the binding spent and no handle open | §2.5 | L2 | `res$send_chunk()` with a delay, and an interrupt raised during the transfer | `skip_on_cran()`; not on Windows, where another process cannot send R a `SIGINT` |
| `ssrfr` raises no interrupt and no R error of its own inside a `curl` callback, so a limit stop is always a failure, except a `2xx` body over `max_response_size` under the policy's `truncate_body`, which is returned cut at the limit as the response once libcurl's status agrees (`ssrfr-v1.md` §5.3; *amended 2026-11-05*, `SSRF-pnzhhlve`), and a stop at a `3xx` past the redirect budget the `redirect-limit` refusal, and every interrupt is the user's and propagates, one pending as `ssrfr` stops a transfer at a limit included. `curl` evaluates each callback as a top-level call, so an R error raised there runs the user's `options(error = )` hook, and libcurl reports a transfer a progress callback aborted as an abort by callback, which `curl` raises as an interrupt. So no callback raises, and only the write callback aborts: a limit reached in the write or the progress callback is recorded and later deliveries are dropped unread; the write callback then ends the transfer, on the delivery that stopped it or the first one after a stop elsewhere, by invoking R's `abort` restart, and a stop with no delivery after it is canceled between libcurl rounds. `curl` evaluates the write callback through `R_tryEval()` (`curl` 8.0.0, `src/utils.c`, `data_callback()`), so the jump ends there, with no condition signaled and no hook run, and the callback returns a short write, which libcurl fails as `curl_error_write_error` without reading further **[verified]** on macOS (8.14.1), Ubuntu 22.04 (7.81.0), Ubuntu 24.04 (8.5.0) and Rocky 9 (7.76.1) ([`2026-09-29-abort-post-stop-reads.txt`](../evidence/2026-09-29-abort-post-stop-reads.txt)). `curl` evaluates its final, empty delivery with `Rf_eval()` (`src/multi.c`), where the jump would escape, so that one never aborts **[sourced]**. R documents that `R_tryEval()` stops an `abort` restart **[sourced]**; `curl` documents neither evaluation, and its maintainer, asked whether the restart can be relied on, did not confirm it and recommended `stop()`, which ends the transfer through the same `R_tryEval()`, or a check between `multi_run(timeout = 0)` calls, which `ssrfr` makes too ([jeroen/curl#464](https://github.com/jeroen/curl/issues/464#issuecomment-8163458431), 2026-12-28; `ssrfr#82`). `stop()` would run the hook, and the check alone would let libcurl read on past the delivery that `ssrfr-v1.md` §5.3 ends the transfer on. A change in how `curl` evaluates the callback could still let the restart escape; the subprocess test with a quitting hook is what catches it. The write error is the stop's, never a transport error: the limit record decides the ending, and the refusal is the one recording the stop alone gave. An error in `ssrfr`'s own write or progress callback is caught and ends the fetch as `protocol-error`, check `callback-error`; one in the trace callback, whose errors `curl` would discard, leaves the pin unconfirmed, so `pin-mismatch`: check `trace-error` when the trace otherwise matches, or the trace's own check when it does not. Either way the failure names every callback that failed, in the order they first failed, and never infers which one cut the trace short. The check is the pin's finding; a callback named beside it is a further defect of `ssrfr`'s own, not an explanation of it, so an `other-address` naming `data` still dialed another address. Route on the cause and the check, never on the callback. Whether a progress callback that fails on its first call ends as `pin-mismatch`, check `absent`, or as `callback-error` is the build's, not the libcurl version's: libcurl 8.14.1 on macOS calls progress a round before it traces `Trying`, so the trace holds no `Trying` and the check is `absent`; 7.76.1, 7.81.0, 8.5.0 and 8.14.1 on Windows trace `Trying` in the round the transfer stops in, so the pin can match **[verified]** for those five builds (`design/evidence/2026-09-28-progress-trace-order.txt`, and the Windows run in `design/evidence/2026-09-29-windows-transport-results.txt`; on the build it runs on, the L3 test that fails progress on its first call asserts the check that follows from the trace). A transfer the wrapper reports stopped with neither a limit record nor a callback failure ends as `protocol-error`, check `aborted`. Each round of libcurl runs with interrupts suspended, its callbacks included, because a top-level call swallows an interrupt R acts on inside it, and a time limit of the caller's the same way; R looks for both once the round is over (*amended 2026-12-25*, #39: before, only the callbacks did, and one that came in the few evaluations around them was lost) | §2.5, §6.6 | L3 | the process sends itself `SIGINT`, interrupts suspended, from the progress call that reaches `max_header_bytes`; twenty header-limit stops in a row against a counting server; an `options(error = )` hook that must not run through a size, a `total_timeout` and two header-limit stops; `data`, `progress` and `debug` made to throw, `progress` on its first call; a large body stopped at `max_response_size` in a subprocess whose `options(error = )` hook quits it, reaching a marker after the fetch with the same refusal, a write error, and at most one 16 KiB read after the stop | runs; the `SIGINT` test not on Windows |
| A time limit of the caller's (`setTimeLimit()`) ends the call with R's error, in any language R speaks: no handler of ssrfr's takes it for a failure of the hop, no round of libcurl loses it, one that passes in a round ends the call right after that round, every connection is closed then and every binding is spent (`test-time-limit.R`) | §2.5, §2.7, INV-11 | L0, L3 | each dependency wrapper made to raise it; a round that outlasts it; a raw server that sends one chunk and waits, for one fetch and for a batch | runs; the L3 rows if `callr` |
| Several fetches on the engine at once (`ssrfr-v1.md` §2.7): a hop that is spent but not started is charged nothing; each ends as it does alone, with one slot or more; an interrupt or an R error closes every transfer and stops the clocks that ran; a wrapper that fails ends only its own fetch, and a failover takes turns with the others; two real transfers overlap (`test-engine.R`) | §2.5, §2.7 | L0, L3 | the scripted fake transfer and a scripted clock; a raw server that answers once both requests are in | runs |
| A long run of transfers holds a bounded number of pools. Each transfer has its own (§4.1), curl offers no way to close one, and a pool keeps 2 to 4 files open until R's garbage collector frees it; a process with no file left to open fails its fetches as `pin-mismatch` (ADR 0009), or perhaps, at an IPv6 address, as `connect-failed` (this file §6). So `ssrfr` counts the pools and collects before it opens one more than 150. For a hop that starts, that is before its clock does; a failover, and the hops running beside it, are charged for it like any moment R spends ([`2026-12-24-batch-open-files.txt`](../evidence/2026-12-24-batch-open-files.txt)) (`test-batch.R`, `test-engine.R`) | §2.7, §6.6 | L3, L0 | 60 refused connections under a lowered limit, the pools counted at each opening; a scripted clock | runs |
| `ssrf_fetch_batch()` (`ssrfr-v1.md` §2.7): the list and `max_active` are checked before any connection, and a refused call spends nothing; refusals and failures of `ssrf_prepare_hop()` pass through; up to `max_active` transfers overlap and never more; each hop ends as `ssrf_fetch()` ends it, and shares no address, header, body, cookie or limit with another; an interrupt closes every connection (`test-batch.R`) | §2.5, §2.7, INV-5, INV-8 | L0, L2, L3 | the scripted fake transfer; the test app; a raw server that answers only while `max_active` requests are open; `SIGINT` from a second process | runs; the comparison and the isolation rows if `webfakes`; the `SIGINT` test not on Windows |
| The request is sent at most once: a `417` to a body, a `401` challenge with URL credentials, a `3xx` with `Location`, `1xx` before a final response; `Expect` and `h2` are never offered | §2.5 | L3; L2 for the `401` and TLS | a raw server that answers every request on every connection it accepts and keeps them open, counting requests | runs; the `401` and TLS rows if `webfakes` |
| Each transfer's first request goes on a fresh connection | §14 | L3 | two fetches to a server that keeps connections open arrive on two | `skip_on_cran()` |
| A chunked body's trailer fields count against `max_header_bytes` and `max_header_fields` as they arrive. libcurl writes trailer lines to the header buffer but not to the trace's header lines, so `ssrfr` measures header and trailers alike from the header buffer, never from the trace, and the limits hold in flight even on a build that traces no line for a read of header or trailer bytes. No empty line ends the trailer lines, so one segmenter, shared by the measure and the parse, classifies each line by the block before it: a status line at the start or after an empty line opens a header block, ended or not, unless a complete final block precedes it, and every line after that block is a trailer line, and a field unless it is empty, one shaped like a status line included. A count taken in flight and one taken at the end therefore agree: a header cut short at `max_header_fields` ends with the transfer's own cause, and a status-shaped first trailer counts before any body byte is delivered | §5.3, §6.6 | L3; L0 for the segmenter and the status-shaped line | raw server sending many, wide and never-ending trailers, and a header cut short at the field limit; a never-ending header and never-ending trailers with every trace line but text withheld; a scripted progress call over a final block and a status-shaped trailer; the segmenter and the header measure run on raw buffers | runs |
| Ordinary HTTP still works through the guard: methods, headers, `gzip`, a redirect chain | §2 | L2 | `webfakes::httpbin_app()` via `ssrf_prepare_hop()` / `ssrf_fetch()`; the chain hop by hop through `from` (`test-redirect.R`) and through `ssrf_fetch_chain()` (`test-chain.R`) | if `webfakes` |
| IPv6 pin | INV-6 | L2 (`httpuv`); L4 | `"HOST::[::1]:"`; a real AAAA-only name, "IPv6: a real AAAA-only name is pinned and dialed over IPv6" in `test-integration.R` | if `httpuv` and `::1` bind; L4 never |
| Real DNS, certificate chains, live rebinding | INV-4, INV-5, INV-9 | L4 | `SSRFR_INTEGRATION_TESTS`, in `test-integration.R`: "real DNS: one resolution, global addresses, the fetch on the pin" (`example.com`: one absolute query through the system resolver, every validated address global, every traced `Trying` the pin); "real DNS: a name with a loopback address refuses, never connects" (`localhost`, `::1` and `127.0.0.1` from the hosts file, refused as `loopback` at step 8 (skipped where the platform does not answer the absolute `localhost.`), a honeypot listener seeing no connection; public wildcard names such as `nip.io` are left out, because a rebinding-protected resolver answers them with nothing); "TLS: a real valid chain verifies; verification is not weakened" (`badssl.com`, every §5 row on the real attempt, no CA option); "TLS: real bad chains refuse as tls-failed at the pinned address" (`expired`, `wrong.host`, `self-signed` and `untrusted-root.badssl.com`, each answered with `badssl.com`'s real address through the resolver mock, beside a valid control at that pin: step 10, check `transport`); "IPv6: a real AAAA-only name is pinned and dialed over IPv6" (`ipv6.google.com`; skips without an IPv6 route); "live rebinding: one resolution per hop, never a loopback dial" (`1u.ms`'s `make-A-rebind-127.0.0.1-rr` name, its answers asked live of 1.1.1.1 and 8.8.8.8 over DNS-over-HTTPS through the resolver mock: one resolution per hop, hopping until both a loopback answer refused and a public one fetched only at the pin after the name has rebound have been seen, at most ten hops, a honeypot seeing no connection) | never |

### Running L4

Every L4 test is in `tests/testthat/test-integration.R` and skips unless
`SSRFR_INTEGRATION_TESTS` is `true`, on CRAN, and offline. That file is in
`.fleet-ci.yml`'s `exclude_tests`, so the gate, which fails on any skip
(Rules, "A skipped security test is a failure"), never runs it and never
sees its environment skip; CI never makes its requests. Run it locally:

```sh
SSRFR_INTEGRATION_TESTS=true \
  Rscript -e "testthat::test_local(filter = 'integration')"
```

It depends on public hosts that need no credentials: `example.com`,
`badssl.com`, `ipv6.google.com`, the `1u.ms` rebinding service, and the
DNS-over-HTTPS endpoints of 1.1.1.1 and 8.8.8.8, reached by address. The
rebinding answers come through the resolver mock rather than the system
resolver because a rebinding-protected resolver (NextDNS on the
maintainer's machine, dnsmasq's `stop-dns-rebind`, Pi-hole) answers such a
name with nothing, and the system resolver is the only one the guard
uses (§3). For the same reason the `badssl.com` names other than
`badssl.com` itself are answered with its real address: NextDNS refuses to
resolve `self-signed` and `untrusted-root` (category `untrusted-certs`).

### The closed network

`test-closed-network.R` fetches under `ssrf_policy()` with nothing changed. The
other offline tests that fetch reopen loopback first (below), so without it only
L4 completes a fetch under the default address rules. `scripts/closed-network.sh`
runs it by hand, in a container of the fleet image. *Added 2026-12-30* (#83).

- **How it closes.** The container gets `93.184.216.34` as its own address, on a
  Docker network that is `--internal`. That takes no special right
  **[verified]** (Docker 29.10 on macOS). Where `NET_ADMIN` is allowed, the
  address can go on `lo` instead, with every other interface down.
- **What it proves first.** The kernel lists the address as this machine's own,
  no route leads anywhere but to the test's own subnet, and connections to
  `192.0.2.1` and `[2001:db8::1]` fail at once. Every test stops with an error
  if one of these is false, so nothing reaches the real `93.184.216.34`.
- **Not in the gate or in CI.** It is not in the built package. A CI job
  can't choose its container's network. It would need `NET_ADMIN`, which the
  runner doesn't give, and `unshare --net` is refused under Docker's default
  rules **[verified]**.

### Why `.invalid`

RFC 2606 guarantees `.invalid` never resolves. A passing L2 test therefore
**proves the pin was load-bearing** rather than incidentally correct — the
negative control is free. Confirmed by the inverse: pinning a `.invalid` host over
HTTPS fails with `no alternative certificate subject name matches`, which is also
an independent demonstration of INV-9 (verification stays bound to the hostname).

### Proving SNI: two virtual hosts on one socket

The `.invalid` test shows that verification is bound to the hostname. It cannot
show what the ClientHello carried, because a `webfakes` server has one
certificate whatever the SNI says (`server_opts(ssl_certificate =)` takes a
single path). `ssrf_filter`'s suite has the stronger test **[sourced]**: two
virtual hosts on one IP and port, each with its own certificate. Only SNI can
select the second, so fetching it through a pin and receiving its certificate
proves the name travelled in the handshake.

`openssl s_server -www -cert alpha.crt -key alpha.key -servername
beta.example.invalid -cert2 beta.crt -key2 beta.key` serves both; OpenSSL 3.6
and macOS's LibreSSL 3.3.6 have these options **[sourced]**. With fixture
certificates that carry DNS SANs only, `cainfo` set to the fixture CA, and pins
of the form `HOST::127.0.0.1:` **[verified]**:

| Request | Certificate served | Result |
|---|---|---|
| `https://alpha.example.invalid`, pinned | `CN=alpha.example.invalid` | 200 |
| `https://beta.example.invalid`, pinned | `CN=beta.example.invalid` | 200 — SNI carried the hostname |
| `https://127.0.0.1` with `Host: beta.example.invalid` | `CN=alpha…`, the default | fails: no SAN matches `127.0.0.1`; an IP literal gets no SNI (RFC 6066 §3) |
| `beta` pinned, server holding `alpha` only | `CN=alpha…` | fails — the control: row 2 passed because of SNI selection |

Read the served subject from the `debugfunction` trace (`subject: CN=…`); a
missing line fails the test. The `openssl` binary is not guaranteed on CRAN's
machines, so the test calls `skip_on_cran()` and skips when
`Sys.which("openssl")` is empty; under the skip rule it must run in the gate.
Commit the fixtures with a long validity (`webfakes`' certificate runs to 2124)
instead of generating them at test time.

### Getting past the guard's own loopback refusal

The policy refuses loopback, so an L2 test that goes through `ssrf_prepare_hop()`
reaches a `webfakes` app only with `allow_ranges` covering `127.0.0.0/8` — which
also exercises tier 3 of `ssrfr-v1.md` §5.0. A consumer's own tests use the same
recipe; v1 exports no test helper (`ssrfr-v1.md` §9). Tests of the transport
itself call the internal fetch below the policy. `linklint` hit the same problem and splits
its live tests the same way (`node-transport-live.test.ts`).

### Rules

- **The fixture CA.** A test trusts it by adding `cainfo` to the options the
  builder returns (`local_trust_test_ca()`, `tests/testthat/helper-transport.R`).
  That works on every system, since `https` on Windows runs under OpenSSL (§5).
  Until #59 the TLS tests skipped under Schannel, and Windows conformance took a
  second run under `CURL_SSL_BACKEND=openssl`.
- **Both ways of running a transfer.** On macOS and Windows `https` runs in the
  helper process (spec §14.1), and everything else in the session.
  `test-helper-process.R` compares the two on every system. With
  `SSRFR_TEST_HELPER=all` set, the whole suite runs every transfer in the helper.
  A test that replaces one of curl's functions keeps its transfer in the session,
  because the helper has a curl of its own.
- **No public `resolver` argument, ever.** `local_mocked_bindings()` needs no
  public seam — strictly better than exposing a test-mode toggle as one Go
  implementation does. Add a test asserting the seam cannot be overridden from
  outside the namespace.
- Port the inherited IPv6 **spelling tables** for INV-3 verbatim; they already
  encode the two production bugs.
- **Proxy isolation (INV-10).** Set each proxy variable in turn — `http_proxy`,
  `HTTP_PROXY`, `https_proxy`, `HTTPS_PROXY`, `all_proxy`, `ALL_PROXY`, with
  `http://` and `socks5h://` values — to a dead loopback port, so a leak fails
  at once with a refused connection instead of racing a timeout, and fetch a
  pinned `http://` target and a pinned `https://` one. Without `proxy = ""`,
  every variable libcurl reads sends the fetch to the dead port; with
  `proxy = ""` and `noproxy = "*"`, every fetch succeeds **[verified]**. Both
  schemes are needed: libcurl reads `http_proxy` in lowercase only, and
  `https_proxy`/`HTTPS_PROXY` only for `https://` **[verified]**, but where
  environment names are case-insensitive `HTTP_PROXY` applies too
  **[sourced]**. libcurl reads the variables on every transfer, so
  `withr::local_envvar()` in the test process is enough **[verified]**; keep
  `callr` for anything read at load time. Pattern from `linklint`'s
  `proxy-isolation-harness.ts`.
  - **CONNECT.** Under a `connect_to` pin libcurl switches an HTTP proxy to
    tunnel mode, even for `http://`, and the tunnel target is the pinned
    address, not the hostname (`CONNECT 127.0.0.1:8080 HTTP/1.1`); a SOCKS5
    leak likewise asks for the IPv4 literal **[sourced]** **[verified]**. A leak
    test therefore asserts that *nothing* reaches an L3 listener standing in
    for the proxy. Looking for the hostname in the proxy's request would miss
    the leak.
  - **The system proxy.** libcurl documents environment variables as its only
    ambient proxy source. R's `curl` exposes Windows' proxy settings through
    `ie_proxy_info()` and `ie_get_proxy_for_url()` but never applies them
    **[sourced]**. So there is nothing to neutralize beyond the variables, and
    the one-place-dials tripwire lists `ie_get_proxy_for_url` so no code path
    starts applying it. On webR, `curl`'s `.onLoad` sets `ALL_PROXY` to its
    socket gateway **[sourced]**; `proxy = ""` overrides it.
- **`Alt-Svc` (INV-10):** serve an `Alt-Svc` header and assert it causes no
  resolution, connection or request on the next hop.
- **Look the resolver up at call time.** `local_mocked_bindings()` swaps the
  binding in the package namespace, so a function value captured earlier — a
  default argument, a field of a policy object — still points at the real
  resolver, and the mock never engages **[verified]**. Call the internal
  wrapper by name where it is used. A resolver stored in a policy object would
  also be the public seam INV-5 forbids.
- **Tripwires (INV-5, INV-6, spec §14).** R cannot intercept `connect()` the
  way Advocate's `CheckedSocket` does **[sourced]**, and `handle_data()` does
  not return the options set on a handle **[verified]**, so two tests stand in:
  - *Every handle carries the pin.* Options come from one internal, pure
    option-list builder. An L0 test asserts, for each scheme and for explicit,
    default and non-default ports, every row of §5's table: each set option has
    its value (`connect_to = "HOST::IP:"`, `proxy = ""`, `noproxy = "*"`,
    `followlocation = 0L`, `forbid_reuse = 1L` and the rest), no zero
    `ssl_verifypeer` or `ssl_verifyhost` appears, and none of the "never set"
    options does.
  - *One place dials.* Walk the call positions of every closure in the
    installed namespace, nested closures included, and fail if a network entry
    point (`curl_fetch_*`, `curl`, `curl_download`, `multi_add`, `new_handle`,
    `handle_setopt`, `nslookup`, `ie_get_proxy_for_url`, base `url`,
    `download.file`, `socketConnection`) is called outside the internal DNS
    wrapper and the internal fetch **[verified]**. Walk calls, not
    `all.names()`: that also returns plain symbols, so every `curl::` prefix
    and every argument named `url` would trip it **[verified]**. The walk runs
    against the installed package under `R CMD check`, where `R/` is absent,
    and needs no `codetools`. It is a tripwire, not a proof: a call built from
    a string escapes it.
  - *Positive control.* Each tripwire runs once against a planted violation —
    a closure calling `curl::curl_fetch_memory()` for the walk, an option list
    missing `connect_to` for the builder test — and the test fails unless the
    tripwire fires. A walk that silently matches nothing still asserts
    something, so `ssrfr-v1.md` §7.2's no-assertion rule does not catch it.
- **L0 does no I/O, and a test proves it** (`ssrfr-v1.md` §1). Mock the
  internal DNS wrapper and the internal fetch to `stop()`, then run the whole L0
  golden table; any network call trips a mock **[verified]**. With the
  one-place-dials tripwire, which shows those two seams are the only way out,
  this covers every network entry point.
- **A refusal makes no connection** (INV-11, `ssrfr-v1.md` §12). Loopback is
  refused by default, so a loopback listener is itself a refused destination:
  mock the resolver to return `127.0.0.1` for `honeypot.invalid`, point the
  port at an L3 `serverSocket()` listener, expect the refusal, and assert that
  no connection arrives. The listener sees a bare TCP connect before any byte
  arrives **[verified]**, which a `webfakes` app, logging requests only, would
  not. Poll `socketSelect()` across the whole window rather than trusting one
  call: a single `socketSelect(timeout = 5)` has returned `FALSE` at once with a
  client about to connect **[verified]**, so a lone `FALSE` proves nothing.
  Refusals at lifecycle steps 3–5 (scheme, userinfo, port) also assert zero
  calls on the counting resolver mock.
- **Enumerate protocols at run time.** The compiled-in list differs by build
  (from 5 to 30 on the matrix, §5), so protocol tests iterate over
  `curl::curl_version()$protocols` minus `http` and `https`. They assert a
  `scheme` refusal from the guard and `Unsupported protocol` from the transport
  under `protocols_str = "http,https"`, or the `protocols` bitmask below 7.85
  **[verified]** (matrix, Windows, probe 6b). Give each scheme a URL it
  accepts: `file://x.invalid/` fails libcurl's URL parse first (`Bad file://
  URL`) and proves nothing about `protocols_str`. Gate capability-dependent
  tests the same way, e.g. on `curl_version()$ipv6`.
- **A skipped security test is a failure** (`ssrfr-v1.md` §7.2). Skips exist
  for CRAN's farm, not for the gate: Advocate's hostname tests skipped silently
  for years behind a broken capability probe **[sourced]**. `testthat` reports a
  skip and a test with no expectations the same way, as `skipped` in
  `as.data.frame()` of the results **[verified]**, and the gate fails when any
  is `TRUE`. It also sets `NOT_CRAN=true`: `skip_on_cran()` skips whenever
  `NOT_CRAN` is unset and R is non-interactive **[sourced]**, and
  `rcmdcheck(args = "--as-cran", error_on = "warning")` passes with such tests
  skipped, because a skip is not a warning **[verified]**.

### Harness notes

**CRAN's check environment.**
- `NOT_CRAN` belongs to `testthat`, not R. Unset in a non-interactive session,
  it makes `testthat`'s internal `on_cran()` `TRUE` **[sourced]**. CRAN leaves
  it unset.
- `--as-cran` sets `_R_CHECK_SUGGESTS_ONLY_=TRUE` and
  `_R_CHECK_NO_RECOMMENDED_=TRUE`: tests see only declared packages, and
  recommended ones only if declared **[sourced]**. `webfakes`, `httpuv`,
  `callr` and `withr` therefore go in `Suggests`, and the tripwire uses base R
  rather than `codetools`. (`processx` moved to `Imports` with #59.)
- `_R_CHECK_DEPENDS_ONLY_=true` removes `Suggests`, except test-suite managers,
  so every use of a suggested package sits behind `skip_if_not_installed()`.
  Writing R Extensions recommends checking with each variable set and with
  neither, and extends the conditional-use rule to test-suite managers
  **[sourced]**.
- Neither variable hides a package installed in `.Library`. On the maintainer's
  machine, where all packages live there, `webfakes` and `codetools` stayed
  visible with both set **[verified]**. A local run therefore cannot catch a
  missing `skip_if_not_installed()`; that takes a library holding only base and
  recommended packages.
- `_R_CHECK_LIMIT_CORES_=TRUE` for submissions errors when `parallel` spawns
  more than two children, and CRAN policy caps any package at two threads or
  cores **[sourced]**. The check cannot see `webfakes`' `num_threads`, but the
  policy covers it; hence the L2 cap of 2.

**R-hub.** `rhub::rc_submit()` uploads a tarball to a public repository
under `r-hub2`, and the Windows job checks it out with git, whose
`core.autocrlf` turns the corpus files' LF endings into CRLF, so their
checksums fail **[verified]** (Windows;
[`2026-09-29-windows-https-results.txt`](../evidence/2026-09-29-windows-https-results.txt)).
`R CMD build` leaves `.gitattributes` out of the tarball, so a Windows run
adds it to the built tarball by hand; with it the fixtures keep their LF
endings **[verified]**
([`2026-09-29-windows-schannel-ca-results.txt`](../evidence/2026-09-29-windows-schannel-ca-results.txt)).
A tarball repacked on macOS needs `COPYFILE_DISABLE=1 tar --no-xattrs
--format ustar`, or `rc_submit()` cannot read its `DESCRIPTION`. R-hub takes
one submission every five minutes.

**Windows, under R-devel.** Two things the suite leaned on differ there
**[verified]** (Windows, R-devel r90591;
[`2026-09-29-windows-followup-results.txt`](../evidence/2026-09-29-windows-followup-results.txt)):
- `gzcon()` on a file connection opened `"wb"` writes a gzip member whose
  trailer is zeroed, CRC and length alike, with 20 bytes more than
  `gzfile()` writes for the same input, which is correct. `webfakes`' httpbin
  builds `/gzip` that way, so nothing can unpack it, through the guard or
  on a bare handle ([`2026-09-29-windows-gzip-results.txt`](../evidence/2026-09-29-windows-gzip-results.txt)).
  The suite serves its own gzip body, written by `gzfile()`. Whether R-devel
  or Windows is at fault was not separated: R 4.6.0 on macOS writes a correct
  trailer.
- `system.time()` counts elapsed time in steps of 10 ms, about one
  `header_segments()` call on 64 KiB, so a ratio of single calls measured
  60 where the per-call ratio of repeated calls was 7.5, linear. The
  linear-time test times batches of repeated calls.

**Servers.**
- **The IP-SAN trap.** `webfakes`' certificate carries `IP Address:127.0.0.1`
  beside `DNS:localhost` **[verified]**, so `https://127.0.0.1:PORT/` verifies.
  It cannot show that rewriting the URL to an IP breaks TLS (INV-9's
  corollary). Use a `.invalid` name, or the two-vhost fixtures, which carry no
  IP SAN. `webfakes` also ships its CA's private key, so trust its `ca.crt` on
  test handles only.
- **`::1` needs `httpuv`.** `webfakes` builds civetweb without `USE_IPV6`
  **[sourced]**, and `serverSocket()` opens an `AF_INET` socket **[sourced]**.
  `httpuv`, which has IPv6 since 1.4.0, binds `::1`, and
  `connect_to = "v6pin.invalid::[::1]:"` reached it with `Host:
  v6pin.invalid:PORT` intact **[verified]** (matrix, Windows, probe 4e). The cost is `Rcpp`,
  `later`, `promises` and `R6` in `Suggests`, for the IPv6 case alone.
- **`serverSocket()` listens on every IPv4 interface** (`INADDR_ANY`), not only
  loopback **[sourced]** **[verified]**. An L3 listener can be reached from the
  network while it is open: keep it short-lived, and answer only with fixture
  bytes.

**Corpora.**
- **Each corpus carries its row count and checksum** (`ssrfr-v1.md` §7.2).
  The test that loads a corpus file first checks both against values committed
  beside it, so a truncated or emptied file fails instead of passing vacuously.
  `linklint` pins the 6,391-row IdnaTestV2 corpus this way **[sourced]**.
  `tools::sha256sum()` arrived in R 4.5.0 **[sourced]**; under the
  `R (>= 4.1.0)` floor, `tools::md5sum()` guards against accidental edits,
  which is the threat here.
  The manifest is `tests/testthat/fixtures/corpus-manifest.tsv`, rewritten
  by `scripts/corpus-manifest.R`.

### Hard limits

- **No fake DNS server is possible in R** — no UDP in base R, and `dns_servers`
  fails without c-ares. INV-5's rebinding property is proven by the counting
  mock, not by a rebinding server.
- **`webfakes` cannot bind `::1`**; `httpuv` can, which brings the IPv6 pin to
  L2 (Harness notes). Whether CRAN's and CI machines have a usable `::1` is
  **[assumption]**; gate on `curl_version()$ipv6` and on the bind succeeding.
  Docker 29.8 containers had `::1` on loopback, on the default bridge network
  and under `--network none`, and `httpuv` bound it in each Linux image of the
  matrix and on R-hub's Windows runner (probe 4e).
- **`webmockr` / `vcr` / `httptest2` cannot intercept raw `curl`** — they cover
  `crul`/`httr`/`httr2` only. Not usable for this package's transport tests.

---

## 8. Consumers

| Package | Status (2026-09-24) |
|---|---|
| `robotstxtr` | vendored matcher in `R/ssrf.R`, fetches with `httr2`; publishes the 17 reason codes in `ssrfr-v1.md` §6.5; extraction ticket `ROBO-mgumaoyf` closed with a pointer to `ssrfr`; no ticket tracks adopting `ssrfr` |
| `sitemapr` | vendored twin in `R/ssrf.R`, `httr2`; owns ADR-003, which it amended on 2026-07-25 to fail closed on malformed literals and to cover the three transition embeddings; `SITE-yeozymry` closed the same way |
| `mcptools` (Posit) | ships a guard it self-describes as "literal-only block, not a DNS-rebinding defense" — prospective consumer |

On that date neither existing consumer depended on `raddr` or `ssrfr`; on
2026-12-25 both use `ssrfr` on their `main`. Both call the guard
**once per redirect hop from their own loop**, and both are `R CMD check`-clean
offline. That forces the L0/L1/L2 layering and confirms the spec's §1.3: the guard
must support being called per hop by someone else's loop.

Neither has a switch that disables the guard, nor has `ssrfr`: a user names the
ranges to reopen (INV-14). *Amended 2026-12-25* (#41): both shipped a toggle when
this section was written, and dropped it for `fetch_allow_ranges`.

Positioning: `firesafety` (Posit) is the inbound web-security half for `fiery`.
`ssrfr` is the outbound half. Non-competing, and the cleanest available anchor.

---

## 9. Reproduction

Each script records its environment and expected output; run it with
`Rscript` from the repository root.

| Script | Covers |
|---|---|
| [`2026-09-24-dependency-probes.R`](../evidence/2026-09-24-dependency-probes.R) | `rurl`, `raddr` and `curl_parse_url()` facts (§1, §2) |
| [`2026-09-24-transport-probes.R`](../evidence/2026-09-24-transport-probes.R) | settable options, `dns_servers`, `nslookup()`, protocol exposure on the first and redirect hops, what libcurl dials for `0177.0.0.1`, the pinning primitives (failover, port-key fail-open, empty-field form), the proxy-environment hijack, `resolve` versus connection reuse, the `debugfunction` trace (§2.5, §3–§6) |
| [`2026-09-24-tls-pin-probes.R`](../evidence/2026-09-24-tls-pin-probes.R) | TLS under a pin and INV-9's three methods (§7) |
| [`2026-09-24-hermetic-test-probes.R`](../evidence/2026-09-24-hermetic-test-probes.R) | the L1–L3 mechanics, `maxfilesize`, timeouts, the raw listener, mocking the resolver, `webfakes` and `::1` (§5, §7) |
| [`2026-09-24-curl-callback-options.R`](../evidence/2026-09-24-curl-callback-options.R) | callback options R's `curl` can and cannot set (§6) |
| [`2026-09-24-r-http-clients.R`](../evidence/2026-09-24-r-http-clients.R) | reach of `curl`-based clients on CRAN; which clients accept a pin |
| [`2026-09-24-handle-option-probes.R`](../evidence/2026-09-24-handle-option-probes.R) | what a new handle already carries (Accept-Encoding, cookie engine, netrc), what `handle_reset()` restores, decoding versus `accept_encoding`, the shared DNS cache under `resolve` and `connect_to`, the empty-`HOST` form, `ipresolve` against a literal pin, HTTP/3 and `share` (§4.1, §4.2, §5) |
| [`2026-09-24-rurl-bundle-probes.R`](../evidence/2026-09-24-rurl-bundle-probes.R) | which `rurl` calls default `url_standard`, which knobs change components, `clean_url` and `resolve_url()` output, schemeless and scheme-relative grading (§2.1) |
| [`2026-09-24-proxy-probes.R`](../evidence/2026-09-24-proxy-probes.R) | the proxy variables libcurl reads per scheme, their neutralization, and what an HTTP or SOCKS proxy receives under a `connect_to` pin (§7; `ssrfr-v1.md` INV-10) |
| [`2026-09-24-test-harness-probes.R`](../evidence/2026-09-24-test-harness-probes.R) | the IPv6 pin through `httpuv`, two-vhost SNI, the resolve-time rule and the tripwires, L0 without I/O, the no-connect listener, protocols under `protocols_str`, skip reporting and `rcmdcheck` under CRAN's variables (§4.4, §7) |
| [`2026-09-24-idna-fallback.R`](../evidence/2026-09-24-idna-fallback.R) | hosts whose domain-to-ASCII fails, through `rurl` and `curl_parse_url()` (`ssrfr-v1.md` §5.0) |
| [`2026-09-24-content-fetches.R`](../evidence/2026-09-24-content-fetches.R) | `xml2` external DTDs and entities, `read_xml(url)`, `rurl`'s long-input error, libcurl's URL length limit (`ssrfr-v1.md` §5.3, §9, S5) |
| [`2026-09-24-oracle-metadata-miss.R`](../evidence/2026-09-24-oracle-metadata-miss.R) | `192.0.0.192` against `ipaddress` and a hand-rolled matcher (`ssrfr-v1.md` §5) |
| [`2026-09-25-embedding-kinds.R`](../evidence/2026-09-25-embedding-kinds.R) | the embedding kind `raddr` reports per form, and WireServer inside NAT64 and ISATAP (`ssrfr-v1.md` §5, gate 2) |
| [`2026-09-25-dot-segments.R`](../evidence/2026-09-25-dot-segments.R) | dot segments, `%2e` forms included, through `rurl`'s WHATWG serializer (§5, `path_as_is`) |
| [`2026-09-25-fullwidth-separators.R`](../evidence/2026-09-25-fullwidth-separators.R) | fullwidth `＃ ／ ？ ：` in a host through `rurl`'s verdict, host and serializer, then `curl_parse_url()` (§7; `ssrfr-v1.md` §4.1) |
| [`2026-09-25-parse-vectors.R`](../evidence/2026-09-25-parse-vectors.R) | generates the measured columns of the parse-vector corpus (`ssrfr-v1.md` §7 component 2) and the corpus manifest; opens a connection only to loopback (§7) |
| [`2026-09-25-platform-transport-probes.R`](../evidence/2026-09-25-platform-transport-probes.R) | platform-neutral re-run of the transport findings, one `ok`/`DIFFERS` row per probe: the `debugfunction` seam, key forms and the port-key fail-open, host-key mismatches, the bracketed IPv6 pin, failover, protocol exposure under `protocols_str` and the bitmask, redirect-hop protocols, connection reuse and the DNS cache, `maxfilesize`, the trace text (§4–§6) |
| [`2026-09-25-search-domain-probe.R`](../evidence/2026-09-25-search-domain-probe.R) | a single-label name under a DNS search list, with and without the trailing root dot, through `nslookup()` and libcurl (`ssrfr-v1.md` §5.0) |
| [`2026-09-25-linux-transport-matrix.sh`](../evidence/2026-09-25-linux-transport-matrix.sh) | runs the two scripts above on the host and in Docker on Ubuntu 22.04, Ubuntu 24.04 and Rocky 9 (both libcurl builds); its output is [`2026-09-25-linux-transport-results.txt`](../evidence/2026-09-25-linux-transport-results.txt) |
| [`2026-09-26-post-stop-reads.R`](../evidence/2026-09-26-post-stop-reads.R) | how much libcurl reads and decodes after a write callback records a stop and returns, per `buffersize`, reproduced with `curl` alone; run on the host and in the Docker images above, output in [`2026-09-26-post-stop-reads.txt`](../evidence/2026-09-26-post-stop-reads.txt) (§7) |
| [`2026-09-29-abort-post-stop-reads.R`](../evidence/2026-09-29-abort-post-stop-reads.R) | the same reads with the stop only recorded, with the write callback then invoking R's `abort` restart, and with a progress stop followed by an abort at the next delivery, under an `options(error = )` hook that quits; run on the host and in the Docker images above, output in [`2026-09-29-abort-post-stop-reads.txt`](../evidence/2026-09-29-abort-post-stop-reads.txt) (§7) |
| [`2026-09-29-windows-transport-wrapper.R`](../evidence/2026-09-29-windows-transport-wrapper.R) | a `testthat` file that runs the platform transport probes (twice: Schannel, then `CURL_SSL_BACKEND=openssl`), the progress/trace order probe, the post-stop reads probe and the revocation probe in `Rscript` subprocesses and prints their output, so an R-hub `R CMD check` on Windows carries it; output in [`2026-09-29-windows-transport-results.txt`](../evidence/2026-09-29-windows-transport-results.txt) (§4–§7) |
| [`2026-09-29-windows-https-probe.R`](../evidence/2026-09-29-windows-https-probe.R) | a `testthat` file for an R-hub Windows run: the corpus and certificate fixtures' CR bytes, a fetch through the guard with the fixture CA trusted, and the same fetch on a bare handle under each `ssl_options` value and under `CURL_SSL_BACKEND=openssl`; output in [`2026-09-29-windows-https-results.txt`](../evidence/2026-09-29-windows-https-results.txt) (§5, §7) |
| [`2026-09-29-windows-schannel-ca-probe.R`](../evidence/2026-09-29-windows-schannel-ca-probe.R) | the same fetch under Schannel with the CA file varied one way at a time, and public https through the guard; output in [`2026-09-29-windows-schannel-ca-results.txt`](../evidence/2026-09-29-windows-schannel-ca-results.txt) (§2.3, §5, §7) |
| [`2026-09-29-windows-gzip-probe.R`](../evidence/2026-09-29-windows-gzip-probe.R) | httpbin's `/gzip`, `/deflate` and `/get` through the guard on Windows, with the trace, and `/gzip` on a bare handle with and without decoding; output, with the two suite runs it rode in, in [`2026-09-29-windows-gzip-results.txt`](../evidence/2026-09-29-windows-gzip-results.txt) (§7) |
| [`2026-09-29-windows-followup-probe.R`](../evidence/2026-09-29-windows-followup-probe.R) | `gzcon()` and `gzfile()` writing the same bytes, checked by their gzip trailers, and `header_segments()` timed per call over sizes, each part in a child process under a time limit; output in [`2026-09-29-windows-followup-results.txt`](../evidence/2026-09-29-windows-followup-results.txt) (§7) |
| [`2026-09-29-revocation-probe.R`](../evidence/2026-09-29-revocation-probe.R) | which `ssl_options` bits a new handle carries on Windows, read off by behavior against a valid and a revoked Let's Encrypt test host; needs outbound HTTPS (§5) |
| [`2026-12-25-gzip-reader.R`](../evidence/2026-12-25-gzip-reader.R) | what `gzcon()` and `memDecompress()` do with a body a server chose: the calls that never return, what each says about damage, the cost and the memory of a step of unpacking, a CRC in R code; base R only (§5) |
| [`2026-12-25-nested-gzip.R`](../evidence/2026-12-25-nested-gzip.R) | the two bodies of #36 on a bare handle, their layers named in `Content-Encoding` or in `Transfer-Encoding`, with and without decoding; output on libcurl 7.81.0, 7.88.1, 8.14.1 and the Mac in [`2026-12-25-nested-gzip.txt`](../evidence/2026-12-25-nested-gzip.txt) (§5) |
| [`2026-12-25-rurl-cache-memory.R`](../evidence/2026-12-25-rurl-cache-memory.R) | the memory that checking 10,000 different URLs leaves in a session, by `rurl`'s `max_full_parse`, and the time a check takes; output with `rurl` 3.1.0 and its `main` of 2026-12-25 beside it (#32) |
| [`2026-12-25-stall-before-connect.R`](../evidence/2026-12-25-stall-before-connect.R) | what libcurl reports of an attempt whose process stood still until the time to connect was over: a timeout, no `Trying` line, no timer set; and which timers are set when a peer was dialed or a connection used again (§6; `ssrfr-v1.md` §6.6); output beside it |
| [`2026-12-25-transport-errors.R`](../evidence/2026-12-25-transport-errors.R) | the class and the text of curl's error for bad certificates and broken answers, and what of the server's words and the request the text repeats (`ssrfr-v1.md` §6.10); output beside it |
| [`2026-12-26-handshake-and-error-text.R`](../evidence/2026-12-26-handshake-and-error-text.R) | which of libcurl's timers are set, and what its trace says was sent, when a peer accepts a connection and never answers the TLS handshake (`ssrfr-v1.md` §2.5, #51); and how a transfer ends whose error text holds bytes that are not text (§6.6, #54); output with six versions of libcurl and on the Mac beside it |
| [`2026-12-29-rfc6052-positions.R`](../evidence/2026-12-29-rfc6052-positions.R) | the share of addresses that hold a provider endpoint's IPv4 address at a position of RFC 6052 §2.2 by chance (`ssrfr-v1.md` §5, gate 2) |

### Conformance results

The published results that `ssrfr-v1.md` §7 declares conformance by, with
the dependency versions of its component 4 (§4.3), are committed once per
release as `design/evidence/<YYYY-MM-DD>-conformance-results.txt`. The file
is generated, never hand-edited:

```sh
Rscript scripts/conformance-results.R [output]
```

It runs `tests/testthat/test-corpus.R` as
`testthat::test_local(filter = "corpus")` does and writes today's file, or
`output` if given. It exits 1, with the file still written and headed
`result: FAIL`, when a corpus test fails, errors, skips or asserts nothing
(`ssrfr-v1.md` §7.2), when a corpus file does not match its manifest, or when
a component 4 field cannot be read. Commit only a `result: PASS` file. On
Windows the run needs no `CURL_SSL_BACKEND` of its own since #59 (§7, Rules).

External sources for this file are in [`../references.md`](../references.md).

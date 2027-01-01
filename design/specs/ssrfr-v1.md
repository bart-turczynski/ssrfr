---
status: shipped
version: 1.7.0-draft
date: 2026-09-25
tracking: SSRF-xrlijlqq, SSRF-ibxdyzcy
---

# `ssrfr` v1 specification

This is `ssrfr`'s **single normative document**: what it is for, what it
guarantees, what it depends on, its primitives, its security invariants, its
reason codes, and how conformance is shown. RFC 2119 keywords apply.

It absorbed the former `ssrf-guard-spec.md` (`0.1.0-draft`, 2026-07-25) on
2026-09-24 (ADR 0003). Part I is the `ssrfr` contract. Part II is the security
contract that Part I cites: threat model, lifecycle, invariants, transport
requirements. §10 maps every section of the retired document to its home here.

| Document | Role |
|---|---|
| this file | **The contract.** Where anything else disagrees, this file wins and the other is a defect. |
| [`r-binding.md`](r-binding.md) | R and libcurl evidence: option names, verified transport behavior, test layers. States no policy of its own. |
| [`../adr/`](../adr/) | Why decisions were taken. Accepted ADRs are frozen; ADR 0003 records what in 0001 and 0002 is no longer accurate. |
| [`../evidence/`](../evidence/) | Committed probe scripts behind `[verified]` claims dated 2026-09-24 or later (§7.1). |

## Status markers

Only **[ratified]** text may be implemented against.

| Marker | Meaning |
|---|---|
| **[ratified]** | Accepted by the maintainer. |
| **[proposed]** | Recommended position awaiting ratification. None remains since 2027-01-01 (§8 item 41). *Amended 2027-01-01* (was "None remains since 2026-12-29 (§8 item 40)"), *2026-12-29* (was "None remains since 2026-12-26 (§8 item 39)"), *2026-12-26* (was "None remains since §8 item 37 closed on 2026-12-24"), *2026-12-24* (#16) and *2026-12-01* (was "One is pending: the 2026-11-17 hop record"; `SSRF-lejbcwtz`). |
| **[open]** | Undecided. |
| **[inherited]** | Carried from the retired guard spec and not separately ratified. None remains since §8 item 14 closed on 2026-09-24. |
| **[suspended]** | A ratified clause whose stated premise has since been found false. It is not implementable until re-ratified. The correction and a **[proposed]** replacement sit directly beside it. None remains since 2026-09-25. |

**Ratified 2026-09-24:** the gate set (§5), the reason-code mapping (§6.5), the
parse boundary (§4.1, §4.2), embedding evaluation (§5.2), limits and policy
fields (§5.3), and Part II, as answered in the v1 decision brief (fp brainstorm
`nftbfuli`; ADR 0004). **Ratified 2026-09-25:** the local research-note
findings proposed on 2026-09-24 (§8 item 23, `SSRF-nbcgyled`), with INV-10's rationale
corrected (ADR 0006). **Ratified 2026-09-25:** §8 items 25–31, by a
unanimous four-model vote during v1 planning (`SSRF-cnljaaek`; ADR 0007), and
items 32–33, two gaps a review of the implementation tickets found.
**Ratified 2026-09-29:** §8 item 34, the printable-ASCII wire string and
parsed host (§4.1, `SSRF-ljqshjmj`). **Ratified 2026-10-22:** the 2026-10-21
amendments to §2.3 and §6.6 (`SSRF-hotiouqk`), after a second opinion.
**Ratified 2026-11-01:** the 2026-10-31 amendment to §5 gate 5, admitting bare
`metadata` (`SSRF-figjvukt`). **Ratified 2026-11-02:** the 2026-11-02
amendment to §5.0, refusing a host with an empty label as `parse`
(`SSRF-qopriinc`). **Ratified 2026-11-05:** the 2026-11-05 amendment to
§5.3, the opt-in `truncate_body` (`SSRF-pnzhhlve`). **Ratified 2026-11-11:**
the 2026-11-11 amendment to §5.3, the opt-in `allow_downgrade`
(`SSRF-euaruryp`). **Ratified 2026-11-16:** the 2026-11-16 amendment to
§2.3, §5.0 and §5.3, provider endpoints reopened only by
`allow_provider_endpoints` (`SSRF-ntxhdswq`, ADR 0008). **Ratified
2026-11-19:** the 2026-11-17 hop record (§2.2, §2.5, §6.1, §6.8; §8 item 35,
`SSRF-lejbcwtz`), with the maintainer's revision of the query rule.
**Ratified 2026-12-01:** the hop record's `accept_encoding` field (§6.8; §8
item 36, `SSRF-odvnbocc`). **Ratified 2026-12-25:** the 2026-12-25 amendments
to §5.3, §6.6, §6.9, §6.10 and §14, one layer of gzip that `ssrfr` unpacks in
steps (§8 item 38, #36, ADR 0010). **Ratified 2026-12-26:** the 2026-12-26
additions (§8 item 39): the helper process for `https` on macOS and Windows
(§14.1, INV-10, §2.5, §4, §6.6; #59, ADR 0011), the R errors that end one hop of
a batch (§2.7, #64), the two cases of `protocol-error` that depend on libcurl's
version (§6.6, #63), and one passage in INV-5. **Ratified 2026-12-29:** the texts
added, corrected or clarified from 2026-12-25 to 2026-12-29 that §10 lists under
that date, and four additions (§2.3, §5.3, §6.4, §6.8; #86, #87, #89; #90).
**Ratified 2026-12-30:** §6.4's list of the fields of `detail` that keep their
name and what they report, in place of the 2026-12-29 addition there (#91).
**Ratified 2026-12-31:** an attempt at an IPv6 address without a socket fails over
on libcurl's own proof (§2.5, §6.6, §6.9, INV-5; #61). **Ratified 2027-01-01:**
Mozilla's list of root certificates, brought by `ssrfr`, is the standard list on
macOS (§14.1; §8 item 41, #97, ADR 0012).
The transport findings are verified on macOS, Linux and Windows (§8 items 6
and 7 closed; on Windows 2026-09-29, `SSRF-fjgfnaaq`). The suite ran there
without a failure on 2026-09-30 but skipped the two `SIGINT` tests, and under
Schannel the fixture-CA tests too, so under §7.2 Windows has not shown
conformance yet. *Amended 2026-09-30* (was "Windows is outstanding under §8
item 6, a v1 release blocker"; `SSRF-bsygustw`).

**Evidence tags.** **[verified]** was tested empirically; **[sourced]** cites
external evidence; **[assumption]** is neither. A tag is promoted only with new
evidence. Probe scripts are in [`../evidence/`](../evidence/) and source
citations in [`../references.md`](../references.md); §7.1 makes committing that
base a requirement.

---

# Part I — the `ssrfr` contract

## 0. Foundations **[ratified]**

**S1 — Purpose.** `ssrfr` prevents server-side R applications from issuing
outbound requests to network targets prohibited by policy, when any input
influencing the request may be attacker-controlled.

The widening to *any input* is deliberate. The initial URL is one input among
several: the link graph, the redirect chain, and host or port components
assembled from separate inputs all qualify. A crawler that fetches a hostile page
which redirects into the operator's intranet is squarely in scope, and that case
is the one `ssrfr`'s first consumers actually face.

**S2 — Security boundary.** Only the guarded fetch — resolution, validation of
every resolved address, and a pin to a validated address — is an SSRF defense.
Structural classification (L0) and resolved checking (L1) are inspection layers.
L1's guarantee holds only at the instant of the check; if the caller subsequently
fetches by hostname, it guarantees nothing.

**S3 — Stack role.** `ssrfr` consumes address and URL facts from the stack and
owns security policy, refusal semantics, per-hop revalidation, pinning, and
conformance evidence. The host it acts on MUST derive from a parse that agrees
with what the transport will dial (INV-1), and that parse standard is fixed
internally and is not caller-configurable.

**S4 — Transparency rule.** Facts are preserved in full for trusted operators:
every resolved address, every predicate that fired, every hop, the parse result,
and the pin actually used. Results exposed to untrusted callers are minimized.
Shape minimization is a **MUST**; timing resistance is a **SHOULD** with a
documented limitation (§6.4).

This is the stack's established "facts and transparency over protective
interpretation" principle, made precise for a security library: **transparency
governs reporting; fail-closed governs the gate.** The two do not conflict once
reporting and deciding are separate layers. "Undecodable" is a fact the
classifier reports; "therefore refuse" is a policy the gate applies.

**S5 — Non-goals.** `ssrfr` is not egress control and does not replace firewalls,
VPC boundaries, or IMDSv2-style hardening. It does not protect callers who reach
around the guarded path, and it cannot secure R's unguarded primitives
(`download.file()`, `url()`, `readLines()`, and direct `curl` use), nor the
packages that read URLs through them: `jsonlite::fromJSON(url)` reaches `url()`
and `data.table::fread(url)` reaches `download.file()` **[verified]**
(`design/evidence/2026-09-24-r-http-clients.R`).
`xml2::read_xml(url)` and `read_html(url)` belong to the same list: they open the
URL with `curl::curl()`, or `url()` without `curl` **[verified]**
(`design/evidence/2026-09-24-content-fetches.R`). So do the `curl`
command-line tool, whether run through `system()` or as
`download.file(method = "curl")`, which also reads the user's `~/.curlrc`;
libcurl itself does not read that file. `ssrfr` therefore offers no "equivalent
`curl` command" helper. *Ratified 2026-09-25* (`SSRF-qttneqxp`). It is not a
general-purpose URL parser or validator. DNS integrity is out of scope: a
compromised resolver defeats it, and `ssrfr` cannot pin its own resolver because
`dns_servers` requires a c-ares build. Inbound request security is a different
problem.

**S6 — Consolidation is the migration path, not the purpose.** The duplicated
matchers in `robotstxtr` and `sitemapr` are `ssrfr`'s first consumers and its
evidence of demand. Their published reason-code vocabulary is a compatibility
obligation (§6.5). Neither is the reason the package exists. They migrate
straight to the guarded fetch, calling `ssrf_prepare_hop()` and `ssrf_fetch()`
from their own loops once L2 ships; `ssrfr` ships no L0 compatibility adapter
for their vendored matchers, which would keep an L0 check running as a gate
(§1.1). Each consumer tracks its migration in its own repository. *Ratified
2026-09-25* (§8 item 31, `SSRF-cnljaaek`, ADR 0007).

---

## 1. Layer contracts **[ratified]**

| Layer | I/O | Returns | Guarantee |
|---|---|---|---|
| **L0** structural | none | classification facts | the host/scheme is not *self-evidently* prohibited. **Not a defense.** |
| **L1** resolved | DNS | the resolved address set with per-address classification | every address this host resolved to at check time was **classified**; prohibited and indeterminate outcomes are preserved per address |
| **L2** guarded | DNS + TCP | a refusal or a binding (§2) | the connection went to an address that was validated |

*Clarified 2026-09-24:* "every address this host resolved to" means every
address the single resolver call returned. That set is shaped by the hosts file
(not on Linux, where the root dot of an absolute name keeps it from matching;
*noted 2026-12-26, ratified 2026-12-29*, #58), the name-service configuration and
address-selection filtering; `ssrfr` does not
claim it is every record the zone publishes (INV-4).

The layers MUST be exposed as distinct layers. Collapsing them is
the defect described in `CVE-2026-41488`, whose
advisory names the anti-pattern: *"validate-then-fetch with separate DNS
resolution."* **[sourced]**

### 1.1 L0 is a reporter, not a gate

L0 MUST return a classification, not a verdict. Names implying a security
decision — `is_safe()`, `check()`, `validate()` — are **non-conforming**.
Implementations MUST document L0 as a fast pre-filter and
configuration-linting aid.

The primary reason is that **L0 does not answer that question at all.** It
reports what a host string is, in the same way `raddr` reports what an address
literal is. Naming it as a gate misdescribes its return type, and a two-state
verdict flag cannot express indeterminacy — the defect that caused the revert of
`a978f8d`. A secondary reason is that the name is dangerous: a caller who
believes L0 is the defense has an SSRF vulnerability. One maintainer of a mature
implementation refuses to ship an L0-equivalent at all — *"the checking and
fetching have to happen in a single step"* **[sourced]** — an objection answered
by naming and documentation, not by denying the layer exists.

A derived convenience boolean is permitted at L0 only, for configuration linting,
provided it is documented as derived and is not the primary return.

### 1.2 L1 exposes no roll-up

L1 MUST NOT return a summary "all permitted" boolean as its primary result. Such
a value asserts a permission that is stale the instant it returns, and reads as
authorization. L1 returns evidence: the address set and each address's
classification. Any aggregate field, if present, MUST be documented as derived
and MUST NOT be usable as an authorization token.

### 1.3 L2 must work inside someone else's loop

Callers with their own redirect loops and per-hop policy MUST be able to invoke
L2 per hop. All three known consumers run their own loops. An implementation that
only offers "we own the fetch" is non-conforming.

---

## 2. The decision primitive **[ratified]**

### 2.1 The question `ssrfr` answers

> For this URL, at this redirect hop, under this policy: produce either a refusal
> with reasons, or the exact connection binding that may be used.

There is **no standalone "allowed to fetch" boolean at L2.** The only positive L2
outcome is a binding that the guarded transport consumes.

**Rationale.** A verdict of "allowed" that does not carry the destination leaves
the caller holding a hostname, and resolve-then-fetch-by-hostname is the
anti-pattern named in `CVE-2026-41488`. A boolean L2 result hands every caller the
vulnerability as the path of least resistance and then relies on documentation to
talk them out of it — the failure mode behind two-thirds of the surveyed CVEs.
Returning connect material makes the anti-pattern unreachable rather than merely
discouraged. This is the same design move as `connect_to = "HOST::IP:"`
(`r-binding.md` §4.2): design the hazard out instead of guarding against it.

### 2.2 Shape

*Amended 2026-12-18* (SSRF-spredjia). §6.9 defines optional private
diagnostic variants of the two primitives below.

```
L0 / L1 inspection            → facts, no security verdict
ssrf_prepare_hop(url, policy, request = NULL, from = NULL)
                              → refusal  OR  opaque binding
ssrf_fetch(binding)           → response  OR  operational failure
                                OR  refusal, `redirect-limit` only (§12 step 13)
```

A redirect past the chain's budget is a policy decision, not a transport fault, so
`ssrf_fetch()` returns it as a refusal with code `redirect-limit` (§6.5, §8 item
33) rather than as a response. *Amended 2026-09-27* (was "→ response";
`SSRF-fvtqbanc`).

`ssrf_fetch()` takes **one** argument. There is no URL parameter and no header,
method, or body parameter, so there is no substitution surface.

**The response owns nothing.** `ssrf_fetch()` reads and decodes the
whole body within `max_response_size` and `total_timeout` before it returns, and
the connection is closed (§14, no reuse). The response is a plain R value —
status, response headers, decoded body — holding no handle, connection or file,
so the caller has nothing to close. The transport facts stay on the spent
binding (§2.5). Streaming the body or writing it to a file is beyond v1.
The one exception to a whole body is §5.3's opt-in `truncate_body`: a 2xx
body over `max_response_size` then comes back cut at the limit, and the
response says so. *Amended 2026-11-05* (maintainer decision of 2026-11-05,
`SSRF-pnzhhlve`).

The response's `print` and `format` methods show the status, the media type
without its parameters, and the decoded body size. They show no body and no
other response header value; the body is read through an accessor. A fetched
body is attacker-chosen: it can carry terminal control sequences, secrets or
megabytes, and a printed response ends up in application logs. *Ratified
2026-09-25* (§8 item 28, `SSRF-cnljaaek`).

No `ssrfr` `print` or `format` method, error, warning, message or diagnostic
shows a URL's query text. A URL renders with its query replaced by
`?<query withheld>`, without its fragment, and without userinfo (§2.3); the
`url` field of a binding, refusal, failure or inspection keeps its query,
and fetching always uses the full URL. A query can carry an OAuth `code`, a
presigned signature or a magic-link token, and printed objects end up in
application logs. *Ratified 2026-11-19* (§8 item 35), for every rendering
from 2026-12-01 (`SSRF-cihouhkl`).

**The loop helper.** `ssrf_fetch_chain(url, policy, request)` follows a
redirect chain for a caller without a loop of its own. It is built only on
`ssrf_prepare_hop()` and `ssrf_fetch()`, calling them exactly as a caller's
loop would, and it takes no argument those two do not. It returns what the
chain's last call returned: the final response, or the refusal or operational
failure that ended the chain. It follows only a followed redirect (§2.3). §1.3
still holds: the per-hop primitives stay public, and the helper adds no
capability they lack. Its purpose is §9's path of least resistance for plumber
endpoints, Shiny apps and webhook receivers, which otherwise hand-roll a loop
or skip the guard. *Ratified 2026-09-25* (§8 item 25, `SSRF-cnljaaek`).

**The chain of hop records.** **[ratified]** The helper returns the chain
it walked only when the caller asks for it, through one new argument,
`records`, default `FALSE`, and a second, `record_query`, that only shapes
the records (§6.8): `ssrf_fetch_chain(url, policy, request, records = FALSE,
record_query = c("omit", "include_sensitive"))`. Under the default the helper
returns exactly what it returns today,
the chain's last outcome with nothing attached, so `identical()`, `str()`,
`dput()` and `serialize()` see no change. Under `records = TRUE` it returns a
list of class `ssrfr_chain_result` with two fields: `result`, that same last
outcome, unchanged, and `chain`, the hop records (§6.8), first hop first, one
for every hop it prepared, each built by the exported `ssrf_hop_record()`
from that hop's binding, if one was made, and its outcome. The chain is
operator detail under §6.4 and INV-12: it names every hop's pin, attempts and
URL, internal addresses included where `allow_ranges` opened them, so an
application passes on `result` alone, projected with `ssrf_public_reason()`
where it is a refusal or failure, and never `chain` or the whole list.
`ssrf_hop_record()` adds no capability: it reads what a spent binding and an
outcome already hold, so a caller's own loop builds the same records by
calling it per hop.

This amends three sentences of the ratified paragraph above: "It is built
only on `ssrf_prepare_hop()` and `ssrf_fetch()`" gains `ssrf_hop_record()`;
"it takes no argument those two do not" gains the exceptions of `records`
and `record_query`; "It returns what the chain's last call returned" gains
"or, under `records = TRUE`, that value and the chain of hop records". The
ratified "The transport facts stay on the spent binding (§2.5)" is not
amended: no response, refusal or failure carries a record, and the records
are a separate value the caller asked for. Two alternatives were declined:
the chain as an attribute `chain` of the returned value, since a successful
response has no public projection and applications hand it on (`plumber`'s
RDS serializer, `saveRDS()`, `dput()`, `str()`) with every hop's pin,
attempts and intermediate URLs; and no change to the helper, which leaves
its callers without the chain. *Proposed 2026-11-17, ratified 2026-11-19*
(§8 item 35, `SSRF-lejbcwtz`).

**A batch [ratified].** `ssrf_fetch_batch()` spends several bindings in one
call (§2.7). *Amended 2026-12-24* (#16).

**Private response capture [ratified].** A trusted operator may instead
spend one binding with `ssrf_fetch_private()` and extract one component
with `ssrf_extract_sensitive()` (§6.10). *Amended 2026-12-18.*

### 2.3 What a binding contains, and what enters at `prepare`

**Security identity** — what was authorized:

- the canonical origin: scheme, hostname, port, **excluding userinfo**
  (INV-8 requires credentials to be droppable, so they MUST NOT be part of the
  origin). A binding does hold the credentials of its request: its headers and,
  under `allow_userinfo = TRUE`, the userinfo in `binding$url`, which printing
  withholds (*clarified 2026-12-26, ratified 2026-12-29*, #58; was "MUST NOT be
  capturable in a binding")
- the policy and hop context under which evaluation occurred
- the validated address set, and the selected pinned address
- the TLS verification settings, which MUST remain bound to the hostname (INV-9)

Two origins are the same when their schemes are equal, their hosts are equal and
their effective ports are equal. This is the equality INV-8 and §2.6 apply.
*Ratified 2026-09-25* (`SSRF-qttneqxp`); how two hosts are compared is
*proposed and ratified 2026-12-29* (§8 item 40, #76; was "equal after §5.0's hostname normalization
(IDNA A-label, ASCII-lowercased, one trailing root dot removed)", with
`example.com.:443` as an example of the same origin):

- **A name** is compared as its IDNA A-label, ASCII-lowercased, with a trailing
  root dot kept. So `EXAMPLE.com` and `example.com` are one host, while
  `example.com` and `example.com.` are two, whichever of them redirects to the
  other. The names compared are those of the parsed host, so a last dot written
  `%2E` or `。` (U+3002) is that same dot.
- **An address literal** is compared by value (INV-3). The parse leaves no dot
  behind one: `10.0.0.1.` is the host `10.0.0.1`. `[::ffff:8.8.8.8]` and `8.8.8.8`
  are two hosts: one is an IPv6 address, the other an IPv4 address. *Added and
  ratified 2026-12-29* (the last sentence; #86).
- A name and an address literal are never the same host. A host that cannot be
  read (INV-11) is the same as none, itself included.
- **The effective port** is unchanged: an omitted port counts as the scheme's
  default, so `https://example.com` and `https://EXAMPLE.com:443` are one origin.

The dot counts in this comparison and nowhere else. The hostname rules of a
policy (§5.0), the DNS question (§5.0) and the pin (INV-6) treat both spellings
as they did before. Reason: RFC 9110 §4.3.1 calls two origins distinct when their
hosts differ, and §4.2.3 normalizes the case and the default port, not the dot;
the URL Standard §3.1 calls the two names not equivalent and typically treated as
distinct; the `Host` field a server receives differs too.

**Request data** — carried, not authorized:

- the exact sanitized URL `ssrf_fetch()` will request, including path and query
- the sanitized request plan: method, headers, body

The sanitized URL carries no fragment. A fragment is not part of
the target URI (RFC 9110 §7.1) and is never sent, so `prepare` removes it, from a
first-hop URL and a resolved `Location` alike, before serializing the string
libcurl parses (§4.2). The fragment inheritance RFC 9110 §10.2.2 asks of a user
agent changes only the reference, never the target URI, and `ssrfr` does not
perform it.

The URL is exact as handed to libcurl. libcurl 8.14.1 leaves out an empty query
when it writes the request line: for `http://example.com/x?` it asks for `/x`.
Other versions tried, before and after it, ask for `/x?`. Host and path are the
same either way, so `ssrfr` accepts both. *Added and ratified 2026-12-29* (#79).

Binding the full URL closes the substitution surface. The path is not an
independently authorized network target: for `http`/`https` it cannot be one, and
the CRLF-in-selector chain that reaches Redis is a `gopher://` property removed by
scheme allowlisting.

#### The request plan is an input to `prepare`, never to `fetch` **[ratified]**

INV-8 requires dropping `Authorization`, `Cookie`, and any caller-supplied header
or body carrying a secret on a cross-origin redirect. Redirect semantics also
transform the method and body for some status/method combinations. **None of that
is expressible if the binding carries only a URL** — the invariant would have
nothing to act on. And adding headers as extra `ssrf_fetch()` arguments would
recreate exactly the substitution surface §2.1 exists to remove.

A GET-only v1 does not avoid the problem. `ssrfr` owns the transport, so it owns
the User-Agent (§5.3); headers exist by necessity from the first request.

So the request plan enters at `prepare`. The guard evaluates it as part of the hop
decision — userinfo rejection, credential-bearing headers, method and body
transformation for the status code — and the binding carries the **sanitized**
plan. The credential drop becomes a recorded fact inside the binding rather than a
side effect of the fetch, which is what makes it auditable under S4.

**Consequence: a binding may contain secrets.** Its `print` and `format` methods
MUST redact credential-bearing fields, and §2.4's limits on opacity apply with
more force, not less. The same holds for every refusal,
operational failure and R condition `ssrfr` produces: none quotes userinfo, a
request-plan header value or body, or the value of an ambient proxy setting it
neutralized (INV-10), and a URL in one is rendered without userinfo and with
its query withheld (§2.2). *Amended 2026-12-01* (was "…rendered without
userinfo"; `SSRF-cihouhkl`).

This does not reopen §3.1. A request plan is not URL components; the URL remains a
single string that `ssrfr` parses.

**Redirect status is transport-derived, not caller-asserted.** `ssrf_fetch()`
records the transport-observed response status on the binding as it invalidates
fetchability. On the next hop, `prepare` derives the redirect transformation from
that recorded status. A caller-supplied `status` argument does not exist: accepting
one would let a caller accidentally or deliberately select replay semantics that
the response did not authorize.

The previous binding MUST be spent, MUST record a successful HTTP response, and
MUST record a status that `ssrfr` follows as a redirect before it is accepted as
`from`. Passing an unspent binding, a binding whose fetch failed, or a binding
whose response is not a followed redirect is an operational error.

A recorded status does not by itself mean a successful response. A binding
also records the status of a fetch that ended without one: a 3xx refused as
`redirect-limit` (§12 step 13), a body that passed a size limit or could not
be unpacked (§6.6), and a response whose time ran out only at the last look at
the clock. Success is recorded separately, and only a binding that records it is
accepted as `from`, so none of these is, whatever its status.
*Amended 2026-10-21* (`SSRF-hotiouqk`) *and 2026-12-25* (#40). A 2xx body that §5.3's `truncate_body` returns
cut at the limit is a response, and its binding records success; a 2xx is
never a followed redirect, so it is not accepted as `from` either. *Amended
2026-11-05* (`SSRF-pnzhhlve`).

A response is a *followed redirect* when its status is 301, 302,
303, 307 or 308 (the Fetch Standard's redirect statuses) and it carries exactly
one `Location` field line. A redirect status without `Location` is a final
response, as in Fetch, so its binding is not accepted as `from`. More than one
`Location` field line is `protocol-error` (§6.6). No other 3xx status is
followed.

Once the chain's redirect budget is spent, including under `max_redirects = 0`,
every 3xx response refuses as `redirect-limit`, whether or not it carries
`Location` and whether or not its status is one `ssrfr` follows: a `304` or a
`Location`-less `302` is then a refusal, not a final response. While budget
remains, the rule above applies. This is §5.3's "refuse any 3xx" read
literally, as the OWASP sources behind it intend; a caller that expects a `304`
raises `max_redirects`. *Ratified 2026-09-25* (§8 item 33, `SSRF-cnljaaek`
review).

The deterministic v1 transformation is:

| Status | Next-hop method and body |
|---|---|
| 301 or 302 | `POST` becomes `GET` and its body is dropped; every other method is preserved with its body, subject to the cross-origin rule below |
| 303 | `HEAD` remains `HEAD`; every other method becomes `GET`; the body is dropped |
| 307 or 308 | method and body are preserved, subject to the cross-origin rule below |

This is the behavior `ssrfr` chooses from RFC 9110 §15.4. The RFC permits, rather
than requires, the historical POST-to-GET transformation for 301 and 302; 307 and
308 prohibit changing the method during automatic redirection. Methods are compared
byte for byte (RFC 9110 §9.1), so `post` is not `POST`.

**A body that cannot go along stops the hop.** *Proposed and ratified
2026-12-29* (§8 item 40, #77; was "a
cross-origin 307 or 308 therefore sends the preserved method with neither the body
nor a nominated `Content-Type`"). A redirect hop refuses as `redirect-body` (§6.5)
when all three of these hold:

1. the hop goes to another origin than the previous hop's;
2. the plan of the previous hop has a body;
3. the status keeps the method: it is 307 or 308, or it is 301 or 302 and the
   method is not `POST`.

A plan has a body when its `body` is not `NULL`. An empty body, of no bytes, is a
body and stops the hop like any other. A 303 stops no hop, not even one whose
method is `GET` already: it asks for a new `GET` in place of the request (RFC
9110 §15.4.4), not for the request again. So every case is one of these:

| Status, and method of the previous hop | Same origin | Another origin, plan without a body | Another origin, plan with a body |
|---|---|---|---|
| 301 or 302, `POST` | `GET`, no body | `GET`, no body | `GET`, no body |
| 301 or 302, any other method | same method, the body if there is one | same method, no body | refused, `redirect-body` |
| 303, `HEAD` | `HEAD`, no body | `HEAD`, no body | cannot occur: a `HEAD` plan has no body |
| 303, any other method | `GET`, no body | `GET`, no body | `GET`, no body |
| 307 or 308, any method | same method, the body if there is one | same method, no body | refused, `redirect-body` |

The refusal is the last check that needs no lookup. The errors and refusals that
came before a lookup keep their order and their codes: steps 1 to 5 of §12, then
the check of the inherited plan under this hop's policy (an error, §2.5), then
step 6 and, for an address literal, step 8. Only a hop that passes all of them is
refused as `redirect-body`, and then no name is looked up. The refusal names the
host, no address, and the step 7 it stops short of; its check is `redirect`. As
for any refusal at `prepare` there is no binding, so a hop record of it has no
`redirect` (§6.8), and `from` stays referenceable (§2.5). No policy field and no
nomination admits such a hop. A caller that wants the body to go to the new
address starts a new chain there, with a request of its own.

Reason: the body may hold a secret, so it stays (below). What would be left is not
the request the caller made: RFC 9110 §15.4 has a client send the original request
again with a list of changes, and leaving out the content while keeping the method
is not among them; the Fetch Standard §4.5 stops with a network error when it
cannot send the body again.

**The fields that describe a body go with it.** This holds for a 303, for a `POST`
after a 301 or 302, and for every hop to another origin, and for no other hop: a
hop to the same origin that keeps the method keeps its plan whole, these fields
included, even when the plan has no body. A hop it holds for MUST drop each of
these fields, nominated or not, whether or not the previous plan had a body, and
whatever the new method is, a `GET` after a 303 included:
`Content-Type`, `Content-Encoding`, `Content-Language`, `Content-Location`,
`Content-Length` (the transport's own, never in a plan), `Content-Range`,
`Content-Disposition`, `Content-MD5`, `Digest`, `Content-Digest`, `Repr-Digest`
and `Last-Modified`. No other field is dropped for this reason. *Proposed
and ratified 2026-12-29* (§8 item 40, #78; was "fields describing that body (`Content-Type`,
`Content-Encoding`, `Content-Language`, `Content-Length`, and the other
content-specific fields RFC 9110 §15.4 names)"): the list is written out, and
`Content-MD5` is on it, which RFC 2616 §14.15 defines as a digest of the
entity-body. RFC 9110 §15.4 gives its own list as "including (but not limited
to)" and names `Digest`, a field of the same kind. Not on the list: `ETag`, which
describes a response, and `Want-Digest`, `Want-Content-Digest` and
`Want-Repr-Digest`, which ask for something in the response.

**On a redirect hop the request plan is inherited, not re-supplied.** Exactly one
of `request` and `from` is required. `request` supplies the first-hop plan and
MUST NOT be passed together with `from`; `from` supplies the previous binding's
plan and transport-observed status. This is not ergonomics: allowing a caller to
restate the plan on a redirect hop would let them re-add the credentials the
previous hop had just stripped, which is INV-8 defeated by the caller with no
error raised.

**Sensitivity is an allowlist of carryable headers, not a denylist of secrets.**
`ssrfr` cannot infer which of `X-Api-Key` or `X-Internal-Token` holds a secret.
Therefore every caller-supplied header and the body are treated as sensitive and
dropped cross-origin by default. The first-hop request plan MAY nominate specific
headers as safe to carry; nomination is an explicit assertion by the application
that the field contains no credential or origin-scoped secret.

`Authorization`, `Proxy-Authorization`, and `Cookie` are permanently
non-carryable, case-insensitively, and nomination MUST NOT override that rule. A
body is also non-carryable across origins in v1: a hop whose method needs it is
refused (above). Transport-controlled routing and
framing fields MUST NOT be accepted as caller-supplied headers at all, matched
case-insensitively: `Host`, `Connection`, `Proxy-Connection`, `Keep-Alive`,
`Transfer-Encoding`, `TE`, `Trailer`, `Upgrade`, `Content-Length`,
`Accept-Encoding` (the transport sets it, to what §5.3 accepts),
`User-Agent` (the policy sets it, §5.3; *listed 2026-12-26, ratified 2026-12-29*,
#58) and
`Expect` (the transport suppresses it: under `100-continue` a `417` makes libcurl
send the request a second time, against §2.5), plus any name beginning with `:`
(HTTP/2 and HTTP/3 pseudo-headers). *Amended 2026-09-26* (`Expect` added;
`SSRF-rgcijatt`). A caller-supplied
field whose name is not a valid RFC 9110 token, or whose value contains CR, LF, or
NUL, is refused rather than sanitized. So is a value that is not text (§3.1),
unless the caller marked it as bytes, which are sent as they are; names and values
are searched byte by byte, whatever their encoding. *Amended 2026-12-25, ratified
2026-12-29* (the last sentence; #45). Violations are operational errors raised at
`prepare`. These fixed rules cover protocol-defined credentials and routing
integrity; the carry allowlist handles unknown application fields without
pretending that `ssrfr` can identify every secret-bearing name.

Metadata-service request markers are refused at `prepare` the same
way, unless the policy's `allow_provider_endpoints` names a provider endpoint
(§5.0, §5.3; *amended 2026-11-16*, was an exact `allow_ranges` entry,
`SSRF-ntxhdswq`):
`Metadata`, `Metadata-Flavor`, `X-Google-Metadata-Request`,
`X-aws-ec2-metadata-token`, `X-aws-ec2-metadata-token-ttl-seconds`,
`X-aliyun-ecs-metadata-token`, `X-aliyun-ecs-metadata-token-ttl-seconds`,
`Metadata-Token` (Linode, Vultr), `Metadata-Token-Expiry-Seconds` (Linode) and
`X-Metadata-Token-Ttl-Seconds` (Huawei Cloud). They exist only to show a
metadata service that a request was meant for it. A name is admitted only when
current vendor documentation shows it sent to an endpoint in gate 2's table
(§5), and it matches exactly, case-insensitively; a header a vendor uses
elsewhere, such as Huawei's `X-Security-Token` for its public APIs or Azure App
Service's `X-IDENTITY-HEADER` for its local identity endpoint, does not qualify.
*Ratified 2026-09-25* (`SSRF-qttneqxp`). The
list cannot be complete: Oracle's marker is `Authorization: Bearer Oracle`, which
no header rule can refuse.

The inverse — metadata marking headers sensitive — inverts the failure mode:
forgetting to mark a header leaks it silently, whereas forgetting to nominate one
as carryable merely breaks a request, loudly. Relying only on "drop
`Authorization` and `Cookie`" is an enumerated denylist of secrets, and the
working token-replay PoC against the reference Ruby implementation succeeded
precisely because it replayed body, params, and custom headers that the
enumeration did not name (INV-8). The same argument INV-13 makes about address
ranges applies to unknown application header names.

Headers `ssrfr` defines as transport-owned and non-secret, such as the User-Agent,
are not caller-supplied and carry normally.

### 2.4 Opacity is ergonomic, not enforceable

A binding MUST resist casual detachment: accessor discipline, a class, locked
bindings. The specification MUST NOT claim more. R offers no sealed objects and no
capabilities, so a determined caller can reach inside. The value is that the wrong
thing becomes awkward, which is the path-of-least-resistance argument in §9 — not
that detachment is impossible.

### 2.5 Lifecycle: single-use publicly, failover internally

A binding has two independent capabilities, and invalidation removes only the
first:

| Capability | Meaning | Lifetime |
|---|---|---|
| **fetchable** | may be passed to `ssrf_fetch()` | single use |
| **referenceable** | may be passed as `from` to describe the previous hop | the life of the redirect chain |

Without that split, the single-use rule and the chain (§2.6) contradict each
other: a chain cannot be built from bindings that are destroyed by being used. A
spent binding remains readable — it supplies the base URL, the hop index, the
previous origin, the sanitized plan, and the transport-observed response status —
and carries no ability to open a connection.

- **`ssrf_fetch()` MUST invalidate fetchability on entry.** A second call MUST fail
  with an *operational* error, never a policy refusal — the caller did not violate
  policy, they reused a spent object.
- **Failover is not replay.** Retrying the next address from the already-validated
  set happens *inside* one `ssrf_fetch()` call, and is required because
  `connect_to` does not fail over (`r-binding.md` §4.3). Callers never observe it
  as a second use. Failover advances only after an attempt that
  ended before a connection was established, so no request byte reached any
  peer; an elapsed `connect_timeout` is such an attempt. A connection is
  established once its TLS handshake is done, so a peer that accepts and then
  leaves the handshake unanswered is no obstacle to the next address. libcurl
  says so in different words by version, so `ssrfr` takes an attempt that timed
  out on an open connection for such a one only when libcurl's `pretransfer`
  timer is 0, its trace shows no byte of the request and no byte of a response
  arrived (*clarified 2026-12-26, ratified 2026-12-29*, #51). An IPv6 address for
  which the system gives libcurl no socket, for whatever reason, was never dialed:
  a kernel without IPv6 is one, a shortage of files another. The next address
  follows when libcurl's trace proves it (§6.6; *added and ratified 2026-12-31*, #61). Every
  other outcome ends the fetch with its own cause (§6.6). `pin-mismatch` is never
  followed by another attempt: it means the pin did not hold, and a further attempt would
  open a further unvalidated connection. Attempts follow the order the resolver
  returned the addresses in (RFC 6724 destination selection); `ssrfr` does not
  interleave address families itself. *Ratified 2026-09-25* (`SSRF-qttneqxp`).
- **No retries.** `ssrf_fetch()` sends the request at most once;
  failover to another validated address after a failed connection is its only
  re-attempt. An application that retries calls `ssrf_prepare_hop()` again,
  which resolves and validates afresh; on a redirect hop it passes the same
  `from`, which stays referenceable. `total_timeout` bounds one pass down the
  chain; it does not count attempts the caller discarded.
- **A time limit of the caller's ends the call.** R raises an error when a limit
  the caller set with `setTimeLimit()` or `setSessionTimeLimit()` is reached.
  Like an interrupt, it is no outcome of the hop: it reaches the caller, every
  open connection is closed, and a binding that was being fetched stays spent.
  One that passes while libcurl reads what a server sent is acted on when libcurl
  is done with that. The one exception is a limit that a dependency catches
  itself. *Added 2026-12-25, ratified 2026-12-29* (#39).
- **A binding captures its policy by value** at prepare time. It therefore cannot
  be invalidated by a later policy change, because it holds no reference to one.
- **Per-hop policy, chain-scoped budgets.** On a redirect hop, the `policy`
  argument governs that hop's evaluation; that is what §1.3's per-hop policy
  means, and the caller could have supplied the same rules on the first hop
  anyway. The two chain budgets are not per-hop: `max_redirects` and
  `total_timeout` are fixed by the first hop's policy and inherited through
  `from`, together with the hop index and the time the chain has consumed. A
  redirect-hop policy that states a different `max_redirects` or `total_timeout`
  is an operational error, not a silent override, so a loop cannot extend its own
  budget mid-chain by rebuilding its policy object. `total_timeout` bounds the
  time spent inside the chain's `ssrfr` calls (resolution, connection, transfer,
  decoding), not the caller's own work between hops, nor a hop's waiting inside a
  batch (§2.7, *amended 2026-12-24*, #16); `connect_timeout` applies to
  each connection attempt. *Added 2026-12-26* (#59): `total_timeout` does not
  bound the start of the helper process either, which has a limit of its own
  (§14.1).
- **A wall-clock expiry SHOULD be set, with a short default.** This is
  **correctness, not security**: a stale binding still pins to an address that was
  validated, so using one late is not a bypass. It is a surprise, because the
  host's DNS answer may legitimately have moved since. v1 sets none (*recorded
  2026-12-26, ratified 2026-12-29*, #58): the application calls both `prepare` and the fetch, so it
  decides how old a binding may get, and the help says that one does not expire.

**What a spent binding records for its hop record.** **[ratified]** This
paragraph is the whole of the 2026-11-17 amendment to §2.5; the list above
is unchanged. A binding already holds, from `prepare`, its hop index, the URL it
requests, its origin and, on a redirect hop, the record of the redirect that
led to it: the previous hop, the status, whether the hop crossed an origin,
the method before and after (a character vector named `from` and `to`),
whether a body was dropped and the lowercase names of the fields dropped.
`ssrf_fetch()` adds the transport facts: the status, the pin it connected
to, each attempt as an address and how it ended, and the outcome, `response`
or the refusal code or failure cause. The hop record (§6.8) reads only
these, and one fact no binding records yet: whether the hop was an `https`
to `http` downgrade that §5.3's `allow_downgrade` admitted. `prepare` sets
it as a new top-level binding field, the logical `downgrade`: `TRUE` only
for such a hop, `FALSE` on every other hop, the first included. Without it,
a chain `https` → `http` → `https` ends on `https` and looks secure. The
flag inside the redirect record, which would leave it `NULL` rather than
`FALSE` on a first hop, was declined. *Proposed 2026-11-17, ratified
2026-11-19* (§8 item 35, `SSRF-lejbcwtz`).

### 2.6 The chain

`from = prev_binding` supplies four things at once:

1. the base URL for reference resolution (§3.2),
2. the hop index for the redirect budget,
3. both origins, which is what INV-8 needs to decide whether credentials
   cross an origin boundary,
4. the transport-observed response status that determines method transformation.

The first hop is the call with `from = NULL`, which requires an absolute URL.

On a redirect hop, `url` MUST be the `Location` value the previous response
carried, byte for byte, as `from` recorded it; any other value raises
`ssrfr_error_invalid_from`. A redirect goes where the server pointed, and the
caller cannot re-aim it: an application that wants a different URL starts a new
chain with `from = NULL`. *Amended 2026-09-27* (`SSRF-fvtqbanc`).

### 2.7 A batch of prepared hops **[ratified]**

*Ratified 2026-12-24* (§8 item 37, #16, ADR 0009). Implemented in #5.

```
ssrf_fetch_batch(hops, max_active)   → a list of outcomes, one for each hop
```

It fetches several prepared hops at once and returns when every one is done.
Each binding's outcome is one `ssrf_fetch()` could have returned for it alone,
under the same checks and limits. Both functions run on one engine, and what
this document says of `ssrf_fetch()` and its binding holds for each binding in
a batch. `ssrf_fetch()` itself still takes only a binding. The caller prepares
any redirect and passes it in a later batch.

- **Input.** `hops` is a list. An element is a fetchable binding, or a refusal
  or failure that `ssrf_prepare_hop()` returned, one whose `detail$step` is 1
  to 8 (§6.8). A refusal or failure comes back unchanged, connects to nothing and takes no slot. An empty list gives
  an empty list.
- **Cap.** `max_active` is the most hops fetched at one time: one whole number
  from 1 to 100, integer or double, with no default. It is checked even when
  nothing is to be fetched. 100 is the most `ssrfr` accepts, not a promise that
  the process has the resources for it.
- **Misuse.** The whole list is checked before any connection. Any other
  element, the same binding twice, or a bad `max_active` raises
  `ssrfr_error_invalid_argument`, and a spent binding raises
  `ssrfr_error_spent_binding`. A call that is wrong in both ways raises
  `ssrfr_error_spent_binding`, the more specific kind (§6.6). No binding is
  spent by any of these.
- **Spending.** Once the list passes, every binding in it is spent, those still
  waiting for a slot included.
- **Results.** They come back in the order of `hops`, with its names. The order
  in which hops are fetched is not promised.
- **Time.** A hop is charged against its chain's `total_timeout` from its own
  start to its own end, address failover included. Waiting for a slot is not
  charged, nor is waiting for the other hops to finish once it has ended. The
  clock is wall time, so it includes the moments R spends on the hops running
  beside it, and the time a gzip body waits because another is being unpacked
  (§5.3). No limit bounds the call as a whole.
- **Start.** A fetched binding's `state$started` says when its fetch started:
  the seconds from the call of the fetching function to the hop's own start,
  `NULL` until then. It is counted from the call so that a caller can add it to
  whatever clock it paces its requests by. The request is sent after it, once a
  connection is open, and before the hop's end, which is `state$started` plus the
  time the hop is charged. A gap that must hold between two requests is counted
  from that end. *Added 2026-12-25, ratified 2026-12-29* (#43).
- **The clock.** The time `ssrfr` measures, this one, `state$elapsed` and its own
  check of `total_timeout`, is read from R's clock, which follows the machine's.
  libcurl has clocks of its own, by which it ends an attempt at `connect_timeout`
  and, beside `ssrfr`, at `total_timeout`. When the machine's clock is set back,
  `ssrfr`'s stands still for one reading and goes on from there, so nothing
  measured before is taken back. A wait is not covered: R sleeps by the machine's
  clock on Linux and macOS, so a setback during one holds the fetch, and the batch
  it is in, for as long as the clock went back, past `total_timeout`. One set
  forward cannot be told from time that passed: a fetch then ends early, as
  `timeout`. *Added 2026-12-25, ratified 2026-12-29* (#43).
- **Independence.** A refusal, failure or limit in one hop does not stop or
  change another. Each connection attempt has its own handle and its own pool
  (INV-5, INV-6), and nothing one hop received is visible to another.
- **Interrupt.** An interrupt, a time limit of the caller's (§2.5) or an
  unexpected R error inside `ssrfr` closes every open connection and returns no
  outcomes. Every binding stays spent. *Added 2026-12-26* (#64): Two
  kinds of R error are exceptions. Each ends the hop whose transfer it came
  from, and the other hops go on. One in a callback that libcurl calls ends its
  hop as `protocol-error` with the check `callback-error`, unless a limit was
  reached before it, which then decides; when it cost the trace that shows the
  peer, it ends its hop as `pin-mismatch` with the check that §6.6 and INV-5
  give (`trace-error`, or `absent`). One elsewhere in the transfer step
  ends its hop as `pin-mismatch` with the check `no-transfer`.
- **Memory.** Every body is held until the call returns. The help page says so
  and advises modest batches.

The variants of §6.9 and §6.10 fetch one hop at a time. Lookups happen in
`ssrf_prepare_hop()`, before the batch, one at a time.

---

## 3. Input contract **[ratified]**

### 3.1 URL string, not components

`ssrf_prepare_hop()` accepts a URL string. A components form is **not** in v1.

OWASP advises applications not to accept complete URLs from users, and that
advice is correct at the *application* layer. `ssrfr` is not the application. By
the time the guard runs a URL exists on every real path: sitemaps contain URLs,
`Location` headers are URLs, webhook payloads carry URLs. Accepting components
would make `ssrfr` act on a host string it did not derive from the transport's
parser, violating INV-1's corollary at the front door. The application-layer
advice belongs in documentation, not in an API surface that weakens the
invariant. A components form is addable later without breaking this contract; the
reverse is not true.

**A URL is text.** A string whose bytes are not valid in the encoding it is
marked with, the session's when it has no mark, refuses as `parse`, and so does
one marked as bytes. It is not converted first: for a byte it can't convert, R
writes other characters, by version, session and platform, so what is checked and
fetched would be an address nobody gave. In a C session only ASCII is text without
a mark. The previous hop's URL and a `Location` (§3.2) are read by the same rule,
and a policy entry that breaks it is a construction error (§5.3). *Added
2026-12-25, ratified 2026-12-29* (#42, #44).

### 3.2 Relative references are resolved by `ssrfr`

`Location` headers are commonly relative. `ssrfr` resolves them against the base
carried by `from` (§2.6). Callers MUST NOT be required to resolve references
themselves.

**Not because doing so would be unsafe.** An absolute URL from a foreign resolver
would be safe to decide: `ssrfr` re-parses what it is given with the
transport-agreeing parser and pins to what it derived, so a bad resolver would
produce a crawl-correctness bug, not a bypass. A redirect hop still refuses it:
its `url` is the `Location` byte for byte (§2.6), so a pre-resolved URL raises
`ssrfr_error_invalid_from`. A relative reference passed without `from` gets a
`parse` refusal under INV-2, which is fail-closed. *Amended 2026-09-27* (was "A
caller who resolves a reference with a foreign resolver and passes the resulting
absolute URL is still safe: … A caller who passes the relative reference through
unresolved gets a `parse` refusal"; `SSRF-fvtqbanc`).

The reason is duplication. All three consumers follow redirects. If `ssrfr` does
not own reference resolution, each implements RFC 3986 §5.2 — or reaches for
`paste0()`, `xml2::url_absolute()`, or `httr::modify_url()`, three resolvers with
three answers for scheme-relative references like `Location: //evil.example/`.
That is the founding pathology of this package reproduced one layer up.

### 3.3 INV-1 corollary — merge, then re-parse

> Reference resolution MAY be performed by any conforming RFC 3986 §5.2
> implementation, because the merged result MUST then be re-parsed by the
> transport-agreeing parser before any security decision is taken. The merge
> chooses **which** URL is validated; it never determines **how** it is
> interpreted.

**[verified]** Transport-aligned reference resolution is not reachable through R's
`curl`: `curl_modify_url()` performs component substitution, not RFC 3986 §5
resolution — setting `path = "../up"` on `http://base.example/a/b/c` yields
`http://base.example/../up`, with no dot-segment merge — and `curl_parse_url()`
rejects a bare relative reference outright (*Bad scheme*). This corollary is what
licenses the merge to come from elsewhere: `rurl::resolve_url()`, which since
`rurl` 3.0.0 parses the reference under the selected standard before merging
**[verified]**, `design/evidence/2026-09-24-dependency-probes.R`.

### 3.4 INV-1 corollary — the address layer is downstream

The address layer MUST be fed the transport-agreeing parser's output, never raw
input. `curl_parse_url` resolves `0177.0.0.1` → `127.0.0.1` **[verified]**, so
the numeric-literal ambiguity is gone before address parsing begins. That
ordering is what makes address-layer delegation safe at all.

Canonicality is **not** the precondition. Both halves are load-bearing: correct
input source, and value-based matching over the expanded address (INV-3).

*Correction 2026-09-24:* the example first given here — that libcurl leaves
`fd00:0ec2::254` uncompressed — does not hold for `curl` 8.0.0 on libcurl 8.14.1,
where `curl_parse_url()` returns `[fd00:ec2::254]` **[verified]** (evidence
script, block 6). `[::ffff:127.0.0.1]` does survive unconverted. The conclusion
is unchanged: spellings vary by parser and version, so matching is by value.

Classifying the raw host directly is the refactor that silently reinstates the
verified `0177.0.0.1` bypass. It MUST have a test asserting it cannot happen.

---

## 4. Dependency contract **[ratified]**

`curl`, `rurl`, and `raddr` are hard dependencies. **`ssrfr` owns no parser and no
general address-classification tables.** It owns policy, refusal semantics,
per-hop revalidation, pinning, and conformance evidence.

`ssrfr` does own *policy data*: the built-in metadata hostname list, and the
provider-endpoint address table of §5, gate 2. Neither is IANA registry data, and
`raddr` assigns both to `ssrfr` (`raddr` `docs/architecture.md`, "Cloud-metadata
endpoint tables | `ssrfr`"). *Amended 2026-09-24* from "no classification
tables" (ADR 0004).

| Provider | Supplies |
|---|---|
| `curl` | transport, `curl_parse_url` (the parse libcurl acts on), `nslookup(multiple = TRUE)`, `connect_to` pinning |
| `rurl` | `safe_parse_url(url_standard = "whatwg")`, parse status and verdicts (INV-2), `resolve_url()` (RFC 3986 §5.2 + canonicalization), IDNA via `punycoder` |
| `raddr` | address parsing, `addr_global_reachability()`, `addr_embeddings()`, `addr_within_any()`, IANA registry snapshots |

*Added 2026-12-26* (#59): `processx` (>= 3.9.0) is a hard dependency too. It
starts the helper process and supplies the pipes to it (§14.1). It parses and
classifies nothing. 3.9.0 is the first release that reads bytes from a pipe.

As of 2026-09-24 all three are on CRAN: `rurl` 3.0.1 (2026-09-09) and `raddr`
0.1.2 (2026-09-21) **[verified]**. Minimum versions: `rurl (>= 3.1.0)`, the
first release whose diagnostics report an `xn--` label that is not a genuine
A-label (§5.0), and `raddr (>= 0.1.2)`, its first published release. `rurl`
3.0.0 was the first with the parser in-tree, the layered verdicts §4.2 gates
on and standard-aware `resolve_url()`. *Amended 2026-10-02* (was
`rurl (>= 3.0.0)`; `rurl` 3.1.0 reached CRAN that day; `SSRF-imtdxdym`).
`url_standard` still defaults to `NULL` in `rurl` 3.0.0, so `ssrfr` MUST pass
`url_standard = "whatwg"` on every call **[verified]** (`rurl` `R/verdicts.R`,
`R/resolve.R`).

### 4.1 Why delegation rather than vendoring

`raddr` already implements what a vendored classifier would have to reinvent: a
positive routability predicate driven by IANA registry layers, returning `TRUE` /
`FALSE` / **`NA`**, with decoders for the three embedding forms ADR 0001 §2.3
identified as missing from the inherited matcher — RFC 6052 (NAT64), RFC 3056
(6to4), RFC 4380 (Teredo). Its own documentation states the layer contract this
specification requires: *"It is a fact, not a verdict."*

*Clarified 2026-09-24:* this paragraph also said embeddings are "graded by their
extracted address". That holds for an embedding row passed to `raddr`, not for
the outer address; see §5.2. `raddr` 0.1.2 decodes more forms than these three
(ISATAP, the IPv4-mapped family, network-specific NAT64 prefixes).

This reframes the revert of `a978f8d`. The correct fix was never to close the
vendored denylist's gaps range by range; it was to stop having a vendored
classifier.

The host that keys the pin and feeds the address layer is libcurl's own parse:
`curl::curl_parse_url()` applied to the exact URL string the binding will hand to
libcurl. Calling the transport's parser is not vendoring one; it is what INV-1
asks for. `rurl` parses the string `ssrf_prepare_hop()` received, and `ssrfr`
serializes `rurl`'s result into the string libcurl parses (`r-binding.md` §2.1);
*corrected 2026-09-25* (was "`rurl` parses the same string first").
`rurl` supplies what libcurl cannot:
reference resolution (§3.2), UTS-46/IDNA mapping (libcurl's IDN support is
build-optional, and off in the evidence build), numeric-literal shape
diagnostics, and the layered verdicts §4.2 gates on. If `rurl`'s host and
libcurl's host differ in value after normalization (addresses compared as `raddr`
values, names as A-labels), the hop is refused as `parse`: disagreement between
two parsers is the ambiguity INV-2 forbids.

The check is a named test (`r-binding.md` §7), not only a corpus property.
`rurl` 3.0.1 mapped a fullwidth `＃`, `／`, `？` or `：` (U+FF03, U+FF0F, U+FF1F,
U+FF1A) in a host to its ASCII form and kept it there, where WHATWG refuses the
host; libcurl then read `http://127.0.0.1＃.evil.com/` as host `127.0.0.1`, and
only this check (or libcurl's parse failure, for the colon) refused the hop
**[verified]** (`design/evidence/2026-09-25-fullwidth-separators.R`; upstream
`RURL-crsrkcoh`). *Ratified 2026-09-25* (`SSRF-qttneqxp`). `rurl` 3.1.0 fails
these hosts itself: its layer-1 verdict is `fail` and it returns no host, so the
hop refuses as `parse` at the layer-1 check before the two hosts are compared
**[verified]** (the same script, rerun on 3.1.0; parse-vector rows
P0054–P0057). The check stays, and its named test still drives it, with
`rurl`'s 3.0.1 answers mocked. *Amended 2026-10-03* (was present tense: "`rurl`
3.0.1 maps … only this check … refuses the hop"; `SSRF-ugcleomt`).

*Replaced 2026-09-24* (was **[suspended]**). The ratified text said `rurl`
supplies the parse INV-1 requires, because its `whatwg` mode was
`curl_parse_url`-backed and agreed with what libcurl dials 16/16 across the
obfuscation corpus. `rurl` 3.0.0 removed `curl` from its imports and parses
`http`/`https` in-tree (`rurl` `NEWS.md`, 3.0.0; evidence script, block 4). A
106,898-input comparison found zero component differences at the time of the
swap, and `rurl`'s own source notes that its serialized `url` field differs from
libcurl's re-serialization in about 20% of a 53k corpus. Agreement with libcurl
is therefore a measured property, no longer an architectural one.

`punycoder` is a strict improvement over the transport here: **libcurl's IDN
support is build-optional**, so relying on the transport alone would mean
refusing all internationalized hosts. That is fail-closed but breaks a crawler
across a large slice of the web.

*Clarified 2026-09-24:* it follows that the binding hands libcurl a URL whose host
is already in A-label form; the build used for the 2026-09-24 evidence has IDN
support off.

*Ratified 2026-09-29* (§8 item 34, `SSRF-ljqshjmj`). The string handed to
libcurl, with the fragment removed (§2.3), MUST be printable ASCII (U+0021 to
U+007E); any other string refuses as `parse` before `curl_parse_url()` reads it.
The host `curl_parse_url()` returns from that string, which is the `connect_to`
key (INV-6), MUST be printable ASCII too, or the hop refuses as `parse`: libcurl
percent-decodes the host, so the ASCII string `http://b%C3%BCcher.invalid/`
parses to the host `bücher.invalid` **[verified]**. This turns the clarification
above from a property of construction into a refusal. A U-label that reaches
libcurl can defeat the pin: on builds with IDN support, libcurl matches
`connect_to` against the A-label while `curl_parse_url()` returns the U-label,
so the key misses and libcurl resolves the name itself (INV-6) **[verified]**
(`r-binding.md` §4.2). The agreement check above compares the two parsed hosts,
and a parser that returned the A-label for a U-label string would pass it. The
rule on the string reads the string itself, because finding its host component
would take a third parser; the rule on the host reads libcurl's own parse. Past
`rurl`'s syntax and scheme verdicts, every string `rurl` 3.0.1 serialized from
the parse-vector and verdict corpora and from generated non-ASCII inputs was
printable ASCII, except a host holding a space, which the agreement check
already refuses; under 3.1.0 the syntax verdict fails those hosts too, so every
such string is printable ASCII. Every host `curl_parse_url()` returns for a
string admitted today is printable ASCII. `rurl` decodes a percent-encoded host and
serializes its A-label. The two rules therefore refuse nothing admitted today
**[verified]** (`design/evidence/2026-09-29-wire-ascii.R`). ASCII is not IDNA
validity: the §5.0 A-label rule is separate, and refuses on `rurl`'s
diagnostic. *Amended 2026-10-02* (was "the §5.0 A-label rule and its `rurl`
gap (`RURL-vicyvlvh`) are unchanged"; `SSRF-imtdxdym`).

### 4.2 INV-1 is preserved by construction, not by hope

`ssrfr` serializes the sanitized URL, parses that exact string with
`curl_parse_url()`, and uses the resulting host for the `connect_to` key and for
classification. The parse gate is `rurl`'s layered verdict, not `parse_status`:
the hop proceeds only when `layer1_syntax_verdict == "pass"`,
`layer2_policy_verdict == "admitted"` for an allowed scheme, and
`curl_parse_url()` succeeds. `layer3_annotation_state` and `parse_status` values
such as `warning-invalid-tld` and `warning-no-tld` are Public Suffix List
annotations, not ambiguity, and MUST NOT refuse: they would refuse
`internal-api.corp` and `localhost`, which §5.0 expects to reach through
`allow_ranges` **[verified]** (evidence script, block 5). Userinfo is a separate
admission decision (§12 step 4). Parser agreement does not prove the dial matched
the pin; the debug-trace detector (`r-binding.md` §6) and the cross-platform dial
tests (§8 item 6) remain required.

An IPv6 literal carrying a zone identifier (`http://[fe80::1%25eth0]/`) refuses
as `parse`. A zone ID names an interface on the local host, never a remote
destination, and RFC 9844 obsoleted RFC 6874 and with it the URI syntax for one.

*Replaced 2026-09-24* (was **[suspended]**). The ratified text held that handing
libcurl the already-normalized URL made agreement structural. It does not stop
libcurl parsing the string again: the host libcurl dials is libcurl's parse of
that string, so agreement is structural only if the pin key and the address layer
both use that parse.

The agreement is about the string libcurl is handed, not the one the caller
gave: in `http://good.example\@evil.example/` WHATWG reads `good.example`, and
libcurl, given that text, would read `evil.example`. `ssrfr` checks and dials
`good.example`. An inspection reports the fact in `host_depends_on_parser`, when
the installed `rurl` can tell, and nothing refuses for it. *Added 2026-12-25,
ratified 2026-12-29* (#37).

### 4.3 The obligation that travels with a dependency

A dependency's correctness is **asserted by the corpus, never assumed** (§7):

- the parse-vector table MUST pin `rurl`'s host output against what libcurl
  dials;
- the verdict corpus MUST pin `raddr`'s facts against expected refusals.

The parse-vector table also pins `curl_parse_url()`, and compares address
**values** and A-label names, never host strings, because the two parsers spell
the same IPv6 address differently (`r-binding.md` §2.3).

`ssrfr`'s guarantee rests on a `raddr` that is at 0.1.x. That is an argument for
the corpus being the contract between them, not for vendoring a worse copy.

Registry age is not a refusal. `raddr` stamps its snapshot with
IANA's own "Last Updated" date, so age measures how long IANA has been quiet, not
how stale the copy is **[sourced]**. `ssrfr` does not check age at runtime. When
IANA adds a special-purpose block, `ssrfr` raises its minimum `raddr` version
once `raddr` ships it.

An untested dependency version is not a refusal or a warning either. `ssrfr`
does not compare the installed `curl`, `rurl` or `raddr` against a list of
tested versions at runtime. A major version is a weak proxy for parser drift:
it would refuse compatible releases and miss drift inside a major. The drift
that matters on a request is caught on that request, by the host agreement
check of §4.1, and the rest by the corpus, the parse vectors regenerated on
every dependency update, and published results naming every version (§7).
DESCRIPTION states minimum versions only. *Ratified 2026-09-25* (§8 item 30,
`SSRF-cnljaaek`).

---

## 5. The refusal rule **[ratified]**

*Ratified 2026-09-24* (`SSRF-aqrgqdhi`), after revision against `raddr` 0.1.2
behavior and the `linklint` provider-endpoint data. Refusal is the default: a
hop proceeds only when every address in the answer set passes every gate.

Classification is delegated to `raddr`, which drives it from the IANA
special-purpose address registries rather than a hand-maintained list. Evidence:
two independent implementations, `ipaddress::is_global()` and a hand-rolled
matcher, missed the *same* provider's metadata address, which `raddr` classifies
correctly **[verified]**.

Independent gates, not one predicate. Independence matters because they fail
differently and MUST be separately testable.

| Gate | Dimension | Source | Refuses when | Tier (§5.0) |
|---|---|---|---|---|
| 1a. Outer reachability | address | `raddr` fact | outer category is `multicast` or `addr_global_reachability(addr)` is `FALSE` | 4 |
| 1b. Indeterminate reachability | address | `raddr` fact | reachability is `NA` for a non-multicast outer address or for any embedding | 1 |
| 1c. Embedded reachability | address | `raddr` fact | any row of `addr_embeddings(addr)` is `FALSE` | 1 |
| 2. Provider endpoints | address | built-in `ssrfr` data | the address is in the provider-endpoint table, or carries one that is (below) | 4, reopened only by `allow_provider_endpoints` (§5.0); 1 for one that is carried |
| 3. Range rules | address | caller policy | the address, or an address embedded in it, matches `deny_ranges` | 2 |
| 4. Hostname rules | hostname | caller policy | matches `deny_hosts` | 2 |
| 5. Metadata hostnames | hostname | built-in `ssrfr` data | matches the built-in metadata hostname list | 4 |

Every resolved address and every address literal passes through gates 1–3.

**Gate 1 reads the outer address and every embedding.** `addr_global_reachability()`
answers for the address it is given. For `64:ff9b::a9fe:a9fe` it returns `TRUE`,
because the NAT64 well-known prefix is globally reachable; only the embedding row
for `169.254.169.254` returns `FALSE` **[verified]** (evidence script, block 1).
Gate 1 on the outer address alone would admit the `pydantic-ai` NAT64 chain INV-13
cites. A NAT64 address whose embedded IPv4 is globally reachable passes gate 1:
DNS64 hosts see every IPv4-only site as `64:ff9b::/96`, and refusing all of them
would break those hosts. (`linklint` refuses every transition prefix outright;
that is a stricter choice this specification does not adopt.)

**Operator NAT64 prefixes are a documented residual.** Gate 1 grades the
embeddings `raddr` recognizes from the address alone: the well-known and
local-use NAT64 prefixes and the other forms `addr_embeddings()` reports. An
operator's network-specific prefix (RFC 6052 §2.2) is invisible in the address,
so an address under one is graded as its outer address only. `raddr` can read an
address under a prefix the caller asserts, but v1 exposes no policy field for it.
`ssrfr`'s embedding guarantee is limited to recognized prefixes and MUST be
documented that way. For the addresses of provider endpoints, and for no others,
gate 2 closes this residual (*ratified 2026-12-29*, #80, below). In the local-use range `64:ff9b:1::/48` `raddr` reads the
layout of a 48-bit prefix only. The range is refused by default; for an operator
who uses a longer prefix there and opens the range, the embedded address is misread,
which MUST be documented too (*noted 2026-12-26, ratified 2026-12-29*, #58).

**Multicast (gate 1a).** The outer `multicast` category determines the
tier-4 refusal independently of global reachability. For `224.0.0.1` and
`ff02::1`, `raddr` 0.1.2 reports `FALSE` and development commit `3a93124`
reports `NA` **[verified]** (SSRF-cfsgypug). Both yield the reason
`multicast` by default. A caller deny wins over an explicit allow (§5.0).

**Gate 2 covers endpoints no registry can see.** Azure's WireServer
`168.63.129.16` is a public address, so no IANA predicate refuses it. Endpoints
inside special-purpose space — `169.254.169.254`, Oracle's `192.0.0.192`,
Alibaba's `100.100.100.200` — are refused by gate 1a, but labeled by their
category. Without an address table `ssrfr` cannot report the published
`cloud-metadata` code for any of them. The table is
vendor-sourced data with its own version stamp, separate from the IANA snapshot;
each row cites current vendor documentation and a kind (`instance-metadata` or
`provider-internal`). Each row also records the date that
documentation was retrieved and quotes, verbatim, the vendor sentence that names
the address. Both kinds report the one public code `cloud-metadata`
(§6.5); the kind is operator detail. `linklint`'s ten-row table
(`packages/core/src/data/cloud-metadata.ts`) is the starting point, plus five
`instance-metadata` rows it lacks: Scaleway's `169.254.42.42` and `fd00:42::42`,
Linode's `fd00:a9fe:a9fe::1` and `fe80::a9fe:a9fe`, and `fd00:c1::a9fe:a9fe`,
where Oracle Cloud listens on network cards with IPv6 only. Gate 1a already
refuses all five; the rows give them the `cloud-metadata` code and §5.0's narrowing,
under which only `allow_provider_endpoints` reopens them (*amended
2026-11-16*, was an exact `allow_ranges` entry, `SSRF-ntxhdswq`). *Ratified 2026-09-25* (`SSRF-qttneqxp`). Ownership:
`ssrfr`, per `raddr`'s architecture and the §4 amendment.

Gate 2 also reads the rows of `addr_embeddings()` whose embedded address is the
destination: the IPv4-mapped, IPv4-translated, IPv4-compatible and NAT64 forms.
An embedded address in the table refuses at tier 1, like any refusal derived
from an embedding (§5.0). Otherwise a NAT64 wrapper of WireServer, whose
embedded address is globally reachable, passes gate 1c and never meets gate 2.
Gate 2 does not read the 6to4, Teredo and ISATAP rows: their embedded address is
tunnel underlay, not a destination (INV-13, corollary), so
`2002:a9fe:a9fe::1` refuses as `6to4`, not `cloud-metadata`. *Amended
2026-09-25* (was "every row"; `SSRF-qttneqxp`).

**A provider endpoint under any NAT64 prefix.** *Proposed and ratified
2026-12-29* (§8 item 40, #80). An IPv6 address does not show whether
a network operator translates it, or which prefix the operator chose. So gate 2
also reads each IPv6 address as a translator would under every prefix length that
RFC 6052 §2.2 allows. Bit 0 is the most significant, and the bits are read in the
order given:

| Prefix length | Where the IPv4 address stands |
|---|---|
| 32 | bits 32–63 |
| 40 | bits 40–63, then 72–79 |
| 48 | bits 48–63, then 72–87 |
| 56 | bits 56–63, then 72–95 |
| 64 | bits 72–103 |
| 96 | bits 96–127 |

The address refuses as `cloud-metadata`, at gate 2 and tier 1, when one of these
six IPv4 addresses is an address of the provider-endpoint table.

- **Nothing else in the address counts:** not the bits before the IPv4 address,
  the prefix, nor those after it, the suffix, nor bits 64–71. RFC 6052 §2.2 says
  that bits 64–71 MUST be zero in an address that is formed. But its rule for
  taking the IPv4 address out (§2.3) removes them without looking at them, and it
  tells a translator to ignore a suffix that is not zero. A translator may
  therefore accept an address in which they are set, and `ssrfr` refuses it. The
  same holds at length 96, where they belong to the prefix.
- **Every IPv6 address is read so,** whatever its category and wherever it comes
  from: a literal, an answer of the resolver, a redirect. An IPv4 address is not.
- **An address that is itself in the table is not read so.** `fe80::a9fe:a9fe` and
  `fd00:c1::a9fe:a9fe` have `169.254.169.254` in bits 96–127. They are judged as
  the rows they are, at tier 4, and `allow_provider_endpoints` reopens them.
- **It is the last check of tier 1.** An address that tier 1 refuses without it
  keeps its gate and its code: `2002:a9fe:a9fe::1` is `6to4`,
  `2001:0:a83f:8110::1`, with a provider endpoint as the Teredo server, is
  `teredo`, and `64:ff9b:1::a9fe:a9fe` is `nat64`. Being in tier 1, it comes
  before every check of tiers 2 to 4, `deny_ranges` included.
- **No allow rule reopens it,** as for the NAT64 forms `raddr` recognizes (§5.0).
  `allow_provider_endpoints = "169.254.169.254"` reopens that address, not an IPv6
  address that carries it, and `allow_ranges` reopens neither.
- **Only gate 2 reads it.** Gates 1b, 1c and 3 go on reading the rows of
  `addr_embeddings()` alone. A private address, or one in `deny_ranges`, under an
  operator's own prefix stays the residual named above, because too many ordinary
  addresses would look like one.
- **`raddr` takes the IPv4 address out,** not `ssrfr` (§5.2):
  `addr_nat64_embeddings()`, given the address with bits 64–71 set to zero and,
  for each length, the prefix the address itself begins with. `ssrfr` first has
  `raddr` give the 16 octets of the address, and asks for the six readings only
  when each octet value of one IPv4 address of the table is among them, in any
  place and any order; a value that the IPv4 address has twice, as `192.0.0.192`
  has 192 and 0, need be there only once. An address without them has no endpoint
  at any position, so it passes this check unread. When a call that is made fails, or gives something
  that is not an IPv4 address, the address refuses as `malformed-address`
  (INV-11). So when only the six readings fail, only an address with those
  octets refuses for it; when the octets can't be had, every IPv6 address that
  gets this far does.
- The refusal's detail names the endpoint and the prefix length. When several
  lengths give one, it is the first in the order of the table above.

Cost: with the eight IPv4 addresses in the table, about 1.1 in 100 million
addresses of `2000::/3` are refused by chance, one in 89,478,912 **[verified]**
(`design/evidence/2026-12-29-rfc6052-positions.R`). Addresses are not handed out
at random, though. At length 32 the IPv4 address lies wholly in the first 64 bits,
so a subnet with such bits is refused whole. And `192.0.0.192`, which is
`c000:c0` in an IPv6 address, looks like an interface number that a person might
write: `2001:db8::c000:c0` is refused. The table is kept short for these reasons
too.

Gate 3 reads the address and every row of `addr_embeddings(addr)`, of any kind,
as gate 1c does, and refuses as `range-denied` when any of them lies in a deny
range (INV-13, INV-14). A tunnel's underlay counts here, unlike in gate 2:
the packets go to an address the caller denied. 6to4 and Teredo never get this
far, because tier 1 refuses them. An IPv6 deny range matches the outer address
only, so it says nothing about the IPv4 address on its own. An operator's own
NAT64 prefix stays a residual here too: to close it, the operator denies that
prefix. *Amended 2026-12-26, ratified 2026-12-29* (#49).

**ISATAP-wrapped provider endpoints.** *Proposed and ratified 2026-12-29*
(§8 item 40, #80; was "are a
documented residual"). An ISATAP address has its locator in bits 96–127, where a
96-bit prefix has its IPv4 address. So one whose locator is an IPv4 address of the
table refuses at tier 1 in every case. The code is `isatap` when `raddr` grades
the locator not globally reachable, as for `169.254.169.254` (gate 1c comes
first), and `cloud-metadata` for WireServer `168.63.129.16`, whose address is
globally reachable, as in `2600::5efe:a83f:8110`. This follows from the rule above
and adds nothing to it. The verdict vectors carry a 6to4, a Teredo and an ISATAP
row wrapping `169.254.169.254`, each expecting its embedding kind's code, and a
NAT64 and an ISATAP wrapper of WireServer expecting `cloud-metadata`.

**Gate 5 is justified by endpoint identity, not by missing link-local
addresses.** A hostname entry is admitted only when current vendor documentation
names it as the address of an endpoint in gate 2's table, and it matches by exact
whole-host comparison. IBM Cloud's metadata API may be reached at
`169.254.169.254` or at `api.metadata.cloud.ibm.com`, and over HTTPS it MUST be
the hostname **[sourced]**; a hostname rule sees that request before resolution
and whatever the name resolves to. The earlier justification — that Equinix Metal
and IBM VPC have "no link-local address at all" — was wrong for IBM, and Equinix
Metal was sunset on 2026-06-30 **[sourced]**. `linklint`'s five-name list and its
recorded declined names (bare `metadata`, `instance-data`,
`metadata.azure.internal`) are the starting point. Bare `metadata` is admitted,
so the built-in list has six names: Google's metadata-server troubleshooting
page names it as the metadata server's hostname, beside `169.254.169.254` and
`metadata.google.internal`, in the `NO_PROXY` value it prescribes **[sourced]**
(Compute Engine, "Troubleshooting metadata server access issues", retrieved
2026-10-31). *Amended 2026-10-31* (was declined; maintainer ruling of
2026-10-22, landed for 1.0.0, `SSRF-figjvukt`). `instance-data`,
`instance-data.ec2.internal`, `instance-data.<region>.compute.internal` and
`metadata.azure.internal` stay declined. For the three AWS names, the same
ruling found no current AWS EC2 document naming them as the instance metadata
host **[assumption]**, and the regional form cannot be an exact whole-host
entry. They refuse only by their answers, at gates 1–3.

### 5.0 Precedence **[ratified]**

"Deny wins" (INV-14) presupposes that an allow match does something. Stating only
that allow never overrides deny leaves `allow_hosts` and `allow_ranges`
operationally inert.

Precedence is four-tier and **dimension-local**: each dimension has its own
built-in layer, and an allow rule overrides only the built-in layer of **its own**
dimension.

| Tier | Address dimension | Hostname dimension |
|---|---|---|
| **1. Non-overridable** | reachability `NA` except on outer multicast (§5.1); reachability `FALSE` derived from an embedded address (§5.2); a provider endpoint inside another address (§5, gate 2) | — |
| **2. Caller deny** | `deny_ranges`, for the address and for any address embedded in it (§5, gate 3) | `deny_hosts` |
| **3. Caller allow** | `allow_ranges` — overrides tier 4 for the matched addresses only | `allow_hosts` — overrides tier 4 for the matched name only |
| **4. Built-in** | `addr_global_reachability()` is `FALSE`; multicast | the built-in metadata hostname list |

Evaluation: tier 1 refuses unconditionally; otherwise any tier-2 match refuses;
otherwise a tier-3 match permits **within its own dimension**; otherwise tier 4
applies. A request is permitted only when both dimensions permit.

The address dimension's tier-4 built-ins also include the provider-endpoint
table (§5, gate 2), with one narrowing: no `allow_ranges` entry overrides it.
A range such as `169.254.0.0/16`, authorized for a link-local appliance, leaves
the provider endpoints inside it refused: opening a network does not open its
metadata service. Its tier-3 override is a field of its own,
`allow_provider_endpoints` (§5.3), which names each endpoint it reopens. An
`allow_ranges` entry equal to a table row (a /32 or /128) could reopen nothing,
so it is a construction error that points to that field. *Ratified 2026-09-24*
(ADR 0004). *Amended 2026-11-16* (was "only an `allow_ranges` entry that names
the endpoint exactly overrides it"; ADR 0008, `SSRF-ntxhdswq`): several rows sit
in space callers also use for ordinary hosts, such as `100.100.100.200` in
`100.64.0.0/10`, so an exact entry for an internal host could reopen a metadata
service by accident.

This section is the only statement of precedence. §5.3 and INV-14 refer to it.

#### What this settles

- **`allow_hosts = "example.com"` does NOT permit private addresses returned for
  that name.** The dimensions are separate. A hostname allow that authorized
  arbitrary DNS answers would convert a configuration convenience into the
  rebinding attack surface. Reaching an internal target by name requires
  authorizing the address as well.
- **`allow_ranges` overrides multicast.** Multicast is a determinate built-in
  classification, and tier 3 overrides determinate built-ins. Carving it out would
  add a rule with no threat behind it and would leave an operator with a genuine
  multicast target only a fetch without the guard, which is strictly worse. This is
  a MUST for conforming v1 implementations, not implementation discretion. *Amended
  2026-12-25* (was "would push … toward the off switch"; #41).
- **Neither allow rule overrides gate 1b.** §5.1.
- **`allow_ranges` does not override a refusal derived from an embedded
  address.** `raddr` grades an embedding by the address it extracts, and §5.2
  forbids `ssrfr` from extracting it again, so an allow range can only ever match
  the outer wrapper. Letting it override would turn `allow_ranges =
  "64:ff9b::/96"` (or `2002::/16`) into permission for every internal target
  wrapped inside that prefix, including `64:ff9b::a9fe:a9fe` → `169.254.169.254`:
  the `pydantic-ai` NAT64 chain INV-13 cites, reopened by configuration. The
  converse is an accepted v1 limit: `allow_ranges = "10.0.0.0/8"` does not
  authorize the NAT64 or 6to4 form of `10.0.0.5`, nor any other form in §6.5's
  list of embedding kinds; the caller must use the direct address. So a deny range
  is read against the address and all it embeds, and an allow range against the
  address alone: `allow_ranges = "::ffff:0:0/96"` admits the IPv4-mapped form of
  an address the built-in rules admit, and of no other, and a deny range on that
  address still refuses it. *Clarified 2026-12-26, ratified 2026-12-29* (#49). The rule requires `raddr` to report that a `FALSE` came from an
  embedding. **[verified]** 2026-09-24: `addr_embeddings()` returns each
  embedding's kind and extracted address, and `addr_global_reachability()` grades
  each row (evidence script, block 1). `raddr`'s classify *codes* attribute only
  three kinds, so `ssrfr` reads the embedding rows, not the codes.
- **Rules are not cross-dimensional.** `allow_ranges` cannot un-deny a hostname;
  `allow_hosts` cannot un-deny an address.

#### Hostname matching

Hostname rules match a normalized value, never the literal string, for the same
reason INV-3 forbids literal address matching. Both the rule and the host are
normalized the same way: the host is the one parsed from the URL the transport
dials (INV-1), in IDNA A-label form, **ASCII-lowercased**, with a single trailing
root dot removed. `metadata.google.internal.`, `METADATA.google.internal` and
their U-label spellings therefore all match the built-in entry.

A host carrying a label that is not a genuine A-label refuses as `parse`: a
label beginning `xn--` (in any ASCII case) whose Punycode decode fails, whose
decode is empty or all ASCII, or whose decoded label fails the UTS #46 §4.1
Validity Criteria under WHATWG's non-strict flags. The input spelling MUST NOT
stand in for an A-label, whether in hostname rules, in the resolver query or in
the URL handed to libcurl. The parse-vector table MUST carry such hosts.
`ssrfr` takes this signal from `rurl`'s `domain-invalid-ace-label` diagnostic
under `url_standard = "whatwg"`, which `rurl` documents as complete for that
predicate (ruling RUL-023), rather than decoding labels itself (§4), and raises
its minimum `rurl` to the release that ships it (3.1.0). Other strict
domain-to-ASCII failures (`_dmarc.example`, edge hyphens, labels over 63
octets) do not refuse: WHATWG accepts those hosts, and they reach the address
gates like any other. `rurl` passes `xn--a.example` through unchanged, and so
does libcurl, so neither the layer-1 verdict nor §4.1's disagreement check
refuses it: under 3.0.1 nothing did **[verified]**
(`design/evidence/2026-09-24-idna-fallback.R`), and under 3.1.0 only the
diagnostic does **[verified]** (`design/evidence/2026-09-25-parse-vectors.R`,
rows P0060–P0062). A label valid alone that fails Bidi only beside another
label does not carry the diagnostic, and is not refused on that ground.
*Amended 2026-10-02* (was "A host with no A-label refuses as `parse`: when
domain-to-ASCII fails", pending `RURL-vicyvlvh`; narrowed by the maintainer on
2026-09-30; `SSRF-imtdxdym`).

A host carrying an empty label refuses as `parse` at the parse boundary (§12
step 2), before steps 3–6 but after `rurl`'s scheme verdict (below): `evil.example..`, `evil..example`, `.evil.example`,
and a host whose empty label appears only after UTS #46 mapping, such as one
ending in two ideographic full stops or holding a label of only ignored code
points (`evil.example.\u{00AD}.`). One trailing root dot after a non-empty
label is not an empty label; a host of dots alone (`.`, `..`) is. Only that
one dot is removed for matching, so a host with an empty label would miss the
exact rule for the name it spells and still be resolved. The parse-vector
table MUST carry such hosts. `ssrfr` takes this signal from `rurl`'s
`domain-empty-label` diagnostic under `url_standard = "whatwg"`, read from
both the URL received and its serialization, which `rurl` 3.1.0 reports for
each of them **[verified]** (`design/evidence/2026-09-25-parse-vectors.R`, rows
P0121–P0126 and P0136), rather than splitting labels itself (§4). `rurl`
3.1.0 fails a label of only ignored code points at layer 1 instead (rows
P0127–P0135); a later `rurl` admits it, and only the serialization carries the
diagnostic **[verified]** (rurl 3.1.0.9000, 2026-11-02). *Amended 2026-11-02* (was silent, so these hosts skipped
gates 4 and 5; maintainer decision of 2026-11-02, `SSRF-qopriinc`).

**The scheme verdict comes before both label checks.** The parse boundary reads
`rurl`'s layer-1 verdict, then its layer-2 verdict, which is about the scheme
(§4.2), then its diagnostics, for a label that is not a genuine A-label and then
for an empty one. A URL whose scheme `rurl` does not admit, anything but `http`
and `https`, therefore refuses as `scheme`, at step 3, whatever its labels are:
`ftp://a.test../` and `ftp://xn--a.test/` do. The policy's `allow_schemes` is not
that verdict: it is read after the parse boundary, so under a policy that allows
only `http`, `https://a.test../` refuses as `parse`. *Amended 2026-12-29* (was
"before steps 3–6" with no exception; maintainer decision of 2026-12-29, #73).

Case folding MUST be ASCII-only, as WHATWG host processing is, and MUST NOT depend
on the session locale. `rurl` shipped the Turkish-I defect (`RURL-ugfpuotu`), and
`stringi`'s `"root"` locale does not override the ambient one **[sourced]**
(`linklint` `docs/locale-case-mapping.md`).

A rule matches exactly unless it begins with `.`, in which case it matches any
proper subdomain and not the bare name: `.corp` matches `api.corp`, not `corp`.
There are no other wildcards; a rule using any other wildcard form is a
construction error (§5.3). The built-in metadata list is exact names only.

Stripping the trailing dot for matching does not change what is dialed.

Hostname rules see the URL's host only. An alias is not resolved
to its CNAME target for matching: `curl::nslookup()` calls `getaddrinfo()`
without `AI_CANONNAME` and returns addresses only, and that flag would expose only
the final canonical name, not the chain **[sourced]**. A name that aliases a
`deny_hosts` entry or a built-in metadata name is therefore not refused by gate 4
or 5; its addresses meet gates 1–3 like any other answer, and over HTTPS the
certificate must match the alias (INV-9).

#### Names resolve as absolute

The resolver query for a hostname carries a single trailing root dot, so DNS
search suffixes never apply: `http://intranet/` cannot reach
`intranet.corp.example`. The dot goes on the resolver query only. The `Host`
header, SNI, certificate verification (INV-9) and the pin key keep the dotless
name, which the `connect_to` pin preserves naturally. There is no opt-out in v1;
a caller who means an intranet name writes it fully qualified. Prior art: Sentry's
`ensure_fqdn`. That the resolver honors the dot is **[verified]** on Linux:
under a DNS search list, `curl::nslookup()` gets no answer for `svc.` where
`svc` resolves through the list (Ubuntu 22.04, Ubuntu 24.04 and Rocky 9, glibc,
Docker `--dns-search`, 2026-09-25; `r-binding.md` §2.3,
`design/evidence/2026-09-25-search-domain-probe.R`, `SSRF-rcwugkqo`). On macOS
and Windows, where that probe has not been run, it remains an **[assumption]**.
*Ratified 2026-09-24* (`SSRF-ighscodn`). *Amended 2026-09-30* (was an
**[assumption]** on every platform; `SSRF-bsygustw`).

#### The extension worth flagging

A purely dimension-local reading leaves `allow_hosts` inert after all, because the
hostname gate as first drafted refused only on a caller `deny_hosts` match — and
tier 3 cannot override tier 2. So there would be nothing for it to act on.

It has real work because the hostname dimension has a **built-in** denial layer of
its own: the metadata hostname list that ADR 0001 §2.4 establishes as a permanent
first-class control. `allow_hosts` overrides that layer, and only that layer.
Splitting built-in from caller-configured *within each dimension* is what makes
the model symmetric.

Consequence: in the ordinary case — `internal-api.corp` resolving to `10.0.0.5` —
only `allow_ranges` is required, because nothing denies the name. `allow_hosts` is
the narrow tool for when the name itself is denied by a built-in rule. Narrow is
not inert.

Gate 5 is a permanent, first-class control, not legacy convenience.

*Correction 2026-09-24:* "Gate 4" above names the hostname rules of the
original five-gate table; in §5's revised table the built-in metadata list is
gate 5 and the caller's `deny_hosts` gate 4. This passage also first justified
the hostname layer by saying some metadata services "have no link-local address
at all" (Equinix Metal, IBM VPC). That is wrong for IBM and moot for the sunset Equinix Metal; the
justification that holds is in §5, gate 5. The precedence consequence above does
not depend on it.

### 5.1 Indeterminate reachability **[ratified]**

`ssrfr` MUST refuse reachability `NA` at tier 1 regardless of its upstream
meaning, with one exception ratified in SSRF-cfsgypug. When `raddr` positively
classifies the outer address as `multicast`, gate 1a MUST apply to that outer
address instead (§5.0). The raw reachability fact remains unchanged. This
exception never applies to an embedding, a failed reading or a missing
category (INV-11).

**No allow rule overrides gate 1b** (§5.0, tier 1). An allow rule is a statement about
a *known* range or name; it is not a license to permit input the classifier could
not decode. Reading it as one would reinstate exactly the malformed-literal
fail-open that ADR 0001 §3 closed.

*Consequence, recorded 2026-09-24:* `raddr` maps IANA's "Globally Reachable: N/A",
and an empty field, to `NA`, with no argument that changes it. Two registry blocks
say `N/A`: 6to4 `2002::/16` and Teredo `2001::/32`. For the deprecated
`192.88.99.0/24` and ORCHID `2001:10::/28` the field is empty **[verified]**
(evidence script, block 2; IANA's registries as read on 2026-12-29). *Corrected
and ratified 2026-12-29* (was "Four registry blocks carry it"; #74). Every 6to4 and Teredo
address therefore refuses at tier 1, whatever it wraps — `2002:808:808::1`, the
6to4 image of `8.8.8.8`, included — and no allow rule can reach them.

`raddr` does not mean the two `N/A`s the same way. For 6to4 it documents "the
embedded v4 decides" and answers that question on the embedding row
(`addr_global_reachability(addr_embeddings(x)[[1]])` is `TRUE` for
`2002:808:808::1`). For Teredo, relay advertisement is per-deployment and no bits
in the address answer it (`raddr` `R/transition.R`). Refusing both anyway follows
from this ratified section, and it costs little: neither prefix is a direct HTTP
destination (the 6to4 V4ADDR is the encapsulating router; Teredo carries
separate server and client fields). Grading 6to4 by its embedding instead was
considered and declined on 2026-09-24 (`SSRF-foggmyfe`). The reason codes are `6to4` and `teredo`
(§6.5).

Where IANA says `True`, `ssrfr` follows it, also for two blocks whose RFCs call
their addresses non-routable: ORCHIDv2 `2001:20::/28` (RFC 7343 §1) and the drone
tags `2001:30::/28` (RFC 9374 §1). Gate 1 admits them; `deny_ranges` refuses them.
*Recorded and ratified 2026-12-29* (#80).

### 5.2 Embeddings belong to `raddr`

`ssrfr` MUST NOT decode embedded addresses itself. For every address it MUST
evaluate `addr_global_reachability()` on the outer address **and** on each row of
`raddr::addr_embeddings()`, applying gates 1b and 1c (§5). Reading `raddr`'s
embedding rows consumes `raddr`'s extraction; it is not a second one. `ssrfr`
reports which embedding kind refused, for the reason code (§6.5).

*Replaced 2026-09-24* (was **[suspended]**). The ratified text relied on
`addr_global_reachability()` grading an embedding by its extracted address. It
does so for an *embedding object*, but on the *outer* address it answers for the
prefix alone: `TRUE` for `64:ff9b::a9fe:a9fe` **[verified]** (evidence script,
block 1). Refusing on the outer fact alone admits the wrapped metadata address.

**The reviewer's objection to answer:** defense in depth normally argues for
checking twice. It does not here, because two decoder inventories diverge, and
divergence in this exact code is the documented history of the stack.

### 5.3 Policy fields **[ratified]**

```
allow_schemes     default: http, https
allow_ports       default: 80, 443            allowlist only, never a denylist
deny_hosts        hostname rules (INV-13)
allow_hosts       exceptions to built-in hostname refusals; caller deny still wins
deny_ranges       additional prohibited ranges
allow_ranges      exceptions to determinate built-in address refusals; caller deny still wins
allow_provider_endpoints  provider endpoints to reopen, by address; default: none (§5.0)
allow_userinfo    default: false
max_redirects     default: 20; 0 MUST be supported and MUST mean "refuse any 3xx"
connect_timeout   default: 3 s, per connection attempt
total_timeout     default: 30 s, for the whole redirect chain (§2.5)
max_response_size default: 10 MiB of decoded body, per hop
max_header_bytes  default: 16 KiB of response header, per hop
max_header_fields default: 128 response header fields, per hop
max_url_length    default: 8000 octets of the URL string, per hop
user_agent        default: "ssrfr/<version> (+https://gitlab.com/bart-turczynski/ssrfr)"
truncate_body     default: false; true keeps a 2xx body's first max_response_size bytes
allow_downgrade   default: false; true lets an https hop redirect to http (§12 step 3)
```

`max_header_bytes` and `max_header_fields` also count a chunked body's trailer
fields, which the response header does not otherwise include. *Amended
2026-09-26* (`SSRF-rgcijatt`).

**A downgrade is opt-in.** Under `allow_downgrade = true`, a redirect hop
whose previous hop was `https` may go to an `http` URL: step 3 of §12 then
checks only `allow_schemes`, and every later step applies as on any other
hop. The hop is always cross-origin, so INV-8 still drops credentials and
every field the plan did not nominate in `carry`, and the field changes no
reason code. What it gives up is transport protection for that hop: the
request, with the fields `carry` nominated, and the response travel in
plaintext, with no confidentiality or integrity. Public crawlers follow such
redirects, and `robotstxtr`'s `crawler` safety level must too. *Amended
2026-11-11* (maintainer decision of 2026-11-05, `SSRF-euaruryp`).

**A provider endpoint is reopened by name.** Each `allow_provider_endpoints`
entry is an address of gate 2's table, in any spelling `raddr` reads, stored as
the table's row; anything else, a range included, is a construction error.
Only this field reopens a provider endpoint (§5.0); a caller deny range still
wins, and an endpoint inside another address still refuses at tier 1. Naming
any endpoint also admits the metadata-service request markers of §2.3, on every
hop of the policy: a guard for untrusted URLs rarely reaches a metadata service
at all, and the default stays closed. *Amended 2026-11-16* (ADR 0008,
`SSRF-ntxhdswq`).

There is no proxy field: v1 has no proxy mode (INV-10). The default `user_agent`
is assembled at runtime from the package's `DESCRIPTION`, so no version or URL is
hard-coded; it is transport-owned and non-secret, so it carries across origins
(§2.3).

Allow fields are exception lists, not default-deny allowlists. How they combine
with deny rules and built-ins is §5.0 and nowhere else.

Three absences are deliberate. *Ratified 2026-09-25* (`SSRF-qttneqxp`).

- An address-literal host is admitted when it passes gates 1–3, like any
  resolved address; there is no field that refuses literal hosts. Only a
  non-canonical spelling refuses, as `numeric-literal` (§12 step 6).
- There is no address-family field, and `deny_ranges = "::/0"` is not one:
  INV-4 refuses the whole answer set, so it refuses every name that publishes
  an AAAA record, not only IPv6 targets.
- `max_redirects` is the only bound on a redirect cycle; `ssrfr` does not detect
  a URL it has already visited.

Ports MUST be an allowlist. Browser "bad port" denylists omit both Redis and
Memcached **[sourced]**, and the reference Ruby implementation has no port
restriction at all. CWE-918's own alternate name is *Cross Site Port Attack*.

`allow_ports` applies to every allowed scheme, so `http://h:443/` and
`https://h:80/` pass it. That is deliberate: the guard authorizes a socket
(address and port), and a scheme that mismatches its port reaches the same
socket the matching scheme does, where the handshake fails. Binding ports to
schemes would make the field a per-scheme map for no reachability gain. An
operator who adds a port for a TLS service also admits plaintext HTTP to it.
*Ratified 2026-09-25* (`SSRF-qttneqxp`).

The default of 20 is the WHATWG Fetch Standard's limit ("If request's redirect
count is 20, then return a network error"), which Chrome and Firefox implement;
RFC 9110 §15.4 sets no number. A redirect beyond the budget refuses as
`redirect-limit` (§6.5).

`max_redirects = 0` is required because four OWASP sources, ASVS 5.0 V15.3.2
among them, recommend disabling redirects outright. Following them with
per-hop revalidation is a deliberate, documented deviation, not the standard
position.

**A policy is validated when it is built.** A rule that silently
matches nothing is a fail-open for a deny list and a false refusal for an allow
list. Building a policy MUST raise an operational error for an entry that is
empty, carries leading or trailing whitespace, joins several values in one string
(`"com, ru"`, or `"com%2cru"`, which is `com,ru` once it is read; *clarified
2026-12-26, ratified 2026-12-29*, #62), is not text (§3.1), is not a valid hostname rule under §5.0's
normalization, or is a range `raddr` cannot parse. `linklint` shipped all three of
the first failures with exit status 0 before fixing them **[sourced]** (`linklint`
commits `e632d78`, `12f56ab`, `2ac85ff`).

A limit that is missing, `NA`, negative, non-finite or not a whole number is
also a construction error, and so is a `user_agent` that is not a valid RFC 9110
field value (CR, LF and NUL are refused, never stripped).

**Limits are finite and raisable.** Every limit has a finite default, and a caller
may raise any of them without a ceiling; there is no non-overridable hard cap and
no "unlimited" sentinel. `0` means zero, never unlimited: only `max_redirects`
accepts it, and it refuses any 3xx. `total_timeout` covers decoding: elapsed time
is re-checked after resolution, before each step of unpacking, and once the body
is whole. It covers a long answer too (*added 2026-12-26, ratified 2026-12-29*, #53): from the 65th
address on, elapsed time is checked before each address is read or classified. A
hop whose time runs out there fails as `timeout` and uses none of the addresses
(INV-4), unless one already classified is refused. L1 inspection has no time
limit. `max_response_size` counts decoded bytes. No surveyed library ships a
non-overridable ceiling, and "0 = unlimited" is a foot-gun several of them do
ship.

`max_response_size` is checked on each delivery from the
transport, so the transfer of a body with no content coding ends on the first
delivery that passes the limit: at
most one delivery is held beyond it (libcurl delivers at most
`CURL_MAX_WRITE_SIZE`, 16 KiB, per write callback **[sourced]**), and the hop
fails as `response-too-large` (§6.6), so none of it is returned, unless
`truncate_body` applies (below). There is no
limit on the number of resolved addresses: INV-4 forbids truncating the set, and
checking it and failover over it are bounded by `total_timeout`.

**One layer of gzip, which `ssrfr` unpacks.** The transport asks for `gzip` and
hands every body over as the server sent it (`r-binding.md` §5). The
`Content-Encoding` fields of the final response, read as one list, MUST name no
coding, or `gzip` or `x-gzip` once; `identity`, `none` and empty elements do not
count. Any other coding ends the transfer at the first body byte as
`protocol-error`, check `content-coding` (§6.6), and so does a
`Transfer-Encoding` that names anything but `chunked`, or `identity` alone.
libcurl refuses most of those itself from 8.14.0 on, check `transport`. A
response with no body byte is not judged by its coding.

- A packed body is unpacked once its transfer has ended and closed, the pin is
  confirmed, and nothing else fails the response. It is unpacked in steps of at
  most 64 KiB decoded, with `total_timeout` checked before each and
  `max_response_size` after it. No step that hands bytes on asks for more than
  one byte beyond `max_response_size`. A body that passes it is
  `response-too-large`, or cut, whatever size it states.
- On the wire a packed body has a limit of its own, `max_response_size` plus nine
  64ths of it and 64 KiB. A body of `max_response_size` packs to less, unless
  its server starts a new block every few bytes. The transfer ends there, and
  what arrived is unpacked. If that does not pass `max_response_size`, the hop
  fails as `response-too-large`, check `compressed-bytes`, whatever else is wrong
  with the part that arrived.
- A body MUST be shown to be whole: one gzip member, whose CRC and size agree
  with what was unpacked, and nothing after it. Any other is `content-coding`.
  That takes a second reading, in further steps of the same kind, whose bytes are
  thrown away (ADR 0010, item 9).
  From R 4.6 on, a body of several members whose last states the size of all is
  accepted too, such as one with empty members before it, and one that passes
  `max_response_size` is too large, or cut.
- The time a step takes is bounded by the bytes on the wire: a step that decodes
  nothing takes in all that is left. The slowest found took about 0.2 s for
  each MiB, on one machine **[verified]**
  (`design/evidence/2026-12-25-gzip-reader.R`). So a hop can pass `total_timeout`
  by one such step.

*Amended 2026-12-25* (was: the transport decoded what it was built to decode,
as it was delivered, and nothing could stop it; §8 item 38, #36, ADR 0010).

**Truncation is opt-in, and only for a 2xx body.** Under `truncate_body =
true`, a hop whose final status is 2xx and whose decoded body exceeds
`max_response_size` does not fail. The transfer, or the unpacking, ends on
the same delivery or step as without the option, and the response holds the
first `max_response_size` decoded bytes. Of the decoded body, nothing more than
the limit and that one delivery or step is ever held. The response then also
carries `truncated`,
true, and `observed_bytes`, the decoded bytes reached, counting the
delivery or step that exceeded the limit, as §6.6 counts them; the full size is
not known. What a gzip body holds after the step that passed the limit is not
read, so damage there is not noticed. Under the option, a response within the limit carries
`truncated` false and `observed_bytes`, its body's size. The cut falls
at a byte. A multi-byte character or any other unit of the media type
that straddles the limit is left as cut, for the consumer to handle.
The status is transport-observed (§2.3), so a body is kept only when
libcurl's status and the final status line agree on a 2xx. A body over
the limit under any other status, a header limit, and every body over
the limit under the default still fail as `response-too-large`, with no
body. Like the limit it qualifies, the field applies per hop and is not
a chain budget (§2.5). RFC 9309 §2.5 lets a crawler parse only the
first part of a robots.txt file over its parsing limit, which must be at
least 500 KiB; `robotstxtr` needs that first part rather than a refusal.
*Amended 2026-11-05* (was: every body over the limit fails whole;
maintainer decision of 2026-11-05, `SSRF-pnzhhlve`).

A size-limit failure still returns no body. Only the separate private
fetch of §6.10 may retain an explicitly requested copy of a previously
accepted prefix beside that failure. Its storage is additional to the
guard's delivery limit. It cannot change which bytes the guard accepts.
*Amended 2026-12-18.*

`max_url_length` defaults to 8000 octets per hop, RFC 9110 §4.1's
minimum-support recommendation; no standard sets a maximum. It counts the UTF-8
octets of the URL string `ssrf_prepare_hop()` receives, before either parser
runs. A longer URL refuses as `parse`, and operator detail names the limit. An
error raised by `rurl` or `curl_parse_url()` while parsing is a `parse` refusal,
never an R error to the caller (INV-11). A warning or a message beside a sound
answer refuses nothing: the answer is checked for its shape either way. *Amended
and ratified 2026-12-29* (was "A condition raised by"; #89).
`rurl` 3.0.1 raised an error for non-ASCII inputs under the default, and 3.1.0 no
longer does (`RURL-tlmoybsl`) **[verified]**
(`design/evidence/2026-09-24-content-fetches.R`), and libcurl refuses any URL
over 8,000,000 bytes. *Amended 2026-10-03* (was "`rurl` 3.0.1 raises one";
`SSRF-ugcleomt`).

---

## 6. Result and reason model

### 6.1 Codes are a compatibility surface **[ratified]**

Reason codes are API: `kebab-case`, documented, stable, and enumerable at
runtime. `robotstxtr` and `sitemapr` publish the inherited values in their
reference documentation, so renaming breaks them (S6).

**Versioning mechanism.** Each closed code domain (reason codes,
operational causes, misuse condition classes (§6.6), the provider-endpoint table,
the metadata hostname list and the metadata request markers (§2.3; *listed
2026-12-26, ratified 2026-12-29*, #58))
carries a version stamp, and a
test pins the set of keys to the stamp in both directions: a code added without a
bump fails, and a bump that leaves the pinned set stale fails. The package version
is named alongside, because data stamps do not cover detector logic (`linklint`
`docs/guarantees.md` A3, A8).

**The hop record's fields are API too.** **[ratified]** Consumers log them
(§6.8), so their names, types and meaning are a compatibility surface like
the codes. A test pins the set of field names at every level: the record's
own, those of `origin` (`scheme`, `host`, `port`), those of `redirect`
(`from_hop`, `status`, `cross_origin`, `method`, `body_dropped`, `dropped`),
the names of `redirect$method` (`from`, `to`; a named character vector
today), and those of the chain result (`result`, `chain`). A name is added
only with a `NEWS.md` entry, and none is
renamed or removed but in a major version. The record's code and cause come
from the domains already versioned here; its check is operator detail as
§6.6 names it, not a closed domain. A closed domain of field names with its
own version stamp in `ssrf_vocabulary()` was declined: a field list is a
shape, not a vocabulary a consumer branches on. *Proposed 2026-11-17,
ratified 2026-11-19* (§8 item 35, `SSRF-lejbcwtz`).

### 6.2 Two outcome classes **[ratified]**

Callers MUST be able to branch on **refused by policy** versus **failed on the
wire** without string matching. The token for policy refusal MUST NOT be reused
for network failure.

A refusal carries a reason code (§6.5), the offending address or
host, and the hop index. An operational failure carries a cause from the closed list in §6.6.
The positive outcome is a binding (§2), which carries the validated address set
and the pin actually used.

### 6.3 Vocabulary alignment

**Closed 2026-09-24 by verification** (was **[open]**). The question was whether `raddr`'s own code vocabulary aligns or conflicts with
the published `ssrfr` values. **[verified]** against `raddr` 0.1.2:

- `raddr` publishes a versioned vocabulary, `addr_codes_registry()`: 24 codes,
  each with `since = "0.1.2"`. By `raddr`'s own decision these are **evidence,
  not refusal reasons** (`raddr` `R/codes.R`). Classify codes such as
  `nat64_wk_embedded_not_global` and `teredo_client_not_global` live in the
  `codes` field of `as.data.frame(addr_classify(x))`; `addr_codes()` accepts only
  a parse result. The descriptive vocabulary is `addr_category()`'s levels.
- The two do not collide: `raddr` is `snake_case` evidence, `ssrfr` is
  `kebab-case` policy. **A mapping layer is required**, and it is §6.5's mapping
  table. `raddr` supplies no metadata classification; `cloud-metadata` comes from
  gate 2 and gate 5.

The two inherited misnomers are corrected deliberately rather than propagated:
CGNAT `100.64.0.0/10` reported as `cloud-metadata`, and IPv6 unique-local space
reported as `cloud-metadata` while the space containing it went unblocked. The
consumers have since corrected the first themselves (CGNAT is now `shared`).

### 6.4 Operator detail versus external result **[ratified, with a documented limit]**

Operators receive the full factual record. Untrusted callers receive a minimized
result.

**The mechanism, since `ssrfr` cannot infer trust.** In R the caller *is* the
application, which is the operator; there is no signal distinguishing a trusted
caller from an untrusted one. Therefore:

- `ssrfr` MUST return the full factual record to its caller. These fields of
  `detail` keep their name and what they report: `step`, `check`, `limit`,
  `callback`, `attempts`, `status`, `observed_bytes`, `endpoint`,
  `prefix_length`, `gate` and `tier`. A `check` value that the help names keeps
  its spelling and meaning; new ones can appear. `step` is 1 to 8 while a request
  is prepared and 9 to 13 while it is fetched. The values of `gate` and `tier`,
  the names in `callback`, the wording in `attempts` and all other fields can
  change in any version. *Added 2026-12-29* (#86); *replaced and ratified
  2026-12-30* (all but the first sentence; #91).
- `ssrfr` MUST ship a named minimizing projection — e.g.
  `ssrf_public_reason(refusal)` — reducing a refusal to a value carrying no
  predicate, no address, and no hop index.
- The projection MUST also accept an operational failure (§6.6)
  and return for it the same value it returns for a refusal. Across an untrusted
  boundary the outcome class is an oracle too: `connect-failed` against
  `timeout` separates closed from filtered ports inside any range `allow_ranges`
  opened, and a refusal where `unresolvable` was the alternative tells the
  prober that an internal name exists and resolves to prohibited space. §6.2's
  branch stays available to the caller.
- Applying that projection at the boundary where an untrusted party receives the
  result is the **application's** obligation, and this specification says so
  explicitly rather than leaving it implied.

Assigning projection to the application boundary *without* shipping the projection
would guarantee that every consumer writes their own and some of them leak. That
is the difference between a requirement and a hope.

- **Shape: MUST.** Refusals and operational failures MUST NOT expose which
  predicate fired or which cause ended the hop, which address, or which hop to an
  untrusted caller. *Amended 2026-09-25* (was "Refusals"; `SSRF-nbcgyled`).
- **Timing: SHOULD, best-effort.** Timing uniformity is in direct conflict with
  the lifecycle's normative order. §12 requires scheme and port checks *before*
  resolution, so that a `file://` host never triggers a DNS query to an
  attacker-controlled zone. That ordering guarantees informative timing: a scheme
  refusal returns in microseconds, an address refusal after a DNS round-trip.
  Equalizing them requires artificial padding bounded by DNS timeouts `ssrfr` does
  not control. Operational failures widen the gap: a `timeout` takes
  `connect_timeout` seconds per attempt. The conflict MUST be documented as a
  known limitation rather than papered over.

This resolves the tension INV-12 used to record as open: it is not a tension
between diagnostics and secrecy, it is a question of *who* receives the facts. An
attacker probing an endpoint is not the audience the transparency principle was
written for.

### 6.5 Reason-code vocabulary

**Published — a compatibility obligation.** **[verified]** in consumer source,
`sitemapr` and `robotstxtr` `R/ssrf.R` (2026-09-24); whether their rendered
reference pages list the same set is unchecked.

| Code | Meaning |
|---|---|
| `loopback` | loopback address |
| `private` | private / internal address space |
| `link-local` | link-local address |
| `cloud-metadata` | a known provider endpoint, by address (gate 2) or hostname (gate 5) |
| `shared` | shared address space, RFC 6598 (CGNAT) |
| `unspecified` | the unspecified address |
| `this-network` | `0.0.0.0/8` other than the unspecified address |
| `ipv4-mapped` | IPv4-mapped IPv6, prohibited embedded value |
| `ipv4-translated` | IPv4-translated IPv6, prohibited embedded value |
| `ipv4-compatible` | deprecated IPv4-compatible IPv6, prohibited embedded value |
| `nat64` | NAT64-embedded, prohibited embedded value |
| `6to4` | 6to4 address (refused at tier 1, §5.1) |
| `teredo` | Teredo address (refused at tier 1, §5.1) |
| `isatap` | ISATAP, prohibited embedded value |
| `malformed-address` | address literal that could not be decoded (ADR 0001 §3), or an address `raddr` failed to classify (§8 item 32) |
| `numeric-literal` | ambiguous numeric host encoding |
| `scheme` | scheme not permitted |

**Additions, ratified 2026-09-24.**

| Code | Meaning | Source |
|---|---|---|
| `downgrade` | redirect from a secure to an insecure scheme | ADR 0001 §4. Under INV-8 an `https`→`http` hop is always cross-origin, so credentials are already dropped; the refusal protects response integrity, not credentials. Not refused under §5.3's opt-in `allow_downgrade` (`SSRF-euaruryp`). |
| `userinfo` | embedded credentials in the URL | §12 step 4 |
| `port` | port not permitted | §12 step 5 |
| `host-denied` | matched a caller `deny_hosts` rule | gate 4 |
| `range-denied` | matched a caller `deny_ranges` rule | gate 3 |
| `parse` | syntax failure, or `rurl` and libcurl disagree on the host | INV-2, §4.1 |
| `multicast` | multicast address | gate 1a |
| `redirect-limit` | a 3xx arrived after the chain's redirect budget was spent, including any 3xx under `max_redirects = 0` | §2.5, §5.3 |
| `reserved` | reserved, documentation, benchmarking, IETF-protocol and other special-purpose space no code above names | ADR 0004, superseding ADR 0001 §2.2's `private` for this space |

**Addition, ratified 2026-12-29** (§8 item 40, #77, `reason_codes` version 2).

| Code | Meaning | Source |
|---|---|---|
| `redirect-body` | a redirect to another origin keeps the method of a request whose body cannot go along | §2.3 |

The name follows `redirect-limit`, the other code for a redirect that is refused
for what it asks and not for where it leads.

`unresolvable` and `pin-mismatch` were listed here in the retired guard spec.
They are operational causes (§6.6), not policy refusals: a DNS failure and a
connection-integrity failure are not policy decisions, and listing them here
contradicted §6.2.

**Mapping from `raddr` facts.** When several facts apply, the most specific
wins: gate 2's `cloud-metadata`, then an embedding kind, then the category; an
endpoint that only the reading under any NAT64 prefix finds comes after what tier 1
refuses without it (§5, gate 2; *ratified 2026-12-29*, #80). The
code names the embedding kind (`nat64`) rather than the decoded category
(`link-local`) because the consumers already publish the embedding-kind codes;
the decoded category is carried in operator detail (§6.4).

| `raddr` fact | Code |
|---|---|
| embedding kind `ipv4_mapped`, `ipv4_translated`, `ipv4_compatible` | `ipv4-mapped`, `ipv4-translated`, `ipv4-compatible` |
| embedding kind `nat64_wk`, `nat64_local`, `nat64_nsp` | `nat64` |
| embedding kind `6to4`, `teredo`, `isatap` | `6to4`, `teredo`, `isatap` |
| category `loopback`, `private`, `link_local`, `unspecified`, `this_network`, `shared`, `multicast` | same name, `kebab-case` |
| any other non-global category (`broadcast`, `documentation`, `benchmarking`, `future_use`, `protocol`, `anycast`, `discard`, `dummy`, `discovery`, `special`, `unallocated`) | `reserved` (ADR 0004) |
| parse failure codes | `malformed-address` |
| a `raddr` call that errors, returns `NULL` or returns a wrong shape for an address it has already parsed (INV-11) | `malformed-address` |
| `rurl` `layer1_syntax_verdict` `"fail"`, or `rurl`/libcurl host disagreement | `parse` |
| `rurl` `layer2_policy_verdict` other than `"admitted"` (e.g. `"rejected-scheme"`) | `scheme` |
| `rurl` numeric-literal shape diagnostic on the input host | `numeric-literal` |

### 6.6 Operational causes **[ratified]**

A separate closed enum, `kebab-case`:

| Cause | Meaning |
|---|---|
| `unresolvable` | resolution failed, returned no address, or returned an answer `raddr` cannot parse as an address (INV-11: the hop does not proceed) |
| `pin-mismatch` | the observed peer is not the pinned address, **or peer evidence is absent or malformed** (INV-5; `r-binding.md` §6). Absence of evidence is never a match; the two kinds of attempt that end otherwise are described below the table. |
| `connect-failed` | no validated address accepted a connection |
| `tls-failed` | certificate or hostname verification failed |
| `timeout` | a connect or total deadline elapsed, including work done after bytes arrived |
| `response-too-large` | a size or count limit was reached: decoded body bytes, the bytes of a packed body on the wire, header bytes or header fields (§5.3); operator detail names which. Not a 2xx body cut under `truncate_body`, which is a response (§5.3) |
| `protocol-error` | a malformed, truncated or undecodable response, or a content coding other than one layer of gzip (§5.3). Malformed whatever libcurl makes of it: a header with a NUL byte, or a CR that ends no line; a `Content-Length` that is no number, names two or has more than 18 digits, unless the response has no body by rule (`HEAD`, 204, 304); a folded `Content-Length` or `Transfer-Encoding` (*added 2026-12-26, ratified 2026-12-29*, #60) |

*Added 2026-12-26* (#63): What `protocol-error` says of a header holds
for the header as libcurl hands it over, and two cases depend on its version.
From 8.18.0 on, libcurl joins the lines of a folded field and reads the body by
the whole value, so a folded `Content-Length` or `Transfer-Encoding` is judged by
its joined value; before that, it is malformed. `ssrfr` itself refuses no 204 or
304 and no response to a `HEAD` for its `Content-Length`, but a refusal of
libcurl's stands, and which values it refuses there differs: from 8.17.0 on, it
no longer takes a 200 to a `HEAD` that says `5abc` or `5, 10`, for example.

An attempt without peer evidence ends as a connect timeout only when all of this
holds: libcurl reports a timeout; its timers `namelookup`, `connect` and
`pretransfer` are all 0, so it had no address ready to dial, no connection and
no request ready to send; its trace shows that it took the pinned address in
place of the host and names no peer; no header or body byte arrived; and no
callback of `ssrfr` failed or stopped the transfer. No request was sent then, so
nothing is withheld. The attempt fails over as any connect timeout does (§2.5).
Every other attempt without evidence is `pin-mismatch`, except one without a
socket, below. One that lacks only
libcurl's word about the pinned address may have spent its time on a lookup of
libcurl's own, under a pin that did not hold (INV-5). One that lacks only an
unset timer may have dialed a peer that its trace names in words `ssrfr` does
not know. *Amended 2026-12-25* (#33). libcurl 8.21.0 and later no longer say in the
trace that they took the pinned address, so with them such an attempt is
`pin-mismatch` (*noted 2026-12-26, ratified 2026-12-29*, #55).

An attempt at an IPv6 address without peer evidence ends as `connect-failed` only
when all of this holds: libcurl is a version from 7.88.0 to 8.20 and reports that
it could not connect; its timers `connect` and `pretransfer` are 0; its trace
shows that it took the pinned address in place of the host, says once that it
failed to connect to that address and port, names no peer and has no line that
`ssrfr` does not know; from libcurl 8.17.0 on, the trace also says that no socket
could be opened; no byte was sent or received; and no callback of `ssrfr` failed
or stopped the transfer. libcurl names a peer before it dials, so none was dialed,
and the attempt fails over (§2.5), whatever the reason for the missing socket, a
shortage of files included. Other versions of libcurl say too little for this, or
have not been read, so with them it is `pin-mismatch`, and so it is when the
version is not known. An attempt at an IPv4 address without a socket is always
`pin-mismatch`: the usual reason is that the process has no file left to open.
*Amended and ratified 2026-12-31* (#61).

*Added 2026-12-26* (#59): Two checks of `pin-mismatch` say that there was nothing
to judge. `no-transfer`: the transfer could not be opened, run or read, the end of
its helper process included. `no-helper`: the hop needs a helper process (§14.1)
and none could be started, the one that started would not check certificates as it
has to, or there is no list of trusted certificates. Then nothing was sent and no
address was tried, so the failure has the `step` 10 and no `attempts`.

When several limits trip during one transfer, the first one reached ends it and
names the cause.

Under §5.3's `truncate_body`, a 2xx body over `max_response_size` is a
response cut at the limit, not a `response-too-large` failure. *Amended
2026-11-05* (`SSRF-pnzhhlve`).

A `response-too-large` failure's operator detail names the `step`, the
`check` (`decoded-bytes` for the body, `compressed-bytes` for a packed body that
reached its limit on the wire without passing `max_response_size` unpacked,
`header` for header bytes or fields, the trailer fields of a chunked body
included), the `limit` and the `attempts`.
At the `decoded-bytes` check the header was whole and within its limits, so
the failure also carries what the transport observed before the limit ended
it: `status`, the final response's status, which the binding records as well
(§2.3), and `observed_bytes`, the decoded body bytes reached, counting the
delivery or the step of unpacking that exceeded the limit. A consumer can then
tell a `404` with a large body from a large `200`. The status is transport-observed: libcurl's report,
recorded only when it is the final status line's, so when the two disagree, or
libcurl reports none, the failure carries `observed_bytes` alone. A `header`
failure carries neither: `ssrfr` reads no status out of a header that failed
its limits. A `compressed-bytes` failure carries the `status` by the same rule,
and no `observed_bytes`, since its decoded size is not known. `Location` is not
recorded (`location` and `location_count`
stay unset): no size-limit failure is followed, a 3xx whose body passed the
limit included, so a recorded target would serve only to mistake the failure
for a redirect in hand. *Amended 2026-10-21* (`SSRF-hotiouqk`) *and 2026-12-25*
(#40).

Two checks of `protocol-error` belong to a body with a content coding (§5.3).
`content-coding` is a coding `ssrfr` does not take, or a
gzip body that is damaged, breaks off or has more after it. `unpack-error` is a
fault on `ssrfr`'s own side: R had no connection left to unpack with, or its
gzip reader does not say which CRC it computed (ADR 0010, item 9). *Amended
2026-12-25* (#36). Both are reached only once the final header block is whole
and within its limits, so the failure carries the `status`, and the binding
records it, as at the `decoded-bytes` check: a `404` whose body cannot be read
is still told apart from a server that does not answer. `Location` is not
recorded here either. *Amended 2026-12-25* (#40).

When failover (§2.5) exhausts the validated addresses, the cause is `timeout`
only if every attempt ended because `connect_timeout` elapsed, and
`connect-failed` otherwise. Operator detail lists each address tried and how its
attempt ended. `total_timeout` elapsing is `timeout` wherever it happens.

Misuse of the API — a spent binding, a `from` that is not a followed redirect, an
invalid request-plan header, a malformed policy — is an operational *error* raised
as an R condition, not a cause carried in a result.

Callers catch these conditions by class, so the class names are API, a closed
domain versioned like the codes (§6.1). Every misuse condition has the class
vector `c("ssrfr_error_<kind>", "ssrfr_error", "error", "condition")`, built
with base R's `errorCondition()`, and carries its kind as a data field for
logging. The kinds:

| Class | Raised when |
|---|---|
| `ssrfr_error_invalid_policy` | building a policy fails its construction checks (§5.3) |
| `ssrfr_error_invalid_request` | a request plan breaks §2.3's header or body rules |
| `ssrfr_error_invalid_from` | `from` is unspent, records a failed fetch, or is not a followed redirect (§2.3); or, on a redirect hop, `url` is not the `Location` `from` recorded, byte for byte (§2.6). *Amended 2026-09-27* (`url` clause added; `SSRF-fvtqbanc`) |
| `ssrfr_error_spent_binding` | `ssrf_fetch()` receives a binding whose fetchability is spent (§2.5) |
| `ssrfr_error_budget_change` | a redirect-hop policy states a different `max_redirects` or `total_timeout` (§2.5) |
| `ssrfr_error_invalid_argument` | any other argument of the wrong type or shape, including `request` and `from` passed together, or neither |

The most specific kind applies: `ssrfr_error_invalid_argument` covers only what
no other row names. A condition's message follows §2.3's redaction rule.
*Ratified 2026-09-25* (§8 item 27, `SSRF-cnljaaek`).

### 6.7 Conventions

Reason codes and causes are `kebab-case`. For reason codes this diverges from
the sibling TypeScript project's `snake_case` (its causes are already
`kebab-case`) and from `raddr`'s `snake_case` evidence codes; the divergence is
**deliberate**, to preserve the published values above. *Corrected 2026-09-25*
(`SSRF-qttneqxp`).

### 6.8 The hop record **[ratified]**

OWASP Top 10:2021 A10 asks for every accepted and blocked network flow to be
logged (REQ-073 in the requirement coverage, §7), and an investigation needs
facts only `ssrfr` holds: the address it connected to, the status of each
redirect, whether a hop was downgraded. Callers with their own loops keep
their own hop logs today, each with other fields (§1.3, S6). The hop record
is one standard, operator-side account of a hop, the same whether
`ssrf_fetch_chain(records = TRUE)` (§2.2) or a caller's loop builds it.
`ssrfr` itself still logs nothing: the record is the data an application's
log is made from.

**The builder.** `ssrf_hop_record(binding, outcome, record_query =
c("omit", "include_sensitive"))` returns the record of one hop, a plain list
of class `ssrfr_hop_record` that holds no environment and no binding.
`outcome` is the response, refusal or failure the hop ended with;
`record_query` decides only whether the record's `url` keeps the query
(below), and a value other than its two is `ssrfr_error_invalid_argument`.
Every refusal and failure `ssrfr` builds names its lifecycle step (§12) in
`detail$step`: 1 to 8 for one `ssrf_prepare_hop()` returned, 9 to 13 for one
`ssrf_fetch()` returned. `binding` is that hop's binding, or `NULL` exactly
when the outcome came from `ssrf_prepare_hop()`, which made none. The builder
checks, and raises `ssrfr_error_invalid_argument` (§6.6; no misuse class is
added) when one fails:

- `outcome` is a response, a refusal or a failure.
- Without a binding: the outcome is a refusal or failure whose step is 1 to
  8. A response, or a refusal or failure from `ssrf_fetch()`, such as
  `redirect-limit` or `connect-failed`, needs its binding.
- With a binding: the binding is spent and records an outcome
  (`state$outcome` is set), and the outcome agrees with it. A response:
  `state$outcome` is `"response"` and the response's status equals
  `state$status`. A refusal or failure: its step is 9 to 13, its hop equals
  the binding's, and its code or cause equals `state$outcome`.

These checks catch a mismatched pair, not every one: a response carries no
hop index, so two successful hops with one status, or two fetch-side outcomes
of one hop, code and step, cannot be told apart. Pairing them is the
caller's, as passing the right `from` is.

**Fields.** Every record has every field. The last column is the exact value
of a field in a record built without a binding.

| Field | Type | Value | Without a binding |
|---|---|---|---|
| `hop` | integer | the hop index, 1 for the first hop | the outcome's `hop` |
| `url` | string | the hop's URL as scheme, host, port and path, rendered from `rurl`'s parse of the binding's `url`: never userinfo or fragment, and the query, after a `?`, only under `record_query = "include_sensitive"`; `NA_character_` when `rurl` cannot parse it | the same, from the URL the binding would have held, which the outcome keeps beside its own `url` (below); `NA_character_` when `rurl` reads no scheme and host in it, or it is not text |
| `origin` | list | `scheme` (string), `host` (string), `port` (integer) of the binding's origin (§2.3) | `list(scheme = NA_character_, host = <the outcome's host>, port = NA_integer_)`, the host as the refusal or failure names it (§6.2), itself `NA_character_` when it names none |
| `address` | string | the address the refusal or failure names (§6.2), such as the address refused or the one last attempted; `NA_character_` when it names none, and for a response | the same |
| `pin_used` | string | the address the fetch connected to (`state$pin_used`); `NA_character_` when no connection opened | `NA_character_` |
| `attempts` | character | each connection attempt as the address and how it ended (`state$attempts`); `character(0)` when none was made | `character(0)` |
| `status` | integer | the transport-observed status the binding records (§2.3), including that of a `redirect-limit` refusal or of a failure at a check of the body (`decoded-bytes`, `compressed-bytes`, `content-coding` or `unpack-error`; §6.6); `NA_integer_` when none | `NA_integer_` |
| `redirect` | list or `NULL` | the binding's redirect record (§2.5): `from_hop`, `status`, `cross_origin`, `method` (named `from`, `to`), `body_dropped`, `dropped` (lowercase field names only); `NULL` on a first hop | `NULL` |
| `downgrade` | logical | the binding's `downgrade` (§2.5): `TRUE` when the hop was an `https` to `http` redirect that `allow_downgrade` admitted (§5.3), `FALSE` otherwise | `NA` |
| `result` | string | `"response"`, `"refusal"` or `"failure"`, the outcome's class, so a log branches without string matching on a code (§6.2) | the same |
| `code` | string | the refusal's reason code (§6.5); `NA_character_` otherwise | the same |
| `cause` | string | the failure's cause (§6.6); `NA_character_` otherwise | the same |
| `check` | string | the outcome's `detail$check` when it is a string; `NA_character_` otherwise | the same |
| `accept_encoding` | string | the `Accept-Encoding` value the transport asked libcurl to send for the hop's request (`state$accept_encoding`), kept once its connection opened, below; `NA_character_` exactly when `pin_used` is. *Added 2026-12-01* (`SSRF-odvnbocc`) | `NA_character_` |

A refusal's or failure's own `url` is a display form, with percent-escapes
decoded and the A-label of an internationalized host added as a hint, so the
hop's URL cannot be read back from it. Every outcome `ssrf_prepare_hop()`
returns therefore carries, as its attribute `record_url`, the string a record
under `"include_sensitive"` shows: no userinfo and no fragment, and the query,
which `url` holds too. Two calls with one URL give the same record URL,
whether the hop was bound or not. An empty query, a bare `?`, is not in the
record's URL. *Added and ratified 2026-12-29* (#87). A hop refused before its URL
was resolved, as one over `max_url_length` is, has the URL it received, or `NA_character_` when that
names no host by itself. *Amended 2026-12-26, ratified 2026-12-29* (was: read from the
outcome's `url`, which lost the URL of a refused hop with such a host; #48).

There is no `Location` field. A followed redirect's target is the next hop's
`url`, resolved once, by `ssrf_prepare_hop()` (§3.2), so the record needs no
second resolution that could drift from it; a redirect the caller's loop
chose not to follow leaves its target on the binding, as `state$location`.

**The `Accept-Encoding` sent.** A caller that records a response's
`Content-Encoding` needs the request side too, and the transport sets that
field itself (§5.3, `r-binding.md` §5). The record's `accept_encoding` is the
value the connected attempt's libcurl options carried. `ssrf_fetch()` keeps
it in the binding's `state$accept_encoding` when it keeps `pin_used`, once a
connection to a validated address opened and the pin check passed; the
record reads that kept value and never recomputes it from the session's
libcurl capabilities. So `accept_encoding` is `NA_character_` exactly when
`pin_used` is: for a hop `ssrf_prepare_hop()` refused or failed (no binding),
for a fetch that made no attempt because `total_timeout` was already spent
(§6.6, step 10), for one whose every attempt failed to connect
(`connect-failed`, `connect-timeout`), where no request byte reached any
peer (§2.5), and for a `pin-mismatch`, its `no-transfer` check included,
which records no pin either. A failover keeps the value of the attempt that connected. The field
records what `ssrfr` asked libcurl to send, not proof of what reached the
wire. *Amended 2026-12-01* (the field added; §8 item 36, `SSRF-odvnbocc`).

**The query is omitted by default.** An intermediate redirect URL can carry
a secret in its query, an OAuth `code`, a presigned signature or a
magic-link token, and a record is what consumers are told to log. So a
record's `url` omits the query unless the caller asks for it with
`record_query = "include_sensitive"`, on `ssrf_hop_record()` or on
`ssrf_fetch_chain()`; the choice is the caller's, since debugging a
query-driven redirect loop needs the query. Fetching always uses the full
URL (§2.3): `record_query` shapes the record, never the request. The path
stays, so a secret a server puts in the path reaches the record; that
residual is the application's to redact, and the documentation calls
records query-omitted, not free of secrets.

**What a record never holds.** No body, and no response header value. No
fragment or userinfo, and no query but under `"include_sensitive"`. No
request-plan value: header values, the body and the `carry` nominations stay
on the binding; only the method before and after a redirect and the names of
dropped fields appear, in `redirect`. No operator `detail` field but `check`:
the rest stays on the outcome, where §6.4 and the outcome's `format()`
already govern it. No policy, TLS setting or validated address set; they
stay readable on the binding (S4).

**Printing.** Retention and printing are separate. The `print` and `format`
methods of a record and of a chain result follow §2.2's rule for a response:
no body and no header value. The one header value a record prints is its
`accept_encoding`, a constant `ssrfr` chose (§5.3), not caller or server
data. They never show query text, even of a record
that keeps it: a URL prints with its query replaced by `?<query withheld>`.
A record shows its hop, result, code or cause and check, status, URL, origin,
address, pin, attempts, downgrade flag, redirect line, the latter as
`format()` of a binding shows it, and last the `Accept-Encoding` sent.
*Amended 2026-12-01* (was without the `Accept-Encoding`; `SSRF-odvnbocc`). A chain result prints its `result` as that
value's own `format()` does, its URL's query withheld the same way, then one
line per hop. No error or diagnostic the builder or the helper raises quotes
a value, so none shows a query either (§2.3).

**Who sees it.** A record holds network facts: it names the predicate, the
address refused or last attempted, the pin the fetch connected to and the
hop, so it is operator detail under §6.4 and INV-12, and so is a chain. An
application that reports a chain's end to an untrusted party passes the final
outcome alone, a refusal or failure projected with `ssrf_public_reason()`,
and never a record, the chain, or the chain result.

Declined: a `location` field, resolved or raw, which needs a second
resolution or can carry userinfo and a query secret into a log; the query
kept with its parameter names and its values withheld; leaving `address` out,
which leaves a blocked flow's log without the address refused. *Proposed
2026-11-17, ratified 2026-11-19 with the query rule revised* from always
omitted to omitted by default and kept on request (§8 item 35,
`SSRF-lejbcwtz`).

### 6.9 Private observations for one hop **[ratified]**

Ratified 2026-12-18 (SSRF-spredjia). This adds
two opt-in entry points to §2.2. It grants no new permission to fetch.

**Ownership.** In an application's own loop, use
`ssrf_prepare_hop_diagnostic(url, policy, request = NULL, from = NULL)`
and, only for a binding, `ssrf_fetch_diagnostic(binding)`.
Each runs the same core once and returns a private pair. Its `value` is the
ordinary result, including a refusal or failure. Its `observations` describe
only that call. Pass only the binding value to fetch or as the next
`from`. Fetch consumes it exactly as before. Either call can be used alone.
Pair observations by hop in that loop and keep only the calls needed.
No chain helper change, shared collector, user callback or trace reference
on any ordinary value, even inside binding state. A collector there would
travel with serialized bindings. No new response capture.

**Existing evidence.** Read the following in place, without copying it into
observations (inventory at d51c053).

- The binding (§2.5) gives hop, URL, origin, ordered validated set, first
  pin, request plan, policy, budget, TLS, redirect and downgrade. State
  gives lifecycle flags, elapsed time, status, Location and count, outcome,
  actual pin used, encoding and ordered address/ending strings. An attempted
  address alone does not establish a connection.
- Operator outcomes give hop, host, address, redacted URL, code or cause
  and step-specific detail such as check, callback, limit or observed bytes.
  Responses give status, headers and decoded body with §5.3 truncation
  metadata when enabled.
- §6.8 already joins hop, URL under its query rule, origin, address, pin
  used, attempts, status, redirect, downgrade, result, code, cause, check
  and encoding, with missing fields for preparation outcomes. It remains
  the standard operator record.

**Preparation.** Preserve only readings already made, including on early
returns before a binding exists. From R/parse.R retain rurl verdict flags,
known input and wire diagnostic tokens, IP flag, each parser's safe host
reading and the agreement check result. Withhold both host readings unless
agreement is established and both are safe to retain. Preserve disagreement,
indeterminate agreement and checks never reached as distinct states.
Record literal gate facts without a lookup. For names, measure elapsed
seconds around the existing lookup in R/resolve.R, including errors.
Keep the absolute DNS question, resolver result category (including error,
empty and unreadable), and answer positions in returned order across both
families, including duplicates. Preserve readable addresses, family,
reachability, category, embedding kinds and carried address facts as read,
and each evaluated gate decision and reason where available, before the
whole-set verdict discards rejected answers. Keep the readability result per slot.
Distinguish unreadable text (`FALSE`), a failed reading (`NULL`) and a
check never reached, even when one bad slot prevents classification of all.
Withhold unverified address text. Never complete missing facts by parsing,
classifying or resolving again. No TTL or CNAME inference.

**Fetch.** Index rows by actual attempt ordinal in R/engine.R, including
unsuccessful attempts and callback stops. Never split the state strings to
recover facts. Record the validated index, applied connect and total
timeouts in milliseconds, protocol restriction mode, pin check result (`absent`
also for the attempts without evidence that §6.6 ends as a connect timeout or as
`connect-failed`; *amended 2026-12-25*, #33, *and 2026-12-31, ratified that day*, #61), stop stage,
callback, check, limit and normalized failure category where known. Keep attempt endings distinct from the final hop outcome, including
a later budget failure. No row for an address skipped on deadline.
Count decoded bytes retained separately from bytes observed through the
last delivery (including the chunk crossing the cap). Mark the latter
exact only on known completion, otherwise a lower bound when measured.
Missing is distinct from a measured zero. Count each nonempty decoded
delivery in the body callback, even when the first header check or a
deadline rejects it before the guard counts bytes. For a body with a content
coding count each step of its first reading instead (§5.3), never a packed byte:
one that is not unpacked counts zero (*amended 2026-12-25*, #36). Use a separate
counter.
Contain observation errors and warnings, including warnings promoted to
errors, inside the callback around only the observation operation. A failed
counter makes that measurement unavailable. No diagnostic condition may
reach the transport's callback failure handler or change a stop decision.

Read only redirect, namelookup, connect, pretransfer, starttransfer and
total seconds from the existing final handle data in R/dependencies.R,
including on failure when available. Preserve reported zeros without
claiming the phase completed. Pinned namelookup does not measure upstream
DNS. Pretransfer does not establish TLS handshake time. Mark handshake
time unavailable. Distinguish not run, unavailable and omitted by cap
for every group and missing metric.

**Bounds and failure.** Per call allow at most 64 answer or attempt rows,
eight embedded readings per address, 32 diagnostic tokens and 255 bytes
per string. On overflow keep the first 64 rows unless the decisive row
lies later, in which case keep the first 63 and that row. For DNS use the
first unreadable slot on an unparseable set, otherwise the first answer
that refused the set, if any. For fetch use the last actual attempt,
including on exhaustion or timeout. Preserve original one-based ordinals
and report the omitted row count. Never accumulate an unbounded trace
before selecting rows.

Build observations from attribute-free scalar values in fixed fields
with package-defined names. Never carry input names, classes, other
attributes or nested dependency objects into them. Map known tokens to
package constants and mark unknown tokens unavailable.
Check lengths before copying, omit oversized or invalid text whole and
keep a completeness flag and omitted counts where known. Continue all
guard work past these limits. These bound retained observations, excluding
the existing result and any history the application chooses to accumulate.
Recoverable observation errors yield incomplete or unavailable observations
without emitting condition text. Never catch a guard error as an observation
error. Existing thrown errors still propagate without a pair. Never retry
to recover evidence, change callback returns or reset a deadline.
Measurement costs time and cannot guarantee identical wall-clock races.

**Disclosure.** Both pair and observations are operator-only. Their print,
format and structure methods show fixed labels and completeness only.
Never log automatically or provide a public trace export. Generic R
serialization of the private pair can expose everything in it. Keep it
private and export only the existing §6.4 projection for negative results.
Observations exclude URLs, paths, URL queries even under
`include_sensitive`, credentials, header or body content, proxy values,
debug buffers and arbitrary condition text. No raw query in package
printing or errors. §6.8 and public reason codes remain unchanged.

**Ratification tests.** Compare ordinary and diagnostic loops under fixed
clocks with mixed DNS refusal, parser disagreement, resolver failure,
failover, blocked redirect, timeout, TLS failure, callback abort and
truncation. Compare lookup and request counts, targets, options, endings,
state, results and projections. Check missing phases, no-attempt paths,
overflow, injected capture faults, isolated interleaved loops, non-UTF-8
input and secret sentinels in printing, conditions and serialized ordinary
results (including bindings, checking for added data).

- Make answer 65 the sole refusal and, separately, the first unreadable
  slot. Make attempt 65 succeed after 64 failures. Expect rows 1–63 and
  65, one omission and identical guard decisions in each paired test.
- Reject the first delivery on headers and separately on timeout. Check
  observed versus retained counts. Inject a counter error and a warning
  under `options(warn = 2)` on otherwise successful and aborted transfers.
  Assert unchanged callback returns, attempt endings and outcomes.
- Put secret sentinels in names, classes, custom attributes and unknown
  tokens. Check serialized observations for leaks. Verify withheld hosts
  on disagreement and indeterminate agreement, and distinct readability
  states in one mixed set.

Run the local gate.

Review against §13 covers unchanged parser authority and refusal on
ambiguity (1–2), decoded classification and wholesale validation (3–4),
single resolution, peer checks and unambiguous CONNECT_TO (5–6), fresh
hop validation and credential stripping (7–8), TLS and ambient isolation
(9–10), fail-closed decisions and minimized disclosure (11–12), positive
reachability including embeddings and deny precedence (13–14).

---

### 6.10 Private evidence from one guarded fetch **[ratified]**

Ratified 2026-12-18 (SSRF-wfrlbgaj, SSRF-jnfjvntj). The result holds
the §6.9 pair in `diagnostic` and the separate evidence in `capture`.

An operator investigating a failed fetch may need the bytes the guard
already had when it stopped. A count cannot recover them. Collect only
what the operator selects for this hop, from the original guarded attempt.

#### One owner and one attempt

- A separate `ssrf_fetch_private(binding, header_bytes = 0,
  failure_bytes = 0, reports = FALSE, errors = FALSE)` spends the binding once
  through the same fetch core as §6.9. Only a trusted operator selects these
  options. Each byte budget enables only its own sensitive component.
  Zero disables it. Neither reports nor errors ever enable content capture.
- Require one finite whole number per budget, from zero through 65536 bytes for headers
  and 1048576 bytes for the decoded prefix, and a single nonmissing logical each
  for reports and errors. Reject invalid options before starting the fetch with
  `ssrfr_error_invalid_argument`, without quoting values. These ceilings
  bound the extra copy independently of raisable policy limits.
- Return the unchanged §6.9 pair and a separate private capture in one
  operator-only result. Keep the pair independently serializable. Neither
  member of the pair can reach the capture. The unchanged §6.9 observations
  supply the attempt counts and timings. Never attach capture state to a
  binding, ordinary outcome, diagnostic, hop record or chain. No shared
  collector, caller callback, file, live handle or automatic logging.
- Select only the attempt that passed the existing pin check and did not end as
  `connect-failed` or `connect-timeout`: the one that ends failover. Associate it by original one-based attempt
  ordinal, even beyond §6.9's row limit. Transport errors are the exception:
  each row belongs to its own attempt, by ordinal. Discard provisional data
  between attempts. Never substitute an earlier attempt or carry options to a
  redirect. No attempt, exhausted failover or a deadline before connection
  yields no selected attempt. On `pin-mismatch`, including missing transfer,
  missing or malformed evidence and trace failure, discard **all** capture
  data, including lengths and reports. Expose only a fixed withheld marker
  alongside the unchanged pair. Never release provisional data on an error.

#### Two independent byte budgets (SSRF-wfrlbgaj)

**Headers.** Take the first bytes of the final raw `info$headers` buffer
the transport already obtained.
Limit the copy to the smaller of `header_bytes` and `max_header_bytes`.
On a response, refusal or failure, preserve whatever is present in buffer
order, including informational blocks, duplicates, case, spacing, binary
octets, partial lines and trailers. Copy before any text conversion or
normalization. Do not join progress snapshots, reconstruct missing lines
or promise wire fidelity. For instance, libcurl may reject a second
`Location` before buffering it.

Only the existing guard measures and parses the full original buffer
([R/header.R](../../R/header.R), [R/fetch.R](../../R/fetch.R)).
Trailer bytes still count against both header limits as applicable.
Neither a trailer nor an interim block can supply a redirect, change the
status or repair an invalid final block. A capture cap can split a line.
It never limits the guard's input.

**Decoded prefix.** On an operational failure only, take up to the smaller
of `failure_bytes` and `max_response_size` from the start of the decoded
chunks the guard's body callback, or its unpacking of a gzip body, had already
accepted. Never take packed bytes. A step in which the body was found damaged is
not accepted, unless the damage is a wrong CRC and, from R 4.6 on, another gzip
member follows. Nor is the last step until the body is shown to be whole (§5.3),
unless its download stopped at the limit on the wire. A body not unpacked to its
end leaves an `incomplete` prefix beside a header that may be `complete`
(*amended 2026-12-25*, #36). Preserve byte order without decoding text. A chunk
rejected by the header check, deadline, callback failure or size check
contributes nothing. In particular, exclude
the entire crossing delivery on an oversize failure, even when space remains.
If a provisional 2xx cut loses status agreement or fails response validation,
exclude that provisional slice too. When acceptance cannot be established,
withhold the uncertain bytes. Never bridge a gap.

A returned response already owns its body, including a confirmed §5.3 cut.
Do not duplicate it. A `redirect-limit` refusal gets no body prefix. If the
last deadline check turns an otherwise valid response into a failure, use
only the accepted prefix under the same cap. No prefix makes a failure
fetchable, followable or safe to parse as a complete representation.

**What the operator can tell.** For each component distinguish
source extent from capture loss. Use fixed fields with package-defined
names and plain scalars. Keep the bytes as an attribute-free raw vector.

| Field | Meaning |
|---|---|
| `state` | `disabled`, `not-applicable`, `unavailable` or `available`. Only available has bytes and measured lengths. A known empty source gives `raw(0)` and zero lengths. Missing evidence never supplies a zero. |
| `source_bytes` | Bytes in the available final header buffer or the proven accepted decoded prefix, before the private cap. Excludes any unconfirmed slice. |
| `kept_bytes` | Length of the returned raw vector, the smaller of the source length and effective cap. |
| `capped` | True exactly when the private copy omits source bytes. Equality with the cap alone does not establish loss. |
| `extent` | `complete` only with evidence of normal completion for that component. Use `incomplete` on a known cut or stop and `unknown` when completion cannot be established. A final header terminator alone cannot establish that all trailers arrived. |

Outside the whole-capture withholding rule, a zero budget gives `disabled`.
An enabled component with no eligible attempt or outcome gives
`not-applicable`. For an eligible component, a missing or unreadable
source or failed copy gives `unavailable`. Only `available` carries
`capped` and `extent`.

An incomplete source may also be capped. A zero-length accepted prefix
after a rejected first delivery says nothing about an empty server body.
Read decoded bytes observed and retained by the guard
from the matching §6.9 row. The exact, lower-bound or unavailable
qualification applies to the observed count. The retained count can include
a provisional slice that private extraction must exclude. Neither count
measures transfer bytes or private storage.

**Allocation and failure.** At most 1179648 bytes of extra payload per call,
plus fixed metadata. Check lengths before copying. Fill bounded storage
directly from the existing buffer and accepted chunks. Never concatenate
the whole body for capture, retain a larger backing object, accumulate
per-chunk metadata or, the rows of transport errors apart, hold a copy per
address. Keep temporary allocations bounded by the selected caps as well. This
bound excludes the ordinary transfer, §6.9 pair and any history the operator
separately keeps.

Isolate capture operations from guard operations. On a recoverable capture
fault, including a warning promoted to an error, discard the affected
component and mark it unavailable without emitting condition text. Never
swallow guard errors. Those still propagate without a result. Preserve
callback returns, cancellation, limit precedence, elapsed accounting and
all deadline checks. Extra work costs time and can affect a wall-clock
race. No extra reads, lookups, requests, retries or budget extensions.

#### Transport errors (#29)

With `errors = TRUE`, keep one row for each attempt of this hop that libcurl
ended with an error, those that failed over included: the attempt's original
one-based ordinal, `class` and `message`. `class` is the name of curl's error
class: `curl_error_` and at most 64 lowercase letters, digits and underscores,
else unavailable. `message` is the text curl reported with it, as an
attribute-free raw vector of at most 1024 bytes, with `source_bytes`,
`kept_bytes` and `capped`. Never decode it. An attempt a callback of `ssrfr`
stopped has no row, since curl's error then describes the stop, nor has one whose
helper process did not answer in time (§14.1; *added 2026-12-26*, #59). Keep at
most 64 rows, chosen as in §6.9, and report how many were left out. In a row, `NA` marks
what is unavailable; an unavailable message is `NULL`, an empty one `raw(0)`. No
such attempt at all gives `not-applicable`.

The message is libcurl's text for people. It can hold the requested host, the
pinned address and port, and text the server chose, such as a name from its
certificate or a header value. It differs between versions and TLS backends
([measured](../evidence/2026-12-25-transport-errors.txt)). No decision of the
guard reads it, and no cause, check or reason follows from it.

The transport wrapper hands the message over only when the operator asked for
it. In every other fetch as little as before leaves the wrapper: the class, and
one flag read from the text (`r-binding.md` §5). *Amended 2026-12-25* (#29).

#### Reported method and HTTP version (SSRF-jnfjvntj)

With `reports = TRUE`, consider only `method` and `http_version` from the
selected attempt's **existing final** `curl::handle_data()` reading. Keep
each independently as a package constant or unavailable. Without a selected
attempt there is no report. A pin match alone cannot establish that a
request went out or that an HTTP response arrived.

The [local probe](../evidence/2026-09-24-test-harness-probes.R) lists both
names even on a fresh handle. That establishes field presence only. This
contract qualifies **no build** for either report. Before admitting a value,
require recorded source evidence and reproducible offline fixtures for the
R curl and libcurl versions, platform, request form and termination path.
Verify the field's type, mapping, when it becomes meaningful, and how
unused, failed and canceled handles differ from completed transfers.
Unverified combinations stay unavailable, including on a successful fetch.

| Private field | Evidence required in addition to build verification |
|---|---|
| `reported_method` | Evidence that the handle reports the effective method for this actual request. Initially allow only exact `GET`, `HEAD` and `POST` reports. Exercise method overrides and redirected POST separately. The binding holds the plan. Never fill from it or treat a default GET as evidence. |
| `reported_http_version` | Evidence that the handle reports the HTTP version used for this response. Require an agreed final response status and a verified mapping to `HTTP/1.0` or `HTTP/1.1`. Never derive the report from a status line, TLS metadata or the option value. |

These are output filters only. Reject missing, ambiguous, malformed,
attributed, unknown or default-only readings without echoing them.
Keep planned settings separate. [R/transport.R](../../R/transport.R)
requests HTTP/1.1. That setting and a reported HTTP/1.1 reveal nothing
about server HTTP/2 support. No negotiation change or capability probe.

**Transfer counters deferred.** Expose no upload, download or wire totals.
The existing `attempt_address_progress()` arguments have no established
contract here for units, direction, framing, compression, resets, missing
or final samples, cancellation or completion. Do not sample them for this
feature. No substitution from Content-Length, buffer sizes or decoded
counts. Never report an unknown transfer count as zero or a lower bound.

#### Extraction and disclosure

Only a deliberate operator action through
`ssrf_extract_sensitive(result, component)` returns one selected component
invisibly, with its metadata. Require an exact component name from
`headers`, `failure_prefix`, `reported_method`, `reported_http_version` and
`errors`. No bulk export. Package print, format and structure methods for the
wrapper, capture and extracted component show fixed labels only. No raw bytes,
URL, query, header value or reported token in those renderings, warnings,
errors, messages or logs.
Never collect request headers, compressed debug bytes, trace buffers, proxy
settings or TLS secrets, nor any condition text but the transport errors above.

Response bytes can contain cookies, query secrets, echoed credentials,
control sequences and arbitrary binary data. Extraction provides no access
control. Generic inspection or serialization of the private
wrapper can reveal everything. Keep it and any extracted data in restricted
operator storage with explicit retention and deletion limits. Keep them out
of logs, public archives and untrusted output. Across a trust boundary use
only §6.4's `ssrf_public_reason()` for any negative outcome.

#### Required offline acceptance cases

Use paired synthetic inputs and fixed clocks with capture off, each option
alone and all together. Compare lookup and request counts, target, options,
callback decisions, cancellations, attempts, elapsed budget, binding state,
outcome, §6.9 observations and public projection against the corresponding
existing calls. Verify single use even on a thrown guard error.

For decoded deliveries of 2 then 5 bytes, set `max_response_size = 4`,
`truncate_body = TRUE`, a private budget of at least 4 and enough redirect
budget. Assume matching statuses and valid headers.

| Status | Observed (§6.9) | Guard retained | Ordinary outcome | Private failure prefix |
|---|---|---|---|---|
| 200 | 7 (lower bound) | 4 | Truncated response, first 4 bytes | Not applicable |
| 302 | 7 (lower bound) | 2 | `response-too-large`, no follow | First 2 bytes |
| 404 | 7 (lower bound) | 2 | `response-too-large` | First 2 bytes |

The measured delivery sum is exactly 7 in each case. It is a lower bound
on the full decoded size. Repeat with a one-byte private budget, expecting
one capped byte on each failure and unchanged guard counts. With truncation
off, the 200 follows the same failure rule. Also test a provisional 2xx
whose reported status disagrees.

- Preserve a 103 followed by duplicate mixed-case fields with non-UTF-8
  values and trailers. Check a trailer `Location`, malformed or conflicting
  final `Location`, a header stop, a redirect refusal and a cut mid-field.
  Compare against the actual buffer supplied by the fixture.
- Exercise empty and missing buffers, first-delivery rejection, timeout
  before and after acceptance, callback abort, late deadline, pin mismatch
  with plausible bytes, failed trace, no transfer and failover to attempt
  65. Check no stale bytes, ordinal drift or cross-hop retention.
- Check zero, exact cap, one beyond, invalid budgets and large inputs in
  many chunks. Measure extra allocation separately from the guard's own
  buffers. Inject errors and warnings under `options(warn = 2)`. Plant
  secrets in bytes, attributes and errors. Check renderings and conditions,
  and compare serialized bindings, ordinary results and diagnostics for
  added data. Verify deliberate extraction byte for byte.
- Compare unused handles, successful requests, connection and TLS failures,
  timeout, abort, compressed and chunked responses, missing fields and
  misleading defaults. Check each report independently against fixture
  facts. Document unsupported platforms and confirm counters stay absent.

---

## 7. Conformance **[ratified]**

Conformance is declared by publishing results against the corpus, not by code
sharing. Coverage is not the metric: the reference Ruby implementation advertised
100% coverage and had two bypasses reported by outsiders. **[sourced]**

Corpus components:

1. **Verdict vectors** — inputs, expected outcome, expected reason code, and the
   layer that must catch each; an implementation MUST pass each at
   that layer or earlier. Grouped by bypass class. Includes the inherited IPv6 spelling tables,
   which already encode two production bugs, ported verbatim.
2. **Parse vectors** — inputs where parsers disagree, with a ground-truth column
   measured from this stack (`rurl`, `curl_parse_url()`, and the address libcurl
   actually dials), and scheme, userinfo and port columns from both parsers
   (§12). This table makes INV-1 checkable and maps to
   **ASVS 5.0 V1.5.3** (parser consistency). Regenerating it on every dependency update turns
   an upstream parser change into a visible diff instead of a silent bypass.
3. **Requirement coverage** — external requirement IDs (OWASP cheat sheet items,
   ASVS requirement IDs, CWE mitigations) mapped to demonstrating tests, each
   marked enforced-by-library, enforced-by-application, or out of scope.
4. **Dependency pinning** — §4.3. Published results name the
   `raddr` version and its `addr_registry_version()`,
   `addr_address_space_version()` and `addr_registry_snapshot()` values, and
   the versions of `rurl`, the `curl` package, libcurl and libcurl's TLS
   backend, because every transport finding is version-specific. *Ratified 2026-09-25* (`SSRF-qttneqxp`).

Components 1–3 are committed in
[`tests/testthat/fixtures/`](../../tests/testthat/fixtures/), whose README
gives the file format: `verdict-vectors.tsv`, `parse-vectors.tsv` (its measured
columns generated by
[`2026-09-25-parse-vectors.R`](../evidence/2026-09-25-parse-vectors.R)) and
`requirements.tsv`, with the row counts and checksums of §7.2 in
`corpus-manifest.tsv`. *Linked 2026-09-25* (`SSRF-rsxokejd`).

### 7.1 The evidence base MUST be committed

Every `[verified]` and `[sourced]` claim dated before 2026-09-24 cited local
research notes that are git-ignored by policy. For a security library whose
central claim is that its properties are tested rather than asserted, the
citation chain MUST live in the repository: reproducible probe scripts, distilled
test fixtures, and source citations. Until then those claims are unfalsifiable by
anyone but their author.

`design/evidence/` holds the probe scripts, including the July probes re-run on
2026-09-24 (`r-binding.md` §9), and `design/references.md` the pinned source
citations (`SSRF-ssldkvmd`).

### 7.2 What counts as a pass

A conformance run MUST count a skipped test, and a test that makes no
assertion, as not passed. Skipping is legitimate where others check the
package, such as CRAN's farm (`r-binding.md` §7); it is never legitimate in the
run that declares conformance. A platform on which a security test skips has
not shown conformance there (§8 item 6).

Each corpus file MUST be committed with its row count and a content checksum,
and the test that loads it MUST assert both before it evaluates any row.
Regenerating a corpus (component 2) changes both in the same commit, so the
change shows in review.

Corpus rows are never deleted. A row whose expectation no longer holds is marked
superseded, with the reason, and stays in the file. *Ratified 2026-09-25* (`SSRF-qttneqxp`).

---

## 8. Open decisions

| # | Decision | Status |
|---|---|---|
| 1 | The refusal rule (§5) | **closed — ratified** 2026-09-24: positive predicate, refuse by default, and one bad address refuses the whole answer set — `SSRF-aqrgqdhi` |
| 2 | `raddr` ↔ published reason-code alignment (§6.3) | **closed — resolved by verification**: a mapping layer is required; the mapping (§6.5) was ratified 2026-09-24 with a new `reserved` code (ADR 0004) |
| 2a | The request plan as an input to `prepare` (§2.3) | **closed — ratified**, with transport-derived redirect status, mandatory plan inheritance, and constrained carryable-header nomination |
| 2b | Allow/deny precedence (§5.0) | **closed — ratified** as a four-tier, dimension-local matrix; `allow_ranges` overrides determinate multicast classification |
| 2c | The gate set itself (§5, table), including the provider-endpoint table and the §4 "no tables" amendment | **closed — ratified**; only an exact-endpoint `allow_ranges` entry overrides a provider endpoint (§5.0, ADR 0004) — `SSRF-aqrgqdhi`; since 2026-11-16 only `allow_provider_endpoints` does (ADR 0008, `SSRF-ntxhdswq`) |
| 3 | Limits: defaults, floors, decoding, per-hop header limits | **closed — ratified** (§5.3): finite and raisable, with no ceiling and no "unlimited" sentinel; `total_timeout` is chain-scoped and covers decoding. `curl::nslookup()` has no timeout of its own **[assumption]**, a documented residual — `SSRF-pffrmkdr` |
| 4 | Search-domain resolution | **closed — ratified** (§5.0): names resolve as absolute, with no opt-out in v1 — `SSRF-ighscodn` |
| 5 | Default User-Agent | **closed — ratified** (§5.3) — `SSRF-uitcvnif` |
| 6 | Cross-platform re-verification of every transport finding (macOS only; the INV-6 pin fail-open is libcurl-internal and MUST NOT be assumed portable) | **closed — verified** 2026-09-30 on macOS, Linux and Windows (below). **Linux re-run 2026-09-25** beside macOS (libcurl 8.14.1): Ubuntu 22.04 (7.81.0), Ubuntu 24.04 (8.5.0) and Rocky 9 (7.76.1, `libcurl-minimal` and full), in Docker (`design/evidence/2026-09-25-linux-transport-results.txt`; `r-binding.md` §4–§6 carry the platform tags). Reproduced on every build: the `"HOST::IP:"` pin, the port-key fail-open, the empty-field and empty-`HOST` forms, failover, the reuse and DNS-cache leaks of a `resolve` pin, the `debugfunction` seam, the refused first-hop and redirect schemes under `protocols_str` or, on 7.76.1 and 7.81.0 where `protocols_str` is not settable, the `protocols` bitmask. Differs by build: the trace text, `maxfilesize` on a chunked body, and host-key matching. A key taken verbatim from `curl_parse_url()` engaged on every build for an ASCII host; for a U-label URL it **failed open** on Ubuntu 22.04 and 24.04 (IDN builds, UTF-8 locale), where libcurl matches the A-label (`r-binding.md` §4.2) — a decision of its own (item 34). Not run: the §4.1 disagreement refusal on numeric hosts (needs `ssrfr` code). HTTP/2 coalescing no longer applies: the transport speaks HTTP/1.1 only (`r-binding.md` §5; *amended 2026-09-26*, `SSRF-rgcijatt`). **Windows re-run 2026-09-29** through R-hub (Windows Server build 26100, R-devel, the CRAN `curl` 8.0.0 binary, libcurl 8.14.1 with IDN through WinIDN), under Schannel, the default, and again under `CURL_SSL_BACKEND=openssl`, with the same rows under both (`design/evidence/2026-09-29-windows-transport-results.txt`). Reproduced under both backends: everything reproduced on every Linux build above, with 26 compiled-in schemes refused on the first hop under `protocols_str` and under the bitmask. Differs: for a U-label URL the `curl_parse_url()` key **failed open**, as on the Ubuntu IDN builds (item 34); a dial to a closed loopback port traces `Connection timed out` within the 2-second connect timeout, where macOS and Linux trace `Connection refused` (`r-binding.md` §6); and the first progress call and the first `Trying` fall in one libcurl round, as on 8.5.0, not a round apart as on macOS's 8.14.1, so a progress callback that fails on its first call ends as `callback-error` there, not as `pin-mismatch` with check `absent` (`r-binding.md` §7). `CURLSSLOPT_NO_REVOKE` under Schannel verified by behavior; the `NATIVE_CA` default under OpenSSL was not exercised, because `CURL_CA_BUNDLE` was set (`r-binding.md` §5). The same run found 28 failures in `ssrfr`'s own test suite on Windows (`design/evidence/2026-09-29-windows-testthat-output.txt`), none of them in `ssrfr`: R-hub's git checkout gave the corpus files CRLF endings; the Rtools libcurl ignores `cainfo` under Schannel, so the fixture CA cannot be trusted there, though a caller's https fetch, which sets no CA file, is unaffected (`r-binding.md` §5); Windows libcurl parses `file://HOST/` as a UNC path, so V0453 refuses as `scheme`, not `parse`, still at L0 (`r-binding.md` §2.3; superseded by V0538); and, under R-devel, a broken `gzcon()` trailer and a 10 ms timer (`r-binding.md` §7). Item 34's check is implemented (2026-09-29, `SSRF-afpkreyj`). **Suite on Windows 2026-09-30**: no failure, `R CMD check` status OK, under OpenSSL with only the two `SIGINT` tests skipped, and under Schannel with the fixture-CA tests skipped as well (`design/evidence/2026-09-30-windows-suite-results.txt`) — `SSRF-fjgfnaaq`; `SSRF-rcwugkqo`; `SSRF-nfizdzxt` |
| 7 | IPv6 pinning with a bracketed literal; the connection-reuse interaction in INV-7's corollary | **closed — verified** 2026-09-25 on macOS (8.14.1), Ubuntu 22.04 (7.81.0), Ubuntu 24.04 (8.5.0) and Rocky 9 (7.76.1), and 2026-09-29 on Windows (8.14.1, Schannel and OpenSSL): `"HOST::[::1]:"` dials `::1` and reaches an `httpuv` server there with `Host` intact; a `resolve` pin is bypassed by a pooled connection on the same or a fresh handle, a changed `connect_to` pin is not, and `forbid_reuse` closes the gap (`r-binding.md` §4.1, §4.4; `design/evidence/2026-09-25-linux-transport-results.txt`, `design/evidence/2026-09-29-windows-transport-results.txt`) — `SSRF-rcwugkqo`; `SSRF-fjgfnaaq` |
| 8 | Chain-scoped redirect budget under per-hop policy (§2.5) | **closed — ratified**, and extended to `total_timeout` — `SSRF-pipbsrtr` |
| 9 | Hostname rule normalization and suffix syntax (§5.0) | **closed — ratified** — `SSRF-pipbsrtr` |
| 10 | The parse boundary after `rurl` 3.0 (§4.1, §4.2) | **closed — replacement ratified** — `SSRF-foggmyfe` |
| 11 | Embedding evaluation (§5.2) | **closed — replacement ratified**; 6to4 and Teredo stay tier-1 refusals, and operator NAT64 prefixes are a documented residual (§5) — `SSRF-foggmyfe` |
| 12 | Ownership items `raddr` assigns to `ssrfr`: `X-Forwarded-For` extraction and a "most restrictive reading wins" convenience (`raddr` `docs/architecture.md`) | **closed — declined**: `X-Forwarded-For` is inbound request security (S5), and INV-1 fixes a single reading — `SSRF-dppgkbac` |
| 13 | Policy validation at construction; versioning mechanism for code domains (§5.3, §6.1) | **closed — ratified** — `SSRF-aqrgqdhi` |
| 14 | Ratify the inherited text: §5.3 and Part II (§11–§15), plus sentences tagged *[inherited]* in Part I | **closed — ratified**, with §11 widened to match S1, INV-10 without a proxy opt-in, and §15 narrowed — `SSRF-iuqixghb` |
| 15 | Items outside the 2026-09-24 brief: operational causes (§6.6); gate 2 on embedded addresses (§5); minimum `rurl` and `raddr` versions (§4) | **closed — ratified** 2026-09-24, after a second opinion; adds the `redirect-limit` refusal code, and the redirect default becomes 20 (ADR 0005) |
| 16 | Minimum libcurl (`r-binding.md` §5) | **closed — ratified, conditionally**: libcurl ≥ 7.73, the `curl` package's own floor, with the `protocols` bitmask below 7.85. If the Ubuntu 22.04 and Rocky 9 probes (item 6) show the protocol restriction or the pin failing there, the floor becomes 7.85 — `SSRF-arbcwamd` |
| 17 | v1 transport scope | **closed — ratified**: the `curl` package only; `httr2`, `httr` and `crul` adapters come after v1 — `SSRF-arbcwamd` |
| 18 | The host's own public addresses: a connection to an address assigned to the host is delivered locally (a Mattermost `IsOwnIP`-style check) | **closed — ratified** 2026-09-25: no detection in v1. The operator lists the host's public addresses in `deny_ranges`, and §9 records the residual. Interface enumeration needs a dependency §4 does not have; it is deferred to the "Ideas beyond v1" brainstorm (`iqupwehm`) — `SSRF-nbcgyled` |
| 19 | CNAME targets are never checked by hostname rules | **closed — ratified** 2026-09-25: no check in v1, documented in §5.0. `curl::nslookup()` returns addresses only, and `getaddrinfo()` exposes at most the final canonical name, never the chain; the address gates classify every answer whatever name produced it — `SSRF-nbcgyled` |
| 20 | Freshness of `raddr`'s IANA registry snapshot | **closed — ratified** 2026-09-25: no runtime age check (§4.3). `raddr`'s stamp is IANA's editorial date, so `addr_registry_outdated()` measures how long IANA has been quiet (upstream `RADD-poetjkbw`). Conformance results record the snapshot (§7), and a new IANA entry reaches `ssrfr` by raising the minimum `raddr` version (§4) — `SSRF-nbcgyled` |
| 21 | Retry lifecycle and response ownership (§2.2, §2.5) | **closed — ratified** 2026-09-25: `ssrf_fetch()` sends the request at most once; its only re-attempt is failover after a connection that never opened, and the cause when failover is exhausted is fixed in §6.6. A caller retry is a new `ssrf_prepare_hop()`. The response is read and decoded in full inside `ssrf_fetch()` and returned as a plain R value that owns no handle, connection or file. Streaming is beyond v1 — `SSRF-nbcgyled` |
| 22 | Maximum URL length | **closed — ratified** 2026-09-25: `max_url_length`, default 8000 octets (RFC 9110 §4.1), checked on the URL string `ssrf_prepare_hop()` receives before any parse; a longer URL refuses as `parse`, with no new code. Independently, an error raised by either parser is a `parse` refusal (INV-11) (§5.3; upstream `RURL-tlmoybsl`) — `SSRF-nbcgyled` |
| 23 | The local research-note findings brought in on 2026-09-24: the proposed passages in §2.2, §2.3, §2.5, §4.3, §5, §5.0, §5.3, §6.4, §7, §7.2, §9, S5, §13 (INV-10) and §14–§15 | **closed — ratified** 2026-09-25, with four amendments: INV-10's rule and rationale corrected (ADR 0006); INV-12 and §6.4's Shape bullet widened to operational failures; the failover cause fixed in §6.6; revocation placed outside INV-9. The §5.0 A-label rule waited on `rurl` (`RURL-vicyvlvh`) until `rurl` 3.1.0, and applies since 2026-10-02 (`SSRF-imtdxdym`) — `SSRF-nbcgyled` |
| 24 | The 2026-09-25 alignment audit of the local research notes against this document | **closed — ratified** 2026-09-25: corrections to §4.1, §6.7, INV-11 and INV-13; additions to S5, §2.3, §2.5, §5 (four gate 2 rows), §5.3, §6.1, §6.6, §7, §7.2 and §9, and the §4.1 disagreement check made a named test (`r-binding.md` §7). Contested items, ruled by a three-model vote (unanimous unless noted): gate 2 reads only destination embeddings, with the ISATAP residual documented (§5; split vote, maintainer's ruling); metadata request headers need vendor documentation naming a gate 2 endpoint, and three are added (§2.3); steps 3–5 read libcurl's parse, with corpus columns for drift (§12, §7); no method field (§9); `path_as_is = 1L` (`r-binding.md` §5); `allow_ports` stays scheme-independent (§5.3) — `SSRF-qttneqxp` |
| 25 | A loop helper that owns the redirect chain on top of `ssrf_prepare_hop()` and `ssrf_fetch()`, or a record that it comes after v1 | **closed — ratified** 2026-09-25 by a unanimous four-model vote: v1 ships `ssrf_fetch_chain()`, built only on the two primitives (§2.2) — `SSRF-cnljaaek` |
| 26 | Where INV-14's single off switch lives: an argument of §2.2's primitives, or the consumer-side toggle of ADR 0002 as the only one | **closed — ratified** 2026-09-25 by a unanimous four-model vote: the consumer's toggle is the only one; no `ssrfr` function disables the guard (INV-14, ADR 0007) — `SSRF-cnljaaek`. *Amended 2026-12-25* (#41): a consumer has none either and offers named ranges instead (INV-14, seor ADR 0016 decision 6) |
| 27 | The class names of misuse conditions (§6.6); callers `tryCatch` on them, so they are API like the reason codes (§6.1) | **closed — ratified** 2026-09-25 by a unanimous four-model vote: a parent `ssrfr_error` and six `ssrfr_error_<kind>` subclasses, a versioned closed domain (§6.6) — `SSRF-cnljaaek` |
| 28 | Whether the response's `print` and `format` methods show the body (§2.2) | **closed — ratified** 2026-09-25 by a unanimous four-model vote: no; status, media type and body size only (§2.2) — `SSRF-cnljaaek` |
| 29 | A test helper for consumers, or only the documented `allow_ranges = "127.0.0.0/8"` recipe | **closed — ratified** 2026-09-25 by a unanimous four-model vote: the recipe only (§9) — `SSRF-cnljaaek` |
| 30 | A runtime refusal or warning on an untested major version of `curl`, `rurl` or `raddr`, or the corpus (§7) as the only check | **closed — ratified** 2026-09-25 by a unanimous four-model vote: no runtime check; the corpus and published results (§4.3) — `SSRF-cnljaaek` |
| 31 | How `robotstxtr` and `sitemapr` migrate: an L0 compatibility adapter first, or straight to the guarded fetch (S6, §6.5) | **closed — ratified** 2026-09-25 by a unanimous four-model vote: straight to the guarded fetch, with no L0 adapter (S6, ADR 0007) — `SSRF-cnljaaek` |
| 32 | The reason code when a `raddr` call fails on an address it has already parsed: INV-11 requires refusal, and §6.6's `unresolvable` covers only an answer `raddr` cannot parse | **closed — ratified** 2026-09-25 by the maintainer: `malformed-address`, the existing code for an address that could not be interpreted; no new code (§6.5). Raised by a GPT-6 Sol review of the implementation tickets — `SSRF-ifldwmnc` |
| 33 | A 3xx without `Location` once the redirect budget is spent: §2.3 calls it a final response, while §5.3 and §6.5 refuse any 3xx | **closed — ratified** 2026-09-25 by the maintainer: every 3xx refuses as `redirect-limit` once the budget is spent, including under `max_redirects = 0` (§2.3). Raised by the same review — `SSRF-fvtqbanc` |
| 34 | Whether the string handed to libcurl MUST be printable ASCII, enforced as a `parse` refusal, or whether A-label hosts stay a property of construction only (§4.1, INV-6) | **closed — ratified** 2026-09-29 by the maintainer, with one amendment: the host `curl_parse_url()` returns, the `connect_to` key, MUST be printable ASCII too, since libcurl percent-decodes the host (raised by a research agent, confirmed by a GPT-6 Sol review). The maintainer chose an enforced rule on the whole string over a check of its host component, which would need a third parser, and over a check at the `connect_to` key in L2. The `connect_to` key stays `curl_parse_url()`'s host, verbatim, in `"HOST::IP:"` form. Raised by the Linux transport re-run (item 6) — `SSRF-ljqshjmj` |
| 35 | A standard hop record, buildable from a caller's own loop, and the chain of them from `ssrf_fetch_chain()` (§2.2, §2.5, §6.1, §6.8) | **closed — ratified** 2026-11-19 by the maintainer, after a second opinion that agreed, with one revision: the chain opt-in, returned beside the unchanged last outcome only under a new `records = TRUE` argument, never attached to it; an exported `ssrf_hop_record(binding, outcome)` the helper is built on beside the two primitives, with the checks §6.8 lists; the fields of §6.8, the connected address included, so records hold network facts; no `Location` field, and a new top-level `downgrade` flag on the binding; a record from the outcome alone for a hop `ssrf_prepare_hop()` refused or failed, its binding fields `NA`; §2.2's print rule; records and chains are operator detail (§6.4, INV-12). Revised: a record's URL never holds userinfo or fragment, and omits the query by default, keeping it only under a new `record_query = "include_sensitive"` on both `ssrf_hop_record()` and `ssrf_fetch_chain()`; fetching always uses the full URL, and the print methods of a record and a chain result never show query text. The owner's wider rule, that no `ssrfr` print method, error or diagnostic shows query text, is completed by `SSRF-cihouhkl` (2026-12-01): a binding, a refusal or failure and an inspection print their URL with its query withheld too (§2.2). Implemented 2026-12-01 — `SSRF-lejbcwtz`, `SSRF-cihouhkl` |
| 36 | How a caller reads the `Accept-Encoding` a given request sent, which `ssrfr`'s transport sets itself (§5.3), so a caller recording a response's `Content-Encoding` can record the request side beside it (raised by `robotstxtr`, `ROBO-rozvglkd`) (§6.8) | **closed — ratified** 2026-12-01 by the owner, option (c), after a second opinion that agreed: an `accept_encoding` field on the hop record, holding the value the transport handed libcurl for that hop, kept in the binding's `state$accept_encoding` as `pin_used` is kept, and never recomputed from the session's capabilities; `NA_character_` for a hop whose request was never sent. The documentation says it records what `ssrfr` asked libcurl to send, not proof of the wire. Declined: (a) an exported session accessor, which answers what the transport generally sends, not what a given request sent; (b) request headers on the response, a wider contract than needed; (d) a binding field, which describes the prepared request. Implemented 2026-12-01, with "sent" fixed as a connection opened and its pin checked, so the field is `NA` exactly when `pin_used` is (§6.8) — `SSRF-odvnbocc` |
| 37 | Fetching several prepared hops at once (§2.7), and naming §6.10's capture points by role | **closed — ratified** 2026-12-24 by the maintainer, after a second opinion that agreed on the call: a blocking batch of prepared hops, `ssrf_fetch_batch(hops, max_active)`, under a cap from 1 to 100 that the caller sets, on one engine with `ssrf_fetch()`; plain fetches only. An interrupt leaves every binding in the batch spent. Declined: a batch of whole chains, a pool the caller drives, promises (ADR 0009). §6.10's wording changes, its meaning does not — #16, #5 |
| 38 | Who decodes a compressed body, and which codings are accepted (§5.3, §14), now that a few KB compressed several times over could hold libcurl far past `total_timeout` | **closed — ratified** 2026-12-25 by the maintainer, option A of three: libcurl decodes nothing, `ssrfr` unpacks one layer of gzip in steps and refuses every other coding. Declined: accepting no compressed body, and leaving it documented (ADR 0010). Three things it accepts: a packed body is held whole and has a limit on the wire, a body too large is known to be so only after its download, and one step can take in the whole body when that decodes to nothing — #36 |
| 39 | Where an `https` transfer runs on macOS and Windows (§14.1), so that a certificate is checked in the same way on every system; and two sentences that say what the code did already: the R errors that end one hop of a batch (§2.7), and the cases of `protocol-error` that depend on libcurl's version (§6.6) | **closed — ratified** 2026-12-26 by the maintainer: a helper process (ADR 0011, #59), with `processx` as a hard dependency and no fallback. Certificates that only the Mac's keychain or the Windows certificate store trusts are refused. Both sentences as proposed (#64, #63). Ratified later that day: one helper for one hop at a time, at most 10 in a call, and what §14.1 says about time |
| 40 | Four amendments for 1.1.0: the trailing root dot counts when two origins are compared (§2.3, #76); a redirect hop that would keep its method and lose its body refuses as the new code `redirect-body` (§2.3, §6.5, §12, INV-8, #77); `Content-MD5` is among the fields that go with a body, and the list is written out (§2.3, #78); a provider endpoint is refused at every position of RFC 6052 under any prefix (§5 gate 2, §5.0, §6.5, #80) | **closed — ratified** 2026-12-29 by the maintainer ("yes, I approve the four rules"; #73, comment of that day): these texts, and with them the name `redirect-body`, an empty body counting as a body, bits 64–71 not being read, and the place of both new checks in the order: `redirect-body` after every other check that needs no lookup, the endpoint under any prefix last in tier 1 |
| 41 | Which root certificates the helper process trusts on macOS when `CURL_CA_BUNDLE` is unset (§14.1): Apple's `/etc/ssl/cert.pem`, whose newest certificate is from December 2019, so that some public sites end as `tls-failed`, or Mozilla's list, brought by `ssrfr` | **closed — ratified** 2027-01-01: Mozilla's list (ADR 0012). The maintainer approved it that day on the condition that the second adviser (Neon) and the coordinator both recommend it, and both did. Certificates that only the keychain trusts stay refused, and the system's own check plays no part — #97 |

**Closed by this document:** component-wise versus whole-URL API (§3.1,
`SSRF-tnxmqvou`); whether the L2 result is a boolean (§2.1); the dependency
posture (§4); whether to build a C core (no — a shared parser would undermine
INV-1, and the only prize is a pre-connect veto, which is better pursued as an
upstream enhancement to R's `curl` package exposing `opensocketfunction`, the
pre-connect veto `safeurl-python` uses, and `prereqfunction`, which also sees
reused connections; `r-binding.md` §6).

---

## 9. Non-goals

- A general-purpose URL parser or validator.
- A replacement for firewalls, egress proxies, or IMDSv2-style hardening. Those
  are complementary and stronger; this library is defense in depth for
  applications that fetch caller-supplied URLs.
- Protection for callers who bypass the guarded path. Two-thirds of the CVEs
  surveyed were "some code path did not use the guarded client" or "the guard was
  detached." `ssrfr` SHOULD make the guarded path the path of least resistance
  and SHOULD document the unguarded R primitives that remain dangerous (S5).
- Protection against a compromised system resolver.
- Refusing the host's own public addresses. A connection to an
  address assigned to one of the host's interfaces is delivered locally (Linux
  `ip-route(8)`, `local` routes) and can reach services that a host firewall
  shields from outside; Mattermost refuses such addresses for this reason
  **[sourced]**. Gate 1 sees only a globally reachable address. `ssrfr` v1 does
  not enumerate interfaces; an operator whose host holds a public address lists
  it in `deny_ranges`.
- Keeping attacker-chosen names out of DNS. Resolution is how a
  hop is validated (§12 step 7), so every hostname that passes steps 1–6 is
  queried through the system resolver, and whoever runs that zone sees the
  query and whatever its labels encode. §11.1's blind-SSRF goal covers error
  shape and timing (INV-12), not the fact that a lookup happened. A
  `deny_hosts` match stops the query, because step 6 precedes step 7.
- Requests that response content causes other code to make.
  `ssrfr` follows 3xx responses only (§2.3). An HTML `<meta
  http-equiv="refresh">`, a `Refresh` header and script navigation are content
  to it. An application that follows one starts a new chain with `from = NULL`:
  the target is fully validated, but the chain's budgets and INV-8's
  cross-origin stripping do not carry over, and whatever request plan the
  application passes is its own. Parsers that fetch are outside the guarded path
  too: `xml2` loads external DTDs and entities over `http(s)` and `file` when
  `DTDLOAD` or `NOENT` is set, and requests nothing with its default options
  **[verified]** (`design/evidence/2026-09-24-content-fetches.R`). Parse fetched
  XML with `xml2`'s defaults.
- Anything below the socket. `ssrfr` validates the address it connects to. A
  public host that relays to internal targets, a transparent proxy, or NAT that
  rewrites the destination is invisible to it, and INV-5's peer check sees only
  the pinned address. Egress control belongs to the network (§11.2).
- Lookalike hostnames. §11.3 capability 4 is answered by matching hostname rules
  on the normalized A-label (§5.0) and by classifying whatever a name resolves
  to; `ssrfr` does not detect confusables or homographs (UTS #39).
- A report-only mode that fetches and logs what it would have refused. Declined:
  it is fail-open by construction (INV-11, S4's "fail-closed governs the gate").
  L0 and L1 already report without deciding.
- Caller-supplied predicates. Declined: the policy is the closed set of fields
  in §5.3, validated at construction, and a callback would be an unaudited gate
  outside §5.0's precedence.
- Concurrency limits. How many fetches run at once, and against which hosts, is
  the application's decision; §5.3's limits bound each hop and chain.
  `ssrf_fetch_batch()` (§2.7) therefore makes the caller state `max_active`, and
  does not pace requests to a host. Its range of 1 to 100 checks an argument; it
  is not one of §5.3's limits. *Amended 2026-12-24* (#16).
- A method allowlist. The application chooses the request method in its request
  plan; v1 has no policy field for it, and a redirect hop uses only the plan's
  method or §2.3's 301/302/303 transformation. An application that lets an
  untrusted party choose the method, such as an agent's HTTP tool, constrains
  it itself. *Ratified 2026-09-25* (`SSRF-qttneqxp`).
- A test helper for consumers. A consumer test that reaches a loopback server
  through the guard builds its policy with `allow_ranges = "127.0.0.0/8"`, the
  recipe `r-binding.md` §7 documents. An exported helper that loosens the
  policy would be one more function that can leak into production code.
  *Ratified 2026-09-25* (§8 item 29, `SSRF-cnljaaek`).
- Compliance claims beyond those permitted in §15.

---

## 10. Amendment log and section map

On 2026-09-24 the retired `ssrf-guard-spec.md` was merged into this document
(ADR 0003). The amendments this section used to list as outstanding were applied
in the merge: the L1 guarantee reads *classified* (§1); the L0 naming rationale
is §1.1's; classification delegation names `raddr` (§5); the result model is the
binding model (§2, §6.2); INV-12's tension is resolved by §6.4; the guard spec's
open decision 1 is closed (§3.1). The two `r-binding.md` amendments — the
dependency reversal in its §1, and `resolve_url()` with the finding that `curl`
cannot resolve references in its §2 — were applied to that file.

Later amendments are marked inline, *Amended* with a date, where they apply.
From 2026-09-30 they are also logged here:

- **2026-09-30** (`SSRF-bsygustw`): the status summary under *Status markers*
  records §8 item 6 as closed, the transport findings verified on Windows too;
  §5.0 *Names resolve as absolute* tags the trailing-root-dot resolver behavior
  **[verified]** on Linux, as the committed search-domain probe shows, and
  **[assumption]** on macOS and Windows, where it has not been run.
- **2026-10-02** (`SSRF-imtdxdym`): §5.0 *Hostname matching* narrows the
  A-label rule, as the maintainer decided on 2026-09-30, to a label beginning
  `xn--` that is not a genuine A-label, read from `rurl`'s
  `domain-invalid-ace-label` diagnostic; other strict domain-to-ASCII failures
  do not refuse. §4 raises the minimum `rurl` to 3.1.0, the release that ships
  the diagnostic; §4.1 and §8 item 23 no longer call the rule pending.
- **2026-10-03** (`SSRF-ugcleomt`): three `rurl` 3.0.1 observations are put in
  the past tense, each beside what 3.1.0 does, rerun in its evidence script. In
  §4.1, 3.1.0 fails the fullwidth-separator hosts at layer 1, before the
  disagreement check, and its syntax verdict fails the two hosts holding a space
  that the wire-string rule's measurement excepted. In §5.3, 3.1.0 no longer
  raises an error on a long non-ASCII URL. No rule changes, and no test.
- **2026-10-21** (`SSRF-hotiouqk`): §6.6 lists the operator detail of a
  `response-too-large` failure, and at the `decoded-bytes` check adds the
  transport-observed `status`, also recorded on the binding, and
  `observed_bytes`; `Location` is not recorded. §2.3 says a recorded status
  does not by itself mean a successful response, so neither a size-limit
  failure nor a `redirect-limit` refusal is accepted as `from`. Found by the
  consumer fit study `SSRF-riozjtgw`.
- **2026-10-22** (`SSRF-hotiouqk`): the maintainer ratified the 2026-10-21
  amendments. Wording only: a body "exceeded", not "passed", the limit
  (§2.3, §6.6). No rule changes, and no test.
- **2026-10-31** (`SSRF-figjvukt`): §5, gate 5, admits the bare host
  `metadata`, as the maintainer ruled on 2026-10-22, cited to Google's
  metadata-server troubleshooting page; the built-in list has six names, at
  `metadata_hostnames` version 2. `instance-data`,
  `instance-data.ec2.internal` and `instance-data.<region>.compute.internal`
  stay declined. Verdict vectors V0257, V0258 and V0285 are superseded by
  V0547–V0549.
- **2026-11-01** (`SSRF-figjvukt`): the maintainer ratified the 2026-10-31
  amendment to §5, gate 5, as written. The source now also cites a
  2026-11-01 Wayback snapshot of Google's page. No rule changes, and no test.
- **2026-11-02** (`SSRF-qopriinc`): §5.0 *Hostname matching* refuses a host
  carrying an empty label as `parse`, as the maintainer decided on 2026-11-02,
  read from `rurl`'s `domain-empty-label` diagnostic; a single trailing root
  dot is not one. Such a host had skipped gates 4 and 5 and been resolved.
  Parse vector P0094 is superseded by P0121, and verdict vector V0252 by V0553.
  The diagnostic is read from the serialization as well as from the URL
  received, since UTS #46 can empty a label by deleting ignored code points;
  parse vectors P0127–P0136 cover it.
- **2026-11-02** (`SSRF-qopriinc`): the maintainer ratified the 2026-11-02
  amendment to §5.0 as written.
- **2026-11-05** (`SSRF-pnzhhlve`): §5.3 adds the policy field
  `truncate_body`, default false, as the maintainer decided on 2026-11-05.
  Under it a 2xx body over `max_response_size` is returned cut at the limit,
  marked `truncated` with `observed_bytes`, instead of failing as
  `response-too-large`; any other status and the default are unchanged. §2.2,
  §2.3 and §6.6 point to it. No reason code or cause changes. For RFC 9309
  §2.5's parsing limit, which `robotstxtr` applies.
- **2026-11-05** (`SSRF-pnzhhlve`): the maintainer ratified the 2026-11-05
  amendment to §5.3 as written, since it brings `robotstxtr` closer to RFC
  9309 §2.5 and to Google's documented 500 KiB prefix. No rule changes, and
  no test.
- **2026-11-11** (`SSRF-euaruryp`): §5.3 adds the policy field
  `allow_downgrade`, default false, as the maintainer decided on 2026-11-05.
  Under it an `https` hop may redirect to `http`; the default still refuses
  it as `downgrade`, and every other check and INV-8 still apply. §12 step 3
  and the `downgrade` row of §6.5 point to it. No reason code changes. For
  `robotstxtr`'s `crawler` safety level (its ADR 0001 §3).
- **2026-11-11** (`SSRF-euaruryp`): the maintainer ratified the 2026-11-11
  amendment to §5.3 as merged in `7c34c9d`, with the same-day revision that
  names the `carry` fields among what travels in plaintext, and the §12 step
  3 and §6.5 `downgrade` text that points to it. A guard that refuses every
  downgrade can name the refusal but not fetch the body a public crawler goes
  on to read when an `https` robots.txt or sitemap URL redirects to `http`.
  `robotstxtr` and `sitemapr` exist to report that body, so the choice belongs
  to the caller, with the safe default kept. No rule changes, and no test.
- **2026-11-16** (`SSRF-ntxhdswq`, ADR 0008): §5.0 and §5.3 add the policy
  field `allow_provider_endpoints`, default empty, as the maintainer decided on
  2026-11-16. Only it reopens a provider endpoint; `allow_ranges` never does,
  and an `allow_ranges` entry equal to a table row is a construction error.
  §2.3's metadata-service markers are admitted when the field names any
  endpoint, where an exact `allow_ranges` entry admitted them before. §5 gate 2
  and §8 item 2c point to it. Verdict vectors V0234, V0515, V0523 and V0529
  are superseded by V0561 to V0564, and V0565 pins a broad range around
  `100.100.100.200`. No reason code changes.
- **2026-11-17** (`SSRF-lejbcwtz`), proposed: §6.8 defines a standard hop record, built by an exported
  `ssrf_hop_record(binding, outcome)` from a spent binding and its outcome,
  or from the outcome alone for a hop `ssrf_prepare_hop()` refused or
  failed, as the maintainer asked on 2026-11-11. §2.2 gives
  `ssrf_fetch_chain()` an opt-in `records` argument that returns the chain of
  records beside its unchanged last outcome, and builds the helper on the
  record builder beside the two primitives; by default its return is
  unchanged. §2.5 adds a top-level `downgrade` flag to the binding. §6.1
  makes the record's field names API, nested names included. §8 item 35
  tracks it, and `r-binding.md` §7 lists the test. No reason code, cause or
  misuse class changes, and §15 is unchanged. REQ-073 stays
  enforced-by-application: the cited item is a firewall-log control
  (§11.2), and `ssrfr` still logs nothing; it supplies the data.
- **2026-11-19** (`SSRF-lejbcwtz`): the maintainer ratified the 2026-11-17
  hop record, after a second opinion that agreed: the opt-in `records`
  (§2.2), the connected-address field, so records hold network facts, and
  binding-less records, with their binding fields `NA`, for hops refused or
  failed at prepare (§6.8). One revision: the query, which the proposal
  always withheld, is omitted by default and kept only under a new
  `record_query = c("omit", "include_sensitive")` on both
  `ssrf_hop_record()` and `ssrf_fetch_chain()`, since always withholding it
  takes the choice from a caller debugging a query-driven redirect loop.
  Fetching always uses the full URL, paths stay, records are called
  query-omitted, not free of secrets, and the print methods of a record and
  a chain result never show query text (§2.2, §6.8). The maintainer's wider
  rule, that no `ssrfr` print method, error or diagnostic shows query text,
  is to be completed by `SSRF-cihouhkl`: a binding and a refusal or failure
  still print their URL with its query. §8 item 35 is closed.
- **2026-12-01** (`SSRF-lejbcwtz`): the ratified hop record is implemented
  (`R/record.R`, `R/chain.R`, the binding's `downgrade`), tested in
  `test-record.R` and `test-chain.R` as `r-binding.md` §7 lists. Wording
  only in §2.2, §2.5, §6.1 and §6.8: the declined alternatives are named as
  declined. No reason code, cause or misuse class changes.
- **2026-12-01** (`SSRF-cihouhkl`): the maintainer's wider query rule is
  implemented. §2.2 states it for every rendering, and §2.3 points to it:
  the `print` and `format` methods of a binding, a refusal or failure and an
  inspection show a URL's query as `?<query withheld>` and drop its
  fragment, as a record's and a chain result's already did; no condition
  quoted a URL before, and none does now. Fields and fetching are unchanged.
  No reason code, cause or misuse class changes.
- **2026-12-01** (`SSRF-odvnbocc`): the owner ratified option (c) of §8
  item 36 and it is implemented. §6.8 appends the record field
  `accept_encoding`, after every existing field: the `Accept-Encoding`
  value the transport asked libcurl to send for the hop's request, kept in
  a new binding state field `state$accept_encoding` beside `pin_used` once
  a connection opened, and `NA_character_` exactly when `pin_used` is: a
  hop `ssrf_prepare_hop()` ended, a fetch whose `total_timeout` was spent
  before any attempt, a connection that never opened, a pin mismatch. It
  records what `ssrfr` asked libcurl to send, not the wire. A record prints
  it last, as `accept-encoding`, the one header value a record prints, a
  constant `ssrfr` chose. `r-binding.md` §5 and §7 point to it. No reason
  code, cause or misuse class changes.
- **2026-12-18** (`SSRF-spredjia`). The maintainer ratified §6.9.
  The two diagnostic variants return observations beside the ordinary
  result. Public projections and §6.8 records are unchanged.
- **2026-12-18** (`SSRF-wfrlbgaj`, `SSRF-jnfjvntj`). The maintainer
  ratified §6.10 and the corresponding amendments to §§2.2 and 5.3.
  The original proposal (SHA-256 prefix `1424d10b`) now has higher
  private byte ceilings. §§6.1–6.9 remain unchanged.
- **2026-12-24** (#16). The maintainer ratified §2.7, the batch of prepared
  hops (§8 item 37, ADR 0009), with a pointer in §2.2, the waiting exception in
  §2.5 and two sentences in §9. §6.10 now names its capture points and its header
  source by what they are, not by internal functions; its meaning is unchanged. No reason code, cause or misuse class
  changes.
- **2026-12-25** (#36). The maintainer ratified option A of §8 item 38 (ADR
  0010). §5.3: `ssrfr` accepts one layer of gzip and unpacks it in steps, with
  both limits checked between them; a packed body has a limit on the wire and
  must be whole; `truncate_body` cuts while unpacking. §6.6 names the checks
  `content-coding`, `compressed-bytes` and `unpack-error`. §6.9 and §6.10 count
  and keep decoded bytes as they are unpacked. §14 has the guard decode. The
  `accept_encoding` a hop record holds (§6.8) is now `gzip`. No reason code,
  cause or misuse class changes.
- **2026-12-25** (#40). The maintainer ratified the status at three more checks
  in §6.6: `compressed-bytes`, `content-coding` and `unpack-error` carry the
  transport-observed `status`, and the binding records it, as `decoded-bytes`
  does. §2.3 and the `status` row of §6.8 follow. No reason code, cause, check or
  misuse class changes.
- **2026-12-25** (#33). The maintainer ratified one exception to "absent evidence
  is a mismatch", in INV-5 and §6.6: an attempt that ran out of time before
  libcurl began to connect ends as a connect timeout. It happened to six origins
  in a long crawl whose process stood still for seconds. A peer that is not the
  pinned address, a trace that cannot be read and missing evidence on anything
  that connected are still `pin-mismatch`. The reviews narrowed the ratified
  text by two conditions. libcurl's trace has to show that the pin was taken: a
  slow lookup under a pin that did not hold would have met all the others. And
  three of its timers have to be unset, not the connect time alone, which can stay 0
  in a TLS handshake and over a connection that was open already. No reason code,
  cause, check or misuse class changes.
- **2026-12-25** (#29). The maintainer ratified one more component of §6.10's
  private capture, `errors`: the class and the text of curl's error for each
  attempt libcurl ended with one. It is off unless the operator asks. In a crawl
  of a million sites, 3,373 TLS failures could not be told apart afterwards. No
  reason code, cause, check or misuse class changes, and nothing decides
  anything from the text.
- **2026-12-25** (#42, #44). §3.1: a URL is text, and one that is not refuses as
  `parse`, whatever the R version, the session or the platform. A policy entry
  follows the same rule, and is a construction error (§5.3). A body that is not
  text is sent as the bytes it has. No reason code, cause, check or misuse class
  changes.
- **2026-12-25** (#45). §2.3: a header value that is not text is refused, unless
  it is marked as bytes, and the plan's rules read names and values byte by byte.
  No reason code, cause, check or misuse class changes.
- **2026-12-25** (#39). §2.5, §2.7 and INV-11: a time limit the caller set ends
  the call with R's error, as an interrupt does; before, the hop it struck failed
  and the call went on. No reason code, cause, check or misuse class changes.
- **2026-12-25** (#43). §2.7: a fetched binding records when its fetch started,
  in the new state field `state$started`, and the clock `ssrfr` measures by never
  goes back, though a wait can still outlast a setback.
  The hop record (§6.8) is unchanged. No reason code, cause, check or misuse
  class changes.
- **2026-12-25** (#41). INV-14's corollary and §8 item 26: a consumer SHOULD
  offer named ranges and SHOULD NOT offer a switch that disables the guard. It
  asked for one such switch before. No behavior of `ssrfr` changes.
- **2026-12-25** (#37). §4.2: an inspection reports whether another program can
  read another host in the URL, a new field `host_depends_on_parser`. No verdict,
  reason code, cause, check or misuse class changes.
- **2026-12-26** (#48). §6.8: the record of a hop that `ssrf_prepare_hop()`
  refused or failed names the URL a binding would have held. It was read from the
  outcome's display form before, which gives `NA` or a false path for an
  internationalized host, depending on `rurl`.
  The outcome carries that URL in an attribute, `record_url`; its fields are
  unchanged. No reason code, cause, check or misuse class changes.
- **2026-12-26** (#49). §5 gate 3 and §5.0 say in full which address forms a deny
  range and an allow range are read against. No reason code, cause, check or
  misuse class changes.
- **2026-12-26** (#52). §5 gate 2: the provider-endpoint table is at version 2.
- **2026-12-26** (#53). §5.3: `total_timeout` also bounds the checking of an
  answer with very many addresses, which took 7 ms each. The cause, the check and
  the limit are those of a lookup that took all the time. A refused address among
  the first 64 still refuses the hop.
- **2026-12-26** (#51). §2.5: a TLS handshake that is not answered within
  `connect_timeout` is a connect timeout with every libcurl, so the next address
  is tried. Most versions report the TCP connection as made, and the fetch ended
  there as `timeout` with the limit `total_timeout`.
- **2026-12-26** (#54). §6.6: a transfer whose error text curl cannot put together,
  because libcurl quotes a server's bytes in it, is judged by its trace like any
  other: `protocol-error`, where it was `pin-mismatch` with the check
  `no-transfer`. *Ratified 2026-12-29.*
- **2026-12-26** (#60). §6.6: names the malformed headers that are a
  `protocol-error` whatever the version of libcurl. Older versions, before 8.17.0
  for some of them and before 8.21.0 for others, let them through, and a body cut at
  one of two lengths looked whole.
- **2026-12-26** (#55, #58, #61). Clarifications that change no behavior: §1 (the
  hosts file), §5 (the local-use NAT64 range), §2.3 (a
  binding holds its request's credentials, the origin none; `User-Agent` is
  transport-owned), §2.5 (a binding has no expiry), §6.1 (six versioned domains),
  §6.6 (libcurl 8.21.0 and later; a system without IPv6), INV-10 (settings that move no connection).
- **2026-12-26** (#57). §12 step 6: a reference that repeats its base's scheme with
  fewer than two slashes names no host, so no numeric spelling is looked for in it.
- **2026-12-29** (#73). §5.0: `rurl`'s scheme verdict comes before the two label
  checks, as the maintainer decided that day. No behavior changes. Verdict vectors
  V0582 and V0583.
- **2026-12-29** (#74, #79, and the note on ORCHIDv2 and drone tags of #80).
  Corrections and records that change no behavior: §5.1 (which registry blocks say
  `N/A`, and two that IANA calls globally reachable), §2.3 (an empty query on the
  wire).
- **2026-12-29** (#76, #77, #78, #80), proposed and ratified that day. §8 item 40 lists them. Verdict
  vectors V0199, V0217 and V0223 are superseded by V0584 to V0586, and V0587
  onward pin the positions. `reason_codes` goes to version 2.
- **2026-12-29** (#90). The maintainer ratified the texts of #37, #39, #42 to #45,
  #48, #49, #51, #53 to #55, #57, #58, #60 to #62, #74 and #79, and the note of #80 on
  ORCHIDv2 and drone tags, which describe what the code does. Four additions do
  too: §2.3 (an IPv4-mapped address and its IPv4 address are two hosts, #86), §5.3
  (a parser's warning refuses nothing, #89), §6.4 (which fields of `detail` keep
  their names, #86) and §6.8 (an empty query is not in a record, #87). No behavior,
  reason code, cause, check or misuse class changes.
- **2026-12-30** (#91). §6.4: the maintainer ratified a list of the eleven fields of
  `detail` that keep their name and what they report, and of what can change. It
  replaces the two sentences of 2026-12-29 (#86), which promised every field that
  this document or a help page names. No behavior changes.
- **2026-12-31** (#61), proposed and ratified that day. §2.5, §6.6, §6.9 and
  INV-5: a second exception to "absent evidence is a mismatch". An attempt at an IPv6 address for which the system gave
  libcurl no socket ends as `connect-failed`, and the next address is tried, when
  libcurl's own text proves it. That holds for libcurl 7.88.0 to 8.20 alone. The
  limits are part of the rule: a later version has to be read before it is let in.
  No reason code, cause, check or misuse class changes.
- **2027-01-01** (#97), proposed and ratified that day. §14.1: on macOS the standard
  list of trusted certificates is Mozilla's, which comes with `ssrfr`, in place of
  Apple's file. INV-10 points to §14.1. No reason code, cause, check or misuse class
  changes.

Where other documents or sibling repositories cite the retired guard spec, this
is where the text now lives:

| Retired `ssrf-guard-spec.md` | Here |
|---|---|
| §1 Threat model | §11 |
| §2 Layer model, §2.1, §2.2 | §1, §1.1, §1.3 |
| §3 Request lifecycle | §12 |
| §4 Invariants INV-1 … INV-14 | §13 (same numbers) |
| §5.1 Reason-code requirements | §6.1, §6.2 |
| §5.2 Vocabulary, including the misnomer note `sitemapr` cites | §6.5, §6.3 |
| §5.3 Conventions | §6.7 |
| §6 Classification requirements | §5 |
| §7 Transport hardening | §14 |
| §8 Configuration model | §5.3 (fields), §5.0 (precedence) |
| §9 Result model | §2, §6.2 |
| §10 Conformance | §7 |
| §11 Compliance claims | §15 |
| §12 Open decisions | §8 |
| §13 Non-goals | §9 |
| §14 References | §16 |

---

# Part II — the security contract **[ratified]**

Language-neutral: libcurl detail belongs in `r-binding.md`.

## 11. Threat model

### 11.1 In scope

An attacker controls, wholly or partly, any input that influences an outbound
request the host application makes server-side (S1): the URL itself, host or port
components assembled from separate inputs, links in fetched content that the
application follows, and the responses of the servers it reaches, redirects
included. The attacker's goals are to reach a network position the
application did not intend to expose:

- **Loopback and link-local** services (admin panels, debug endpoints).
- **Private / internal** networks (RFC 1918 and the IPv6 equivalents).
- **Cloud metadata services** — credential theft. The canonical escalation.
- **Container and orchestration control planes** (Docker socket, kubelet, API
  server).
- **Unauthenticated internal services** that tolerate HTTP preamble as protocol
  input (Redis, Memcached) — the SSRF→RCE chain.
- **Non-HTTP protocol reach** via scheme abuse (`file://`, `gopher://`, …).
- **Information disclosure without a successful fetch** — using error shape or
  response timing to port-scan or enumerate internal hosts (blind SSRF).

### 11.2 Out of scope

- **Inbound** request security (CSRF, headers, CORS). Different problem.
- **Network-level egress control.** A guard in a library is defense in depth, not
  a replacement for a firewall or a separate VPC. `ssrfr` MUST NOT claim
  otherwise.
- **Application-layer authorization** of the fetched resource.
- **Content** safety of the response body (malware, XSS in rendered output).
- **DNS integrity.** A compromised resolver defeats any client-side guard.

### 11.3 The adversary's assumed capabilities

The attacker can:

1. Supply any byte string as the URL, or as any component the application
   assembles into one, including forms that are legal to one parser and illegal
   to another.
2. Control DNS for a domain they own — including **multiple A/AAAA records**,
   **very low TTLs**, and **changing the answer between two lookups** (rebinding).
3. Control an HTTP server that issues **redirects** to any target.
4. Register hostnames that resemble allowlisted ones.
5. Observe the timing and error output the host application returns.

Capability 2 is the one most implementations get wrong.

---

## 12. Request lifecycle

Per hop, in this order. Order is normative — several published vulnerabilities
are ordering errors.

```
 1. PARSE          with the parser whose result the transport will act on (INV-1, §4)
 2. PARSE STATUS    syntax failure or parser disagreement is a block      (INV-2)
 3. SCHEME          allowlist; http/https only by default; on a redirect hop,
                    https → http refuses as `downgrade` (ADR 0001 §4),
                    unless the policy sets allow_downgrade (§5.3)
 4. USERINFO        reject embedded credentials unless explicitly allowed
 5. PORT            allowlist (default 80, 443)
 6. HOST POLICY     a non-canonical numeric host spelling in the string
                    received refuses as `numeric-literal` (ADR 0001
                    §2.4), unless that string repeats its base's scheme
                    and names no host; then the hostname dimension of
                    §5.0                                                 (INV-14)
 7. RESOLVE         on a redirect hop whose body cannot go along, refuse as
                    `redirect-body` instead (§2.3); else exactly once;
                    keep every address the call returns                  (INV-4, INV-5)
 8. CLASSIFY        every address and each of its embeddings (§5);
                    refuse wholesale on any failure                      (INV-4)
 9. PIN             connect only to a validated address, unambiguously    (INV-6)
10. CONNECT         with transport hardening per §14
11. VERIFY          the peer is an address that was validated             (INV-5)
12. RESPONSE        enforce size and time budgets
13. ON 3xx          record status; if the redirect budget is spent, refuse as
                    `redirect-limit`; else strip/transform the guarded plan
                    (INV-8), then goto 1 for the new URL (INV-7)
```

*Added 2026-09-24:* the `downgrade` and `numeric-literal` checks in steps 3 and
6 were decided in ADR 0001 §4 and §2.4 but had no lifecycle step. *Added
2026-12-26, ratified 2026-12-29* (#57): step 6's exception for a string that repeats
its base's scheme and names no host.

Steps 3–5 read the scheme, userinfo and effective port from `curl_parse_url()`
of the wire string (§4.1), because those are the values libcurl acts on; an
omitted port is the scheme's default. Only the host is compared across the two
parsers (step 2); the parse vectors carry scheme, userinfo and port columns, so
a divergence there shows as drift (§7) rather than as a runtime refusal.
*Ratified 2026-09-25* (`SSRF-qttneqxp`).

- **Scheme before resolve.** Resolving a `file://` host is wasted work and can
  itself leak (a DNS query to an attacker-controlled zone confirms reachability).
- **Port before resolve**, same reason.
- **`redirect-body` before resolve**, and after everything that shows without a
  lookup, so that a hop with another fault keeps that fault's code. For an address
  literal, which needs no lookup, step 8 is done first. *Ratified 2026-12-29*
  (#77).
- **Classification after resolution, never instead of it.** L0 host-string
  classification does not replace step 8.
- **Step 11 is not optional but is also not sufficient.** It is a detector; the
  pin at step 9 is the control. See INV-5.
- **Past the redirect budget, step 13 is decided at the status line.** Once the
  budget is spent, a 3xx refuses as `redirect-limit` as soon as its final status
  line has arrived, and the transfer stops there. Nothing after that line
  changes the outcome: not its header fields, a second `Location`, a body over
  step 12's limits, nor one that stalls past `total_timeout`. A step 12 limit
  reached before the line was complete, by interim `1xx` blocks or by the status
  line itself, was reached first and wins (§6.6). The status is
  transport-observed (§2.3): when the transport reports a status other than that
  line's, step 13 decided nothing, and the fetch ends as any transfer whose two
  statuses disagree: `protocol-error`, unless a step 12 limit or a transport
  error came first. *Amended 2026-09-27* (`SSRF-fvtqbanc`).

---

## 13. Load-bearing invariants

These are the safety properties. Each MUST be encoded as a test from the first
commit. Every one of them is a property a well-meaning contributor would
plausibly "simplify" later, and most have a published CVE behind them.

### INV-1 — Parse with the parser whose result the transport will act on

The guard MUST derive the host from a parse that agrees with what the transport
layer will actually dial.

**Rationale.** The entire bypass class is validator/client parser disagreement.
An implementation that validates with parser A and fetches with parser B is
insecure by construction regardless of how good its classification is.
**[verified]** in the R stack: `ip_address("0177.0.0.1")` yields `177.0.0.1`
(a public address, allowed) while curl dials `127.0.0.1`. Silent bypass.

**Corollary — the parse standard MUST NOT be caller-configurable.** Exposing it
lets a caller select a mode whose output the transport does not honor.

**Corollary — the parser is not portable.** Each implementation MUST bind to its
own stack's parser and MUST NOT import a foreign one for "consistency." In `ssrfr`
how this is met is §4.1–§4.2.

**Evidence.** Spring `CVE-2024-22243`/`-22259`/`-22262`; Claroty Team82's
16-library study; Tsai, Black Hat USA 2017. **[sourced]**

**Test.** The parse-vector corpus (§7), asserting guard host == transport host
by value for every vector.

### INV-2 — Parse ambiguity is a block, not a warning

If the parse yields anything other than unambiguous success, the request MUST be
refused.

**Rationale.** Hosts like `foo.09`, `0x1.2.3.4.5`, `1.2.3.08` are rejected by a
strict parser *because they are ambiguous*. That rejection **is** the security
signal. A lenient mode that returns a usable host plus a warning converts the
signal into a bypass.

With §4.2, ambiguity means a syntax failure or a disagreement
between parsers. An annotation
that does not bear on which host is dialed — a Public Suffix List note that a TLD
is unknown — is not ambiguity (§4.2).

**Test.** Corpus group: ambiguous authorities, all expecting refusal.

### INV-3 — Address rules match the decoded value, never the literal string

Every classification rule MUST operate on the numeric value of a parsed address
(for IPv6: the 8 expanded hextets), never on a regex or prefix match against the
literal text.

**Rationale.** The same 128 bits have many spellings. `fd00:0ec2::254` and
`fd00:ec2::254` are one address; a string rule decides them differently. This
shipped **twice** in the sibling packages: `grepl("^fd00:ec2:", low)` allowed a
real metadata endpoint, and `grepl("^fe[89ab][0-9a-f]?:", low)` blocked `fe8::`,
which is nowhere near `fe80::/10`. The second bug survived the first fix.
**[verified]**

**Test.** Spelling tables — for each address, every legal spelling, same verdict.

### INV-4 — Validate every resolved address; refuse wholesale on any failure

Every address the resolver call returned MUST be classified. If **any** is
prohibited, the request MUST be refused. An implementation MUST NOT filter the
answer set down to the permitted subset and proceed.

The property is that the connector only ever receives members of the validated
set, not that the set is every record the zone publishes: the system resolver
shapes it (hosts file, name-service configuration, address-selection filtering).

**Rationale.** Validating only the first record is the classic bug — `january`
`GHSA-4mcc` checked the first answer while the client tried all of them.
**[sourced]** Filtering to the "good" subset is subtler and also wrong: an
attacker who can add a private record to a legitimate hostname's answer set
should get a refusal, not a coin flip. Wholesale refusal also removes any timing
signal about which record was objectionable.

**Test.** Mocked multi-record resolutions: public+private, A public + AAAA `::1`,
all-private, all-public.

### INV-5 — Resolve exactly once per hop, and connect only to a validated address

The guard MUST perform exactly one resolution per hop, and the connection MUST
target an address from that validated set. The hostname MUST NOT be handed back
to the transport for re-resolution.

**Rationale.** This is the TOCTOU/DNS-rebinding defense and the single most
important property in this document. Handing the hostname back re-opens the
window between check and connect.

**Verification requirement.** Where the platform permits observing the connected
peer, the implementation MUST compare it against the validated set and fail if it
does not match; absent or malformed evidence counts as a mismatch
(§6.6). An attempt that ran out of time before the transport began to connect has
no peer to compare: it ends as a connect timeout, not as a mismatch (§6.6;
*amended 2026-12-25*, #33). Nor has an attempt at an IPv6 address for which the
system gave the transport no socket, for whatever reason, a shortage of files
included: it ends as a failed connection, and only on the proof §6.6 asks for
(*amended and ratified 2026-12-31*, #61). This is
a **detector, not the control** — it observes after `connect()` and cannot veto.
It MUST NOT be presented as the gate.

*Added 2026-12-26*: **One connection an attempt.** The pinned connection MUST be
the only one an attempt opens. This MUST be shown on macOS, Windows and Linux, for
`http` and `https`.
**Note.** On Linux a trace of all processes lists every connection, so what it
shows is complete. macOS and Windows offer no such list without further rights:
there a run compares the whole computer's connections with and without a fetch,
which is strong evidence and no proof.

There MUST be no public resolver argument: an attacker-supplied resolver would
defeat the guard, and tests reach the resolver through an internal seam
(`r-binding.md` §3, §7).

**Evidence.** WordPress `wp_http_validate_url()` carried this bug for 5+ years;
LangChain `CVE-2026-41488`. **[sourced]**

**Test.** A counting resolver mock asserting exactly one call per hop; plus a
pin-effectiveness test using an unresolvable-by-design hostname (`.invalid`,
RFC 2606) so a passing result proves the pin was load-bearing.

### INV-6 — The pin MUST be unambiguous, and MUST NOT fail open

The mechanism binding a hostname to a validated address MUST NOT silently
disengage. Where the platform's pinning primitive is keyed (e.g. by host and
port), the implementation MUST construct the key such that a mismatch is
impossible, or MUST verify the pin engaged. With §4.2, the host in the key MUST
be the transport's own parse of the requested URL. That URL and its parsed host
meet §4.1's printable-ASCII rule (§8 item 34).

**Rationale.** **[verified]** in the R stack: both available primitives discard
the pin and perform a *real, unvalidated* resolution when the key's port does not
match the request's port — silently, with no error. A fail-open in the primary
safety mechanism.

**Test.** For each supported scheme and for explicit/default/non-default ports,
assert the connection went to the pinned address.

### INV-7 — Every dimension is revalidated on every hop

On redirect, the full §12 lifecycle MUST re-run against the new URL. It is not
sufficient to revalidate the address alone.

**Rationale.** A mature Go implementation revalidates address, port, and family
per hop but checks scheme, host rules, and credentials only once — so all three
are bypassable via redirect. **[sourced]** Three CVEs are exactly this bug,
validation followed by an unvalidated redirect: Grafana `CVE-2022-29170` and
Gitea `CVE-2026-58418` and `-57894`.

**Corollary.** The guard MUST own the redirect loop or be invoked per hop by a
caller that does (§1.3). Automatic transport-level redirect following MUST be
disabled. A guard attached to a transport *object* can be detached from it —
`CVE-2023-28155` deleted the agent on protocol switch, and the agent was the
guard. **[sourced]**

**Test.** Redirect chains ending at a prohibited target, one per dimension:
address, scheme, port, host rule, credentials.

### INV-8 — Credentials MUST NOT cross an origin boundary

On a cross-origin redirect the implementation MUST drop credential-bearing
material: `Authorization`, `Cookie`, and any caller-supplied header or body
carrying a secret. The request plan enters the guarded operation, a redirect hop
inherits it, and the redirect status is the one the transport observed. The
complete rules — carry allowlist, non-carryable and transport-owned fields,
refused field syntax, and the 301/302/303/307/308 transformation — are §2.3 and
are not restated here. `Authorization`, `Proxy-Authorization` and `Cookie` MUST
NOT be nominated as carryable. A hop that would keep its method and lose its body
is refused (§2.3; *ratified 2026-12-29*, #77).

**Rationale.** A working token-replay PoC was filed against the reference Ruby
implementation. Its fix, in 1.5.0 (April 2026), strips `authorization` and
`cookie` cross-origin, but 1.6.0 still replays `body`, `params`, and custom
headers verbatim. **[sourced]** The transport's
own "don't send credentials to other hosts" flag typically covers only
credentials the *transport* manages, not ones the caller set.

### INV-9 — Certificate verification MUST NOT be weakened

An implementation MUST NOT disable or relax TLS certificate or hostname
verification, and MUST NOT expose an option to do so. Verification here means
the certificate chain to a trusted root and the hostname. Revocation checking
(CRL, OCSP) is outside it: `ssrfr` checks revocation on no platform, so its
behavior is the same on each (`r-binding.md` §5). *Clarified 2026-09-25*
(`SSRF-nbcgyled`).

**Rationale.** Pinning does **not** require it. **[verified]** by three
independent methods: a correct pin changes only the TCP peer, leaving SNI, the
`Host` header, and certificate validation bound to the hostname. What breaks TLS
is rewriting the URL's host to an IP literal — and the usual "fix" for that is
disabling verification, converting an SSRF mitigation into a MITM vulnerability.
The PHP library SafeCurl ships exactly that trade-off: its DNS-pinning mode puts
the IP in the URL, sends a `Host` header and turns off peer verification.
**[sourced]**

**Corollary.** The implementation MUST NOT rewrite the URL host to an IP literal.

### INV-10 — Ambient transport configuration MUST be neutralized

The implementation MUST disable proxy use, and MUST neutralize every ambient
configuration channel its transport reads: proxy environment variables, config
files, and any cache that can redirect a later request. v1 offers no proxy
opt-in: a caller-enabled proxy becomes the TCP peer and reaches the destination
from its own network, where `ssrfr` never classified the address, so the result
would read as a guarded fetch while guarding nothing. A trusted-proxy mode, in
which the proxy enforces destination policy and `ssrfr`'s claim narrows to
match, is deferred beyond v1. *Amended 2026-09-24* (was "unless the caller
explicitly opts in"). *Amended 2026-09-25* (was "resolves the hostname after
`ssrfr` validated it"; ADR 0006).

Ambient settings that move no connection are left alone (*clarified 2026-12-26,
ratified 2026-12-29*, #58): which certificates to trust (`CURL_CA_BUNDLE`, OpenSSL's `SSL_CERT_FILE`),
which TLS library to use (`CURL_SSL_BACKEND`) and a file to log TLS session keys to
(`SSLKEYLOGFILE`). Whoever can set them controls the process, and an organization
needs the first for its own certificates. `SECURITY.md` names them.
*Added 2026-12-26* (#59): one of them is not left alone. On Windows `ssrfr`
chooses the TLS library of its helper process itself, whatever `CURL_SSL_BACKEND`
says (§14.1). On macOS, see §14.1 for what `ssrfr` does when it selects another TLS
library.

**Rationale.** A proxy moves the connection off the pinned path. The TCP peer
becomes the proxy, which reaches the destination from its own network, where
the address was never classified, and INV-5's peer check can no longer confirm
the pin. A proxy given the hostname also resolves it itself and discards the pin
entirely. **[sourced]** **[verified]**

*Replaced 2026-09-25* (was **[suspended]**; ADR 0006). The ratified rationale
said a proxy "resolves the hostname *itself*, discarding the pin entirely — a
total bypass." That holds for a proxy given the hostname, which is how the
reference Ruby implementation lost its pin. Under a `connect_to` pin, libcurl
8.14.1 gives the proxy the pinned address instead: an HTTP proxy receives
`CONNECT <pinned IP>:<port>`, even for `http://`, and a SOCKS5 or `socks5h`
proxy the IPv4 literal **[verified]**
(`design/evidence/2026-09-24-proxy-probes.R`). The pin's address survives; the
TCP peer does not.

The reference Ruby implementation followed ambient
proxies from its first release in 2017 until 1.6.0 (September 2026); MLflow's
webhook client is another surveyed project that ignores them. **[sourced]**
Beware channels that are not obviously proxies: an `Alt-Svc` cache remaps an
origin to a different protocol, host, and port for *later* requests and emits no
redirect, so a manual redirect loop cannot see it. **[sourced]**

**Test.** Set each ambient variable to a sentinel and assert the connection still
went to the pinned address; and serve an `Alt-Svc` header and assert it causes no
resolution, connection, or request (`r-binding.md` §7).

### INV-11 — Fail closed

Any error in parsing, resolution, or classification MUST result in refusal. There
is no path from "we could not determine this" to "proceed". (A failed
resolution is reported as the operational cause `unresolvable` (§6.6) rather
than a policy reason; either way no connection is made. A time limit of the
caller's is no such error: it ends the call, §2.5.)

**Rationale.** A literal that the address decoder cannot interpret MUST NOT fall
through to a default allow. The inherited implementation had exactly this hole
and was safe only because the parse layer rejected such inputs first — the
property was enforced by a different layer than the one that documented it.

**Test.** Malformed literals and truncated/refused resolutions, all expecting
refusal.

### INV-12 — Do not be an oracle

Refusals and operational failures exposed to an untrusted party MUST NOT reveal
which predicate fired or which cause ended the hop, which address, or which hop;
they SHOULD be indistinguishable in timing. *Amended 2026-09-25* (was
"Refusals"; §6.4). The
detailed record goes to the operator, the minimized projection to the untrusted
party, and the timing limit is documented (§6.4).

**Rationale.** Blind SSRF turns any differential — a distinct error, a faster
failure — into a port scanner. This is essentially unimplemented across the
surveyed field and is a genuine differentiator.

**Test.** The projection returns one identical value for every reason code and
every operational cause; `print`, `format` and every condition `ssrfr` raises
omit userinfo, request-plan header values and bodies, and neutralized proxy
values (§2.3); and the caller's full record still names the predicate, address
and hop. *Ratified 2026-09-25* (`SSRF-qttneqxp`).

### INV-13 — Denylists are never complete; gate on a positive predicate

Classification MUST be expressed as a positive routability predicate applied to
the resolved address, not as an enumerated list of prohibited ranges.

**Rationale.** `pydantic-ai` shipped **three CVEs in about four months**
(`CVE-2026-25580` → `-46678` → `-48782`). The first was a fetch with no address
check at all; its fix added a blocklist, and the next two were each an
IPv6-transition wrapper of the metadata address that the blocklist missed, the
last unfixable *in principle* because NAT64 prefixes are operator-chosen.
**[sourced]** *Corrected 2026-09-25* (was "three CVEs against one blocklist …
each an IPv6-transition wrapper"; `SSRF-qttneqxp`).

**Corollary — embedded addresses.** Any address form that carries another
address MUST have the carried value extracted and classified independently. The
carried value is not always the destination: IPv4-mapped and NAT64 forms carry
the address the connection reaches, while the 6to4 `V4ADDR`, Teredo's server and
client fields and the ISATAP locator are tunnel underlay (§5.1). The refusal is
the same either way, and its code follows the precedence of §6.5: `cloud-metadata`
where gate 2 comes first, else the embedding kind. *Corrected 2026-12-29* (was
"names the embedding kind"; #80). A registry-driven "globally reachable" flag does **not** cover this: IANA correctly
marks the NAT64 well-known prefix as globally reachable, because it maps onto
global IPv4 — so the wrapper is reachable while what it *wraps* may not be.
In `ssrfr`, `raddr` extracts and `ssrfr` evaluates both (§5.2).

**Corollary — hostname rules are still required.** Some provider endpoints are
reached by a name that no address rule sees before resolution, and some must be
reached by name over HTTPS (IBM Cloud **[sourced]**). A hostname denylist is
therefore a first-class control, not a convenience (§5, gate 5).

### INV-14 — Deny wins

When both a caller allow rule and a caller deny rule match, the request MUST be
refused. Built-in refusals are not deny rules for this purpose: §5.0 defines how a
caller allow rule interacts with them, and which of them no allow rule can
override.

**Rationale.** The alternative — allow overrides deny, as one Go implementation
does, where configuring any allowlist silently flips the whole policy to
default-deny — makes the effective policy hard to predict from the configuration.
**[sourced]** A conjunctive model is auditable.

**Corollary.** A consumer SHOULD let its users name the address ranges they want
reopened, and hand them to `allow_ranges` (§5.0). It SHOULD NOT offer a switch
that disables the guard: one that is on for a single internal target is on for
every URL. `ssrfr` itself has no such switch: no `ssrfr` function takes an
argument that disables the guard, because a binding produced without validation
would be a detached guard (§9). *Amended 2026-12-25* (#41; was "The consumer
SHOULD provide one explicit, unmistakably-named way to disable the guard
entirely", with the toggle `robotstxtr` and `sitemapr` had then as its example,
as amended 2026-09-25, §8 item 26, `SSRF-cnljaaek`, ADR 0007). The maintainer
decided it for all consumers in
[rseo ADR 0016](https://gitlab.com/bart-turczynski/seor/-/blob/main/design/adr/0016-one-fetch-safety-model.md),
decision 6.

---

## 14. Transport hardening

`r-binding.md` §5 names the concrete options. The implementation MUST achieve
these effects:

| Requirement | Attack prevented |
|---|---|
| Scheme allowlist enforced at the transport, not only by the guard | scheme smuggling if a code path bypasses the guard |
| Automatic redirect following disabled | unvalidated hop (INV-7) |
| Connection reuse must not outlive a pin | a pooled connection bypassing this request's validation |
| Resolution caching must not serve an unvalidated later request | stale-answer bypass |
| Proxy and ambient config neutralized | a connection off the pinned path: the proxy becomes the TCP peer and reaches an address `ssrfr` never classified, and a proxy given the hostname resolves it again (INV-10) |
| Origin-remapping caches disabled | invisible later redirect (INV-10) |
| Local-socket transports disabled | container control-plane access |
| Connect timeout and total timeout both set | port scanning by timing; resource exhaustion |
| Response size bounded by counting delivered bytes | decompression bombs; header-declared size is advisory only |
| Transport-managed credentials and cookie state disabled (netrc, the cookie engine, cookie files) | credentials the request plan did not carry: a `401` answered from an ambient netrc; a replayed `Set-Cookie` (INV-8, INV-10) |
| The transport handle is built by `ssrfr` for each fetch; no public argument, policy field or request plan accepts a `curl` handle, `curl` options or a callback | a caller option silently undoing a row above: `unix_socket_path` skips resolution and the pin entirely; `proxy`, `connect_to`, `resolve` or `followlocation` replace the pin or the loop |

**Note.** A declared-size limit is not a size limit: older transports ignore it
when the server omits a length header, and it is measured on wire bytes so a
compressed bomb passes. Count bytes as they are delivered. **[sourced]** A timer
alone does not preempt synchronous decoding either: `linklint` races its total
deadline, an event-loop timer, against a synchronous decompression call, and the
timer cannot fire until the decode returns **[sourced]**. Nor does a decoder that
runs inside the transport: libcurl unpacked 1,998 bytes, compressed three times
over, for 2.8 s without handing anything on **[verified]** (#36,
`design/evidence/2026-12-25-nested-gzip.R`). So the guard MUST do the decoding,
in steps it can stop between, MUST accept a single layer, and MUST check the
total deadline and the decoded size at every step. Header bytes and field counts
have limits of their own (§5.3). *Amended 2026-12-25* (was: the
total deadline covers decoding; §8 item 38, ADR 0010).

### 14.1 The helper process **[ratified]**

*Proposed and ratified 2026-12-26* (§8 item 39, #59, ADR 0011). *Corrected the same
day, after the ratification:* what a named file does on Linux ("Trusted
certificates"). Neither the code nor a rule changed with it. *Amended and ratified
the same day:* a helper serves one hop at a time ("How long it lives", "How many",
"When it ends by itself", the last sentence of "No way around it"), and what the
two processes do about time ("Time").

On macOS and Windows, an attempt at an `https` URL runs its transfer in a second
R process, the helper. On other systems, and for `http`, it runs in the caller's
session. The outcomes, limits and records are the same in both, but for what this
section says.

**What it is for.** `ssrfr` checks a server's certificate in the same way on
every system: the TLS library judges it by what the server sent and by the
certificates it was told to trust. A server that leaves out an intermediate
certificate fails as `tls-failed`. On macOS and Windows this takes settings that a
process reads once, when it first uses TLS or loads `curl`, and that would hold
for every other package in the caller's session too. So `ssrfr` MUST NOT set them
there, and sets them for a process of its own.

- **Only connecting moves.** The caller's session prepares the hop, builds the
  options with the pin, holds the clock, counts bytes, reads the header and the
  trace, and decides. The helper runs one round of libcurl at a time, when asked,
  and answers with what libcurl's callbacks were given in it, but for calls with
  which `ssrfr`'s callbacks do nothing. The session puts that through the same
  callbacks in the same order. A limit is therefore reached at the same byte, and
  INV-5's peer check reads the same evidence. When the session stops a transfer,
  the helper may have read the rest of that round. A round brought at most 180 KB
  where measured, and 45 KB in a batch. That is thrown away.
- **No way around it.** A hop that needs the helper MUST NOT be fetched without
  one. If none can be started, or the one that started uses another TLS library
  than it should, the hop fails (`no-helper`, §6.6). A call of a fetching function
  starts no more after one that failed.
- **Trusted certificates.** `CURL_CA_BUNDLE` names a file of trusted certificates
  on every system. On macOS and Windows that file replaces the standard list. On
  Linux it stands in for libcurl's default file, and a folder that libcurl was
  built with, such as Debian's `/etc/ssl/certs`, still counts. The standard list is
  on macOS the one that comes with `ssrfr`, the root certificates that Mozilla trusts
  for websites, as curl.se publishes them, and on Windows the one that comes with R,
  `etc/curl-ca-bundle.crt` in R's own folder. The list in `ssrfr` is as old as the
  snapshot in the installed version; `CURL_CA_BUNDLE` can name a newer one. A
  certificate that only the system's own store trusts, the keychain on macOS or the
  certificate store on Windows, is refused, such as a company's own. *Amended and
  ratified 2027-01-01* (was, on macOS, "the one that Apple ships with the system,
  `/etc/ssl/cert.pem`"; #97, §8 item 41, ADR 0012).
- **What passes between the two.** Everything goes through two pipes, the
  helper's standard input and output. Request, response and credentials MUST NOT
  be written to a disk, a command line or an environment variable. The helper's
  error output is discarded. It gets its code through the same pipe, so it cannot
  run another version of `ssrfr`.
- **Time.** Starting a helper takes about 0.2 s and is not charged to a chain
  (§2.5). After 30 s it counts as failed. Both processes read the machine's clock.
  The session tells the helper when the transfer's time is over. The helper gives
  libcurl what is left of it, and opens nothing once it has run out. libcurl then
  checks the time as it goes, as it does in the session. No check can cover a
  process that the system holds up between the check and the step it allows: that
  step is taken when the process goes on, in either way of running a transfer. The
  session takes no answer 0.25 s after `total_timeout` or later, and ends the
  helper then. The cause is `timeout` when the trace had confirmed the peer by
  then, and `pin-mismatch` otherwise, as for any attempt without evidence (INV-5).
- **How long it lives.** One helper serves one hop at a time, with all its
  addresses, and then the next. It goes on to another hop only when its last
  transfer ended by itself and is closed. Otherwise the session ends the helper,
  and with it the connection. After a call one helper is kept for the next call,
  and the others end. A call that ends early, by an interrupt, a time limit of the
  caller's or an R error, ends all of its helpers. A helper that was started
  with other values of `CURL_CA_BUNDLE`, `SSL_CERT_FILE`, `SSL_CERT_DIR` or
  `SSLKEYLOGFILE` than the session has now is replaced. A forked process starts
  its own. The last one ends with the session, or, if a process forked from the
  session still runs then, with that process.
- **How many.** A call uses at most 10 helpers at once. Further `https` hops of a
  batch wait for a free one, whatever `max_active` says, and that wait is not
  charged to them. When no more can be started, they wait for one there is.
- **When it ends by itself,** the hop that has it fails as `pin-mismatch` with the
  check `no-transfer`. Later hops of the call get another one.

**Verification requirement.** A test MUST show that both ways of running a
transfer end the same exchanges in the same outcomes, and that an `https` hop on
macOS or Windows is never fetched in the caller's session.

---

## 15. Compliance claims

Permitted, with citation: OWASP SSRF Prevention Cheat Sheet items; ASVS 5.0
V1.3.6, V15.3.2, V1.5.3; CWE-918; CAPEC-664; WSTG SSRF tests; refusal of IPv6
zone-ID literals (§4.2; RFC 9844).

ASVS 5.0 V13.2.4 only in qualified form: `ssrfr` *supports* an application's
destination allowlist, which the requirement allows at any layer. Its allow
fields are exceptions over a default-allow-public posture, not a destination
allowlist, so V13.2.4 is enforced by the application (§7, requirement coverage).

Explicitly **not** permitted:

- A year-less "OWASP Top 10 A10 = SSRF". In the 2025 edition SSRF is folded into
  A01:2025 Broken Access Control; A10:2025 is a different category. Cite an
  edition.
- "ASVS V50" — no such chapter exists in 5.0.
- "Zero bypasses", "zero false positives", or any safety rate
  derived from the project's own corpus. A published result names the corpus
  version and its per-group counts (§7); passing it shows those vectors are
  handled, not that no bypass exists.
- ASVS 5.0 V13.2.5. It requires the web or application server itself to be
  configured with an allowlist, which a library cannot satisfy.
- PCI DSS or CIS benchmark compliance. Neither has citable SSRF text.
- Any claim that the library replaces network-level egress control (§11.2).
- Any claim that L0 provides SSRF protection (§1.1).

---

## 16. References

Full citations with pinned URLs are in [`../references.md`](../references.md)
(non-normative; §7.1).
Primary sources:

- OWASP SSRF Prevention Cheat Sheet; OWASP ASVS 5.0; OWASP WSTG; OWASP API
  Security Top 10 (API7:2023).
- CWE-918; CAPEC-664.
- RFC 3986; WHATWG URL Standard; RFC 9110 §15.4; RFC 9844 (obsoletes RFC 6874); RFC 2606; UTS-46;
  RFC 6052; RFC 3056; RFC 4380; RFC 5214; RFC 6598.
- Tsai, *A New Era of SSRF — Exploiting URL Parsers*, Black Hat USA 2017.
- Claroty Team82, *Exploiting URL Parsing Confusion*, 2022.
- ONsec/Wallarm, *SSRF Bible*.
- Implementation prior art: `ssrf_filter` (Ruby), `safeurl` (Go/Python),
  `advocate` (Python), Sentry, MLflow, smokescreen (Stripe), Gitea `hostmatcher`,
  and the sibling `linklint` (TypeScript), whose provider-endpoint table, peer
  fail-closed rule and policy-input hygiene fixes this document adopts as
  proposals.
- Vendor metadata documentation as cited in `linklint`
  `packages/core/src/data/cloud-metadata.ts` (IBM Cloud VPC metadata API; Azure
  WireServer; Equinix Metal sunset notice).

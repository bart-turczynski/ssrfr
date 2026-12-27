# ssrfr 1.1.0

* `ssrf_fetch_batch()` fetches several prepared hops at once, up to a `max_active` the caller sets (#5).
* A long run of fetches no longer leaves ever more files open, about 750 at most, which could end as `"pin-mismatch"` (#5).
* A body that arrives in very many small pieces no longer takes R longer the more of them there are (#5).
* A fetch that runs out of time before libcurl starts to connect, as on a machine that stood still, now fails as `"timeout"`, not `"pin-mismatch"`, with libcurl before 8.21 (#33).
* A small body compressed several times over no longer outlasts `total_timeout`: `ssrf_fetch()` unpacks one layer of `gzip` itself, and any other `Content-Encoding`, or damaged or cut-off `gzip`, fails as `"protocol-error"` (#36).
* `ssrf_fetch()` asks for `gzip` alone, where 1.0.0 asked for `deflate` as well (#36).
* A response whose body `ssrf_fetch()` gives up on, too large or not readable, keeps its status in the failure (#40).
* `ssrf_fetch_private(errors = TRUE)` keeps the class and the text of curl's error for each attempt that failed, so that an expired certificate can be told from a wrong one (#29).
* A URL with a byte that is not valid text is now refused as `"parse"` on every R version; such a policy entry is an error, such a body is sent unchanged (#42).
* In a C session, a URL, a policy entry or a header value with a byte outside ASCII is refused unless the string is marked with its encoding (#44).
* `ssrf_policy(deny_ranges = )` now covers more address forms (#49).
* The list of provider endpoints now covers more address forms (#52).
* A name with thousands of addresses no longer holds `ssrf_prepare_hop()` past `total_timeout`: a hop whose time runs out while they are checked fails as `"timeout"` (#53).
* An `https` address that accepts the connection but never answers the TLS handshake no longer ends the fetch with most libcurl versions: the next address is tried (#51).
* A `Transfer-Encoding` with a stray byte now fails as `"protocol-error"` with every libcurl, not as `"pin-mismatch"` (#54).
* A response with a contradicting or too large `Content-Length`, or a carriage return inside a header value, now fails as `"protocol-error"` with every libcurl; its body could be cut short unnoticed (#60).
* A redirect to a path written with its scheme, such as `https:/2024/05/post`, is no longer refused as a numeric host (#57).
* A hostname rule with an encoded star, such as `"%2A.corp"`, is now an error like `"*.corp"`; it was accepted and matched no host (#56).
* A hostname rule with any other character that no hostname has, such as `"com%2cru"`, is now an error too (#62).
* A method, a `layer` or another string that carries a name or a class, such as `cfg["method"]`, is read as the plain value: a `POST` was sent again after a `302` (#50).
* A header value of only spaces or tabs is sent as an empty field; it was left out of the request (#58).
* A header value that is not valid text raises `ssrfr_error_invalid_request`; one marked `"bytes"` is sent as it is (#45).
* A time limit set with `setTimeLimit()` now ends any call that inspects, prepares or fetches a URL with R's error, not with a refusal or a failure (#39).
* A fetched binding's `state$started` says when the fetch started, in seconds from the call that fetched it, so that a caller can space the requests of a batch (#43).
* `ssrf_inspect_url()` reports in `host_depends_on_parser` whether another program can read another host in the URL, as in `http://good.example\@evil.example/`; it is `NA`, not known, with `rurl` 3.1 (#37).
* The introduction and `?ssrf_prepare_hop` say how a long crawl can limit the memory that `rurl` takes to remember the URLs it parsed (#32).
* On macOS and Windows, `https` connections are made in a second R process that stays open, so that certificates are checked as on Linux; `processx` is a new dependency (#59).
* A certificate that only the Mac's keychain or the Windows certificate store trusts, such as a company's own, is now refused; `CURL_CA_BUNDLE` can name a file of trusted certificates, on Windows too (#59).
* `ssrf_fetch_private()` can retain bounded response headers and accepted failure prefixes for sensitive extraction (SSRF-wfrlbgaj).
* `allow_ranges` again permits multicast when `raddr` reports unknown global reachability (SSRF-cfsgypug).
* `ssrf_prepare_hop_diagnostic()` and `ssrf_fetch_diagnostic()` return private DNS and attempt observations alongside ordinary results (SSRF-spredjia).

* A cloud-metadata endpoint is reopened only by the new `ssrf_policy(allow_provider_endpoints = )`; an `allow_ranges` entry equal to one is now an error (SSRF-ntxhdswq).
* `ssrf_policy(truncate_body = TRUE)` returns a `2xx` body over `max_response_size` cut at the limit, marked `truncated` with `observed_bytes`, instead of failing as `"response-too-large"` (RFC 9309 §2.5).
* `ssrf_policy(allow_downgrade = TRUE)` lets an `https` hop redirect to `http`, which is still refused as `"downgrade"` by default (SSRF-euaruryp).
* `ssrf_fetch_chain(records = TRUE)` also returns a query-omitted record of every hop, and the new `ssrf_hop_record()` builds the same record in a caller's own loop (SSRF-lejbcwtz).
* A hop record's new `accept_encoding` field holds the `Accept-Encoding` value `ssrfr` asked libcurl to send for that hop (SSRF-odvnbocc).
* Printed bindings, refusals, failures and inspections now show the query of a URL as `?<query withheld>` and drop its fragment, as hop records already did (SSRF-cihouhkl).
* A redirect to a numeric host written `\\134744072`, `/\134744072` or `///134744072` is now refused as `"numeric-literal"`, as `//134744072` was (#25).
* A 3xx with two different `Location` fields now fails with `detail$check` `"location"`, not `"transport"`, on libcurl >= 8.17 too; `binding$state$status` has its status (SSRF-xhobpkza).

# ssrfr 1.0.0

First release: an SSRF guard for R code that fetches URLs an attacker can influence.

## Requirements

* `ssrfr` requires R >= 4.1.0, as `pslr`, which it needs through `rurl`, does (`SEOR-rcpzfhgx`).
* `ssrfr` requires `pslr` (>= 1.2.2), which fixes loading the public suffix list under Turkish and Azerbaijani locales (SSRF-mspjpegk).

## Guarded fetch

* `ssrf_prepare_hop()` checks one hop against the policy, resolves the name once, and returns a refusal, a failure, or a binding pinned to the validated addresses (SSRF-rgcijatt).
* The request plan is validated when the hop is prepared: a transport-owned field or a metadata-service marker raises `ssrfr_error_invalid_request`, unless `allow_ranges` names the provider endpoint (SSRF-rgcijatt).
* `ssrf_fetch()` connects only to a pinned, validated address, with `Host`, SNI and certificate checks bound to the hostname (SSRF-rgcijatt).
* `ssrf_fetch()` keeps certificate verification, ignores proxy variables, allows only `http` and `https` over HTTP/1.1, and sends each request at most once (SSRF-rgcijatt).
* A binding is single-use, and a response is read in full within the policy's limits; its `print()` never shows the body (SSRF-rgcijatt).
* Response limits count decoded bytes, interim `1xx` responses and trailer fields, so a compression bomb stops at the limit (SSRF-itqfcyrw).
* `ssrf_prepare_hop(from = binding)` prepares a redirect hop, applying the method rules of `301` to `308` and dropping the body and fields not named in `carry` across origins; `Authorization`, `Proxy-Authorization` and `Cookie` never cross (SSRF-fvtqbanc).
* A redirect refuses an `https` to `http` downgrade and any hop past `max_redirects`; `max_redirects` and `total_timeout` bind the whole chain (SSRF-fvtqbanc).
* A redirect hop's `from` must be a fetched redirect binding and its `url` that binding's `Location`, or `ssrfr_error_invalid_from` is raised (SSRF-fvtqbanc).
* `ssrf_fetch_chain()` follows a redirect chain and returns its last outcome (SSRF-bvuwvcnh).

## Inspection

* `ssrf_inspect_url()` reports what a URL is under a policy, with no network I/O (SSRF-uxmxqufj).
* A URL refuses as `"parse"` unless libcurl gets printable ASCII, so a U-label host reaches it only as its A-label (SSRF-afpkreyj).
* A host with an `xn--` label that is not a genuine A-label refuses as `"parse"`; `ssrfr` requires `rurl` >= 3.1.0 (SSRF-imtdxdym).
* A host with an empty label, such as `evil.example..`, refuses as `"parse"` before the scheme, credential and port checks, instead of passing the hostname rules (SSRF-qopriinc).
* `ssrf_inspect_url(layer = "L1")` also resolves the name and classifies every address (SSRF-ifldwmnc).

## Policy

* `ssrf_policy()` builds a guard policy, by default `http` and `https` on ports 80 and 443 to public addresses, and raises `ssrfr_error_invalid_policy` on a malformed entry (SSRF-upyqnwmv).
* A hostname rule with an empty label, or an `xn--` label that is not a genuine A-label, raises `ssrfr_error_invalid_policy` instead of matching nothing (SSRF-gtpebxfi).

## Results and vocabularies

* Refusals, failures and responses are values; misuse of the API raises a classed `ssrfr_error` (SSRF-upyqnwmv).
* `ssrf_public_reason()` gives the one value an untrusted party may see (SSRF-upyqnwmv).
* Refusals, failures and conditions never print userinfo, header values, bodies or proxy values (SSRF-upyqnwmv).
* A failure's `detail` lists each address tried and how the attempt ended (SSRF-dmmcitul).
* A body over `max_response_size` fails with the response's `status`, also recorded on the binding, and the decoded `observed_bytes` reached in `detail` (SSRF-hotiouqk).
* `ssrf_vocabulary()` lists the closed, versioned reason codes, operational causes, condition classes and default-refused metadata endpoints (SSRF-upyqnwmv).
* The bare host `metadata` refuses as `"cloud-metadata"` before resolution (SSRF-figjvukt).

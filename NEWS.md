# ssrfr 1.1.0

## Changes that can stop working code

* A cloud-metadata endpoint is reopened only by the new `ssrf_policy(allow_provider_endpoints = )`; an `allow_ranges` entry equal to one is now an error.
* A small body compressed several times over no longer outlasts `total_timeout`: `ssrf_fetch()` unpacks one layer of `gzip` itself, and any other `Content-Encoding`, or damaged or cut-off `gzip`, fails as `"protocol-error"` (#36).
* `ssrf_fetch()` asks for `gzip` alone, where 1.0.0 asked for `deflate` as well (#36).
* A certificate that only the Mac's keychain or the Windows certificate store trusts, such as a company's own, is now refused; `CURL_CA_BUNDLE` can name a file of trusted certificates, on Windows too (#59).
* On macOS, the trusted root certificates are Mozilla's, in a list that comes with `ssrfr` and is as old as the installed version; `CURL_CA_BUNDLE` can name a newer one (#97).
* On macOS, `https` fetches fail when the environment variable `CURL_SSL_BACKEND` chooses Secure Transport, which `ssrfr` doesn't support; unset the variable (#97).
* On macOS and Windows, `https` connections are made in a second R process that stays open, so that certificates are checked as on Linux; `processx` is a new dependency (#59).
* A URL with a byte that is not valid text is now refused as `"parse"` on every R version; such a policy entry is an error, such a body is sent unchanged (#42).
* In a C session, a URL, a policy entry or a header value with a byte outside ASCII is refused unless the string is marked with its encoding (#44).
* A header value that is not valid text raises `ssrfr_error_invalid_request`; one marked `"bytes"` is sent as it is (#45).
* A hostname rule with an encoded star, such as `"%2A.corp"`, is now an error like `"*.corp"`; it was accepted and matched no host (#56).
* A hostname rule with any other character that no hostname has, such as `"com%2cru"`, is now an error too (#62).
* A response with a contradicting or too large `Content-Length`, or a carriage return inside a header value, now fails as `"protocol-error"` with every libcurl; its body could be cut short unnoticed (#60).
* A redirect to a numeric host written `\\134744072`, `/\134744072` or `///134744072` is now refused as `"numeric-literal"`, as `//134744072` was (#25).
* A time limit set with `setTimeLimit()` now ends any call that inspects, prepares or fetches a URL with R's error, not with a refusal or a failure (#39).
* A `307` or `308` redirect to another origin (a `301` or `302` after methods but `POST`) of a request with a body is refused as `"redirect-body"`, a new reason code (#77).
* `ssrf_vocabulary("reason_codes")` is now version 2, with that code added (#77).
* A redirect between `example.com` and `example.com.` now goes to another origin, so only the header fields in `carry` go along (#76).
* An `IPv6` address that has the `IPv4` address of a cloud-metadata endpoint where NAT64 puts it is now refused as `"cloud-metadata"`, whatever its prefix (#80).
* A redirect that drops the body now drops `Content-MD5` too, as it does `Content-Type` (#78).
* `allow_p` and `t` no longer work as short names in `ssrf_policy()`, nor `r` and `re` in `ssrf_fetch_chain()`, since new arguments begin the same way: write `allow_ports`, `total_timeout` and `request` in full (#95).

## New features

* `ssrf_fetch_batch()` fetches several prepared hops at once, up to a `max_active` the caller sets (#5).
* `ssrf_policy(truncate_body = TRUE)` returns a `2xx` body over `max_response_size` cut at the limit, marked `truncated` with `observed_bytes`, instead of failing as `"response-too-large"` (RFC 9309 §2.5).
* `ssrf_policy(allow_downgrade = TRUE)` lets an `https` hop redirect to `http`, which is still refused as `"downgrade"` by default.
* `ssrf_fetch_chain(records = TRUE)` also returns a query-omitted record of every hop, and the new `ssrf_hop_record()` builds the same record in a caller's own loop.
* A hop record's new `accept_encoding` field holds the `Accept-Encoding` value `ssrfr` asked libcurl to send for that hop.
* `ssrf_prepare_hop_diagnostic()` and `ssrf_fetch_diagnostic()` return private DNS and attempt observations alongside ordinary results.
* `ssrf_fetch_private()` can retain bounded response headers and accepted failure prefixes for sensitive extraction.
* `ssrf_fetch_private(errors = TRUE)` keeps the class and the text of curl's error for each attempt that failed, so that an expired certificate can be told from a wrong one (#29).
* A fetched binding's `state$started` says when the fetch started, in seconds from the call that fetched it, so that a caller can space the requests of a batch (#43).
* `ssrf_inspect_url()` reports in `host_depends_on_parser` whether another program can read another host in the URL, as in `http://good.example\@evil.example/`; it is `NA`, not known, with `rurl` 3.1 (#37).

## Fixes and other changes

* A call without a required argument, such as `ssrf_fetch_chain(url, policy)` without `request`, now raises `ssrfr_error_invalid_argument`, not an error of base R (#96).
* An error of `ssrf_prepare_hop_diagnostic()` names that function as the call, not `ssrf_prepare_hop()` (#96).
* A long run of fetches no longer leaves ever more files open, about 750 at most, which could end as `"pin-mismatch"` (#5).
* A body that arrives in very many small pieces no longer takes R longer the more of them there are (#5).
* A fetch that runs out of time before libcurl starts to connect, as on a machine that stood still, now fails as `"timeout"`, not `"pin-mismatch"`, with libcurl before 8.21 (#33).
* A response whose body `ssrf_fetch()` gives up on, too large or not readable, keeps its status in the failure (#40).
* `ssrf_policy(deny_ranges = )` now covers more address forms (#49).
* The list of provider endpoints now covers more address forms (#52).
* A name with thousands of addresses no longer holds `ssrf_prepare_hop()` past `total_timeout`: a hop whose time runs out while they are checked fails as `"timeout"` (#53).
* An `https` address that accepts the connection but never answers the TLS handshake no longer ends the fetch with most libcurl versions: the next address is tried (#51).
* An `IPv6` address for which the system gives libcurl no socket, as without `IPv6`, now counts as a failed connection, so the next address is tried, with libcurl 7.88 to 8.20 (#61).
* A `Transfer-Encoding` with a stray byte now fails as `"protocol-error"` with every libcurl, not as `"pin-mismatch"` (#54).
* A redirect to a path written with its scheme, such as `https:/2024/05/post`, is no longer refused as a numeric host (#57).
* A redirect to `//host\@1.2.3/path` is no longer refused as `"numeric-literal"`: it is read as `host`, with every check, and the path `/@1.2.3/path` (#103).
* A string with a name or class, such as `cfg["method"]`, is read as the plain value; a named `"POST"` was sent again after a `302`. Only `ssrf_extract_sensitive()` refuses such a string (#50).
* A printed binding says `certificate and hostname verification required`, and says it only for `https` (#95).
* A header value of only spaces or tabs is sent as an empty field; it was left out of the request (#58).
* `?ssrf_fetch` lists the fields of a refusal's or a failure's `detail` that keep their name and what they report, and says what can change (#86).
* `?ssrf_inspect_url` says that `address$address` is the address as libcurl writes it, which can differ between libcurl versions, not its canonical text (#100).
* The introduction and `?ssrf_prepare_hop` say how a long crawl can limit the memory that `rurl` takes to remember the URLs it parsed (#32).
* `ssrf_policy()` reads a long `deny_hosts` or `allow_hosts` list much faster: 5,000 names take 4 s where they took 50 s (#94).
* `ssrf_policy()` checks a long `allow_ports` much faster: `1:65535` takes 3 ms where it took 65 ms.
* The introduction shows how to test that an application's own fetches go through the guard (#85).
* The introduction says that a guarded fetch doesn't make the content safe to parse, and how to give a parser a time limit (#93).
* `allow_ranges` again permits multicast when `raddr` reports unknown global reachability.
* Printed bindings, refusals, failures and inspections now show the query of a URL as `?<query withheld>` and drop its fragment, as hop records already did.
* A 3xx with two different `Location` fields now fails with `detail$check` `"location"`, not `"transport"`, on libcurl >= 8.17 too; `binding$state$status` has its status.

# ssrfr 1.0.0

First release: an SSRF guard for R code that fetches URLs an attacker can influence.

## Requirements

* `ssrfr` requires R >= 4.1.0, as `pslr`, which it needs through `rurl`, does.
* `ssrfr` requires `pslr` (>= 1.2.2), which fixes loading the public suffix list under Turkish and Azerbaijani locales.

## Guarded fetch

* `ssrf_prepare_hop()` checks one hop against the policy, resolves the name once, and returns a refusal, a failure, or a binding pinned to the validated addresses.
* The request plan is validated when the hop is prepared: a transport-owned field or a metadata-service marker raises `ssrfr_error_invalid_request`, unless `allow_ranges` names the provider endpoint.
* `ssrf_fetch()` connects only to a pinned, validated address, with `Host`, SNI and certificate checks bound to the hostname.
* `ssrf_fetch()` keeps certificate verification, ignores proxy variables, allows only `http` and `https` over HTTP/1.1, and sends each request at most once.
* A binding is single-use, and a response is read in full within the policy's limits; its `print()` never shows the body.
* Response limits count decoded bytes, interim `1xx` responses and trailer fields, so a compression bomb stops at the limit.
* `ssrf_prepare_hop(from = binding)` prepares a redirect hop, applying the method rules of `301` to `308` and dropping the body and fields not named in `carry` across origins; `Authorization`, `Proxy-Authorization` and `Cookie` never cross.
* A redirect refuses an `https` to `http` downgrade and any hop past `max_redirects`; `max_redirects` and `total_timeout` bind the whole chain.
* A redirect hop's `from` must be a fetched redirect binding and its `url` that binding's `Location`, or `ssrfr_error_invalid_from` is raised.
* `ssrf_fetch_chain()` follows a redirect chain and returns its last outcome.

## Inspection

* `ssrf_inspect_url()` reports what a URL is under a policy, with no network I/O.
* A URL refuses as `"parse"` unless libcurl gets printable ASCII, so a U-label host reaches it only as its A-label.
* A host with an `xn--` label that is not a genuine A-label refuses as `"parse"`; `ssrfr` requires `rurl` >= 3.1.0.
* A host with an empty label, such as `evil.example..`, refuses as `"parse"` before the policy's scheme, credential and port checks, instead of passing the hostname rules.
* `ssrf_inspect_url(layer = "L1")` also resolves the name and classifies every address.

## Policy

* `ssrf_policy()` builds a guard policy, by default `http` and `https` on ports 80 and 443 to public addresses, and raises `ssrfr_error_invalid_policy` on a malformed entry.
* A hostname rule with an empty label, or an `xn--` label that is not a genuine A-label, raises `ssrfr_error_invalid_policy` instead of matching nothing.

## Results and vocabularies

* Refusals, failures and responses are values; misuse of the API raises a classed `ssrfr_error`.
* `ssrf_public_reason()` gives the one value an untrusted party may see.
* Refusals, failures and conditions never print userinfo, header values, bodies or proxy values.
* A failure's `detail` lists each address tried and how the attempt ended.
* A body over `max_response_size` fails with the response's `status`, also recorded on the binding, and the decoded `observed_bytes` reached in `detail`.
* `ssrf_vocabulary()` lists the closed, versioned reason codes, operational causes, condition classes and default-refused metadata endpoints.
* The bare host `metadata` refuses as `"cloud-metadata"` before resolution.

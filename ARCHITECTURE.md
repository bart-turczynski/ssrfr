# Architecture

`ssrfr` is an SSRF guard for R applications that fetch URLs an attacker can
influence: `plumber` endpoints, Shiny apps, webhook receivers, crawlers. It is in
development. `R/` holds the policy, the result model, the closed
vocabularies with the policy data, the structural layer (L0): the parse
boundary and the gates an address-literal host meets without resolution, the
resolved layer (L1): one resolution through an internal resolver wrapper and
the gates every answer meets, and the guarded hop (L2): the binding, the
pinned and hardened transport, the response, and redirect hops prepared from
the previous hop's binding.

## Where the design lives

| Path | Role |
|---|---|
| [`design/specs/ssrfr-v1.md`](design/specs/ssrfr-v1.md) | **The contract**, and the only normative document: purpose, guard layers, the guarded-hop binding, input and dependency contracts, refusal rule, reason codes, conformance (Part I); threat model, lifecycle, invariants INV-1 to INV-14, transport requirements (Part II). §8 lists the open decisions. |
| [`design/specs/r-binding.md`](design/specs/r-binding.md) | R and libcurl evidence: option names, verified transport behavior, test layers L0–L4. No policy of its own. |
| [`design/adr/`](design/adr/) | Why. 0001 network-safety policy lineage, 0002 dependency and precedence model, 0003 the single-spec layout and what 0001/0002 no longer get right, 0004 the v1 decision-brief rulings that supersede parts of 0001 and 0002, 0005 the Fetch-Standard redirect default, 0006 the corrected reason for v1 having no proxy, 0007 the v1 planning rulings that place the off switch with the consumer (withdrawn 2026-12-25, INV-14) and send the consumers straight to the guarded fetch, 0008 provider endpoints reopened only by name (superseding 0004 item 1), 0009 concurrent fetching as a batch of prepared hops, 0010 gzip unpacked by `ssrfr` in steps, 0011 a helper process for `https` on macOS and Windows, 0012 a list of root certificates that `ssrfr` brings for macOS. Accepted ADRs are frozen. |
| [`design/evidence/`](design/evidence/) | Committed probe scripts behind `[verified]` claims, including the July transport probes re-run on 2026-09-24. |
| [`design/references.md`](design/references.md) | Pinned source URLs for `[sourced]` claims, keyed by spec section. Non-normative. |
| [`design/README.md`](design/README.md) | The lifecycle: markers, ADRs, specs, evidence. |

The retired `ssrf-guard-spec.md` lives on as Part II of the contract; its section
map is `ssrfr-v1.md` §10.

## Guard layers

| Layer | Does | Is a defense |
|---|---|---|
| L0 structural | classifies a URL and host with no I/O | no |
| L1 resolved | resolves once and classifies every returned address | no |
| L2 guarded hop | `ssrf_prepare_hop()` returns a refusal or a binding; `ssrf_fetch(binding)` connects only to a validated, pinned address | **yes** |

L0–L4 in `r-binding.md` §7 are *test* layers, a different thing.

## Ownership across the stack

The living version of ADR 0001 §7's table.

| Concern | Owner |
|---|---|
| URL components, reference resolution, IDNA, layered parse verdicts | `rurl` (IDNA via `punycoder`, public suffixes via `pslr`) |
| The host libcurl dials, and the pin key | libcurl's own parse, `curl::curl_parse_url()` (`ssrfr-v1.md` §4.1) |
| Address parsing, IANA registry snapshots, reachability facts, embedding extraction | `raddr` |
| Policy, precedence, refusal semantics, reason codes, operational causes | `ssrfr` |
| Metadata hostname list; provider-endpoint address table | `ssrfr` (policy data, versioned separately, `ssrfr-v1.md` §6.1) |
| DNS resolution and answer-set validation (L1) | `ssrfr` |
| Pinning, transport hardening, the per-hop contract (L2) | `ssrfr` |
| Conformance corpus and parse-vector table | `ssrfr` |
| Whether to fetch a URL at all; protocol-layer URL rules | the consumer |
| The argument with which a user reopens named ranges, handed to `allow_ranges`; no consumer has an off switch (INV-14) | the consumer |
| `X-Forwarded-For` extraction; "most restrictive reading" convenience | declined by `ssrfr` (`ssrfr-v1.md` §8 item 12); `raddr`'s ownership table is to be corrected |

`ssrfr` owns no parser and no general classification tables: `rurl` parses,
`raddr` classifies, and `ssrfr` owns only policy data such as the
provider-endpoint table (`ssrfr-v1.md` §4, ADR 0004). A vendored matcher was
tried and reverted (`19f08fb`).

## Package layout

- `R/` — package source: policy, result model, closed vocabularies and
  policy data, the dependency, resolver and transport wrappers, the L0 parse
  boundary and gates, L1 resolution and answer-set classification, the one
  set of checks inspection and the guard share (`checks.R`), and the L2
  guarded hop: the request plan (`request.R`), the binding (`binding.R`),
  the transport's option builder and trace matcher (`transport.R`), the
  reader of the response header (`header.R`), one connection attempt
  (`fetch.R`), the helper process that runs an `https` transfer on macOS and
  Windows (`helper-process.R`, ADR 0011), the loop that runs the attempts of one
  fetch or several (`engine.R`), the batch of prepared hops (`batch.R`), redirect hops
  (`redirect.R`) and the loop helper (`chain.R`).
- `tests/testthat/` — testthat tests;
  `fixtures/` holds the conformance corpus (`ssrfr-v1.md` §7).
- `vignettes/` — long-form documentation.
- `man/`, `NAMESPACE` — roxygen2 output; edit roxygen comments in `R/` and
  regenerate with `devtools::document()`.
- `DESCRIPTION` — package metadata and dependencies.
- `inst/cacert.pem`, `inst/NOTICE` — Mozilla's list of root certificates, which the
  helper process trusts on macOS, and its license, date and hash.
  `data-raw/update-cacert.R` writes both, by hand before each release.
- `inst/WORDLIST` — the genuine terms the spelling check accepts.
- `design/` — specs, ADRs, evidence (above). Not built into the package.
- `scripts/check-design.py` — design-doc hygiene: frontmatter, frozen ADRs, this
  file naming every source directory.
- `scripts/corpus-manifest.R` — rewrites the corpus row counts and checksums
  (`ssrfr-v1.md` §7.2).
- `.fleet-ci.yml`, `.fleet-ci/` — the merge gate: fleet-ci's local gate,
  vendored by fleet-ci's `bin/vendor`, and its settings (the gates below,
  locales, excluded tests). The pre-push hook runs it in the fleet image.
- `scripts/check-toolchain.R` — pre-push check that names machine drift
  (roxygen2 skew, packages built under a newer R, pandoc against the fleet
  image's) before a local `document()` or README knit.
- `scripts/check-docs-drift.R` — gate check that `man/`, `NAMESPACE` and
  `DESCRIPTION` match a fresh roxygen2 run.
- `scripts/check-spelling.R` — gate spelling check (`spelling`, en-US,
  `inst/WORDLIST`), since R CMD check skips it without an English dictionary.
- `scripts/check-readme-drift.sh`, `scripts/check-news-version.R`,
  `scripts/check-urls.R` — gate checks: `README.md` against a fresh knit, the
  `NEWS.md` heading against the version, every declared URL.
- `scripts/closed-network.sh`, `scripts/closed-network.R` — run
  `test-closed-network.R`, the default address rules in a container without
  internet, by hand (`r-binding.md` §7).
- `scripts/check-locale-legs.R` — the gate's and `t2-locale`'s assertion that
  `test-locale.R` ran its hostile-locale legs.
- `docs/` — pkgdown output (`_pkgdown.yml`), git-ignored; the CI `pages` job
  publishes it. It holds no design documents.
- `.gitlab-ci.yml` — CI, fleet-ci's template: weekly and release pipelines
  only; see [`design/agent-workflow.md`](design/agent-workflow.md).

## Consumers

`robotstxtr` and `sitemapr` each ship a vendored structural matcher and publish
the 17 reason codes `ssrfr` must keep (`ssrfr-v1.md` §6.5). Neither depends on
`ssrfr` or `raddr` yet. Details: `r-binding.md` §8.

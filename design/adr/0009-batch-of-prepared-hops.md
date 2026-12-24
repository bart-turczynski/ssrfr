---
status: accepted
date: 2026-12-24
tracking: "#16, #5"
---

# ADR 0009: Concurrent fetching is a batch of prepared hops

## Context

`ssrf_fetch()` runs one transfer and waits for it. `sitemapr` fetched the
children of a sitemap index in parallel until it moved onto `ssrfr`, and now
fetches them one by one (#5).

R does one thing at a time. While a caller parses a file or resolves a name,
nothing services an open transfer, but libcurl's timeout keeps running. Tested
on 2026-12-24 with `curl` 8.3.0 and libcurl 8.14.1: under a 2 s timeout, a
transfer left alone for 3 s failed, although the server had answered after
0.3 s (`design/evidence/2026-12-24-idle-transfer.R`).

Both consumers run their own loop, one hop at a time, with their own steps
between hops, and `ssrfr-v1.md` §1.3 requires that to work.

On the same day, separate one-connection pools driven from one loop overlapped
fully: 50, 100 and 240 transfers against a server that answered after 0.5 s
each took under a second. Each transfer held about 4 open files. Under a limit
of 1,024 open files, 292 of 400 failed; under 4,096, none did. At 1,024, 100 transfers succeeded
with 400 other files open and mostly failed with 800
(`design/evidence/2026-12-24-parallel-open-files.R`; macOS).

A fetch that runs out of files does not say so. libcurl stops before it dials,
so `ssrf_fetch()` returned `pin-mismatch` (check `absent`): the guard fails
closed, and a shortage of files reads as a failed security check.

## Decision

1. **`ssrf_fetch_batch(hops, max_active)` fetches a list of prepared hops** and
   returns when all are done. `ssrfr-v1.md` §2.7 states the rules.
2. **One engine.** `ssrf_fetch()` runs on it as a batch of one, so a check or a
   limit exists once.
3. **`max_active` has no default and a ceiling of 100.** How much runs at once
   is the application's decision (§9). ADR 0004 item 4 sets no ceiling on
   policy limits. This is an argument, not a policy field, and the ceiling is
   there because running out of open files looks like a failed pin check.
4. **Plain fetches only.** The variants of §6.9 and §6.10 stay single.

Declined:

- **A batch of whole redirect chains.** `sitemapr` retries, paces and records
  between hops, so it could not use one.
- **A pool the caller drives, or promises.** Both leave transfers unserviced
  while the caller works, so a healthy transfer can time out.
- **A second loop beside `ssrf_fetch()`.** The two would have to stay
  identical, and in a guard the likely failure is a fix that reaches only one.

## Consequences

- A redirected hop waits for its batch to finish before the next round.
- Every body in a batch is held until the call returns, so callers keep batches
  modest.
- Lookups stay one at a time, because `curl::nslookup()` blocks.
- The ceiling can be raised later without breaking a call. The function cannot
  be withdrawn as easily.
- Revisit a pool or promises when a consumer needs one, with an answer to
  unserviced time first.

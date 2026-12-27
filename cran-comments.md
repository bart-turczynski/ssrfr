## Submission

This is an update. CRAN serves ssrfr 1.0.0 (published 2026-11-23); this is
1.1.0.

## Reason for this release

1.1.0 follows 1.0.0 closely because packages by the same maintainer need three
features 1.0.0 lacks. `robotstxtr`, on CRAN at 0.3.1, needs
`ssrf_policy(truncate_body = TRUE)` for its next release, to read a robots.txt
file over the size limit up to that limit, as RFC 9309 section 2.5 asks of a
crawler. It also needs `ssrf_policy(allow_downgrade = TRUE)` for an opt-in mode
that follows the `https` to `http` redirects search crawlers follow.
Both were added while 1.0.0 was in CRAN's incoming queue. `sitemapr`, not yet
on CRAN, fetches many files through the same guard and needs the new
`ssrf_fetch_batch()`, which fetches several URLs at once. `NEWS.md` lists every
change.

Some changes can stop code that ran on 1.0.0. An `allow_ranges` entry equal to a
cloud-metadata endpoint is now an error, and the new
`ssrf_policy(allow_provider_endpoints = )` reopens that endpoint by name. A
response body with a coding other than one layer of `gzip` now fails, and text
that is not valid in its encoding is refused. On macOS and Windows, `https`
connections are made in a second R process, started with `processx`, a new
dependency; a certificate that only the Mac's keychain or the Windows
certificate store trusts is refused there. `NEWS.md` lists them all. No package
on CRAN imports ssrfr.

## R CMD check results

0 errors | 0 warnings | 1 note

The note is the incoming-feasibility one, with one item: the `BugReports`
suggestion, explained below.

## BugReports

`BugReports:` is `https://gitlab.com/bart-turczynski/ssrfr/-/work_items`. The
incoming check suggests an `/issues` path instead ("which should likely
be ..."):

```
The BugReports field in DESCRIPTION has
  https://gitlab.com/bart-turczynski/ssrfr/-/work_items
which should likely be
  https://gitlab.com/bart-turczynski/ssrfr/-/work_items/issues
instead.
```

On gitlab.com, `/-/issues` answers 404 to a client that does not ask for
HTML, `tools::check_url_db()` included, while `/-/work_items` answers 200. On
2026-10-23 Uwe Ligges called this NOTE a bug in the check for GitLab and
invited the `/-/work_items` form on the pslr 1.2.2 submission
([seor ADR 0011](https://gitlab.com/bart-turczynski/seor/-/blob/main/design/adr/0011-bugreports-names-work-items.md)).
ssrfr 1.0.0 was accepted with it.

## Test environments

`R CMD check --as-cran` with the remote incoming checks, against the versions of
the dependencies that CRAN serves:

* local: macOS 26.7.1 (aarch64-apple-darwin23), R 4.6.2, with the PDF manual
* local: Windows 11 x64 (x86_64-w64-mingw32), R 4.6.2 and R 4.5.3
* server: Ubuntu 24.04.5 (x86_64-pc-linux-gnu), R 4.6.2

## Downstream dependencies

None on CRAN. `robotstxtr` 0.3.1, on CRAN, does not import ssrfr; its next
release will.

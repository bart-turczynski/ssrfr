## Submission

This is an update. CRAN serves ssrfr 1.0.0 (published 2026-11-23); this is
1.1.0.

## Reason for this release

Packages by the same maintainer need three features that 1.0.0 lacks:
`ssrf_policy(truncate_body = TRUE)` and `ssrf_policy(allow_downgrade = TRUE)`
for the next release of `robotstxtr`, on CRAN at 0.3.1, and
`ssrf_fetch_batch()` for `sitemapr`, not yet on CRAN.

Some changes can stop code that ran on 1.0.0. An `allow_ranges` entry equal to a
cloud-metadata endpoint is now an error, and the new
`ssrf_policy(allow_provider_endpoints = )` reopens that endpoint by name. A
response body with a coding other than one layer of `gzip` now fails, and text
that is not valid in its encoding is refused. On macOS and Windows, `https`
connections are made in a second R process, started with `processx`, a new
dependency; a certificate that only the Mac's keychain or the Windows
certificate store trusts is refused there. `NEWS.md` lists them all. No package
on CRAN imports ssrfr.

## A bundled file

`inst/cacert.pem` (190 KB) is new: Mozilla's list of root certificates, as the
curl project publishes it, unchanged, under the Mozilla Public License 2.0. The
CRAN packages `openssl`, which includes the same list, and `pslr`, with
Mozilla's Public Suffix List, also ship a file under that license. On macOS,
`ssrf_fetch()` checks servers' certificates against it, because the list that
comes with macOS lacks newer roots. `inst/NOTICE` names the source and the
license, and the `Copyright` field points to it. Nothing is downloaded when the
package is built, checked or installed.

## R CMD check results

0 errors | 0 warnings | 1 note

The note is the incoming-feasibility one, with one item: the `BugReports`
suggestion, explained below. R-devel gave no note.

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
* local: Windows 11 x64 (x86_64-w64-mingw32), R-devel (2026-12-25 r91158),
  R 4.6.2 and R 4.5.3
* server: Ubuntu 24.04.5 (x86_64-pc-linux-gnu), R 4.6.2

## Downstream dependencies

None on CRAN. `robotstxtr` 0.3.1, on CRAN, does not import ssrfr; its next
release will.

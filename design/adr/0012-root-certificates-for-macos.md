---
status: accepted
date: 2027-01-01
tracking: "#97"
---

# ADR 0012: ssrfr brings its own list of root certificates for macOS

Approved by the maintainer on 1 January 2027, on the condition that the second
adviser (Neon) and the coordinator both recommend it. Both did (recorded on #97).

## Context

ADR 0011 point 8 has the helper process name a CA file, on macOS
`/etc/ssl/cert.pem`, which comes with the system. On macOS 26.7.5 that file is too
old: 12 of its 123 certificates have expired, the newest is from December 2019, and
55 of the 113 that Mozilla trusts are not in it. Of 35 public sites 5 ended as
`tls-failed`, `https://example.com/` among them (measured on 2027-01-01, recorded on
the issue). The maintainer's yes to ADR 0011 covered certificates that only the
keychain trusts, such as a company's own. That public sites were concerned was not
known.

What must stay is that the system's own check of a certificate plays no part
(ADR 0011).

## Decision

1. **`ssrfr` brings Mozilla's list of root certificates,** `inst/cacert.pem`, byte
   for byte as curl.se publishes it, and on macOS the helper names that file. This
   replaces the macOS half of ADR 0011 point 8. Everything else in ADR 0011 holds.
2. **`CURL_CA_BUNDLE` keeps its meaning:** the file it names replaces the list. One
   that isn't there is for libcurl to refuse (`tls-failed`).
3. **No list, no fetch.** If the package has lost its file and the variable is unset,
   the hop fails as `no-helper`. There is no fallback to Apple's file.
4. **The list changes only with a release.** `data-raw/update-cacert.R` fetches it and
   compares it with the SHA-256 that curl.se publishes. It is refreshed before every
   release (`design/release-deltas.md`). Nothing is downloaded when the package is
   built, checked, installed or used.
5. **Linux and Windows stay as they are.**

Declined:

- **The roots in the keychain** (`SystemRootCertificates.keychain`): about 45 of its
  158 are not for websites or have been cut off, and nothing public says which.
- **Leaving it, and saying so in the documentation:** the first example in the
  README would fail on a Mac on which `CURL_CA_BUNDLE` is unset.
- **The list of the CRAN package `openssl`,** which is the same file: a hard
  dependency with compiled code, for one file.

## Consequences

- The list is as old as the installed version. A root that Mozilla adds later is
  unknown to it, and one that Mozilla stops trusting still counts until the user
  updates. `?ssrf_fetch` says so, and that `CURL_CA_BUNDLE` can name a newer list.
- The file says which roots Mozilla trusts for websites. Limits that Mozilla sets on
  a root beside that, such as a date after which new certificates no longer count,
  are not in it.
- A site whose certificate leads only to a root that Apple's file has and Mozilla's
  hasn't is refused now.
- The package has a file under the Mozilla Public License 2.0. `inst/NOTICE` and the
  `Copyright` field say so.
- Do not name `/etc/ssl/cert.pem` again, and do not release without refreshing the
  list.
- Look at this again if macOS brings a current list in a file.

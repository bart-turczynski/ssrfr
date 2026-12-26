---
status: accepted
date: 2026-12-26
tracking: "#59"
---

# ADR 0011: https runs in a helper process on macOS and Windows

## Context

`ssrfr` is to check a server's certificate in the same way on every system: the
TLS library judges it by the certificates the server sent and the ones it was told
to trust. On Linux it does. On macOS and Windows a setting decides:

- `OPENSSL_X509_TEA_DISABLE` for the LibreSSL that comes with macOS. A libcurl that
  somebody built for macOS, such as Homebrew's, doesn't know it. There, naming a CA
  file has the same effect.
- `CURL_SSL_BACKEND` for the libcurl of R's `curl` on Windows.

Each is read once, when a process first uses TLS or loads `curl`. Set later in a
session, it does nothing. Set early, it holds for every other package too. So
`ssrfr` can neither count on these settings nor make them in the user's session.

Measured on 2026-12-26 with R 4.6.2, `curl` 8.3.0 and `processx` 3.10.0. The runs
are recorded on the issue.

| | macOS 26 (arm64) | Windows 11 |
|---|---|---|
| start of a helper and a first, local fetch | 0.23 to 0.29 s | 0.28 to 0.47 s |
| a later fetch | 0.05 to 0.07 s | 0.11 to 0.16 s |
| a question and its answer | 0.2 ms | 0.5 to 0.9 ms |
| 20 MB from a local server | 0.73 s, against 0.14 s without a helper | not measured |

## Decision

1. **On macOS and Windows an `https` transfer runs in a second R process** that
   starts with these settings. The maintainer chose this on 2026-12-26 over
   asking users to make them, which a package can't rely on.
2. **Only the transport wrapper moves.** `dep_curl_transfer_here()` runs there as it
   is. `helper_transfer()` is used in the same way and plays what libcurl's
   callbacks were given through the same callbacks in the user's session, leaving
   out the calls with which they do nothing. Every limit, the pin check and the clock stay there. The engine knows of the helper
   only that a hop has to have one before its clock starts, and gives it back, in
   one place, after its last transfer. While one starts, the other hops go on. They
   wait only for the moment that the session needs to launch it, as they do for any
   work of the session (spec §2.7).
3. **One round of libcurl for each question.** The session can stop between two
   rounds, as it does without a helper, and a batch asks for all its hops without
   waiting for one. The helper closes a transfer in the round it ended in. When the
   session stops one, it ends the helper.
4. **`processx` starts it and supplies the pipes,** as a hard dependency. The
   helper's standard input and output carry everything, as raw bytes.
5. **The helper gets its code from the session,** as serialized functions. It loads
   only `curl` and `processx`. A test checks that the list of functions is
   complete.
6. **One helper for one hop at a time, and at most 10.** A helper goes on to
   another hop only after a transfer that ended by itself and was closed. So no hop
   depends on what another did, a failover never needs a second helper, and nothing
   has to be put in order. One is kept between calls. The limit is there for the
   memory: 100 hops at once would take 5.5 GB. Declined: one helper for a whole
   batch, where a helper that is late, or can't close a transfer, concerns every hop
   in it; and a new one for each call, which costs 0.2 s every time.
7. **No helper, no fetch.** There is no fallback and no switch.
8. **The helper always names a CA file:** the one of `CURL_CA_BUNDLE`, else the standard
   one, so that the choice of libcurl makes no difference. That is
   `/etc/ssl/cert.pem` on macOS. On Windows it is `etc/curl-ca-bundle.crt` in R's
   folder, which R for Windows puts into the variable itself when it is unset.

Declined:

- **Making the settings in the user's session**, or asking users to: see above.
- **`callr`**: passes arguments and results through files.
- **Sockets of base R**: `serverSocket()` listens on every network interface.
- **Reading the pipe with `processx` in the helper**: fails on Windows. Base R's
  `file("stdin")` works on every system.
- **The whole engine in the helper**: the limits would be decided in the process
  that a server's bytes reach first.
- **A helper on every system**: Linux has no need of one.
- **Adding the Windows certificate stores to R's list** (`CURLSSLOPT_NATIVE_CA`):
  libcurl also loads the store of intermediate certificates, and trusts each one
  there by itself, without a trusted root above it. Windows doesn't vouch for that
  store.

## Consequences

- A certificate that only the Mac's keychain or the Windows certificate store
  trusts is refused. `CURL_CA_BUNDLE` can name a file instead. The maintainer
  accepted this on 2026-12-26.
- On Windows a CA file works now, and the test suite no longer needs a second run
  for its TLS tests.
- A second process stays open while the session lasts, at about 55 MB. A batch has
  up to 10 of them, and takes longer to begin: 5 are ready after
  0.2 to 0.3 s on macOS and 0.4 to 0.5 s on Windows, 10 after 0.3 to 0.5 s and
  0.9 s. On Windows ending each takes about 0.03 s more.
- A transfer that the session stops, such as one cut at `max_response_size`, costs the
  start of another helper.
- A large `https` body takes longer on macOS and Windows.
- `processx` 3.9.0 is the floor: it is the first that reads bytes from a pipe.
- Anything `dep_curl_transfer_here()` calls has to be on the list in
  `R/helper-process.R`.
- Do not make these settings in the user's session, and do not run an `https`
  transfer there on macOS or Windows.

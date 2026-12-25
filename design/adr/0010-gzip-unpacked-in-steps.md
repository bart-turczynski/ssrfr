---
status: accepted
date: 2026-12-25
tracking: "#36"
---

# ADR 0010: ssrfr unpacks gzip itself, in steps

## Context

`ssrfr` let libcurl decode a response body and counted the decoded bytes it was
handed. libcurl decodes everything it has read before it calls R, and a body can
be compressed several times over. A body of 1,998 bytes, gzip in gzip in gzip
around 677 MB of deflate blocks that hold nothing, kept one fetch busy for 2.8 s;
one of 7,890 bytes took 11.2 s under a `total_timeout` of 5 s, and every other
hop of its batch timed out with it (#36,
`design/evidence/2026-12-25-nested-gzip.txt`). No decoded byte arrived, so no
limit was ever checked. The time grows with the bytes sent.

Reading the header and refusing it does not help while libcurl decodes: header
and body can arrive in one read.

What base R offers instead was tested on R 4.1.3 and 4.6.2
(`design/evidence/2026-12-25-gzip-reader.txt`):

- `gzcon()` over a `rawConnection()` reads one gzip layer in steps of any size.
  It needs the whole body first: once it has met the end of its input it does
  not look for more.
- Before R 4.6, `gzcon()` never returns from a gzip header whose file name or
  comment does not end. Eleven bytes are enough.
- `memDecompress()` can run without end on both versions: on a body that breaks
  off (4.1.3), and on one that states too small a size (4.6.2).
- `gzcon()` compares the CRC-32 at the end of the data. When it is wrong, the
  only sign is a line such as `crc error 77badf5c 77bade5c` on R's message
  stream. It does not compare the size. Before R 4.6 it ignores what follows the
  first member; from 4.6 on it goes on to further members, and warns about
  anything else.

The maintainer chose this on 2026-12-25 over taking no compressed body, which
costs 4 to 6 times the bandwidth on real pages and breaks `.xml.gz` sitemaps that
Apache labels `x-gzip`, and over leaving it.

## Decision

1. **libcurl decodes nothing.** Every attempt sends `Accept-Encoding: gzip` and
   sets `http_content_decoding = 0`.
2. **One layer of gzip, or none.** The final header block decides, at the first
   body byte. All `Content-Encoding` fields are read as one list, in any case.
   Empty elements, `identity` and `none` (which libcurl reads the same) say
   nothing. What is left must be nothing, `gzip` or `x-gzip`. Anything else ends
   the transfer there as `protocol-error`, check `content-coding`: `deflate`,
   `br`, `zstd`, `gzip` twice, in one field or in two, and a name that is no
   token. A response with no body byte (`HEAD`, 204, 304, or an empty one) is
   never asked how it is coded.
   A `Transfer-Encoding` that names anything but `chunked` ends the same way.
   `ssrfr` never asks for one, and libcurl refuses it itself from 8.14.0 on.
   Before that it hands the body over still coded, once decoding is off.
3. **Unpacked after the download, and only if everything else is fine.** The
   connection is closed, the pin confirmed, and the status, the header and the
   `Location` fields judged first. A transfer that failed is not unpacked.
4. **In steps of at most 64 KiB decoded.** `total_timeout` is checked before each
   step, and `max_response_size` after it. A step asks for at most one byte past
   `max_response_size`, so a decompression bomb gets no further than that byte.
5. **`max_response_size` keeps its meaning,** decoded bytes. The bytes on the
   wire have a limit derived from it: nine 64ths more, and 64 KiB. That is
   zlib's own bound on what a body of `max_response_size` can pack to, under its
   most wasteful settings, with room for the gzip header. The download stops
   there, and what arrived is unpacked. Almost always it passes
   `max_response_size`, and then that is the outcome (`decoded-bytes`), or under
   `truncate_body` the cut. A body that does not is `response-too-large` with
   the check `compressed-bytes`.
6. **`truncate_body` cuts while unpacking,** at the same byte as before.
   `observed_bytes` is then `max_response_size` plus one. What follows the cut is
   not read, so damage there goes unseen, as in a body with no coding.
7. **A body must be whole.** R must report no wrong CRC, and the decoded bytes
   must be as many as the body states in its last four. A body that breaks off,
   has other bytes after it, or has several members is `content-coding`.
   R before 4.6 cannot read a second member, so every version refuses one. One case
   differs: from R 4.6 on, empty members before the last are read past, and the
   body is right.
8. **`ssrfr` reads the gzip header itself** and gives `gzcon()` a plain one, so
   the server's never reaches R's reader. A flag that RFC 1952 reserves is
   refused. The header's optional CRC is skipped, because nothing in the header
   is used.
9. **The CRC is R's to check, and `ssrfr` listens.** R's message stream goes to a
   connection of `ssrfr`'s own while a step runs, with interrupts held back, and
   then back to where it was, a caller's `sink()` included. R's line about the
   CRC makes the body `content-coding` and is not printed. Any other text is
   passed on unchanged. No body needs the line to be accepted, so a change of
   its wording could only let damage through, and a test fails then.
10. **In a batch, a fetch unpacks up to four steps a turn,** then the others are
    serviced. One body is unpacked at a time. The rest wait, on their own clocks.
11. **When R has no connection left to unpack with,** the fetch fails as
    `protocol-error` with a check of its own, `unpack-error`, because the body
    is not at fault.

Declined:

- **`memDecompress()`**, to unpack or to check the CRC: see above.
- **A CRC in R code**: 3 s for a megabyte.
- **`gzfile()` on a temporary file**: writes every body to disk.
- **C code with zlib**: could unpack during the download, and bound a step by the
  bytes it reads too. Too much for a package that has no compiled code.
- **Unpacking several bodies of a batch at once**: takes the same time in all, and
  more memory and connections.

## Consequences

- The two bodies above are refused at their first byte, alone and in a batch.
- **A step is bounded by the bytes on the wire, not by time.** Deflate blocks that
  hold nothing give the reader no reason to stop. The slowest found take 0.1 to
  0.15 s for each MiB on the wire, so under the default `max_response_size` a
  hostile server can hold R for 1 to 2 s, once, and a batch for that long per
  such hop. Under 50 MiB it is 5 to 9 s. Nothing in base R can interrupt that.
- **A large compressed body costs its download.** One that unpacks to more than
  `max_response_size` used to stop as soon as it had. Now it stops at the limit
  on the wire. On a slow server that can end as `timeout` instead.
- **Memory.** A packed body is held whole, for every hop in flight at once: at
  most about 1.14 times `max_response_size` each, so about 1.2 GB for 100 hops
  under the default. The one being unpacked takes up to twice that again while
  it opens, and its decoded bytes. Finished bodies are held as before.
- Unpacking takes two of the 128 connections R has.
- Damage that `libcurl` let through is now found: a body that breaks off came back
  as if whole. In turn, one kind is no longer noticed: if the mark of the last
  block is damaged, the reader never gets to the CRC, and only the size is
  compared.
- A server that sends the zlib format and calls it `gzip` was tolerated. It is
  refused now.
- The accepted residual of `r-binding.md` §7, that libcurl went on decoding after
  a stop in the progress callback, is gone.
- Do not let libcurl decode again, and do not hand a server's gzip header, or
  `memDecompress()`, a server's bytes. Revisit when the package has compiled
  code for another reason.

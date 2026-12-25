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
  stream, in the session's language: the CRC it read, then the one it computed.
  It does not compare the size, and it gives no sign when the data breaks off or
  makes no sense. Before R 4.6 it ignores what follows the first member; from 4.6
  on it goes on to further members, and warns about anything else.
- Called again after that line, `gzcon()` takes the bytes that follow for another
  CRC. From R 4.6 on it goes on to the next member when that one is right.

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
   A `Transfer-Encoding` that names anything but `chunked`, or `identity`
   alone, ends the same way. `ssrfr` never asks for one, and libcurl refuses it
   itself from 8.14.0 on. Before that it hands the body over still coded, once
   decoding is off, and from 8.1.0 on it leaves the chunk sizes in a body that
   names `identity` before `chunked`.
   When the header does not parse there is no response in any case. If it names a
   coding anywhere, the transfer ends at the first body byte as well, with the
   check `header`, so that no packed byte is taken for a decoded one.
3. **Unpacked after the download, and only if everything else is fine.** The
   connection is closed, the pin confirmed, and the status, the header and the
   `Location` fields judged first. A transfer that failed is not unpacked.
4. **In steps of at most 64 KiB decoded.** `total_timeout` is checked before each
   step, and `max_response_size` after it. A body may be read twice (item 9). The
   first reading asks for at most one byte past `max_response_size`, so a
   decompression bomb gets no further than that byte.
5. **`max_response_size` keeps its meaning,** decoded bytes. The bytes on the
   wire have a limit derived from it: nine 64ths more, and 64 KiB. That is
   zlib's own bound on what a body of `max_response_size` can pack to, under its
   most wasteful settings, with room for the gzip header. Only a server that
   flushes after every few bytes, of a body that hardly packs and is close to
   `max_response_size`, goes over it: 1 MiB flushed every 20 bytes took 1.36 MiB.
   The download stops there, and what arrived is unpacked. Almost always it passes
   `max_response_size`, and then that is the outcome (`decoded-bytes`), or under
   `truncate_body` the cut. A body that does not is `response-too-large` with
   the check `compressed-bytes`.
6. **A body that passes `max_response_size` is too large, whatever size it
   states.** It fails as `decoded-bytes`, or `truncate_body` cuts it at the same
   byte as before, and `observed_bytes` is `max_response_size` plus one. What
   follows the step that passed the limit is not read, so damage there goes
   unseen, as in a body with no coding.
7. **A body must be shown to be whole.** The reader must have ended the data
   right before the body's last eight bytes, with the CRC and the size those
   state. A body that is damaged, breaks off, has other bytes after it, or has
   several members is `content-coding`. R before 4.6 cannot read a second member,
   so every version refuses one. The exception is a body whose last member states
   the size of all of them together, such as one with empty members before it:
   from R 4.6 on it is accepted, and its bytes are what the members hold. A body of
   several members that passes `max_response_size` is `content-coding` before R 4.6
   when its first member does not pass it. From R 4.6 on it is too large, or cut,
   as in item 6.
8. **`ssrfr` reads the gzip header itself** and gives `gzcon()` a plain one, so
   the first member's never reaches R's reader. From R 4.6 on the reader meets
   those of later members, and there it stops at the end of the body. A flag that
   RFC 1952 reserves is refused. The header's optional CRC is skipped, because
   nothing in the header is used.
9. **R computes the CRC, and `ssrfr` makes it say which.** So a body is read
   twice. The first reading is of the bytes the server sent, and all that `ssrfr`
   keeps, cuts, counts and hands on comes from it. If it ends within
   `max_response_size`, at the size the body states, a second one follows, with a
   mark in place of the CRC. Its bytes are thrown away. Where the data ends the
   reader compares the mark with the CRC it computed, and its complaint names
   both. `ssrfr` accepts the body only on a complaint that names the mark and the
   CRC the body states.
   - Reading a body once and refusing the ones R complains about is not enough:
     one that stops making sense after the right number of bytes gets no
     complaint, and a single flipped bit can do that (`another flipped bit` in the
     evidence).
   - One reading with the mark is not enough either. When a block breaks off, the
     reader takes what follows for data, and the mark would become part of a cut
     body, of the private prefix (§6.10) and of the counts (§6.9).
   - A server knows the mark and can put it before the CRC. Then the first reading
     ends there too and R names the same two sums, and that refuses the body. So
     the mark may occur in a body, and nothing is searched for it.
   - R prints the mark as `a0000000`, or as `b0000000` for a body that has the
     first as its CRC. The zeros matter: R prints none in front of a sum, so in a
     language with nothing between the two, only the mark and the stated CRC give
     that text. R 4.1's Chinese line is like that.
   - A reader that is called again after a complaint can go on, but only when the
     data ended with a full step. So no step of the second reading ends where one
     of the first did, or where the first reading ended.
   - The bytes of the last step wait until the second reading has shown the body
     to be whole. Those of a step in which R complained wait until more come. A
     body whose download stopped at the limit on the wire has no end to check, so
     what it decoded to is kept without a second reading.
   - A line that names other sums proves nothing: a finalizer may have printed it,
     about a body of its own. If R printed one and the body then passes
     `max_response_size`, it is read again up to there. If it is damaged before
     that, it is `content-coding`, and otherwise it is too large, or cut.
   - R's message stream goes to a connection of `ssrfr`'s own while a step runs,
     with interrupts held back, and then back to where it was, a caller's `sink()`
     included. R's line is not printed. Any other text, such as a finalizer's, is
     passed on.
   - R words the line in the session's language, in German without the letters
     "crc". So each body is preceded by two empty ones with a mark, which show how
     the line looks. Two, because something else may be printed right before one.
     That takes about a millisecond. The same text, with no newline, before both
     would be taken for R's words. Then R's line is printed, and from R 4.6 on a
     wrong CRC before a cut can go unseen. A good body is still accepted.
   - Should R ever stop writing the line, every gzip body fails, as
     `unpack-error`, and so do the tests.
10. **In a batch, a fetch unpacks up to four steps a turn,** then the others are
    serviced. One body is unpacked at a time. The rest wait, on their own clocks.
11. **When R can't unpack,** for want of a connection or of the line in item 9,
    the fetch fails as `protocol-error` with a check of its own, `unpack-error`,
    because the body is not at fault. Any other R error while unpacking ends the
    call, as it does anywhere else in `ssrfr`.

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
  hold nothing give the reader no reason to stop. The slowest found take about
  0.2 s for each MiB on the wire, on a fast laptop, so under the default
  `max_response_size` a hostile server can hold R for about 2 s past
  `total_timeout`. Under 50 MiB it is about 10 s. A slower processor takes longer.
  Nothing in base R can interrupt that. If there is time left, the second reading
  can take as long again, and a batch waits for both, for each such hop.
- **Reading twice takes twice the processor time:** 20 to 80 ms more for 10 MiB.
- **A large compressed body costs its download.** One that unpacks to more than
  `max_response_size` used to stop as soon as it had. Now it stops at the limit
  on the wire. On a slow server that can end as `timeout` instead.
- **Memory.** A packed body is held whole, for every hop in flight at once: at
  most about 1.14 times `max_response_size` each, so about 1.2 GB for 100 hops
  under the default. The one being unpacked takes up to twice that again, and its
  decoded bytes. Finished bodies are held as before.
- Unpacking takes two of the 128 connections R has.
- Damage that `libcurl` let through is now found: a body that breaks off came back
  as if whole.
- A server that sends the zlib format and calls it `gzip` was tolerated. It is
  refused now.
- The accepted residual of `r-binding.md` §7, that libcurl went on decoding after
  a stop in the progress callback, is gone.
- Do not let libcurl decode again, and do not hand a server's gzip header, or
  `memDecompress()`, a server's bytes. Revisit when the package has compiled
  code for another reason.

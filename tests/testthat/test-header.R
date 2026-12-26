# The response header (R/header.R): one reading of libcurl's header buffer as
# it grows, and the facts each caller takes from it.

# The one segmenter of libcurl's header buffer, which every fact about the
# header is read from. A status line at the start or after an empty line opens
# a block unless a complete final block precedes it; after a complete final
# block, every line is a trailer line.
test_that("the header buffer is segmented by the block before each line", {
  segments <- function(...) header_segments(wire(...))
  blocks <- function(start, end, status, complete) {
    list(
      start = as.integer(start),
      end = as.integer(end),
      status = as.integer(status),
      complete = complete
    )
  }
  # An interim block, then the final one.
  s <- segments(
    "HTTP/1.1 100 Continue\r\n\r\n",
    "HTTP/1.1 200 OK\r\nA: 1\r\n\r\n"
  )
  expect_identical(
    s$blocks,
    blocks(c(1, 3), c(2, 5), c(100, 200), c(TRUE, TRUE))
  )
  expect_identical(s$trailers, integer())
  # Each line ends at its LF; a last line with none ends with the buffer.
  expect_identical(s$ends, c(23L, 25L, 42L, 48L, 50L))
  expect_identical(segments("HTTP/1.1 200 OK\r\nX: 1")$ends, c(17L, 21L))
  # A final block, then trailer lines, the first one status-shaped.
  s <- segments(
    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
    "HTTP/1.1 302 Found\r\nLocation: /t\r\n"
  )
  expect_identical(s$blocks, blocks(1, 3, 200, TRUE))
  expect_identical(s$trailers, 4:5)
  # After a complete final block, even an ended status-shaped block is
  # trailer lines.
  s <- segments(
    "HTTP/1.1 401 Unauthorized\r\n\r\n",
    "HTTP/1.1 200 OK\r\nX: 1\r\n\r\n"
  )
  expect_identical(s$blocks, blocks(1, 2, 401, TRUE))
  expect_identical(s$trailers, 3:5)
  # A block cut short before its empty line, after an interim block.
  s <- segments(
    "HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n",
    "HTTP/1.1 200 OK\r\nX: 1\r\n"
  )
  expect_identical(
    s$blocks,
    blocks(c(1, 4), c(3, 5), c(103, 200), c(TRUE, FALSE))
  )
  expect_identical(s$trailers, integer())
  # An empty buffer has no block and no trailer.
  s <- header_segments(raw())
  expect_identical(s$blocks, blocks(integer(), integer(), integer(), logical()))
  expect_identical(s$trailers, integer())
  expect_identical(s$ends, integer())
  # One status-line test, RFC 9112 §4: a tab for the space is no status
  # line, and a NUL byte never breaks the reading.
  s <- segments("HTTP/1.1 200\tOK\r\nX: 1\r\n\r\n")
  expect_length(s$blocks$start, 0L)
  s <- header_segments(c(
    wire("HTTP/1.1 200 OK\r\nX: a"),
    as.raw(0L),
    wire("b\r\n\r\n")
  ))
  expect_identical(s$blocks, blocks(1, 3, 200, TRUE))
})

# A last line with no LF is read as the buffer holds it, by the block before
# it: a status line opens a block, a lone CR is an empty line that ends one,
# and after a complete final block it is a trailer line.
test_that("a last line with no LF is segmented as the buffer holds it", {
  segments <- function(...) header_segments(wire(...))
  blocks <- function(start, end, status, complete) {
    list(
      start = as.integer(start),
      end = as.integer(end),
      status = as.integer(status),
      complete = complete
    )
  }
  s <- segments("HTTP/1.1 100 X\r\n\r\nHTTP/1.1 200 OK")
  expect_identical(
    s$blocks,
    blocks(c(1, 3), c(2, 3), c(100, 200), c(TRUE, FALSE))
  )
  expect_identical(s$ends, c(16L, 18L, 33L))
  s <- segments("HTTP/1.1 100 X\r\n\r")
  expect_identical(s$blocks, blocks(1, 2, 100, TRUE))
  expect_identical(s$lines, c("HTTP/1.1 100 X", ""))
  s <- segments("HTTP/1.1 200 OK\r\nX: 1")
  expect_identical(s$blocks, blocks(1, 2, 200, FALSE))
  s <- segments("HTTP/1.1 200 OK\r\n\r\nX: 1")
  expect_identical(s$trailers, 3L)
  s <- segments("HTTP/1.1 101 S\r\n\r\nZ")
  expect_identical(s$blocks, blocks(1, 2, 101, TRUE))
  expect_identical(s$trailers, integer())
})

# header_read() runs the segmenter on every growth of the header buffer, inside
# callbacks that run with interrupts suspended, so one pass costs time linear
# in the buffer. Eight times the interim blocks, a run of
# 1xx responses, take about eight times as long, where a quadratic pass
# takes sixty-four; the ratio, unlike a wall-clock bound, holds under
# coverage instrumentation and on a slow runner.
test_that("the header buffer is segmented in linear time", {
  skip_on_cran()
  block <- "HTTP/1.1 100 X\r\n\r\n"
  # Seconds a call, from calls repeated until a batch takes 0.25 s: Windows
  # times in steps of 10 ms, where one 64 KiB call takes about that long
  # (r-binding.md §7, Harness notes).
  timed <- function(kib) {
    count <- (kib * 1024) %/% nchar(block)
    buffer <- wire(strrep(block, count))
    expect_length(header_segments(buffer)$blocks$start, count)
    reps <- 1L
    repeat {
      t <- system.time(
        for (i in seq_len(reps)) {
          header_segments(buffer)
        }
      )[["elapsed"]]
      if (t >= 0.25 || reps >= 256L) {
        return(max(t, 0.001) / reps)
      }
      reps <- reps * 2L
    }
  }
  small <- timed(64)
  large <- timed(512)
  expect_lt(large / small, 24)
})

# A server can trickle interim 1xx blocks, which carry no field, so only
# max_header_bytes bounds the buffer, and header_read() segments it on
# every growth. Each growth reads only the bytes after the last line the
# reading before it ended, and classifies only the lines they hold: eight
# times the blocks, a line at a time, cost eight times the bytes read and
# the lines classified, where segmenting each growth whole costs sixty-four.
# The work is counted, not timed, so the ratio holds on any runner.
test_that("a header trickled a line at a time is segmented in linear work", {
  skip_on_cran()
  work <- new.env(parent = emptyenv())
  read_lines <- header_lines
  classify <- classify_lines
  local_mocked_bindings(
    header_lines = function(bytes) {
      work$bytes <- work$bytes + length(bytes)
      read_lines(bytes)
    },
    classify_lines = function(state, lines, from, to) {
      work$lines <- work$lines + max(to - from + 1L, 0L)
      classify(state, lines, from, to)
    }
  )
  block <- "HTTP/1.1 100 X\r\n\r\n"
  trickled <- function(kib) {
    work$bytes <- 0
    work$lines <- 0
    count <- (kib * 1024) %/% nchar(block)
    buffer <- wire(strrep(block, count))
    header <- new_header()
    for (n in which(buffer == as.raw(10L))) {
      header_read(header, buffer[seq_len(n)])
    }
    expect_length(header$segments$blocks$start, count)
    c(bytes = work$bytes, lines = work$lines)
  }
  small <- trickled(2)
  large <- trickled(16)
  expect_lt(large[["bytes"]] / small[["bytes"]], 12)
  expect_lt(large[["lines"]] / small[["lines"]], 12)
})

test_that("response headers are read from the final block only", {
  raw <- charToRaw(paste0(
    "HTTP/1.1 100 Continue\r\n\r\n",
    "HTTP/1.1 302 Found\r\n",
    "Location: /a\r\n",
    "Content-Type: text/html; charset=utf-8\r\n",
    "X-Folded: one\r\n two\r\n",
    "Set-Cookie: a=1\r\nSet-Cookie: b=2\r\n\r\n"
  ))
  parsed <- parse_header(raw)
  expect_identical(parsed$status, 302L)
  h <- parsed$headers
  expect_named(
    h,
    c("location", "content-type", "x-folded", "set-cookie", "set-cookie")
  )
  expect_identical(unname(h[["x-folded"]]), "one two")
  # libcurl appends a chunked body's trailer section after the header's
  # empty line; its fields are not header fields.
  trailed <- parse_header(charToRaw(paste0(
    "HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n",
    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
    "Location: /trailer\r\nHTTP/1.1 302 Found\r\n\r\n"
  )))
  expect_identical(trailed$headers, c(`transfer-encoding` = "chunked"))
  expect_null(parse_header(charToRaw("garbage\r\n")))
  expect_null(
    parse_header(charToRaw("HTTP/1.1 200 OK\r\nno colon\r\n"))
  )
  expect_null(parse_header(as.raw(c(0x48, 0x00, 0x49))))
})

# RFC 9112 §5: a complete final block whose line is neither a field line nor
# the folding of one is no response, so the fetch makes it `protocol-error`.
test_that("a final block with a line that is not a field line is no response", {
  for (line in c("no colon", " folded with nothing before it", ": no name")) {
    expect_null(
      parse_header(wire(
        "HTTP/1.1 200 OK\r\n",
        line,
        "\r\n\r\n"
      )),
      label = line
    )
  }
  # The same block without that line is a response.
  parsed <- parse_header(wire("HTTP/1.1 200 OK\r\n\r\n"))
  expect_identical(parsed$status, 200L)
})

# libcurl reads no header after a complete final block, so the status and
# the fields come from the one complete final block, and every line after
# it is a trailer line. A buffer with a second final block reads as the
# first one and trailers; libcurl reports the last status, which then
# disagrees, and the fetch fails before the first one's Location reaches the
# binding (test-fetch.R, "a status that disagrees with the header block").
test_that("status and fields come from the complete final block", {
  parsed <- parse_header(wire(
    "HTTP/1.1 100 Continue\r\n\r\n",
    "HTTP/1.1 401 Unauthorized\r\n",
    "Location: /a\r\nWWW-Authenticate: Basic realm=\"x\"\r\n\r\n",
    "HTTP/1.1 100 Continue\r\n\r\n",
    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"
  ))
  expect_identical(parsed$status, 401L)
  expect_named(parsed$headers, c("location", "www-authenticate"))
  expect_false("content-type" %in% names(parsed$headers))
  # A trailer section follows the final block with no empty line of its
  # own, so a trailer line shaped like a status line never starts a block.
  forged <- parse_header(wire(
    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
    "HTTP/1.1 302 Found\r\nLocation: /trailer\r\n"
  ))
  expect_identical(forged$status, 200L)
  expect_identical(forged$headers, c(`transfer-encoding` = "chunked"))
  # A buffer whose only final block never ends is not a response.
  expect_null(parse_header(wire(
    "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nX: 1\r\n"
  )))
})

# RFC 9110 §5.5: a field value may carry obs-text. The block is read as
# bytes, so a Latin-1 byte neither fails the parse nor raises a warning that
# would quote the header block (INV-12).
test_that("a header value with obs-text is kept byte for byte", {
  e9 <- as.raw(0xe9)
  raw <- c(
    wire("HTTP/1.1 200 OK\r\n", "Content-Disposition: attachment; name=caf"),
    e9,
    wire("\r\nX-Utf8: caf\u00e9\r\n", "Content-Type: text/"),
    e9,
    wire("\r\nSet-Cookie: secret=1\r\n\r\n")
  )
  h <- NULL
  expect_no_warning(h <- parse_header(raw)$headers)
  expect_named(
    h,
    c("content-disposition", "x-utf8", "content-type", "set-cookie")
  )
  disposition <- unname(h[["content-disposition"]])
  expect_identical(
    charToRaw(disposition),
    c(wire("attachment; name=caf"), as.raw(0xe9))
  )
  expect_identical(Encoding(disposition), "bytes")
  expect_identical(unname(h[["x-utf8"]]), "caf\u00e9")
  expect_identical(Encoding(unname(h[["x-utf8"]])), "UTF-8")
  expect_identical(
    charToRaw(unname(h[["content-type"]])),
    c(wire("text/"), as.raw(0xe9))
  )
  # A media type that is not text is withheld, never an error.
  expect_identical(
    display_media_type(unname(h[["content-type"]])),
    "<withheld>"
  )
})

# The header buffer holds every header block, each ended by an empty line,
# then a chunked body's trailer lines, which no empty line ends. A trailer
# line shaped like a status line opens no block: it is a field, on a
# libcurl that accepts one into the buffer.
test_that("a trailer line shaped like a status line is a field", {
  buffer <- wire(
    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX: 1\r\n\r\n",
    "HTTP/1.1 200 x\r\nA: b\r\n"
  )
  size <- header_size(header_of(buffer))
  expect_identical(size, list(bytes = length(buffer), fields = 2L + 2L))
})

# §5.3: a block the buffer holds before any complete final block is a
# header block, ended or not, so its status line is no field; everything
# after a complete final block is a trailer line, and a field.
test_that("the header size classifies a line by the block before it", {
  cases <- list(
    truncated = list(
      buffer = wire("HTTP/1.1 200 OK\r\nX: 1\r\nY: 2\r\n"),
      fields = 2L
    ),
    truncated_after_interim = list(
      buffer = wire("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nX: 1\r\n"),
      fields = 1L
    ),
    trailer_status_first = list(
      buffer = wire(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
        "HTTP/1.1 302 Found\r\nLocation: /t\r\n"
      ),
      fields = 3L
    )
  )
  for (name in names(cases)) {
    size <- header_size(header_of(cases[[name]]$buffer))
    expect_identical(size$fields, cases[[name]]$fields, label = name)
    expect_identical(size$bytes, length(cases[[name]]$buffer), label = name)
  }
})

# §5.3: an empty line is never a field, after the final block included. A
# trailer section's closing empty line does not count against
# `max_header_fields`; only the trailer lines that carry a field do.
test_that("an empty line after the final block is no field", {
  buffer <- wire(
    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX: 1\r\n\r\n",
    "X-T: 1\r\n\r\n"
  )
  size <- header_size(header_of(buffer))
  expect_identical(size, list(bytes = length(buffer), fields = 2L + 1L))
})

# §14: header_read() reads libcurl's header buffer each time it grows.
# However the bytes arrive, a line or a byte at a time, cut mid-line or
# mid-block, each growth measures, segments and parses as one reading of the
# same bytes; and so does a buffer that does not extend the one before.
test_that("a header measured as it grows reads as the whole measured once", {
  skip_on_cran()
  reading <- function(header) {
    list(
      size = header_size(header),
      segments = header$segments[c("lines", "ends", "blocks", "trailers")],
      final = header_final(header),
      fields = header_fields(header),
      response = header_response(header)
    )
  }
  buffers <- list(
    interim = wire(
      strrep("HTTP/1.1 100 X\r\n\r\n", 3),
      "HTTP/1.1 200 OK\r\nA: 1\r\n\r\n"
    ),
    trailers = wire(
      "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
      "HTTP/1.1 302 Found\r\nLocation: /t\r\n\r\n",
      "X: 1\r\n"
    ),
    strays = wire(
      "X: 1\r\nY: 2\r\n\r\n\r\n\r\nHTTP/1.1 101 S\r\n\r\n",
      "Z\r\n\r\nHTTP/1.1 200\tOK\r\n\r\nHTTP/1.1 200 OK\r\n\r\n"
    ),
    cut = wire(
      "HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n",
      "HTTP/1.1 200 OK\r\nX: 1\r"
    ),
    bare = wire("HTTP/1.1 100 X\n\nHTTP/1.1 204 N\n\n\r\nT: 1\n"),
    folded = wire(
      "HTTP/1.1 307 T\r\nLocation: /a\r\n b\r\n\tc\r\n",
      "location: /b\r\nLocation: /a\r\n\r\n"
    ),
    bytes = c(
      wire("HTTP/1.1 100 X\r\n\rY: 1\r\n\r\nHTTP/1.1 200 OK\r\nX: a"),
      as.raw(c(0L, 0xffL)),
      wire("b\r\n\r\n\r")
    )
  )
  for (name in names(buffers)) {
    buffer <- buffers[[name]]
    for (step in c(1L, 2L, 3L, 7L, 19L)) {
      header <- new_header()
      got <- list()
      want <- list()
      for (n in unique(c(seq(0L, length(buffer), by = step), length(buffer)))) {
        prefix <- buffer[seq_len(n)]
        header_read(header, prefix)
        got[[length(got) + 1L]] <- reading(header)
        want[[length(want) + 1L]] <- reading(header_of(prefix))
      }
      expect_identical(got, want, label = paste(name, step))
    }
  }
  # A buffer that does not extend the one measured before it, longer or
  # shorter, is measured as a whole.
  header <- new_header()
  for (buffer in list(
    buffers$interim[1:40],
    buffers$trailers,
    buffers$trailers[1:30],
    buffers$strays
  )) {
    header_read(header, buffer)
    expect_identical(reading(header), reading(header_of(buffer)))
  }
})

# "Status line seen" and "block ended" are two facts: a 3xx past the redirect
# budget is decided on the first, a response on the second.
test_that("the final status line and the end of its block are two facts", {
  early <- "HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n"
  line <- "HTTP/1.1 302 Found\r\n"
  field <- "Location: /a\r\n"
  final <- function(...) header_final(header_of(wire(...)))
  expect_null(header_final(new_header()))
  expect_null(final(early))
  expect_null(final(early, "HTTP/1.1 3"))
  expect_identical(final(early, line), list(status = 302L, ended = FALSE))
  expect_identical(
    final(early, line, field),
    list(status = 302L, ended = FALSE)
  )
  expect_identical(
    final(early, line, field, "\r\n"),
    list(status = 302L, ended = TRUE)
  )
  # A trailer line shaped like a status line changes neither.
  expect_identical(
    final(line, "\r\n", "HTTP/1.1 200 OK\r\n"),
    list(status = 302L, ended = TRUE)
  )
  # The fields are read either way; a response needs the end, and so does a
  # status that a body's limit records.
  open <- header_of(wire(early, line, field))
  expect_identical(header_fields(open), c(location = "/a"))
  expect_null(header_response(open))
  expect_null(header_ended_status(open))
  expect_identical(refused_location_status(open), 302L)
  ended <- header_of(wire(early, line, field, "\r\n"))
  expect_identical(
    header_response(ended),
    list(status = 302L, headers = c(location = "/a"))
  )
  expect_identical(header_ended_status(ended), 302L)
  expect_null(refused_location_status(ended))
  # The size through the status line counts what came before it, and the
  # line itself, but none of the fields after it.
  expect_identical(
    header_size(open, to_status = TRUE),
    list(bytes = nchar(paste0(early, line)), fields = 1L)
  )
  expect_identical(header_size(open)$fields, 2L)
})

test_that("a NUL byte or a line that is no field leaves no fields to read", {
  line <- wire("HTTP/1.1 302 Found\r\nLocation: /a\r\n")
  for (more in list(as.raw(0L), wire("no colon\r\n"))) {
    header <- header_of(c(line, more))
    expect_identical(header_final(header), list(status = 302L, ended = FALSE))
    expect_null(header_fields(header))
    expect_null(refused_location_status(header))
  }
})

# RFC 9110 §5.5, RFC 9112 §5.2 and §6.3 (ssrfr#60): what libcurl refuses only in
# later versions.
test_that("a CR inside a line, or a folded framing field, leaves no fields", {
  fields <- function(...) {
    header_fields(header_of(wire("HTTP/1.1 200 OK\r\n", ..., "\r\n")))
  }
  expect_null(fields("X: a\rSet-Cookie: b=c\r\n"))
  expect_null(fields("X: a\r\r\n"))
  expect_null(fields("X\r: a\r\n"))
  expect_null(fields("Transfer-Encoding:\r\n chunked\r\n"))
  expect_null(fields("Transfer-Encoding: chunked\r\n , gzip\r\n"))
  expect_null(fields("content-length: 1\r\n\t0\r\n"))
  # A line may end in LF alone, and a header on its way may end in a CR.
  expect_identical(fields("X: a\n"), c(x = "a"))
  growing <- header_of(wire("HTTP/1.1 200 OK\r\nX: a\r"))
  expect_identical(header_fields(growing), c(x = "a"))
  # Any other folded field is one value, with no space at either end.
  expect_identical(
    fields("Content-Type:\r\n text/html\r\n", "X: a\r\n\t b \r\n \r\n"),
    c(`content-type` = "text/html", x = "a b")
  )
})

test_that("a Content-Length is sound when it is one number", {
  sound <- function(...) {
    values <- c(character(), ...)
    names(values) <- rep("content-length", length(values))
    header_length_sound(c(x = "5abc", values))
  }
  expect_true(sound())
  for (values in list("0", "5", "05", "5, 5", "5,05 ,\t5", c("5", "5"))) {
    expect_true(sound(values), label = toString(values))
  }
  # libcurl holds a number below 2^63, which has 19 digits.
  expect_true(sound(strrep("9", 18)))
  expect_true(sound(paste0(strrep("0", 30), "5")))
  for (large in c("9223372036854775808", strrep("9", 40))) {
    expect_false(sound(large), label = large)
  }
  bad <- list(
    "",
    "5abc",
    "0x5",
    "-5",
    "+5",
    "1 0",
    "5.0",
    "5,",
    ",5",
    "5,,5",
    "5;5",
    "5, 10",
    "5 5",
    c("10", "5"),
    c("5", ""),
    "\u0665"
  )
  for (values in bad) {
    expect_false(sound(values), label = toString(values))
  }
})

test_that("a reported status agrees, disagrees or is missing", {
  expect_true(status_agrees(302L, 302))
  expect_false(status_agrees(302L, 200L))
  for (none in list(NULL, 0L, 0, "302")) {
    expect_identical(status_agrees(302L, none), NA)
  }
})

test_that("a header is segmented again only for other bytes", {
  buffer <- wire("HTTP/1.1 200 OK\r\nX: 1\r\n\r\n")
  other <- wire("HTTP/1.1 404 No\r\nX: 1\r\n\r\n")
  header <- new_header()
  expect_true(header_read(header, buffer))
  expect_false(header_read(header, buffer))
  expect_false(header_read(header, "not bytes"))
  expect_true(header_is_of(header, buffer))
  expect_false(header_is_of(header, other))
  expect_identical(header_of(buffer, header), header)
  expect_identical(header_response(header_of(other, header))$status, 404L)
  # The header it was given is left as it was.
  expect_identical(header_response(header)$status, 200L)
})

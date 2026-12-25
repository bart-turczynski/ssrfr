# Unpacking a gzip body (R/unpack.R, and what R/fetch.R and R/engine.R do with
# it; ssrfr-v1.md §5.3, §6.6, §6.9, §6.10, §14; ADR 0010).

# --- helpers -----------------------------------------------------------------

# `x`, a gzip body, with its 10-byte header replaced by one that has `flags`
# and `extra`, the parts those announce.
with_gzip_header <- function(x, flags, extra = raw()) {
  c(as.raw(c(0x1f, 0x8b, 0x08, flags)), raw(5), as.raw(3L), extra, x[-(1:10)])
}

# `x` with the bits of `mask` flipped in its byte number `at`.
flip <- function(x, at, mask = 1L) {
  x[[at]] <- xor(x[[at]], as.raw(mask))
  x
}

# `n` random bytes, which gzip can't make smaller, the same in every run.
noise <- function(n) {
  withr::with_seed(36L, as.raw(sample(0:255, n, replace = TRUE)))
}

usual_policy <- ssrf_policy()

# The body `wire` decodes to, or the check that ended its unpacking.
unpack <- function(wire, ...) {
  attempt <- list(
    seen = attempt_address_seen(),
    counter = new_delivery_counter()
  )
  policy <- if (...length()) ssrf_policy(...) else usual_policy
  unpacker <- new_unpacker(wire, policy$max_response_size)
  if (!is.null(unpacker)) {
    withr::defer(close_unpacker(unpacker))
  }
  while (attempt_address_unpack(attempt, unpacker, policy)) {
    expect_lte(length(attempt$seen$body$recent), most_recent_chunks)
  }
  if (is.null(attempt$seen$abort)) {
    as.raw(do.call(c, body_chunks(attempt$seen$body)))
  } else {
    attempt$seen$abort$check
  }
}

# A response of `status` whose body is `body`, bytes in one delivery or a list
# of them, with `fields`, header lines.
coded_script <- function(
  body,
  fields = "Content-Encoding: gzip\r\n",
  status = 200L,
  ...
) {
  transfer_script(
    headers = wire("HTTP/1.1 ", status, " X\r\n", fields, "\r\n"),
    body = if (is.list(body)) body else list(body),
    status = status,
    ...
  )
}

# A busy machine can hold a hop for longer than the default allows, and what
# these tests show about time has a clock of its own.
coded_policy <- function(..., total_timeout = 600) {
  loopback_policy(..., total_timeout = total_timeout)
}

coded_hop <- function(policy = coded_policy(), host = "a", ...) {
  ssrf_prepare_hop(
    paste0("http://", host, ".example.invalid/"),
    policy,
    request = list(...)
  )
}

# The connections open now. A test compares two of these: testthat may hold some
# of its own.
open_connections <- function() rownames(showConnections())

# What a fetch came to, in a word: the check that failed it, or "response".
ending <- function(result) {
  if (inherits(result, "ssrfr_response")) "response" else result$detail$check
}

# The two bodies of the report behind this (#36): 1,998 and 7,890 bytes, gzip in
# gzip in gzip around 677 MB, or four times that, of deflate blocks that hold
# nothing. The larger repeats all of the smaller but its first 34 bytes.
nested_bodies <- function() {
  path <- test_path("fixtures", "nested-gzip.bin")
  small <- readBin(path, "raw", 4000L)
  list(
    small = small,
    large = c(small[1:34], rep(small[-(1:34)], 4L))
  )
}

# --- the reader --------------------------------------------------------------

test_that("a gzip body of any size is unpacked whole", {
  for (size in c(0, 1, 65535, 65536, 65537, 131072, 300000)) {
    for (body in list(raw(size), noise(size))) {
      expect_identical(unpack(gzip_bytes(body)), body, label = size)
    }
  }
})

# RFC 1952 §2.3.1: every optional part, alone and all together. The reader sees
# none of it.
test_that("every gzip header is read, and only a gzip header", {
  body <- charToRaw("hello")
  packed <- gzip_bytes(body)
  name <- c(charToRaw("name"), as.raw(0L))
  extra <- as.raw(c(3L, 0L, 1L, 2L, 3L))
  sum <- as.raw(c(9L, 9L))
  good <- list(
    text = with_gzip_header(packed, 0x01),
    sum = with_gzip_header(packed, 0x02, sum),
    extra = with_gzip_header(packed, 0x04, extra),
    name = with_gzip_header(packed, 0x08, name),
    comment = with_gzip_header(packed, 0x10, name),
    all = with_gzip_header(packed, 0x1f, c(extra, name, name, sum))
  )
  for (case in names(good)) {
    expect_identical(unpack(good[[case]]), body, label = case)
  }
  bad <- list(
    empty = raw(),
    short = packed[1:17],
    zlib = memCompress(noise(100L), "gzip"),
    magic = flip(packed, 2L),
    method = flip(packed, 3L),
    reserved = with_gzip_header(packed, 0x20),
    # An extra field longer than the body, and a name and a comment that never
    # end. gzcon() reads these without end itself before R 4.6.
    extra = with_gzip_header(packed, 0x04, as.raw(c(0xff, 0xff))),
    name = c(packed[1:3], as.raw(0x08), rep(as.raw(0x61), 40L)),
    comment = c(packed[1:3], as.raw(0x10), rep(as.raw(0x61), 40L)),
    both = c(packed[1:3], as.raw(0x18), raw(6), name, rep(as.raw(0x61), 40L)),
    nothing = c(
      packed[1:3],
      as.raw(0x08),
      raw(6),
      rep(as.raw(0x61), 7L),
      raw(1)
    )
  )
  for (case in names(bad)) {
    expect_identical(unpack(bad[[case]]), "content-coding", label = case)
  }
})

test_that("a damaged body is refused, and so is one with more after it", {
  small <- gzip_bytes(charToRaw("hello"))
  # Whole steps, so the end is found by a step that reads nothing.
  large <- gzip_bytes(noise(131072L))
  for (packed in list(small, large)) {
    last <- length(packed)
    cases <- list(
      `the last byte missing` = packed[-last],
      `the size missing` = packed[seq_len(last - 4L)],
      `the sum and the size missing` = packed[seq_len(last - 8L)],
      `half of it` = packed[seq_len(max(18L, last %/% 2L))],
      `another sum` = flip(packed, last - 4L),
      `another size` = flip(packed, last - 3L),
      `one more byte` = c(packed, as.raw(7L)),
      `zeros after it` = c(packed, raw(512)),
      `the same member again` = c(packed, packed),
      `another member` = c(packed, gzip_bytes(charToRaw("more"))),
      `an empty member after it` = c(packed, gzip_bytes(raw()))
    )
    for (case in names(cases)) {
      expect_identical(unpack(cases[[case]]), "content-coding", label = case)
    }
  }
})

# An empty body has a sum of zero and a size of zero, so what is left of the two
# still looks like the size once a few bytes are gone, and more zeros look like
# them too.
test_that("an empty body needs the sum of one", {
  end <- raw(8)
  plain <- c(gzip_magic, raw(6), as.raw(3L))
  stored <- c(plain, as.raw(c(1L, 0L, 0L, 0xff, 0xff)), end)
  expect_identical(unpack(stored), raw())
  for (gone in 1:3) {
    cut <- stored[seq_len(length(stored) - gone)]
    expect_identical(unpack(cut), "content-coding", label = gone)
    more <- c(stored, raw(gone^2))
    expect_identical(unpack(more), "content-coding", label = -gone)
  }
  expect_identical(unpack(gzip_bytes(raw())), raw())
})

# The size and the start of a member, as a second member would follow the first.
test_that("a header may hold what looks like another member", {
  packed <- gzip_bytes(charToRaw("hello"))
  looks <- c(utils::tail(packed, 4L), gzip_magic)
  extra <- c(as.raw(c(length(looks), 0L)), looks)
  expect_identical(
    unpack(with_gzip_header(packed, 0x04, extra)),
    charToRaw("hello")
  )
})

# What R prints for a CRC that is missing or not depends on the platform, and
# some bytes look like a missing one. A mark tells them apart.
test_that("bytes between the data and the sum are refused", {
  packed <- gzip_bytes(charToRaw("hello world"))
  data <- seq_len(length(packed) - 8L)
  between <- c(
    list(
      as.raw(0xff),
      as.raw(c(0xff, 0xff, 0xff, 0xff)),
      as.raw(c(0xff, 0xfe, 0xfe, 0xfe)),
      c(as.raw(c(0xff, 0xfe, 0xfe, 0xfe)), raw(100))
    ),
    gzip_marks,
    list(unlist(gzip_marks))
  )
  for (extra in between) {
    more <- c(packed[data], extra, packed[-data])
    expect_identical(unpack(more), "content-coding", label = toString(extra))
  }
  # A body whose sum is all ones, one that holds a mark, and one that holds its
  # own sum.
  for (body in c(list(rep(as.raw(0xff), 4L)), gzip_marks[1:3])) {
    expect_identical(unpack(gzip_bytes(body)), body)
  }
  expect_identical(gzip_mark(unlist(gzip_marks[-3L])), gzip_marks[[3L]])
  expect_null(gzip_mark(unlist(gzip_marks)))
})

# A stored block that breaks off goes on with whatever follows it. A mark must
# not end up in a cut body, so one that decodes to more than it states is
# refused.
test_that("a cut body holds nothing but what the server sent", {
  body <- noise(3000L)
  packed <- gzip_bytes(body)
  states <- function(size) {
    c(raw(4), writeBin(as.integer(size), raw(), 4L, "little"))
  }
  mock_answers("127.0.0.1")
  for (gone in c(12L, 20L)) {
    left <- packed[seq_len(length(packed) - 8L - gone)]
    own <- 3000L - gone
    for (limit in own + -1:3) {
      policy <- coded_policy(max_response_size = limit, truncate_body = TRUE)
      cut <- function(size) {
        local_fake_transfer(coded_script(c(left, states(size))))
        r <- ssrf_fetch(coded_hop(policy))
        if (isTRUE(r$truncated)) r$body else ending(r)
      }
      expect_identical(cut(16), "content-coding")
      expect_identical(cut(limit), "content-coding")
      sent <- c(body[seq_len(own)], states(1e6))
      expect_identical(cut(1e6), sent[seq_len(limit)])
    }
  }
})

# A gzip file of 65,535 bytes, sent as one block that is stored as it is.
test_that("a gzip file inside is not taken for another member", {
  file <- gzip_bytes(noise(65535 - 100))
  file <- c(file, raw(65535 - length(file)))
  packed <- gzip_bytes(file)
  stored <- c(
    packed[1:10],
    as.raw(c(0x01, 0xff, 0xff, 0x00, 0x00)),
    file,
    utils::tail(packed, 8L)
  )
  expect_identical(unpack(stored), file)
  expect_identical(unpack(c(stored, stored)), "content-coding")
})

# Whatever single bit of a body is damaged, the result is a refusal or the right
# bytes: the ones that say nothing about them, such as the time, are ignored.
test_that("no flipped bit gives another body", {
  short <- lapply(1:4, function(i) noise(100L)[(i * 10) + seq_len(i)])
  bodies <- c(list(charToRaw(strrep("flip any bit of this. ", 8L))), short)
  for (body in bodies) {
    packed <- gzip_bytes(body)
    ignored <- integer()
    for (at in seq_along(packed)) {
      for (bit in 0:7) {
        got <- unpack(flip(packed, at, bitwShiftL(1L, bit)))
        if (is.raw(got)) {
          expect_identical(got, body)
          ignored <- c(ignored, at)
        } else {
          expect_identical(got, "content-coding")
        }
      }
    }
    # The flags (one says "text", one announces a sum), the time, two notes, and
    # the bits that fill up the last byte of the data.
    allowed <- c(4:10, length(packed) - 8L)
    expect_identical(setdiff(ignored, allowed), integer())
  }
})

# With one bit flipped, this one stops making sense right after its sixth byte,
# before R's reader gets to the sum. Those six are not the ones it was made of.
test_that("a body that makes no sense after enough bytes is refused", {
  data <- as.raw(c(0xe3, 0x0f, 0x49, 0xc9, 0xbd, 0xb4, 0x1a, 0x00))
  packed <- c(
    gzip_plain_header,
    data,
    as.raw(c(0xa7, 0x9f, 0x46, 0x8b, 0x06, 0x00, 0x00, 0x00))
  )
  body <- as.raw(c(0x0f, 0x54, 0x64, 0x6d, 0xd2, 0xab))
  expect_identical(unpack(packed), body)
  expect_identical(unpack(flip(packed, 15L, 8L)), "content-coding")
})

# R says which sum it computed with a line on its message stream and in no
# other way (r-binding.md §5).
test_that("R's line about the sum is read, and never printed", {
  packed <- gzip_bytes(noise(1000L))
  bad <- flip(packed, length(packed) - 4L)
  printed <- capture.output(type = "message", {
    good <- unpack(packed)
    got <- unpack(bad)
  })
  expect_identical(good, noise(1000L))
  expect_identical(got, "content-coding")
  expect_identical(printed, character())
  expect_identical(sink.number(type = "message"), 2L)
})

test_that("R's line about the sum is known in every language R speaks", {
  skip_if_not_installed("withr", "3.0.0")
  # Under LC_ALL=C.UTF-8 R may speak only English, and withr would warn of it.
  withr::local_envvar(LC_ALL = "")
  packed <- gzip_bytes(noise(1000L))
  bad <- flip(packed, length(packed) - 4L)
  for (language in c("de", "fr", "ja", "pl", "ru", "zh_CN", "en")) {
    withr::with_language(language, {
      printed <- capture.output(type = "message", {
        good <- unpack(packed)
        got <- unpack(bad)
      })
    })
    expect_identical(good, noise(1000L), label = language)
    expect_identical(got, "content-coding", label = language)
    expect_identical(printed, character(), label = language)
  }
})

# The line as R words it, for a body of no bytes and for others: a machine has
# few of R's languages installed, and there may be more.
test_that("the wording of R's line does not matter", {
  words <- list(
    c("crc error ", " "),
    c("Checksummenfehler ", " "),
    c("crc\u9519\u8bef", ""),
    c("crc \u30a8\u30e9\u30fc ", " "),
    c("suma kontrolna ", " ")
  )
  for (word in words) {
    held <- rawConnection(raw(), "wb")
    unpacker <- list2env(list(
      held = held,
      heard = 0,
      right = "a5e73b9d ?d4a1185 ?\n"
    ))
    say <- function(...) writeBin(charToRaw(paste0(...)), held)
    line <- function(read, computed) {
      say(word[[1L]], read, word[[2L]], computed, "\n")
    }
    local_mocked_bindings(read_quietly = function(unpacker, n) {
      say("released handle 10\n")
      line("a5e73b9d", "0")
    })
    printed <- capture.output(type = "message", {
      learned <- unpacker_learn_line(unpacker)
    })
    expect_identical(printed, "released handle 10")
    expect_identical(unpacker_line(unpacker), NA)
    line("a5e73b9d", "d4a1185")
    expect_true(unpacker_line(unpacker), label = word[[1L]])
    # Another sum was computed, or data that ended early had another one read.
    line("a5e73b9d", "d4a1186")
    expect_false(unpacker_line(unpacker), label = word[[1L]])
    line("fefefeff", "d4a1185")
    expect_false(unpacker_line(unpacker), label = word[[1L]])
    # What another package may say about a sum of its own.
    printed <- capture.output(type = "message", {
      say("CRC check passed\n")
      other <- unpacker_line(unpacker)
    })
    expect_identical(other, NA)
    expect_identical(printed, "CRC check passed")
    close(held)
  }
})

test_that("a user's message stream gets everything else, and is put back", {
  mine <- rawConnection(raw(), "wb")
  withr::defer(close(mine))
  sink(mine, type = "message")
  withr::defer(sink(type = "message"), priority = "first")
  before <- sink.number(type = "message")
  unpacker <- new_unpacker(gzip_bytes(raw(10)), 100)
  # What a finalizer or another package printed meanwhile.
  said <- charToRaw("caf\xe9 closed\nCRC check passed\nand more")
  writeBin(said, unpacker$held)
  step <- unpacker_read(unpacker, 65536L)
  close_unpacker(unpacker)
  bad <- gzip_bytes(raw(10))
  got <- unpack(flip(bad, length(bad) - 4L))
  after <- sink.number(type = "message")
  sink(type = "message")
  expect_identical(got, "content-coding")
  expect_identical(step$bytes, raw(10))
  expect_true(step$whole)
  expect_identical(after, before)
  expect_identical(rawConnectionValue(mine), said)
})

test_that("a message stream closed meanwhile goes back to the console", {
  gone <- rawConnection(raw(), "wb")
  stream <- as.integer(gone)
  close(gone)
  restore_message_stream(stream)
  expect_identical(sink.number(type = "message"), 2L)
})

test_that("a body is unpacked no further than one byte past the limit", {
  body <- noise(200000L)
  packed <- gzip_bytes(body)
  for (limit in c(1, 65535, 65536, 65537, 199999)) {
    seen <- attempt_address_seen()
    attempt <- list(seen = seen, counter = new_delivery_counter())
    unpacker <- new_unpacker(packed, limit)
    policy <- ssrf_policy(max_response_size = limit)
    while (attempt_address_unpack(attempt, unpacker, policy)) {
      expect_null(seen$abort)
    }
    expect_identical(unpacker$bytes, limit + 1)
    expect_identical(seen$abort$check, "decoded-bytes")
    expect_identical(seen$body$reached, limit + 1)
    expect_identical(attempt$counter$bytes, limit + 1)
    close_unpacker(unpacker)
  }
  expect_identical(unpack(packed, max_response_size = 200000), body)
})

# --- which bodies ------------------------------------------------------------

test_that("the final header block says how a body is coded", {
  codings <- function(..., of = "content-encoding") {
    header <- header_of(wire("HTTP/1.1 200 OK\r\n", ..., "\r\n"))
    header_codings(header_fields(header), of)
  }
  field <- function(value) paste0("Content-Encoding: ", value, "\r\n")
  expect_identical(codings(), character())
  expect_identical(codings(field("gzip")), "gzip")
  expect_identical(codings("content-ENCODING:X-GZip \r\n"), "x-gzip")
  expect_identical(codings(field("")), character())
  expect_identical(codings(field(" , ,")), character())
  expect_identical(codings(field("Identity, none")), c("identity", "none"))
  expect_identical(codings(field("identity ,\tgzip,")), c("identity", "gzip"))
  expect_identical(codings(field("gzip, gzip")), c("gzip", "gzip"))
  expect_identical(codings(field("gzip"), field("br")), c("gzip", "br"))
  expect_identical(codings(field("gzip;q=1")), "?")
  expect_identical(codings(field("gz ip")), "?")
  expect_identical(codings(field("gzip\xff, \xe9")), c("?", "?"))
  # Folded over two lines, and what is not the final block's.
  expect_identical(codings("Content-Encoding:\r\n gzip\r\n"), "gzip")
  buffer <- wire(
    "HTTP/1.1 103 Early Hints\r\nContent-Encoding: br\r\n\r\n",
    "HTTP/1.1 200 OK\r\nX: 1\r\n\r\nContent-Encoding: br\r\n"
  )
  fields <- header_fields(header_of(buffer))
  expect_identical(header_codings(fields, "content-encoding"), character())
  transfer <- function(value) {
    line <- paste0("Transfer-Encoding: ", value, "\r\n")
    codings(line, of = "transfer-encoding")
  }
  expect_identical(transfer("gzip, Chunked"), c("gzip", "chunked"))
  expect_identical(transfer("chunked;a=b"), "?")
  expect_identical(
    codings(field("gzip"), of = "transfer-encoding"),
    character()
  )
})

test_that("one layer of gzip is accepted, and no other coding", {
  mock_answers("127.0.0.1")
  body <- noise(1000L)
  packed <- gzip_bytes(body)
  field <- function(value) paste0("Content-Encoding: ", value, "\r\n")
  accepted <- list(
    list(packed, field("gzip")),
    list(packed, field("x-gzip")),
    list(packed, field("GZip")),
    list(packed, field("identity, gzip")),
    list(packed, paste0(field("gzip"), field("identity"))),
    list(body, field("identity")),
    list(body, ""),
    # The framing, which libcurl has taken off.
    list(body, "Transfer-Encoding: Chunked\r\n"),
    list(body, "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n"),
    list(body, "Transfer-Encoding: identity\r\n"),
    list(packed, paste0(field("gzip"), "Transfer-Encoding: chunked\r\n"))
  )
  for (case in accepted) {
    local_fake_transfer(coded_script(case[[1L]], case[[2L]]))
    r <- ssrf_fetch(coded_hop())
    expect_s3_class(r, "ssrfr_response")
    expect_identical(r$body, body, label = case[[2L]])
  }
  refused <- list(
    list(packed, field("gzip, gzip")),
    list(packed, paste0(field("gzip"), field("gzip"))),
    list(gzip_bytes(packed), field("gzip, gzip")),
    list(memCompress(body, "gzip"), field("deflate")),
    list(memCompress(body, "gzip"), field("gzip")),
    list(packed, field("br")),
    list(packed, field("zstd")),
    list(packed, field("gzip, br")),
    list(packed, field("compress")),
    list(packed, field("gzip;q=1")),
    list(body, field("gzip")),
    # As libcurl before 8.14.0 hands it over. Later ones refuse it.
    list(packed, "Transfer-Encoding: gzip, chunked\r\n"),
    list(body, "Transfer-Encoding: none\r\n"),
    list(body, "Transfer-Encoding: chunked;a=b\r\n"),
    # libcurl 8.1.0 to 8.13.0 leaves the chunk sizes in this one's body.
    list(body, "Transfer-Encoding: identity, chunked\r\n"),
    list(packed, paste0(field("gzip"), "Transfer-Encoding: gzip\r\n"))
  )
  for (case in refused) {
    fake <- local_fake_transfer(coded_script(case[[1L]], case[[2L]]))
    hop <- coded_hop()
    r <- ssrf_fetch(hop)
    expect_s3_class(r, "ssrfr_failure")
    expect_identical(r$cause, "protocol-error", label = case[[2L]])
    expect_identical(r$detail$check, "content-coding")
    expect_identical(r$detail$step, 12L)
    expect_null(r$detail$limit)
    expect_null(r$detail$observed_bytes)
    expect_false(hop$state$fetched)
    expect_null(hop$state$status)
  }
  # A coding ssrfr doesn't take ends the transfer at the first body byte.
  fake <- local_fake_transfer(coded_script(as.list(packed), field("br")))
  ssrf_fetch(coded_hop())
  expect_false(fake$delivery)
})

test_that("a coding on a response with no body is not consulted", {
  mock_answers("127.0.0.1")
  for (status in c(200L, 204L, 304L)) {
    for (coding in c("gzip", "br", "gzip, gzip")) {
      fields <- paste0("Content-Encoding: ", coding, "\r\n")
      local_fake_transfer(coded_script(list(), fields, status))
      r <- ssrf_fetch(coded_hop())
      expect_identical(r$status, status)
      expect_identical(r$body, raw())
    }
  }
})

test_that("a body in many deliveries is unpacked as one", {
  mock_answers("127.0.0.1")
  body <- noise(3000L)
  local_fake_transfer(coded_script(as.list(gzip_bytes(body))))
  expect_identical(ssrf_fetch(coded_hop())$body, body)
})

# --- the limits --------------------------------------------------------------

# Blocks that hold nothing (RFC 1951 §3.2.4): five bytes on the wire for none
# decoded.
empty_blocks <- function(size) {
  c(
    gzip_plain_header,
    rep(as.raw(c(0, 0, 0, 0xff, 0xff)), length.out = size)
  )
}

test_that("a packed body has a limit of its own on the wire", {
  mock_answers("127.0.0.1")
  # Whatever R's writer makes of a body, it is under the limit.
  for (size in c(1, 1000, 1e6)) {
    expect_lt(length(gzip_bytes(noise(size))), packed_limit(size))
  }
  limit <- packed_limit(1000)
  pieces <- split(empty_blocks(1e6), (seq_len(1e6 + 10) - 1) %/% 1000)
  fake <- local_fake_transfer(coded_script(unname(pieces)))
  hop <- coded_hop(coded_policy(max_response_size = 1000))
  r <- ssrf_fetch(hop)
  expect_identical(r$cause, "response-too-large")
  expect_identical(r$detail$check, "compressed-bytes")
  expect_identical(r$detail$limit, "max_response_size")
  expect_null(r$detail$observed_bytes)
  expect_false(hop$state$fetched)
  # The transfer stopped at the delivery that passed the limit.
  expect_length(fake$delivery, ceiling(limit / 1000))
  expect_false(fake$delivery[[length(fake$delivery)]])

  # The limit is the outcome whatever is wrong with the part that arrived: its
  # header has no end yet, or what follows a member of one byte is no member.
  packed <- gzip_bytes(raw(1))
  bodies <- list(
    comment = with_gzip_header(
      packed,
      0x10,
      c(rep(as.raw(1L), 65600L), raw(1))
    ),
    after = c(packed, raw(65600)),
    sum = c(flip(packed, length(packed) - 4L), raw(65600))
  )
  for (case in names(bodies)) {
    local_fake_transfer(coded_script(bodies[[case]]))
    r <- ssrf_fetch(coded_hop(coded_policy(max_response_size = 1)))
    expect_identical(r$cause, "response-too-large", label = case)
    expect_identical(r$detail$check, "compressed-bytes", label = case)
  }
  # One byte under it, the same comment does no harm.
  most <- floor(packed_limit(1)) - length(packed) - 1
  fits <- with_gzip_header(packed, 0x10, c(rep(as.raw(1L), most), raw(1)))
  expect_length(fits, floor(packed_limit(1)))
  local_fake_transfer(coded_script(fits))
  r <- ssrf_fetch(coded_hop(coded_policy(max_response_size = 1)))
  expect_identical(r$body, raw(1))
})

# A body that unpacks to more than max_response_size is that failure, or that
# cut, whether its download ended or stopped at the limit on the wire.
test_that("a body too large is so by its decoded bytes", {
  mock_answers("127.0.0.1")
  body <- noise(3e5)
  packed <- gzip_bytes(body)
  pieces <- unname(split(packed, (seq_along(packed) - 1) %/% 16384))
  for (limit in c(1e5, 299999)) {
    policy <- function(...) coded_policy(max_response_size = limit, ...)
    fake <- local_fake_transfer(coded_script(pieces))
    r <- ssrf_fetch(coded_hop(policy()))
    # Only the smaller limit stops the download.
    expect_identical(all(fake$delivery), limit > 2e5)
    expect_identical(r$cause, "response-too-large")
    expect_identical(r$detail$check, "decoded-bytes")
    expect_identical(r$detail$limit, "max_response_size")
    expect_identical(r$detail$status, 200L)
    expect_identical(r$detail$observed_bytes, limit + 1)

    hop <- coded_hop(policy(truncate_body = TRUE))
    r <- ssrf_fetch(hop)
    expect_s3_class(r, "ssrfr_response")
    expect_identical(r$body, body[seq_len(limit)])
    expect_true(r$truncated)
    expect_identical(r$observed_bytes, limit + 1)
    expect_true(hop$state$fetched)

    # Only a 2xx body is cut.
    local_fake_transfer(coded_script(pieces, status = 404L))
    r <- ssrf_fetch(coded_hop(policy(truncate_body = TRUE)))
    expect_identical(r$detail$check, "decoded-bytes")
    expect_identical(r$detail$status, 404L)
  }
  # A cut body is not read to its end, so damage after the cut goes unseen, as
  # it does in a body with no coding.
  local_fake_transfer(coded_script(flip(packed, length(packed) - 4L)))
  policy <- coded_policy(max_response_size = 1e5, truncate_body = TRUE)
  expect_true(ssrf_fetch(coded_hop(policy))$truncated)
  # One that is whole under the option says so.
  policy <- coded_policy(max_response_size = 3e5, truncate_body = TRUE)
  local_fake_transfer(coded_script(packed))
  r <- ssrf_fetch(coded_hop(policy))
  expect_false(r$truncated)
  expect_identical(r$observed_bytes, 3e5)
})

# A clock that moves by one second for every step of unpacking.
local_step_clock <- function(env = parent.frame()) {
  clock <- new.env(parent = emptyenv())
  clock$at <- 0
  clock$steps <- 0L
  read <- unpacker_read
  local_mocked_bindings(
    now = function() clock$at,
    elapsed_since = function(start) clock$at - start,
    unpacker_read = function(unpacker, n) {
      clock$at <- clock$at + 1
      clock$steps <- clock$steps + 1L
      read(unpacker, n)
    },
    .env = env
  )
  clock
}

test_that("total_timeout is checked before every step", {
  mock_answers("127.0.0.1")
  before <- open_connections()
  clock <- local_step_clock()
  # Ten full steps of a second each, and one for the byte that is left.
  local_fake_transfer(coded_script(gzip_bytes(raw(655361))))
  hop <- coded_hop(coded_policy(total_timeout = 5))
  r <- ssrf_fetch(hop)
  expect_identical(r$cause, "timeout")
  expect_identical(r$detail$check, "total")
  expect_identical(r$detail$limit, "total_timeout")
  expect_identical(r$detail$step, 12L)
  expect_identical(clock$steps, 5L)
  expect_identical(hop$state$elapsed, 5)
  expect_identical(open_connections(), before)

  # The step that ends the body ends in time or it doesn't.
  for (budget in 11:12) {
    clock$at <- 0
    r <- ssrf_fetch(coded_hop(coded_policy(total_timeout = budget)))
    expect_identical(ending(r), if (budget > 11) "response" else "total")
  }

  # A chain's second hop has what the first left of the budget.
  clock$at <- 0
  local_fake_transfer(function(opts, i) {
    moved <- i == 1L
    fields <- paste0(
      "Content-Encoding: gzip\r\n",
      if (moved) "Location: /b\r\n"
    )
    status <- if (moved) 302L else 200L
    coded_script(gzip_bytes(raw(655361)), fields, status)
  })
  policy <- coded_policy(total_timeout = 15, max_redirects = 1)
  r <- ssrf_fetch_chain("http://a.example.invalid/", policy, request = list())
  expect_identical(r$cause, "timeout")
  expect_identical(clock$at, 15)
})

# --- in a batch --------------------------------------------------------------

test_that("one body is unpacked at a time, and the other hops go on", {
  mock_answers("127.0.0.1")
  clock <- local_step_clock()
  open <- new.env(parent = emptyenv())
  open$now <- 0L
  open$most <- 0L
  make <- new_unpacker
  drop <- close_unpacker
  local_mocked_bindings(
    new_unpacker = function(...) {
      open$now <- open$now + 1L
      open$most <- max(open$most, open$now)
      make(...)
    },
    close_unpacker = function(unpacker) {
      open$now <- open$now - 1L
      drop(unpacker)
    }
  )
  # "plain" takes two more turns after the first; unpacking one of the other
  # bodies takes eleven steps.
  local_fake_transfer(function(opts, i) {
    if (startsWith(opts$url, "http://plain")) {
      return(coded_script(charToRaw("x"), "", waits = 2L))
    }
    coded_script(gzip_bytes(raw(655361)))
  })
  hosts <- c("one", "two", "plain", "three")
  hops <- lapply(stats::setNames(nm = hosts), function(host) {
    coded_hop(coded_policy(total_timeout = 100), host)
  })
  results <- ssrf_fetch_batch(hops, 4)
  for (host in setdiff(hosts, "plain")) {
    expect_identical(results[[host]]$body, raw(655361))
  }
  expect_identical(results$plain$body, charToRaw("x"))
  expect_identical(open$most, 1L)
  expect_identical(open$now, 0L)
  expect_identical(clock$steps, 33L)
  # Two turns beside the first body: short of its end, let alone all three's.
  expect_lte(hops$plain$state$elapsed, 8)
})

# A hop that waits for its turn to be unpacked keeps its own clock.
test_that("a hop that waits to be unpacked still times out", {
  mock_answers("127.0.0.1")
  clock <- local_step_clock()
  local_fake_transfer(coded_script(gzip_bytes(raw(655361))))
  hops <- list(
    long = coded_hop(coded_policy(total_timeout = 100)),
    short = coded_hop(coded_policy(total_timeout = 6)),
    last = coded_hop(coded_policy(total_timeout = 100))
  )
  results <- ssrf_fetch_batch(hops, 3)
  expect_identical(
    vapply(results, ending, ""),
    c(long = "response", short = "total", last = "response")
  )
  # The turn of the long one's that it runs out in, and not all eleven steps.
  expect_lt(hops$short$state$elapsed, 10)
  expect_identical(clock$steps, 22L)
})

test_that("a damaged body ends its own hop only, alone and in a batch", {
  mock_answers("127.0.0.1")
  before <- open_connections()
  good <- gzip_bytes(charToRaw("good"))
  bodies <- list(
    good = good,
    sum = flip(good, length(good) - 4L),
    cut = good[-length(good)],
    zlib = memCompress(charToRaw("good"), "gzip"),
    after = good
  )
  script <- function(opts, i) {
    coded_script(bodies[[script_host_of(opts)]])
  }
  script_host_of <- function(opts) {
    sub("[.].*$", "", curl::curl_parse_url(opts$url)$host)
  }
  local_fake_transfer(script)
  hops <- function() {
    lapply(
      stats::setNames(nm = names(bodies)),
      coded_hop,
      policy = coded_policy()
    )
  }
  want <- c(
    good = "response",
    sum = "content-coding",
    cut = "content-coding",
    zlib = "content-coding",
    after = "response"
  )
  alone <- lapply(hops(), ssrf_fetch)
  expect_identical(vapply(alone, ending, ""), want)
  for (slots in c(1, 5)) {
    expect_identical(ssrf_fetch_batch(hops(), slots), alone)
  }
  expect_identical(open_connections(), before)
})

# The report behind this (#36). With libcurl decoding, the smaller took 3 s and
# the larger 11 s, past a total_timeout of 5, and all the hops of the batch
# timed out with it.
test_that("a body compressed several times over can't hold a fetch", {
  skip_if_no_webfakes()
  bodies <- nested_bodies()
  expect_identical(lengths(bodies), c(small = 1998L, large = 7890L))
  app <- webfakes::new_app()
  app$locals$bodies <- bodies
  # As the report has it, and as one layer, which breaks off.
  app$get("/nested/:size/:layers", function(req, res) {
    layers <- as.integer(req$params$layers)
    res$set_header(
      "Content-Encoding",
      paste(rep("gzip", layers), collapse = ",")
    )
    res$send(app$locals$bodies[[req$params$size]])
  })
  app$get("/plain", function(req, res) res$send("plain"))
  web <- local_test_server(app, threads = 8)
  port <- web$get_port()
  mock_answers("127.0.0.1")
  policy <- coded_policy(port, total_timeout = 60)
  hop <- function(path) {
    ssrf_prepare_hop(pinned_url(port, path), policy, request = list())
  }
  paths <- c(
    "/nested/small/3",
    "/nested/large/3",
    "/nested/small/1",
    "/nested/large/1"
  )
  # CPU, not the clock: a busy machine makes the wait longer, not the work.
  used <- function(expr) {
    before <- proc.time()
    force(expr)
    sum((proc.time() - before)[1:2])
  }
  ssrf_fetch(hop("/plain"))
  for (path in paths) {
    seconds <- used(r <- ssrf_fetch(hop(path)))
    expect_identical(r$cause, "protocol-error", label = path)
    expect_identical(r$detail$check, "content-coding", label = path)
    expect_lt(seconds, 1)
  }
  hops <- lapply(c(paths, rep("/plain", 5L)), hop)
  seconds <- used(results <- ssrf_fetch_batch(hops, 9))
  expect_identical(
    vapply(results, ending, ""),
    rep(c("content-coding", "response"), c(4L, 5L))
  )
  expect_lt(seconds, 2)
})

# ssrfr never asks for a transfer coding. libcurl refuses one from 8.14.0 on.
# Before that it hands the body over as it is, now that it decodes nothing.
test_that("nor can one that names the layers as transfer codings", {
  mock_answers("127.0.0.1")
  bodies <- nested_bodies()
  for (size in names(bodies)) {
    body <- bodies[[size]]
    server <- local_raw_server(c(
      wire(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, gzip, gzip, chunked\r\n",
        "Connection: close\r\n\r\n",
        sprintf("%x\r\n", length(body))
      ),
      body,
      wire("\r\n0\r\n\r\n")
    ))
    policy <- coded_policy(server$port, total_timeout = 60)
    before <- proc.time()
    r <- guarded_get(pinned_url(server$port), policy)
    seconds <- sum((proc.time() - before)[1:2])
    expect_identical(r$cause, "protocol-error", label = size)
    expect_true(r$detail$check %in% c("content-coding", "transport"))
    expect_lt(seconds, 1)
  }
})

# --- what is decided without unpacking ---------------------------------------

test_that("nothing is unpacked for a response that fails anyway", {
  mock_answers("127.0.0.1")
  local_mocked_bindings(new_unpacker = function(...) {
    stop("unpacked a body it had no use for")
  })
  packed <- gzip_bytes(raw(100))
  field <- "Content-Encoding: gzip\r\n"
  two <- paste0(field, "Location: /a\r\nLocation: /b\r\n")
  moved <- paste0(field, "Location: /a\r\n")
  none <- coded_policy(max_redirects = 0)
  few <- coded_policy(max_header_fields = 1)
  # libcurl reports another status than the status line's.
  other <- coded_script(packed)
  other$status <- 404L
  error <- function(class) coded_script(packed, error = class)
  usual <- coded_policy()
  # Past the limit on the wire, which alone would have it unpacked.
  long <- coded_script(gzip_bytes(noise(70000)), failed = "progress")
  tiny <- coded_policy(max_response_size = 100)
  cases <- list(
    list("header", coded_script(packed, paste0(field, "no colon\r\n")), usual),
    list("header", other, usual),
    list("location", coded_script(packed, two, 302L), usual),
    list("redirect", coded_script(packed, moved, 302L), none),
    list("header", coded_script(packed, moved), few),
    list("transport", error("curl_error_partial_file"), usual),
    list("transport", error("curl_error_operation_timedout"), usual),
    list("callback-error", coded_script(packed, failed = "progress"), usual),
    list("compressed-bytes", long, tiny),
    list("aborted", coded_script(packed, stopped = TRUE), usual)
  )
  for (i in seq_along(cases)) {
    local_fake_transfer(cases[[i]][[2L]])
    r <- ssrf_fetch(coded_hop(cases[[i]][[3L]]))
    expect_identical(r$detail$check, cases[[i]][[1L]], label = i)
  }
})

test_that("a redirect with a packed body is unpacked and followed", {
  mock_answers("127.0.0.1")
  fields <- "Content-Encoding: gzip\r\nLocation: /b\r\n"
  packed <- gzip_bytes(charToRaw("moved"))
  local_fake_transfer(coded_script(packed, fields, 302L))
  hop <- coded_hop()
  r <- ssrf_fetch(hop)
  expect_identical(r$status, 302L)
  expect_identical(r$body, charToRaw("moved"))
  expect_identical(hop$state$location, "/b")
  expect_true(hop$state$fetched)

  local_fake_transfer(function(opts, i) {
    if (i == 1L) {
      coded_script(packed, fields, 302L)
    } else {
      coded_script(gzip_bytes(charToRaw("here")))
    }
  })
  r <- ssrf_fetch_chain(
    "http://a.example.invalid/",
    coded_policy(),
    request = list()
  )
  expect_identical(r$status, 200L)
  expect_identical(r$body, charToRaw("here"))
})

# --- when R itself fails -----------------------------------------------------

# R has 128 connections in all, unless it was started with more, and the caller
# may hold them.
test_that("no connection left to unpack with is not the body's fault", {
  mock_answers("127.0.0.1")
  local_fake_transfer(coded_script(gzip_bytes(raw(10))))
  hops <- lapply(rep("a", 4L), coded_hop, policy = coded_policy())
  tiny <- coded_hop(coded_policy(max_response_size = 1))
  long <- coded_script(gzip_bytes(noise(70000)))
  taken <- list()
  withr::defer(lapply(taken, close))
  repeat {
    con <- tryCatch(rawConnection(raw()), error = function(cnd) NULL)
    if (is.null(con)) {
      break
    }
    taken[[length(taken) + 1L]] <- con
  }
  # With none left, and with one of the two it takes.
  none <- ssrf_fetch(hops[[1L]])
  close(taken[[1L]])
  taken[[1L]] <- NULL
  one <- ssrf_fetch(hops[[2L]])
  again <- ssrf_fetch(hops[[3L]])
  close(taken[[1L]])
  taken[[1L]] <- NULL
  two <- ssrf_fetch(hops[[4L]])
  # One that the limit on the wire ended keeps that as its outcome.
  taken <- c(taken, list(rawConnection(raw()), rawConnection(raw())))
  local_fake_transfer(long)
  expect_identical(ssrf_fetch(tiny)$detail$check, "compressed-bytes")
  for (r in list(none, one, again)) {
    expect_identical(r$cause, "protocol-error")
    expect_identical(r$detail$check, "unpack-error")
  }
  expect_identical(two$body, raw(10))
})

# Without R's line no body could be shown to be whole.
test_that("nor is a reader that doesn't say which sum it computed", {
  mock_answers("127.0.0.1")
  local_fake_transfer(coded_script(gzip_bytes(raw(10))))
  hop <- coded_hop()
  before <- open_connections()
  local_mocked_bindings(unpacker_said = function(unpacker) "")
  r <- ssrf_fetch(hop)
  expect_identical(r$cause, "protocol-error")
  expect_identical(r$detail$check, "unpack-error")
  expect_identical(open_connections(), before)
})

# The failures above are the only ones of ssrfr's own that are an outcome. A
# defect ends the call, a batch's too, as it does without a coding (§2.7).
test_that("any other error of R's is not taken for a lack of connections", {
  mock_answers("127.0.0.1")
  local_fake_transfer(coded_script(gzip_bytes(raw(10))))
  hops <- list(coded_hop(), coded_hop(), coded_hop())
  before <- open_connections()
  local_mocked_bindings(attempt_address_take = function(seen, policy, x) {
    stop("a defect")
  })
  expect_error(ssrf_fetch(hops[[1L]]), "a defect", fixed = TRUE)
  expect_error(ssrf_fetch_batch(hops[2:3], 2), "a defect", fixed = TRUE)
  expect_identical(open_connections(), before)
  expect_identical(sink.number(type = "message"), 2L)
})

test_that("an interrupt during a step waits until the stream is back", {
  mock_answers("127.0.0.1")
  local_fake_transfer(coded_script(gzip_bytes(raw(655361))))
  hop <- coded_hop()
  before <- open_connections()
  restore <- restore_message_stream
  local_mocked_bindings(restore_message_stream = function(stream) {
    rlang::interrupt()
    restore(stream)
  })
  got <- tryCatch(ssrf_fetch(hop), interrupt = function(cnd) "interrupted")
  expect_identical(got, "interrupted")
  expect_identical(sink.number(type = "message"), 2L)
  expect_identical(open_connections(), before)
})

test_that("an interrupt while unpacking leaves nothing open", {
  mock_answers("127.0.0.1")
  local_fake_transfer(coded_script(gzip_bytes(raw(655361))))
  read <- unpacker_read
  steps <- new.env(parent = emptyenv())
  steps$n <- 0L
  local_mocked_bindings(unpacker_read = function(unpacker, n) {
    steps$n <- steps$n + 1L
    if (steps$n %% 3L == 0L) {
      rlang::interrupt()
    }
    read(unpacker, n)
  })
  hops <- list(coded_hop(), coded_hop())
  before <- open_connections()
  fetch <- list(
    function() ssrf_fetch(hops[[1L]]),
    function() ssrf_fetch_batch(hops[2L], 1)
  )
  for (i in 1:2) {
    got <- tryCatch(fetch[[i]](), interrupt = function(cnd) "interrupted")
    expect_identical(got, "interrupted")
    expect_identical(open_connections(), before)
    expect_false(hops[[i]]$state$fetchable)
    expect_false(hops[[i]]$state$fetched)
  }
})

# --- what the private readers see (§6.9, §6.10) -------------------------------

test_that("observations count unpacked bytes, never packed ones", {
  mock_answers("127.0.0.1")
  body <- noise(1e5)
  packed <- gzip_bytes(body)
  row <- function(script, policy = coded_policy()) {
    local_fake_transfer(script)
    ssrf_fetch_diagnostic(coded_hop(policy))$observations$attempts[[1L]]
  }
  whole <- row(coded_script(packed))
  expect_identical(whole$observed, 1e5)
  expect_identical(whole$retained, 1e5)
  expect_identical(whole$measurement, "exact")

  damaged <- row(coded_script(flip(packed, length(packed) - 4L)))
  expect_identical(damaged$observed, 1e5)
  # The step the damage was found in is not accepted.
  expect_identical(damaged$retained, 65536)
  expect_identical(damaged$measurement, "lower-bound")
  expect_identical(damaged$check, "content-coding")
  expect_false(damaged$stopped)

  over <- row(coded_script(packed), coded_policy(max_response_size = 5e4))
  expect_identical(over$observed, 50001)
  expect_identical(over$retained, 0)
  expect_identical(over$measurement, "lower-bound")

  # Packed bytes that were never unpacked are not counted as decoded.
  for (script in list(
    coded_script(packed, "Content-Encoding: br\r\n"),
    coded_script(packed, error = "curl_error_partial_file")
  )) {
    unread <- row(script)
    expect_identical(unread$observed, 0)
    expect_identical(unread$retained, 0)
    expect_identical(unread$measurement, "lower-bound")
  }
  # Nor is one that the header, or the time, ended the transfer at.
  field <- "Content-Encoding: gzip\r\n"
  moved <- paste0(field, "Location: /a\r\n")
  policies <- list(
    fields = coded_policy(max_header_fields = 1),
    redirect = coded_policy(max_redirects = 0)
  )
  for (policy in policies) {
    unread <- row(coded_script(packed, moved, 302L), policy)
    expect_identical(unread$observed, 0)
    expect_identical(unread$retained, 0)
  }
  # Nor when reading the header failed, so that nobody knows.
  local({
    local_mocked_bindings(attempt_address_coding = function(seen) stop("no"))
    unread <- row(coded_script(packed))
    expect_identical(unread$check, "callback-error")
    expect_identical(unread$observed, 0)
  })
  # As ever, a body with no coding counts.
  read <- row(coded_script(body, "Location: /a\r\n", 302L), policies$redirect)
  expect_identical(read$observed, 1e5)
})

test_that("a private capture keeps unpacked bytes, and says what was whole", {
  mock_answers("127.0.0.1")
  body <- noise(1e5)
  packed <- gzip_bytes(body)
  capture <- function(script, policy = coded_policy()) {
    local_fake_transfer(script)
    ssrf_fetch_private(coded_hop(policy), 65536, 1048576, TRUE)$capture
  }
  damaged <- capture(coded_script(flip(packed, length(packed) - 4L)))
  # The transfer, and so the header, was whole. The body was not.
  expect_identical(damaged$headers$extent, "complete")
  expect_identical(damaged$failure_prefix$extent, "incomplete")
  expect_identical(damaged$failure_prefix$bytes, body[1:65536])
  expect_identical(damaged$failure_prefix$source_bytes, 65536)

  # No packed byte is ever shown as the body's.
  for (script in list(
    coded_script(packed, "Content-Encoding: br\r\n"),
    coded_script(packed, error = "curl_error_partial_file"),
    coded_script(gzip_bytes(packed), "Content-Encoding: gzip, gzip\r\n")
  )) {
    unread <- capture(script)
    expect_identical(unread$failure_prefix$bytes, raw())
    expect_identical(unread$failure_prefix$extent, "incomplete")
    expect_identical(unread$headers$extent, "incomplete")
  }

  # Nor when the transfer ran to its end and the header failed the response.
  field <- "Content-Encoding: gzip\r\n"
  two <- paste0(field, "Location: /a\r\nLocation: /b\r\n")
  unread <- capture(coded_script(packed, two, 302L))
  expect_identical(unread$failure_prefix$bytes, raw())
  expect_identical(unread$failure_prefix$extent, "incomplete")
  expect_identical(unread$headers$extent, "complete")

  # A header that doesn't parse can't say how the body is coded. One that names
  # a coding somewhere leaves nothing to show for the body.
  broken <- c(
    paste0(field, "no colon\r\n"),
    paste0("Bad Field: 1\r\n", field),
    "content-encoding : gzip\r\n",
    "no colon\r\nCONTENT-ENCODING: GZIP\r\n",
    "no colon\r\nTransfer-Encoding: gzip, chunked\r\n",
    "no colon\r\nTransfer-Encoding: chunked\r\n , gzip\r\n"
  )
  for (fields in broken) {
    unread <- capture(coded_script(packed, fields))
    expect_identical(unread$failure_prefix$bytes, raw(), label = fields)
    expect_identical(unread$failure_prefix$extent, "incomplete")
  }
  plain <- "no colon\r\nTransfer-Encoding: Chunked \r\n"
  twice <- strrep("Transfer-Encoding: chunked\r\n", 2L)
  for (fields in c("no colon\r\n", plain, paste0("no colon\r\n", twice))) {
    read <- capture(coded_script(body, fields))
    expect_identical(read$failure_prefix$bytes, body, label = fields)
  }
})

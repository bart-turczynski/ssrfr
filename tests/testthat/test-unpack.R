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
  unpacker <- new_unpacker(wire)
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

# The marks the second reading can have in place of a sum.
marks <- list(gzip_mark(raw(4)), gzip_mark(gzip_mark(raw(4))))

# `n` as four bytes, the way gzip writes the sum and the size.
four_bytes <- function(n) {
  as.raw(n %/% 256^(0:3) %% 256)
}

# A block that says it holds `size` bytes as they are, and has only `body`.
stored_block <- function(body, size = length(body)) {
  head <- c(1, size %% 256, size %/% 256)
  c(as.raw(c(head, 255 - head[-1L])), body)
}

# Has something else print `text`, as a finalizer can, before R reads in the
# calls numbered `at`, or in all of them. The first two learn how R words its
# line.
local_other_text <- function(text, at = NULL, env = parent.frame()) {
  read <- read_quietly
  calls <- new.env(parent = emptyenv())
  calls$n <- 0L
  local_mocked_bindings(
    read_quietly = function(unpacker, n) {
      calls$n <- calls$n + 1L
      if (is.null(at) || calls$n %in% at) {
        writeBin(charToRaw(text), unpacker$held)
      }
      read(unpacker, n)
    },
    .env = env
  )
  calls
}

# Has R word its line about a sum as `before`, the sum it read, `between`, the
# sum it computed and `after`.
local_crc_words <- function(before, between, after, env = parent.frame()) {
  unpacker <- new_unpacker(gzip_bytes(raw()))
  line <- unpacker$line
  close_unpacker(unpacker)
  line <- gsub("[0-9a-f]+", "([0-9a-f]+)", line, fixed = TRUE)
  words <- enc2utf8(paste0(before, "\\1", between, "\\2", after))
  said <- unpacker_said
  local_mocked_bindings(
    unpacker_said = function(unpacker) {
      said <- sub(line, words, said(unpacker), perl = TRUE, useBytes = TRUE)
      rawToChar(charToRaw(said))
    },
    .env = env
  )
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

# grepRaw() takes no vector of 2^31 bytes or more, so a body is searched in
# pieces.
test_that("the end of a header's text is found in pieces of any size", {
  text <- c(rep(as.raw(7L), 10L), raw(1), as.raw(7L), raw(1), as.raw(7L))
  for (piece in 1:15) {
    ends <- vapply(1:15, function(at) gzip_text_end(text, at, piece), 1)
    expect_identical(ends, rep(c(12, 14, Inf), c(11L, 2L, 2L)), label = piece)
  }
  expect_identical(gzip_text_end(text, Inf), Inf)
  packed <- gzip_bytes(charToRaw("hello"))
  long <- with_gzip_header(packed, 0x18, c(rep(as.raw(7L), 2e5), raw(2)))
  expect_identical(unpack(long), charToRaw("hello"))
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

# A server can send what it likes before the sum, the marks too.
test_that("bytes between the data and the sum are refused", {
  packed <- gzip_bytes(charToRaw("hello world"))
  data <- seq_len(length(packed) - 8L)
  between <- c(
    list(
      as.raw(0xff),
      as.raw(c(0xff, 0xff, 0xff, 0xff)),
      as.raw(c(0xff, 0xfe, 0xfe, 0xfe)),
      c(as.raw(c(0xff, 0xfe, 0xfe, 0xfe)), raw(100)),
      raw(8),
      packed[-data]
    ),
    marks,
    lapply(marks, function(mark) c(mark, raw(100))),
    lapply(marks, function(mark) mark[1:3]),
    list(unlist(marks))
  )
  for (extra in between) {
    more <- c(packed[data], extra, packed[-data])
    expect_identical(unpack(more), "content-coding", label = toString(extra))
  }
  # In the data they do no harm.
  for (body in c(marks, list(unlist(marks), rep(as.raw(0xff), 4L)))) {
    expect_identical(unpack(gzip_bytes(body)), body)
    held <- c(
      packed[1:10],
      stored_block(body),
      utils::tail(gzip_bytes(body), 8L)
    )
    expect_identical(unpack(held), body)
  }
})

# Four bytes each, with the sums 0, 1, abc, a000000, a0000000 and b0000000: with
# zeros in front, and the marks themselves.
test_that("a body may have any sum", {
  bodies <- list(
    c(0x9d, 0x0a, 0xd9, 0x6d),
    c(0xdc, 0x0c, 0xa8, 0xb6),
    c(0x2c, 0x9e, 0x7d, 0xa5),
    c(0x48, 0xb9, 0xb5, 0x30),
    c(0x0a, 0x24, 0x45, 0xbb),
    c(0xa8, 0xf4, 0x91, 0xfd)
  )
  sums <- c("0", "1", "abc", "a000000", "a0000000", "b0000000")
  for (i in seq_along(bodies)) {
    body <- as.raw(bodies[[i]])
    packed <- gzip_bytes(body)
    expect_identical(crc_text(utils::tail(packed, 8L)[1:4]), sums[[i]])
    expect_identical(unpack(packed), body, label = sums[[i]])
    bad <- flip(packed, length(packed) - 7L)
    expect_identical(unpack(bad), "content-coding", label = sums[[i]])
  }
})

# What gzip_mark() needs, for the reasons it gives.
test_that("no other bytes and no other sums can pass for a mark", {
  for (mark in marks) {
    for (n in 1:3) {
      expect_false(identical(mark[seq_len(n)], utils::tail(mark, n)))
    }
    # R prints a sum it could not read to its end with an f in front.
    expect_match(crc_text(mark), "^[1-9a-e]0{7}$")
  }
  expect_false(identical(marks[[1L]], marks[[2L]]))
  expect_identical(gzip_mark(marks[[2L]]), marks[[1L]])
})

# In R 4.1's Chinese line nothing is between the two sums, so another two can
# have the same text. Here R reads the first seven digits of the mark, and the
# server states the last seven of the sum R computes. If the mark ended in the
# digit that sum begins with, the text would be that of the mark and the stated
# sum. Between them, these sums begin with every digit but zero.
test_that("a line with no space between the sums can't be read in two ways", {
  skip_on_cran()
  local_crc_words("crc\u9519\u8bef", "", "\n")
  first <- character()
  for (i in 1:33) {
    body <- charToRaw(paste("body", i))
    packed <- gzip_bytes(body)
    last <- length(packed)
    data <- packed[seq_len(last - 8L)]
    sum <- packed[last - 7:4]
    first <- c(first, substr(crc_text(sum), 1L, 1L))
    # Seven digits: what follows the first of eight, a zero in its place.
    stated <- c(sum[1:3], sum[[4L]] & as.raw(0x0f))
    for (mark in marks) {
      digits <- substr(crc_text(mark), 1L, 7L)
      read <- four_bytes(strtoi(digits, 16L))
      for (extra in list(read, c(read, raw(100)))) {
        bad <- c(data, extra, stated, four_bytes(length(body)))
        expect_identical(unpack(bad), "content-coding", label = i)
      }
    }
    expect_identical(unpack(packed), body)
  }
  expect_setequal(first, c(1:9, letters[1:6]))
})

# A stored block that breaks off goes on with whatever follows it: with the
# server's last eight bytes, and never with a mark.
test_that("a cut body holds nothing but what the server sent", {
  skip_on_cran()
  mock_answers("127.0.0.1")
  cut <- function(wire, limit) {
    policy <- coded_policy(max_response_size = limit, truncate_body = TRUE)
    local_fake_transfer(coded_script(wire))
    r <- ssrf_fetch(coded_hop(policy))
    if (isTRUE(r$truncated)) r$body else ending(r)
  }
  body <- noise(3000L)
  packed <- gzip_bytes(body)
  for (gone in c(12L, 20L)) {
    left <- packed[seq_len(length(packed) - 8L - gone)]
    for (size in c(16, 3000 - gone + 8, 1e6)) {
      end <- c(raw(4), four_bytes(size))
      sent <- c(body[seq_len(3000L - gone)], end)
      for (limit in length(sent) - c(9, 7, 1)) {
        expect_identical(cut(c(left, end), limit), sent[seq_len(limit)])
      }
      expect_identical(cut(c(left, end), length(sent)), "content-coding")
    }
  }
  # The same for a body of more than 4 MiB on the wire.
  body <- noise(4300000)
  packed <- gzip_bytes(body)
  left <- utils::head(packed, -20L)
  sent <- c(utils::head(body, -12L), raw(4), four_bytes(16))
  limit <- length(sent) - 6
  got <- cut(c(left, raw(4), four_bytes(16)), limit)
  expect_true(identical(got, sent[seq_len(limit)]))
})

# Whatever size it states, and whatever else is wrong after the limit.
test_that("a body that passes the limit is too large, or cut", {
  body <- noise(1e5)
  packed <- gzip_bytes(body)
  last <- length(packed)
  for (size in c(0, 1, 5e4, 1e5 - 1, 1e5 + 1)) {
    states <- c(packed[seq_len(last - 4L)], four_bytes(size))
    for (limit in c(1, 65535, 65536, 99999)) {
      got <- unpack(states, max_response_size = limit)
      expect_identical(got, "decoded-bytes", label = paste(size, limit))
    }
    expect_identical(unpack(states, max_response_size = 1e5), "content-coding")
  }
})

# When a wrong sum comes at the end of a full step, the reader is called again,
# and takes bytes that follow for another sum: the next four from R 4.6 on, and
# the four after those before that. If they are right, R goes on to the next
# member from 4.6 on.
test_that("a body can't go on after a wrong sum", {
  skip_on_cran()
  mock_answers("127.0.0.1")
  more <- gzip_bytes(noise(100L))
  for (size in c(32768, 65535, 65536, 98304, 131072)) {
    body <- noise(size)
    packed <- gzip_bytes(body)
    end <- length(packed) - 8L
    both <- c(more[seq_len(length(more) - 4L)], four_bytes(size + 100))
    for (wrong in c(marks[1L], list(as.raw(1:4)))) {
      wire <- c(packed[seq_len(end)], wrong, packed[-seq_len(end)], both)
      expect_identical(unpack(wire), "content-coding", label = size)
      policy <- coded_policy(max_response_size = size + 9, truncate_body = TRUE)
      local_fake_transfer(coded_script(wire))
      r <- ssrf_fetch(coded_hop(policy))
      expect_identical(ending(r), "content-coding", label = size)
    }
    # The body's own sum, or the mark, would be next.
    for (extra in list(raw(4), raw(8), packed[-seq_len(end)])) {
      wire <- c(packed[seq_len(end)], extra, packed[-seq_len(end)])
      expect_identical(unpack(wire), "content-coding", label = size)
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
  skip_on_cran()
  short <- lapply(1:4, function(i) noise(100L)[(i * 10) + seq_len(i)])
  bodies <- c(list(charToRaw(strrep("flip any bit of this. ", 8L))), short)
  for (body in bodies) {
    packed <- gzip_bytes(body)
    ignored <- integer()
    wrong <- integer()
    for (at in seq_along(packed)) {
      for (bit in 0:7) {
        got <- unpack(flip(packed, at, bitwShiftL(1L, bit)))
        if (identical(got, body)) {
          ignored <- c(ignored, at)
        } else if (!identical(got, "content-coding")) {
          wrong <- c(wrong, at)
        }
      }
    }
    expect_identical(wrong, integer())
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

# The line as another language may word it: a machine has few of R's installed,
# and there may be more. Something else is printed right before it, once with no
# end of line, and is not taken for a part of it.
test_that("the wording of R's line does not matter", {
  body <- noise(1000L)
  packed <- gzip_bytes(body)
  bad <- flip(packed, length(packed) - 4L)
  check <- function(before, between, after, text) {
    local_crc_words(before, between, after)
    local_other_text(text, at = 1L)
    printed <- capture.output(type = "message", got <- unpack(packed))
    expect_identical(got, body, label = before)
    expect_identical(printed, "released handle 10", label = before)
    expect_identical(unpack(bad), "content-coding", label = before)
  }
  for (text in c("released handle 10\n", "released handle 10")) {
    check("crc error ", " ", "\n", text)
    check("Checksummenfehler ", " ", "\n", text)
    check("crc\u9519\u8bef", "", "\n", text)
    check("crc \u30a8\u30e9\u30fc ", " ", " \n", text)
    check("suma kontrolna ", ", a nie ", ".\n", text)
  }
})

# A finalizer can print during any step, even R's own line about another body.
test_that("what else is printed changes nothing", {
  skip_on_cran()
  mock_answers("127.0.0.1")
  body <- noise(70000)
  packed <- gzip_bytes(body)
  bad <- flip(packed, length(packed) - 4L)
  con <- gzcon(rawConnection(bad))
  line <- capture.output(type = "message", {
    invisible(readBin(con, "raw", 1e5))
  })
  close(con)
  expect_length(line, 1L)
  policy <- coded_policy(max_response_size = 66000, truncate_body = TRUE)
  local_fake_transfer(coded_script(packed))
  check <- function(text, at) {
    calls <- local_other_text(text, at)
    label <- paste(text, toString(at))
    printed <- capture.output(type = "message", got <- unpack(packed))
    expect_identical(got, body, label = label)
    # Two to learn how R words its line, and two for each reading.
    expect_identical(calls$n, 6L)
    if (length(at) && startsWith(text, "closed")) {
      expect_identical(printed, "closed", label = label)
    }
    capture.output(type = "message", {
      calls$n <- 0L
      cut <- ssrf_fetch(coded_hop(policy))
      calls$n <- 0L
      refused <- unpack(bad)
    })
    expect_identical(cut$body, body[1:66000], label = label)
    expect_identical(refused, "content-coding", label = label)
  }
  for (text in c("closed", "closed\n", line, paste0(line, "\n"))) {
    for (at in list(1L, 2L, 3L, 4L, 5L, 6L, NULL)) {
      check(text, at)
    }
  }
})

# R runs finalizers in the middle of a step, when it needs memory. A warning of
# R's own says that something else follows a member, and one of theirs doesn't.
test_that("a finalizer that runs during a step does no harm", {
  skip_on_cran()
  withr::local_options(warn = -1)
  read <- read_quietly
  local_mocked_bindings(read_quietly = function(unpacker, n) {
    con <- unpacker$con
    on.exit(unpacker$con <- con)
    # What the step does first is to look for the connection.
    delayedAssign("con", assign.env = unpacker, {
      reg.finalizer(new.env(), function(handle) {
        message("handle released")
        warning("a handle was left open")
      })
      gc()
      con
    })
    read(unpacker, n)
  })
  packed <- gzip_bytes(charToRaw("hello"))
  printed <- capture.output(type = "message", got <- unpack(packed))
  expect_identical(got, charToRaw("hello"))
  expect_identical(unique(printed), "handle released")
})

test_that("a user's message stream gets everything else, and is put back", {
  mine <- rawConnection(raw(), "wb")
  withr::defer(close(mine))
  sink(mine, type = "message")
  withr::defer(sink(type = "message"), priority = "first")
  before <- sink.number(type = "message")
  packed <- gzip_bytes(raw(10))
  said <- "caf\xe9 closed\nCRC check passed\nand more"
  # In the first step of the first body.
  local_other_text(said, at = 3L)
  got <- unpack(packed)
  bad <- unpack(flip(packed, length(packed) - 4L))
  after <- sink.number(type = "message")
  sink(type = "message")
  expect_identical(got, raw(10))
  expect_identical(bad, "content-coding")
  expect_identical(after, before)
  expect_identical(rawConnectionValue(mine), charToRaw(said))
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
    unpacker <- new_unpacker(packed)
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
  for (case in if (on_cran()) accepted[c(1L, 8L)] else accepted) {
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
  # Two layers, a bare `br` and a coding in Transfer-Encoding.
  for (case in if (on_cran()) refused[c(3L, 6L, 16L)] else refused) {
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
    expect_identical(hop$state$status, 200L)
  }
  # A coding ssrfr doesn't take ends the transfer at the first body byte.
  fake <- local_fake_transfer(coded_script(as.list(packed), field("br")))
  ssrf_fetch(coded_hop())
  expect_false(fake$delivery)
})

test_that("a coding on a response with no body is not consulted", {
  skip_on_cran()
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
  skip_on_cran()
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

# --- the status of a body that isn't read (§6.6, #40) -------------------------

# Bodies ssrfr gives up on, one for each way it does: `body`, its header
# `fields`, and the `check` it ends at when max_response_size is 10.
unread_bodies <- function() {
  packed <- gzip_bytes(raw(10))
  gzip <- "Content-Encoding: gzip\r\n"
  list(
    unknown = list(packed, "Content-Encoding: br\r\n", "content-coding"),
    twice = list(packed, "Content-Encoding: gzip, gzip\r\n", "content-coding"),
    damaged = list(flip(packed, length(packed) - 4L), gzip, "content-coding"),
    cut = list(packed[-length(packed)], gzip, "content-coding"),
    wire = list(empty_blocks(66000), gzip, "compressed-bytes")
  )
}

test_that("a body that isn't read leaves its response's status", {
  skip_on_cran()
  mock_answers("127.0.0.1")
  policy <- coded_policy(max_response_size = 10)
  bodies <- unread_bodies()
  for (case in names(bodies)) {
    body <- bodies[[case]]
    for (status in c(200L, 302L, 404L, 500L)) {
      label <- paste(case, status)
      local_fake_transfer(coded_script(
        body[[1L]],
        paste0(body[[2L]], "Location: http://b.example.invalid/\r\n"),
        status = status
      ))
      hop <- coded_hop(policy)
      r <- ssrf_fetch(hop)
      expect_s3_class(r, "ssrfr_failure")
      expect_identical(r$detail$check, body[[3L]], label = label)
      expect_identical(r$detail$status, status, label = label)
      expect_identical(hop$state$status, status, label = label)
      expect_identical(ssrf_hop_record(hop, r)$status, status, label = label)
      expect_null(r$detail$observed_bytes)
      # It is no response, and a 3xx's target is not there to follow.
      expect_false(hop$state$fetched)
      expect_null(hop$state$location)
      expect_null(hop$state$location_count)
      expect_error(
        ssrf_prepare_hop("http://b.example.invalid/", policy, from = hop),
        class = "ssrfr_error_invalid_from"
      )
      expect_false(any(grepl("b.example", capture.output(print(r)))))
    }
  }
})

test_that("such a status is there only when libcurl and the header agree", {
  skip_on_cran()
  mock_answers("127.0.0.1")
  policy <- coded_policy(max_response_size = 10)
  bodies <- unread_bodies()
  fetch <- function(body, fields, reported = 404L) {
    script <- coded_script(body[[1L]], paste0(body[[2L]], fields), 404L)
    script$status <- reported
    local_fake_transfer(script)
    hop <- coded_hop(policy)
    r <- ssrf_fetch(hop)
    expect_identical(r$detail$status, hop$state$status)
    r
  }
  # A gzip body whose transfer ends is unpacked only for a response, which one
  # with two statuses is not.
  want <- c(
    unknown = "content-coding",
    twice = "content-coding",
    damaged = "header",
    cut = "header",
    wire = "compressed-bytes"
  )
  for (case in names(bodies)) {
    for (reported in c(0L, 500L)) {
      r <- fetch(bodies[[case]], "", reported)
      expect_identical(r$detail$check, want[[case]], label = case)
      expect_null(r$detail$status, label = case)
    }
    # A header whose fields don't parse.
    r <- fetch(bodies[[case]], "no field\r\n")
    expect_identical(r$cause, "protocol-error", label = case)
    expect_identical(r$detail$check, "header", label = case)
    expect_null(r$detail$status, label = case)
  }
})

test_that("a real server's 404 stays one when its body isn't read", {
  skip_on_cran()
  mock_answers("127.0.0.1")
  bodies <- unread_bodies()
  for (case in names(bodies)) {
    body <- bodies[[case]]
    server <- local_raw_server(c(
      wire(
        "HTTP/1.1 103 Early Hints\r\n\r\n",
        "HTTP/1.1 404 Not Found\r\n",
        body[[2L]],
        "Content-Length: ",
        length(body[[1L]]),
        "\r\nConnection: close\r\n\r\n"
      ),
      body[[1L]]
    ))
    policy <- coded_policy(server$port, max_response_size = 10)
    r <- guarded_get(pinned_url(server$port), policy)
    expect_identical(r$detail$check, body[[3L]], label = case)
    expect_identical(r$detail$status, 404L, label = case)
    expect_identical(attr(r, "binding")$state$status, 404L, label = case)
  }
})

# A body that unpacks to more than max_response_size is that failure, or that
# cut, whether its download ended or stopped at the limit on the wire.
test_that("a body too large is so by its decoded bytes", {
  skip_on_cran()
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
  skip_on_cran()
  mock_answers("127.0.0.1")
  before <- open_connections()
  clock <- local_step_clock()
  # Ten full steps of a second each, and one for the byte that is left. The
  # second reading takes eleven as well.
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

  # The step that ends the second reading ends in time or it doesn't, and so do
  # those before it.
  for (budget in c(11, 12, 21:23)) {
    clock$at <- 0
    clock$steps <- 0L
    r <- ssrf_fetch(coded_hop(coded_policy(total_timeout = budget)))
    expect_identical(ending(r), if (budget > 22) "response" else "total")
    expect_identical(clock$steps, as.integer(min(budget, 22)))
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
  policy <- coded_policy(total_timeout = 26, max_redirects = 1)
  r <- ssrf_fetch_chain("http://a.example.invalid/", policy, request = list())
  expect_identical(r$cause, "timeout")
  expect_identical(clock$at, 26)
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
  # bodies takes 22 steps.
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
  expect_identical(clock$steps, 66L)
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
  # The turn of the long one's that it runs out in, and not all 22 steps.
  expect_lt(hops$short$state$elapsed, 10)
  expect_identical(clock$steps, 44L)
})

# §6.6: the first limit reached names the cause, though the time runs out
# before the body's turn to be unpacked comes.
test_that("a body too large on the wire stays so when its time runs out", {
  mock_answers("127.0.0.1")
  clock <- local_step_clock()
  local_fake_transfer(function(opts, i) {
    long <- startsWith(opts$url, "http://long")
    coded_script(if (long) gzip_bytes(raw(655361)) else empty_blocks(66000))
  })
  for (truncate in c(FALSE, TRUE)) {
    over <- coded_policy(
      max_response_size = 10,
      total_timeout = 6,
      truncate_body = truncate
    )
    hops <- list(
      long = coded_hop(coded_policy(total_timeout = 100), "long"),
      over = coded_hop(over, "over")
    )
    results <- ssrf_fetch_batch(hops, 2)
    expect_identical(ending(results$long), "response")
    expect_identical(results$over$cause, "response-too-large")
    expect_identical(results$over$detail$check, "compressed-bytes")
    expect_identical(results$over$detail$status, 200L)
    # It did run out of time.
    expect_gte(hops$over$state$elapsed, 6)
  }
})

test_that("a reader closes what it holds when half of it is closed", {
  skip_on_cran()
  before <- open_connections()
  unpacker <- new_unpacker(gzip_bytes(raw(1000)))
  close(unpacker$con)
  expect_error(close_unpacker(unpacker))
  expect_identical(open_connections(), before)
})

test_that("a reader that can't be closed leaves no transfer open", {
  mock_answers("127.0.0.1")
  clock <- local_step_clock()
  fake <- local_fake_transfer(function(opts, i) {
    coded_script(gzip_bytes(raw(655361)), waits = if (i == 1L) 1L else 1000L)
  })
  drop <- close_unpacker
  local_mocked_bindings(
    unpacker_read = function(...) {
      clock$at <- 5
      stop("a defect")
    },
    close_unpacker = function(unpacker) {
      drop(unpacker)
      stop("already closed")
    }
  )
  hops <- list(coded_hop(), coded_hop(), coded_hop())
  # The second error comes while R leaves the call for the first.
  try(try(ssrf_fetch_batch(hops, 3), silent = TRUE), silent = TRUE)
  expect_identical(fake$most_open, 3L)
  expect_identical(fake$open, integer())
  # Every clock was stopped, too.
  for (hop in hops) {
    expect_identical(hop$state$elapsed, 5)
  }
})

test_that("a damaged body ends its own hop only, alone and in a batch", {
  skip_on_cran()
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
  skip_on_cran()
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
  skip_on_cran()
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
  skip_on_cran()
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
  skip_on_cran()
  mock_answers("127.0.0.1")
  statuses <- c(200L, 404L, 503L, 200L)
  # Made here: packing takes a connection too.
  scripts <- lapply(statuses, function(status) {
    coded_script(gzip_bytes(raw(10)), status = status)
  })
  local_fake_transfer(function(opts, i) scripts[[i]])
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
  small <- ssrf_fetch(tiny)
  # testthat may need a connection to compare with.
  lapply(taken, close)
  taken <- list()
  expect_identical(small$detail$check, "compressed-bytes")
  failed <- list(none, one, again)
  for (i in seq_along(failed)) {
    expect_identical(failed[[i]]$cause, "protocol-error")
    expect_identical(failed[[i]]$detail$check, "unpack-error")
    expect_identical(failed[[i]]$detail$status, statuses[[i]])
    expect_identical(hops[[i]]$state$status, statuses[[i]])
  }
  expect_identical(two$body, raw(10))
})

# Without R's line no body could be shown to be whole. What else was printed is
# not lost.
test_that("nor is a reader that doesn't say which sum it computed", {
  skip_on_cran()
  mock_answers("127.0.0.1")
  local_fake_transfer(coded_script(gzip_bytes(raw(10))))
  hop <- coded_hop()
  before <- open_connections()
  local_mocked_bindings(unpacker_said = function(unpacker) "handle released\n")
  printed <- capture.output(type = "message", r <- ssrf_fetch(hop))
  expect_identical(printed, rep("handle released", 2L))
  expect_identical(r$cause, "protocol-error")
  expect_identical(r$detail$check, "unpack-error")
  expect_identical(open_connections(), before)
})

# The failures above are the only ones of ssrfr's own that are an outcome. A
# defect ends the call, a batch's too, as it does without a coding (§2.7).
test_that("any other error of R's is not taken for a lack of connections", {
  skip_on_cran()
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
  skip_on_cran()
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
  skip_on_cran()
  mock_answers("127.0.0.1")
  local_fake_transfer(coded_script(gzip_bytes(raw(655361))))
  read <- unpacker_read
  steps <- new.env(parent = emptyenv())
  # In the first reading and in the second.
  for (at in c(3L, 14L)) {
    steps$n <- 0L
    local_mocked_bindings(unpacker_read = function(unpacker, n) {
      steps$n <- steps$n + 1L
      if (steps$n == at) {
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
      steps$n <- 0L
      got <- tryCatch(fetch[[i]](), interrupt = function(cnd) "interrupted")
      expect_identical(got, "interrupted")
      expect_identical(open_connections(), before)
      expect_false(hops[[i]]$state$fetchable)
      expect_false(hops[[i]]$state$fetched)
    }
  }
})

# --- what the private readers see (§6.9, §6.10) -------------------------------

test_that("observations count unpacked bytes, never packed ones", {
  skip_on_cran()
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

  # Nor is a full step, when R complained in it.
  full <- gzip_bytes(noise(131072))
  damaged <- row(coded_script(flip(full, length(full) - 4L)))
  expect_identical(damaged$observed, 131072)
  expect_identical(damaged$retained, 65536)

  # A body that stopped at the limit on the wire counts for all it decoded to.
  pieces <- list(
    c(gzip_plain_header, as.raw(0L), stored_block(noise(100L))[-1L]),
    empty_blocks(80000)[-(1:10)]
  )
  stopped <- row(coded_script(pieces), coded_policy(max_response_size = 1000))
  expect_identical(stopped$check, "compressed-bytes")
  expect_identical(stopped$observed, 100)
  expect_identical(stopped$retained, 100)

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
  skip_on_cran()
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

  # A block that breaks off four bytes before the end of a step goes on with the
  # sum, and not with a mark.
  block <- c(stored_block(body[1:100]), stored_block(body[101:65532], 65535))
  block[[1L]] <- as.raw(0L)
  sum <- as.raw(1:4)
  broken <- coded_script(c(gzip_plain_header, block, sum, four_bytes(65536)))
  prefix <- capture(broken)$failure_prefix
  expect_identical(prefix$bytes, c(body[1:65532], sum))
  expect_identical(prefix$source_bytes, 65536)
  expect_identical(prefix$extent, "incomplete")
  local_fake_transfer(broken)
  seen <- ssrf_fetch_diagnostic(coded_hop())$observations$attempts[[1L]]
  expect_identical(seen$observed, 65540)
  expect_identical(seen$retained, 65536)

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

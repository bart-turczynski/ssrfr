# Unpacking a gzip body (ssrfr-v1.md §5.3, §14; ADR 0010). libcurl hands every
# body over as the server sent it, because decoding it there could not be
# stopped: a few KB compressed several times over kept libcurl busy long past
# total_timeout. ssrfr takes one layer of gzip and unpacks it here in steps of
# at most `unpack_step_size` bytes, once the transfer has ended. The engine
# checks the time before each step (unpack_step(), R/engine.R), and
# attempt_address_take() (R/fetch.R) the size after it.
#
# The reader is base R's gzcon(). It is used within these bounds, each with a
# reason in design/evidence/2026-12-25-gzip-reader.txt:
#
#   it never reads the header the body begins with. Before R 4.6, gzcon()
#       reads a file name or a comment that never ends without end itself;
#   it leaves the size to its caller;
#   it says nothing about a body that breaks off or makes no sense, and
#       reports a wrong CRC only as a line on R's message stream. So a body is
#       read twice. The first reading is of what the server sent, and all that
#       ssrfr keeps, counts or hands on comes from it. The second has a mark
#       in place of the CRC (gzip_mark()), and its bytes are thrown away. If
#       the data ends where it should, R then prints the mark and the CRC it
#       computed. A body is accepted on that line, never for want of a
#       complaint (unpacker_confirm()).
#
# Why that line proves it: R read the four bytes of the mark where the data
# ends. They are the mark itself, or the server sent the same four earlier in
# the body. Then the data ends there in the first reading too, R prints the same
# line in it, and the body is refused. So no server can use a mark it knows.
#
# memDecompress() is not used: given a body that breaks off, it can run
# without end.

# The decoded bytes one step asks for.
unpack_step_size <- 65536L

# The most bytes a packed body may have on the wire: what zlib's own bound
# gives for a body of max_response_size under its most wasteful settings, plus
# room for the member's header. A body that unpacks to max_response_size or
# less is hardly ever larger: its server would have to flush every few bytes.
packed_limit <- function(max_response_size) {
  max_response_size + max_response_size / 8 + max_response_size / 64 + 65536
}

# How a gzip member begins (RFC 1952 §2.3.1): two magic bytes, then the only
# compression method there is.
gzip_magic <- as.raw(c(0x1f, 0x8b, 0x08))

# The header gzcon() is given in place of the server's: no flags, no time.
gzip_plain_header <- c(gzip_magic, raw(6), as.raw(0xff))

# What the second reading has in place of the CRC `crc`: four bytes that R
# prints as `a0000000`, or `b0000000` when that is the CRC. Any others would do
# that have these properties:
#
#   no part they begin with is also a part they end with, so four bytes that
#       begin in the data and end in the mark are never the mark;
#   the first digit is no f: when the input ends in a CRC, R prints one that
#       begins with it;
#   all the others are zeros. Some languages have nothing between the two sums R
#       prints. It prints none with a zero in front, so the text of a mark and a
#       CRC can't be that of two other sums.
gzip_mark <- function(crc) {
  mark <- as.raw(c(0L, 0L, 0L, 0xa0))
  if (identical(crc, mark)) as.raw(c(0L, 0L, 0L, 0xb0)) else mark
}

# How R prints the four bytes of a CRC.
crc_text <- function(bytes) {
  sub("^0+(?=.)", "", paste(rev(bytes), collapse = ""), perl = TRUE)
}

# Where the deflate data of `wire` starts, or NULL when it doesn't begin with
# a whole gzip header that leaves room for any data and the 8 bytes after it.
# A flag RFC 1952 reserves is refused, as it says. The header's own CRC is
# skipped: nothing the header says is used.
gzip_data_start <- function(wire) {
  size <- length(wire)
  if (size < 18L || !identical(wire[1:3], gzip_magic)) {
    return(NULL)
  }
  flags <- as.integer(wire[[4L]])
  if (flags >= 0x20L) {
    return(NULL)
  }
  at <- 11
  if (bitwAnd(flags, 0x04L)) {
    # An extra field: its length in two bytes, then that many.
    at <- at + 2 + sum(as.integer(wire[11:12]) * c(1, 256))
  }
  if (bitwAnd(flags, 0x08L)) {
    at <- gzip_text_end(wire, at)
  }
  if (bitwAnd(flags, 0x10L)) {
    at <- gzip_text_end(wire, at)
  }
  if (bitwAnd(flags, 0x02L)) {
    at <- at + 2
  }
  # The shortest deflate data is 2 bytes.
  if (at + 9 <= size) at
}

# The position after the zero byte that ends the file name or the comment
# starting at `at`, or Inf when none does. It looks at `piece` bytes at a time:
# grepRaw() takes no vector of 2^31 bytes or more.
gzip_text_end <- function(wire, at, piece = 65536) {
  while (at <= length(wire)) {
    to <- min(at + piece - 1, length(wire))
    end <- grepRaw(as.raw(0L), wire[at:to], fixed = TRUE)
    if (length(end)) {
      return(at + end)
    }
    at <- to + 1
  }
  Inf
}

# A reader of `wire`, a packed body, or NULL when it isn't gzip. It holds two
# connections until close_unpacker(). When R can't give it what it needs, the
# error is `ssrfr_no_reader`. Its parts:
#
#   con         gzcon()'s, over the body
#   held        where R's message stream goes during a step
#   heard       how many bytes of `held` were read
#   wire        the body, until the second reading has it
#   start       where its deflate data starts
#   size        the size its last four bytes state, modulo 2^32
#   mark        its gzip_mark()
#   line        a pattern for any line of R's about a CRC
#   own         that line with the mark and the CRC the body states
#   right       the same from the mark on, which is all that is certain of it
#               (unpacker_learn_words())
#   bytes       how many bytes this reading has decoded
#   waiting     the last of them, when it isn't known yet that they are good
#   complained  whether R complained of a CRC, or something else did in the same
#               words, or R warned of what follows a member
#   cut         whether the first reading ended past the limit
#   goal        the bytes it decoded, NULL until it has ended
new_unpacker <- function(wire) {
  start <- gzip_data_start(wire)
  if (is.null(start)) {
    return(NULL)
  }
  unpacker <- new.env(parent = emptyenv())
  open <- FALSE
  on.exit(if (!open) close_unpacker(unpacker))
  unpacker$held <- open_raw_connection(raw(), "wb")
  unpacker$heard <- 0
  end <- length(wire) - 8
  crc <- wire[end + 1:4]
  unpacker$size <- sum(as.integer(wire[end + 5:8]) * 256^(0:3))
  unpacker$mark <- gzip_mark(crc)
  words <- unpacker_learn_words(unpacker)
  unpacker$line <- paste0("\\Q", words, "\\E", collapse = "[0-9a-f]+")
  unpacker$own <- crc_line(words, unpacker$mark, crc)
  unpacker$right <- crc_line(c("", words[-1L]), unpacker$mark, crc)
  unpacker$complained <- FALSE
  unpacker$cut <- FALSE
  # The plain header goes right before the data, over the end of the server's,
  # and the reader starts there: cutting the server's off would take an index
  # as long as the body, at four bytes for each of its own.
  wire[start - 10:1] <- gzip_plain_header
  unpacker$start <- start
  unpacker$wire <- wire
  unpacker_open(unpacker, wire)
  open <- TRUE
  unpacker
}

# Starts a reading of `wire`, the body or the body with its mark.
unpacker_open <- function(unpacker, wire) {
  unpacker$con <- open_raw_connection(wire, "rb")
  seek(unpacker$con, unpacker$start - 11)
  unpacker$con <- gzcon(unpacker$con)
  unpacker$bytes <- 0
}

# Starts the second reading. The body gets its mark, unless the first reading
# ended past the limit and not at the body's end. The size goes as well: a
# server could make it look like the mark.
unpacker_reopen <- function(unpacker) {
  suspendInterrupts({
    close(unpacker$con)
    unpacker$con <- NULL
    wire <- unpacker$wire
    unpacker$wire <- NULL
    if (!unpacker$cut) {
      wire[length(wire) - 7:0] <- c(unpacker$mark, raw(4))
    }
    unpacker_open(unpacker, wire)
  })
}

# rawConnection(). Its error means that R has no connection left.
open_raw_connection <- function(bytes, open) {
  tryCatch(rawConnection(bytes, open), error = function(cnd) {
    stop_no_reader(conditionMessage(cnd))
  })
}

# Says that R can't unpack, whatever the body. The class is for unpack_step()
# (R/engine.R) to tell this from any other R error by.
stop_no_reader <- function(message) {
  stop(structure(
    list(message = message, call = NULL),
    class = c("ssrfr_no_reader", "error", "condition")
  ))
}

# Closes both connections, the second one also when closing the first fails
# because something else has closed it.
close_unpacker <- function(unpacker) {
  held <- unpacker$held
  con <- unpacker$con
  unpacker$held <- NULL
  unpacker$con <- NULL
  on.exit(if (!is.null(held)) close(held))
  if (!is.null(con)) {
    close(con)
  }
}

# How R words its line about a CRC in this version and in the session's
# language: what comes before the CRC it read, between that and the one it
# computed, and after. In English, `crc error a0000000 0`.
#
# It has the reader end a body of no bytes, whose CRC is 0, with a mark in place
# of that. It does so twice, because a finalizer can print something right
# before the line: R's words are what comes before both.
unpacker_learn_words <- function(unpacker) {
  mark <- gzip_mark(raw(4))
  empty <- c(gzip_plain_header, as.raw(c(0x03, 0x00)), mark)
  said <- character()
  for (i in 1:2) {
    unpacker$con <- open_raw_connection(empty, "rb")
    unpacker$con <- gzcon(unpacker$con)
    read_quietly(unpacker, 1L)
    close(unpacker$con)
    unpacker$con <- NULL
    said[[i]] <- unpacker_said(unpacker)
  }
  form <- paste0("([^\n]*)", crc_text(mark), "([^0\n]*)0([^\n]*\n)")
  found <- regmatches(said, regexec(form, said, perl = TRUE, useBytes = TRUE))
  if (!all(lengths(found))) {
    pass_on(paste(said, collapse = ""))
    stop_no_reader("R's gzip reader does not say which CRC it computed")
  }
  words <- found[[1L]][-1L]
  words[[1L]] <- common_end(words[[1L]], found[[2L]][[2L]])
  own <- crc_line(words, mark, raw(4))
  pass_on(paste(
    sub(own, "", said, fixed = TRUE, useBytes = TRUE),
    collapse = ""
  ))
  words
}

# R's line, in its `words`, about a CRC of the bytes `read` and `computed`.
crc_line <- function(words, read, computed) {
  sums <- c(crc_text(read), crc_text(computed), "")
  paste0(words, sums, collapse = "")
}

# What the texts `a` and `b` both end with, in bytes.
common_end <- function(a, b) {
  a <- rev(charToRaw(a))
  b <- rev(charToRaw(b))
  both <- seq_len(min(length(a), length(b)))
  rawToChar(rev(a[seq_len(sum(cumprod(a[both] == b[both])))]))
}

# One step of a reading, of at most `n` bytes. The answer: the `bytes`; whether
# the reading `ended`, after which it is not to be called again; whether R
# `complained`; and whether it did so in the `right` line, with the mark and the
# CRC the body states.
#
# A line that isn't the right one is no proof of anything: a finalizer may have
# printed it, about a body of its own. A warning is R's own, because R keeps a
# finalizer's from the handlers around the step.
unpacker_read <- function(unpacker, n) {
  step <- read_quietly(unpacker, n)
  unpacker$bytes <- unpacker$bytes + length(step$bytes)
  said <- unpacker_said(unpacker)
  right <- grepl(unpacker$right, said, fixed = TRUE, useBytes = TRUE)
  rest <- if (right) {
    sub(unpacker$own, "", said, fixed = TRUE, useBytes = TRUE)
  } else {
    sub(unpacker$line, "", said, perl = TRUE, useBytes = TRUE)
  }
  pass_on(rest)
  heard <- nchar(rest, type = "bytes") < nchar(said, type = "bytes")
  complained <- step$warned || right || heard
  unpacker$complained <- unpacker$complained || complained
  list(
    bytes = step$bytes,
    ended = step$warned || length(step$bytes) < n,
    complained = complained,
    right = right
  )
}

# One step of the second reading, whose bytes are thrown away: whether it bears
# the first one out, or NA when there is more to read. It does when R prints the
# right line in the step that ends it. When the first was `cut` at the limit, it
# does when it gets as far.
#
# A reader called again after a wrong CRC takes later bytes for another, and may
# go on. That can only happen when the wrong one came at the end of a full step.
# So no step ends here where one of the first reading did: the first is half as
# long. Nor does one end where the first reading ended.
unpacker_confirm <- function(unpacker) {
  if (!is.null(unpacker$wire)) {
    unpacker_reopen(unpacker)
  }
  n <- unpack_step_size
  if (unpacker$bytes == 0) {
    n <- n / 2
  }
  if (unpacker$bytes + n == unpacker$goal) {
    n <- n - 1
  }
  step <- unpacker_read(unpacker, n)
  if (unpacker$cut && unpacker$bytes >= unpacker$goal) {
    TRUE
  } else if (step$ended) {
    step$right
  } else {
    NA
  }
}

# At most `n` bytes from the reader, and whether R `warned`, which it does from
# 4.6 on when something else follows a member. The message stream goes to `held`
# meanwhile, in which no code runs but R's own and finalizers, and then back to
# where it was.
read_quietly <- function(unpacker, n) {
  step <- new.env(parent = emptyenv())
  step$warned <- FALSE
  suspendInterrupts({
    stream <- sink.number(type = "message")
    sink(unpacker$held, type = "message")
    tryCatch(
      withCallingHandlers(
        step$bytes <- readBin(unpacker$con, "raw", n),
        warning = function(cnd) {
          step$warned <- TRUE
          invokeRestart("muffleWarning")
        }
      ),
      finally = restore_message_stream(stream)
    )
  })
  step
}

# Sends R's message stream back to connection number `stream`, which is 2
# when nobody diverts it. A connection closed since then can't have it back.
restore_message_stream <- function(stream) {
  target <- if (stream != 2L) {
    tryCatch(getConnection(stream), error = function(cnd) NULL)
  }
  sink(target, type = "message")
}

# The text held since the last call, "" when there is none.
unpacker_said <- function(unpacker) {
  held <- rawConnectionValue(unpacker$held)
  if (length(held) == unpacker$heard) {
    return("")
  }
  said <- rawToChar(held[(unpacker$heard + 1):length(held)])
  unpacker$heard <- length(held)
  said
}

# Sends `text`, what something other than the reader printed during a step, to
# the message stream as it was printed.
pass_on <- function(text) {
  # Whatever the encoding: "bytes" would be escaped.
  Encoding(text) <- "unknown"
  if (nzchar(text)) {
    cat(text, file = stderr())
  }
}

# One step of unpacking the packed body of `attempt`, and whether there is more
# to do. The first reading takes its bytes as if they were delivered, under the
# same limit and the same count (§6.9). Its steps ask for at most one byte past
# max_response_size, and a body that passes it is not read any further.
#
# The bytes of a step are not taken at once when R complained in it or it was
# the last: a step that shows damage is not accepted (§6.10). They wait until
# more come, as from R 4.6 on they may after a wrong CRC, or until the second
# reading has shown the body to be whole.
attempt_address_unpack <- function(attempt, unpacker, policy) {
  seen <- attempt$seen
  if (is.null(unpacker)) {
    return(attempt_address_give_up(seen, "content-coding"))
  }
  if (!is.null(unpacker$goal)) {
    return(attempt_address_confirm(seen, unpacker, policy))
  }
  left <- policy$max_response_size - unpacker$bytes
  step <- unpacker_read(unpacker, min(unpack_step_size, left + 1))
  count_delivery(attempt$counter, step$bytes)
  if (length(step$bytes)) {
    attempt_address_take_waiting(seen, unpacker, policy)
    unpacker$waiting <- step$bytes
  }
  unpacker$cut <- unpacker$bytes > policy$max_response_size
  if (unpacker$cut || step$ended || step$right) {
    return(attempt_address_read_again(seen, unpacker, policy, step$right))
  }
  if (!step$complained) {
    attempt_address_take_waiting(seen, unpacker, policy)
  }
  TRUE
}

# Whether the body is to be read again, now that the first reading is over. If
# not, what it came to is recorded. `right` says that R printed the right line
# in that reading: then the mark is among the server's own bytes, and something
# follows it.
#
# A body that passed max_response_size, or whose download stopped at
# packed_limit(), was not read to its end, so there is no end to check. The
# record of the stop stands, unless the body passed max_response_size. One that
# did is read again only when R complained: from 4.6 on, R may have gone on
# after a wrong CRC.
attempt_address_read_again <- function(seen, unpacker, policy, right) {
  to_its_end <- !unpacker$cut && is.null(seen$abort)
  if (to_its_end && (right || unpacker$bytes %% 2^32 != unpacker$size)) {
    return(attempt_address_give_up(seen, "content-coding"))
  }
  if (!to_its_end && !unpacker$complained) {
    attempt_address_take_waiting(seen, unpacker, policy)
    return(FALSE)
  }
  if (to_its_end || unpacker$cut) {
    unpacker$goal <- unpacker$bytes
  }
  !is.null(unpacker$goal)
}

# One step of the second reading, and whether there is more to do. What waited
# is taken once the reading has borne out the first.
attempt_address_confirm <- function(seen, unpacker, policy) {
  confirmed <- unpacker_confirm(unpacker)
  if (is.na(confirmed)) {
    return(TRUE)
  }
  if (!confirmed) {
    return(attempt_address_give_up(seen, "content-coding"))
  }
  seen$unpacked <- !unpacker$cut
  attempt_address_take_waiting(seen, unpacker, policy)
  FALSE
}

# Takes the bytes that waited, if any, and answers whether there is room for
# more.
attempt_address_take_waiting <- function(seen, unpacker, policy) {
  waiting <- unpacker$waiting
  unpacker$waiting <- NULL
  is.null(waiting) || attempt_address_take(seen, policy, waiting)
}

# Records that the body can't be unpacked, for `check`, unless the record of a
# stop at packed_limit() is there already. Answers FALSE.
attempt_address_give_up <- function(seen, check) {
  if (is.null(seen$abort)) {
    attempt_address_abort(seen, "protocol-error", check)
  }
  FALSE
}

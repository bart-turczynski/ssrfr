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
#   it reports a wrong CRC only as a line on R's message stream, in the
#       session's language, so each step listens there (unpacker_read());
#   it does not check the size, and before R 4.6 it ignores what follows the
#       first member, so unpacker_whole() does what can be done about both.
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
# starting at `at`, or Inf when none does.
gzip_text_end <- function(wire, at) {
  if (at > length(wire)) {
    return(Inf)
  }
  end <- grepRaw(as.raw(0L), wire, offset = at, fixed = TRUE)
  if (length(end)) end + 1 else Inf
}

# A reader of `wire`, a whole packed body, or NULL when it isn't gzip. It
# holds two connections until close_unpacker(), and fails with
# `ssrfr_no_connection` when they can't be had:
#
#   con     gzcon()'s, over the body
#   held    where R's message stream goes during a step
#   heard   how many bytes of `held` were read
#   bytes   the decoded bytes read so far
#   sum     the CRC the body's last eight bytes state, as R prints it
#   size    the size they state, modulo 2^32
#   joined  whether a second member follows one of that size. A reader that
#           stops after the first (before R 4.6) would find the size right
new_unpacker <- function(wire) {
  start <- gzip_data_start(wire)
  if (is.null(start)) {
    return(NULL)
  }
  size <- wire[length(wire) - 3:0]
  sum <- paste(wire[length(wire) - 4:7], collapse = "")
  unpacker <- new.env(parent = emptyenv())
  unpacker$heard <- 0
  unpacker$bytes <- 0
  unpacker$sum <- sub("^0+(?=.)", "", sum, perl = TRUE)
  unpacker$size <- sum(as.integer(size) * 256^(0:3))
  # 2 bytes of data and the CRC come before the first member's size. What is
  # there before that can look like it: a stored block of 65,535 bytes begins
  # with the size of such a body, and may hold a gzip file.
  again <- grepRaw(c(size, gzip_magic), wire, offset = start + 6, fixed = TRUE)
  unpacker$joined <- length(again) > 0L
  open <- FALSE
  on.exit(if (!open) close_unpacker(unpacker))
  unpacker$held <- open_raw_connection(raw(), "wb")
  # The plain header goes right before the data, over the end of the server's,
  # and the reader starts there: cutting the server's off would take an index
  # as long as the body, at four bytes for each of its own.
  wire[start - 10:1] <- gzip_plain_header
  unpacker$con <- open_raw_connection(wire, "rb")
  seek(unpacker$con, start - 11)
  unpacker$con <- gzcon(unpacker$con)
  open <- TRUE
  unpacker
}

# rawConnection(). Its error means that R has no connection left, and has a
# class for unpack_step() (R/engine.R) to tell it from any other by.
open_raw_connection <- function(bytes, open) {
  tryCatch(rawConnection(bytes, open), error = function(cnd) {
    stop(structure(
      list(message = conditionMessage(cnd), call = NULL),
      class = c("ssrfr_no_connection", "error", "condition")
    ))
  })
}

close_unpacker <- function(unpacker) {
  for (name in c("con", "held")) {
    if (!is.null(unpacker[[name]])) {
      close(unpacker[[name]])
      unpacker[[name]] <- NULL
    }
  }
}

# The next decoded bytes, at most `n`: a list of the `bytes`, `ended`, whether
# they are the last, and `damaged`, whether the reader found the body damaged.
# Not to be called again once either is TRUE.
#
# R's reader compares the CRC, and when it is wrong it says so on R's message
# stream and nowhere else. So the stream goes to `held` while the step
# runs, in which no code but R's own does, and then back to where it was. Any
# other text that landed there, such as a finalizer's, is passed on
# (unpacker_crc_failed()). No body depends on that line to be accepted.
unpacker_read <- function(unpacker, n) {
  step <- new.env(parent = emptyenv())
  step$damaged <- FALSE
  suspendInterrupts({
    stream <- sink.number(type = "message")
    sink(unpacker$held, type = "message")
    tryCatch(
      # From R 4.6 a warning says that something else follows the member.
      withCallingHandlers(
        step$bytes <- readBin(unpacker$con, "raw", n),
        warning = function(cnd) {
          step$damaged <- TRUE
          invokeRestart("muffleWarning")
        }
      ),
      finally = restore_message_stream(stream)
    )
  })
  unpacker$bytes <- unpacker$bytes + length(step$bytes)
  list(
    bytes = step$bytes,
    ended = length(step$bytes) < n,
    damaged = unpacker_crc_failed(unpacker) || step$damaged
  )
}

# Sends R's message stream back to connection number `stream`, which is 2
# when nobody diverts it. A connection closed since then can't have it back.
restore_message_stream <- function(stream) {
  target <- if (stream != 2L) {
    tryCatch(getConnection(stream), error = function(cnd) NULL)
  }
  sink(target, type = "message")
}

# A pattern for R's line about a wrong CRC, `crc error 77badf5c 77bade5c` in
# English, in any language R may be speaking: the CRC `sum` the body states and
# the one its bytes have, both at the end of the line. A body that has more
# after its member states another than R has read, so the words count too.
crc_line <- function(sum) {
  line <- c(
    # Every translation R ships but one, German having a word of its own.
    "(?:crc|checksummenfehler)[^\n]* [0-9a-f]+ [0-9a-f]+",
    # The Chinese one, which has no spaces.
    "crc[^ -~\n]+[0-9a-f]+",
    # One it may ship yet.
    paste0("(?: |[^ -~])", sum, " ?[0-9a-f]+")
  )
  paste0("(?im)^[^\n]*(?:", paste(line, collapse = "|"), ") ?$\n?")
}

# Whether R's reader reported a wrong CRC since the last call. Everything else
# held is passed on to the message stream, as it was.
unpacker_crc_failed <- function(unpacker) {
  held <- rawConnectionValue(unpacker$held)
  if (length(held) == unpacker$heard) {
    return(FALSE)
  }
  text <- rawToChar(held[(unpacker$heard + 1):length(held)])
  unpacker$heard <- length(held)
  line <- crc_line(unpacker$sum)
  rest <- gsub(line, "", text, perl = TRUE, useBytes = TRUE)
  # As it was printed, whatever the encoding: "bytes" would be escaped.
  Encoding(rest) <- "unknown"
  if (nzchar(rest)) {
    cat(rest, file = stderr())
  }
  nchar(rest, type = "bytes") < nchar(text, type = "bytes")
}

# Whether the decoded bytes, all of them read, are those of the whole body: as
# many as it states, in one member, and with the CRC of no bytes when there are
# none. A body that breaks off, that has more members or that has other bytes
# after the last fails one of these, but for a few cases R's reader gives no
# sign of (ADR 0010, item 7). None of them changes the decoded bytes.
unpacker_whole <- function(unpacker) {
  unpacker$bytes %% 2^32 == unpacker$size &&
    !unpacker$joined &&
    (unpacker$bytes > 0 || unpacker$sum == "0")
}

# One step of unpacking the packed body of `attempt`: reads the next decoded
# bytes and takes them as if they were delivered, under the same limit and the
# same count (§6.9). Answers whether there is more to unpack. A step asks for at
# most one byte past max_response_size, so no more is ever unpacked. A body
# found damaged is `content-coding`, and its last step is not accepted. One
# whose download stopped at packed_limit() has no end to check: whatever is
# wrong with it, the record of that stop stands unless it passes
# max_response_size.
attempt_address_unpack <- function(attempt, unpacker, policy) {
  seen <- attempt$seen
  if (is.null(unpacker)) {
    return(attempt_address_damaged(seen))
  }
  left <- policy$max_response_size - seen$body$bytes
  step <- unpacker_read(unpacker, min(unpack_step_size, left + 1))
  count_delivery(attempt$counter, step$bytes)
  if (step$damaged) {
    return(attempt_address_damaged(seen))
  }
  if (step$ended && is.null(seen$abort)) {
    if (!unpacker_whole(unpacker)) {
      return(attempt_address_damaged(seen))
    }
    seen$unpacked <- TRUE
  }
  if (!length(step$bytes)) {
    return(FALSE)
  }
  attempt_address_take(seen, policy, step$bytes) && !step$ended
}

attempt_address_damaged <- function(seen) {
  if (is.null(seen$abort)) {
    attempt_address_abort(seen, "protocol-error", "content-coding")
  } else {
    FALSE
  }
}

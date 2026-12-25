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
#   it says nothing about a body that breaks off or makes no sense, and
#       reports a wrong CRC only as a line on R's message stream. So it is
#       given each body without its last eight bytes, the CRC and the size:
#       where it finds the end of the data, and there alone, it then prints the
#       CRC it computed, which unpacker_line() reads. A body is accepted on that
#       line and never for want of a complaint;
#   it leaves the size to its caller (unpacker_read()).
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
# `ssrfr_no_reader` when R can't give it what it needs:
#
#   con     gzcon()'s, over the body without its last eight bytes
#   held    where R's message stream goes during a step
#   heard   how many bytes of `held` were read
#   bytes   the decoded bytes read so far
#   size    the size the body's last four bytes state, modulo 2^32
#   line    a pattern for R's line about a CRC (unpacker_learn_line())
#   right   that line when the CRC is the one the body states
new_unpacker <- function(wire) {
  start <- gzip_data_start(wire)
  if (is.null(start)) {
    return(NULL)
  }
  end <- length(wire) - 8L
  sum <- paste(wire[end + 4:1], collapse = "")
  unpacker <- new.env(parent = emptyenv())
  unpacker$bytes <- 0
  unpacker$size <- sum(as.integer(wire[end + 5:8]) * 256^(0:3))
  open <- FALSE
  on.exit(if (!open) close_unpacker(unpacker))
  unpacker$held <- open_raw_connection(raw(), "wb")
  unpacker$heard <- 0
  unpacker_learn_line(unpacker, sub("^0+(?=.)", "", sum, perl = TRUE))
  # The plain header goes right before the data, over the end of the server's,
  # and the reader starts there: cutting the server's off would take an index
  # as long as the body, at four bytes for each of its own. An assignment to
  # length(wire) can copy the body twice.
  wire <- `length<-`(wire, end)
  wire[start - 10:1] <- gzip_plain_header
  unpacker$con <- open_raw_connection(wire, "rb")
  seek(unpacker$con, start - 11)
  unpacker$con <- gzcon(unpacker$con)
  open <- TRUE
  unpacker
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

close_unpacker <- function(unpacker) {
  for (name in c("con", "held")) {
    if (!is.null(unpacker[[name]])) {
      close(unpacker[[name]])
      unpacker[[name]] <- NULL
    }
  }
}

# Has the reader end a body of no bytes that has no CRC either, to learn how R
# words its line in this version and in the session's language:
# `crc error fefefeff 0`, in English. The first number is what R makes of a CRC
# that is not there, and the same for every body. The second is the CRC it
# computed, 0 for no bytes; `sum` takes its place in `right`.
unpacker_learn_line <- function(unpacker, sum) {
  empty <- c(gzip_plain_header, as.raw(c(0x03, 0x00)))
  unpacker$con <- gzcon(open_raw_connection(empty, "rb"))
  read_quietly(unpacker, 1L)
  close(unpacker$con)
  unpacker$con <- NULL
  said <- unpacker_said(unpacker)
  form <- "(.*?)([0-9a-f]+)( ?)0( ?\n)"
  at <- regexec(form, said, perl = TRUE, useBytes = TRUE)
  part <- regmatches(said, at)[[1L]]
  if (!length(part)) {
    stop_no_reader("R's gzip reader does not say which CRC it computed")
  }
  hex <- "[0-9a-f]+"
  words <- paste0("\\Q", part[[2L]], "\\E")
  unpacker$line <- paste0(words, hex, part[[4L]], hex, part[[5L]])
  unpacker$right <- paste0(part[[2L]], part[[3L]], part[[4L]], sum, part[[5L]])
  pass_on_rest(said, unpacker$line)
}

# The next decoded bytes, at most `n`: a list of the `bytes`, `ended`, whether
# there are no more, `whole`, whether the body is then shown to be whole, and
# `damaged`, whether it is known not to be. Not to be called again after `ended`
# or `damaged`. A body that breaks off or stops making sense has `ended` and
# neither of the others. A `whole` one has the CRC and the size its last eight
# bytes state.
unpacker_read <- function(unpacker, n) {
  step <- read_quietly(unpacker, n)
  unpacker$bytes <- unpacker$bytes + length(step$bytes)
  right <- unpacker_line(unpacker)
  whole <- isTRUE(right) &&
    !step$warned &&
    unpacker$bytes %% 2^32 == unpacker$size
  list(
    bytes = step$bytes,
    ended = length(step$bytes) < n || !is.na(right),
    whole = whole,
    damaged = !whole && (step$warned || !is.na(right))
  )
}

# At most `n` bytes from the reader, and whether R `warned`, which it does from
# 4.6 on when something else follows a member. The message stream goes to `held`
# meanwhile, in which no code but R's own runs, and then back to where it was.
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

# Whether R's line about a CRC has the one the body states, or NA when the last
# step printed no such line.
unpacker_line <- function(unpacker) {
  said <- unpacker_said(unpacker)
  if (pass_on_rest(said, unpacker$line)) {
    grepl(unpacker$right, said, fixed = TRUE, useBytes = TRUE)
  } else {
    NA
  }
}

# Whether `said` has a line of the pattern `line`. Everything else in it, such
# as what a finalizer printed, goes to the message stream as it was.
pass_on_rest <- function(said, line) {
  rest <- sub(line, "", said, perl = TRUE, useBytes = TRUE)
  # As it was printed, whatever the encoding: "bytes" would be escaped.
  Encoding(rest) <- "unknown"
  if (nzchar(rest)) {
    cat(rest, file = stderr())
  }
  nchar(rest, type = "bytes") < nchar(said, type = "bytes")
}

# One step of unpacking the packed body of `attempt`: reads the next decoded
# bytes and takes them as if they were delivered, under the same limit and the
# same count (§6.9). Answers whether there is more to unpack. A step asks for at
# most one byte past max_response_size, so no more is ever unpacked. A body not
# shown to be whole is `content-coding`, and its last step is not accepted. One
# whose download stopped at packed_limit() has no end to check: whatever is
# wrong with it, the record of that stop stands unless it passes
# max_response_size.
attempt_address_unpack <- function(attempt, unpacker, policy) {
  seen <- attempt$seen
  if (is.null(unpacker)) {
    return(attempt_address_give_up(seen, "content-coding"))
  }
  left <- policy$max_response_size - seen$body$bytes
  step <- unpacker_read(unpacker, min(unpack_step_size, left + 1))
  count_delivery(attempt$counter, step$bytes)
  if (step$damaged || step$ended && !step$whole && is.null(seen$abort)) {
    return(attempt_address_give_up(seen, "content-coding"))
  }
  seen$unpacked <- step$whole && is.null(seen$abort)
  if (!length(step$bytes)) {
    return(FALSE)
  }
  attempt_address_take(seen, policy, step$bytes) && !step$ended
}

# Records that the body can't be unpacked, for `check`, unless the record of a
# stop at packed_limit() is there already. Answers FALSE.
attempt_address_give_up <- function(seen, check) {
  if (is.null(seen$abort)) {
    attempt_address_abort(seen, "protocol-error", check)
  }
  FALSE
}

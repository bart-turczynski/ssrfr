# The response header (ssrfr-v1.md §5.3, §6.6, §12 step 13, §14): the one
# reader of libcurl's header buffer, which holds every header block, interim
# 1xx responses included, then a chunked body's trailer lines. A header is an
# environment made by new_header(). header_read() hands it the buffer each
# time it has grown, and the functions below answer in facts:
#
#   header_final()       the final status line, and whether its block ended
#   header_size()        the bytes and fields the header limits count
#   header_fields()      the final block's fields, ended or not
#   header_response()    the status and fields of an ended final block
#   header_locations()   the Location values among parsed fields
#   header_codings()     the content or transfer codings among parsed fields
#   header_hints_coding()   whether a header that doesn't parse may name one
#   header_is_of()       whether the header holds exactly these bytes
#   status_agrees()      whether libcurl reports the status line's status
#
# "Status line seen" and "block ended" are two facts, and callers differ on
# purpose in which they need. What to do about a fact stays with them:
#
#   header_stop()        a 3xx past the redirect budget is decided at its
#                        status line, ended or not (§12 step 13)
#   on_body, observed_status()   a body's status comes from an ended block
#                        (§5.3, §6.6)
#   attempt_address_response()   a response needs an ended block that parses
#   refused_location_status()    libcurl refused the second Location before
#                        writing it, so the block must not have ended
#   private_extent()     once the transfer ran to its end, with a final status
#                        reported and these bytes measured, a final status
#                        line makes the extent known, and the block's end says
#                        which (§6.10)
#
# Everything is read as bytes, never translated, and no condition quotes them
# (INV-12).

# A header no byte of which has arrived. `bytes` is the buffer last read, NULL
# before the first, and `segments` its header_segments().
new_header <- function() {
  header <- new.env(parent = emptyenv())
  header$bytes <- NULL
  header$segments <- NULL
  header
}

# Reads `buffer`, libcurl's header buffer so far, into `header`. The buffer
# only grows, so one of the length last read is not read again, and one that
# extends the last is segmented on from where that reading stopped, so no line
# that ended is split or classified twice; any other buffer is segmented
# whole. Each growth still compares the bytes held and copies the lines kept,
# and header_size() counts them again: max_header_bytes, which stops the
# transfer, bounds all three. Returns, invisibly, whether it read.
header_read <- function(header, buffer) {
  last <- header$bytes
  if (!is.raw(buffer) || (is.raw(last) && length(buffer) == length(last))) {
    return(invisible(FALSE))
  }
  extends <- length(buffer) > length(last) &&
    identical(buffer[seq_along(last)], last)
  segments <- header_segments(buffer, if (extends) header$segments)
  header$bytes <- buffer
  header$segments <- segments
  invisible(TRUE)
}

# Whether `header` holds exactly the bytes of `buffer`.
header_is_of <- function(header, buffer) {
  identical(header$bytes, buffer)
}

# The header of exactly `buffer`: `header` when it holds those bytes, which
# are then not segmented again, else a new one.
header_of <- function(buffer, header = NULL) {
  if (is.null(header) || !header_is_of(header, buffer)) {
    header <- new_header()
    header_read(header, buffer)
  }
  header
}

# The final response as far as it has arrived: a list of `status`, the status
# of the final status line, one that is not 1xx, and `ended`, whether an empty
# line has ended its block; NULL when no such line has arrived. A final block
# is always the last one: header_segments() reads every line after an ended
# one as a trailer line, and one not yet ended runs to the buffer's end.
header_final <- function(header) {
  blocks <- header$segments$blocks
  last <- length(blocks$status)
  if (!last || blocks$status[[last]] < 200L) {
    return(NULL)
  }
  list(status = blocks$status[[last]], ended = blocks$complete[[last]])
}

# The status of a final block that has ended, or NULL.
header_ended_status <- function(header) {
  final <- header_final(header)
  if (isTRUE(final$ended)) final$status
}

# The size of `header`, the one counting rule the header limits read (§5.3):
# `bytes`, every byte of it, and `fields`, every line but an empty one and the
# status line that opens a header block: every other header line, and every
# trailer line that is not empty. A line is counted by the block before it, so
# a count taken while the buffer arrives and one taken once it is whole agree.
# With `to_status`, only what arrived through the end of the final status
# line, which the caller knows has arrived.
header_size <- function(header, to_status = FALSE) {
  segments <- header$segments
  starts <- segments$blocks$start
  n <- if (to_status) starts[[length(starts)]] else length(segments$lines)
  list(
    bytes = if (n > 0L) segments$ends[[n]] else 0L,
    fields = sum(nzchar(segments$lines[seq_len(n)])) - sum(starts <= n)
  )
}

# The fields of the final block, ended or not: a character vector of values
# named by the lowercase field name, in order. NULL when there is no final
# status line, the buffer holds a NUL byte or a CR that ends no line (RFC 9110
# §5.5), or a line does not read as an HTTP header line. Trailer fields are not
# header fields (RFC 9110 §6.5), so neither a trailer `Location` nor a trailer
# line shaped like a status line reaches the binding.
#
# A field value may carry obs-text (RFC 9110 §5.5), and a translation would
# fail, with a warning quoting every header, Set-Cookie included (INV-12,
# §2.3). A value is kept byte for byte, marked UTF-8 when it is valid UTF-8
# and "bytes" when it is not, so R never re-encodes it.
header_fields <- function(header) {
  bytes <- header$bytes
  after_cr <- bytes[which(bytes == as.raw(0x0d)) + 1L]
  if (
    is.null(header_final(header)) ||
      any(bytes == as.raw(0L)) ||
      # A buffer that ends in a CR has no byte after it yet, which reads as 00.
      !all(after_cr %in% as.raw(c(0x0a, 0x00)))
  ) {
    return(NULL)
  }
  blocks <- header$segments$blocks
  last <- length(blocks$start)
  # The lines after the status line, without the empty one that ended it.
  first <- blocks$start[[last]]
  count <- blocks$end[[last]] - blocks$complete[[last]] - first
  header_fields_parse(header$segments$lines[first + seq_len(count)])
}

# The final response of an ended header: a list of `status` (an integer) and
# `headers` (header_fields()), or NULL when no final block has ended or its
# bytes do not read as HTTP header lines, which is a `protocol-error` (§6.6).
header_response <- function(header) {
  status <- header_ended_status(header)
  headers <- if (!is.null(status)) header_fields(header)
  if (is.null(headers)) NULL else list(status = status, headers = headers)
}

# The values of the Location fields among header_fields()'s `fields`.
header_locations <- function(fields) {
  unname(fields[names(fields) == "location"])
}

# Whether the Content-Length among header_fields()'s `fields` says one thing: a
# number, or the same number several times, in one field or more (RFC 9112
# §6.3). With any other the body has no known end. libcurl refuses those since
# 8.17.0; an older one takes the last number it can read, and a body it cut
# there looks whole (ssrfr#60). A number libcurl can't hold, 2^63 or more, says
# nothing either: it then reads until the connection closes.
header_length_sound <- function(fields) {
  values <- unname(fields[names(fields) == "content-length"])
  number <- "[0-9]+"
  shape <- paste0("^", number, "([ \t]*,[ \t]*", number, ")*$")
  if (!all(grepl(shape, values, useBytes = TRUE))) {
    return(FALSE)
  }
  numbers <- unlist(regmatches(values, gregexpr(number, values)))
  numbers <- unique(sub("^0+(?=[0-9])", "", numbers, perl = TRUE))
  length(numbers) < 2L && all(nchar(numbers) <= 18L)
}

# The codings header_fields()'s `fields` name in `name`, content-encoding (RFC
# 9110 §8.4) or transfer-encoding (RFC 9112 §6.1): lowercase and in order, over
# every such field and every element of its list, without the empty ones, which
# RFC 9110 §5.6.1 has a recipient ignore. An element that is not a token names
# no coding ssrfr knows, so it is "?".
header_codings <- function(fields, name) {
  values <- fields[names(fields) == name]
  codings <- trim_ows(as.character(
    unlist(strsplit(values, ",", fixed = TRUE, useBytes = TRUE))
  ))
  codings <- codings[nzchar(codings)]
  codings[!grepl(http_token, codings, useBytes = TRUE)] <- "?"
  ascii_lower(codings)
}

# Whether `header`, whose fields don't parse, may name a coding of its body: it
# says content-encoding anywhere, or transfer-encoding other than in a line
# `chunked` that is not continued. Its letters are folded as bytes, for it may
# hold any, and the locale has no say in it.
header_hints_coding <- function(header) {
  bytes <- header$bytes
  upper <- bytes >= as.raw(0x41) & bytes <= as.raw(0x5a)
  bytes[upper] <- xor(bytes[upper], as.raw(0x20))
  times <- function(pattern) length(grepRaw(pattern, bytes, all = TRUE))
  chunked <- "transfer-encoding:[ \t]*chunked[ \t]*\r?\n"
  continued <- paste0(chunked, "[ \t]")
  times("content-encoding") > 0L ||
    times("transfer-encoding") > times(chunked) - times(continued)
}

# Whether `reported`, the status libcurl reports, is `status`, a final status
# line's. The status ssrfr records is transport-observed (§2.3), so each
# reader says what a disagreement, FALSE, and no report, NA, mean to it:
# libcurl reports 0 for none, and a transfer in flight has none yet, NULL.
status_agrees <- function(status, reported) {
  if (!is.numeric(reported) || reported == 0) NA else status == reported
}

# --- the segments ------------------------------------------------------------

# A status line (RFC 9112 §4): HTTP-version SP status-code SP [reason].
status_line <- "^HTTP/[^ ]* +([0-9]{3})( |$)"

# The segments of `buffer`, libcurl's header buffer: every header block,
# interim 1xx responses included, each ended by an empty line, then a
# chunked body's trailer lines, which no empty line ends. Only this file reads
# the positions it returns.
#
# A line is classified by the block before it, never by a line after it, so
# it reads the same while the buffer arrives as once it is whole. A status
# line at the start or after an empty line opens a header block, ended or
# not, unless a complete final (non-1xx) block precedes it: libcurl reads no
# header after that, so every line that follows is a trailer line, one shaped
# like a status line included.
#
# Returns a list: `lines` (the buffer's lines, without their line endings,
# a NUL byte read as 0x7f), `ends` (the byte at which each line ends, its
# line ending included: the buffer's length for a last line with no LF),
# `blocks` (a list of four equal-length vectors, one element per header
# block: its `start` and `end` line, its `status`, and `complete`, whether
# an empty line ended it) and `trailers` (the numbers of the lines after the
# complete final block). A line in neither is a stray, which libcurl does not
# write. The list also carries `resume`, where the next reading goes on.
#
# header_read() runs this on every growth of the buffer, inside callbacks with
# interrupts suspended. `from` is this function's reading of an earlier buffer
# that `buffer` extends, or NULL: the lines that reading ended with an LF are
# kept, with the classification it left after them, and only the bytes after
# them are read and classified. So the splitting and classifying of every
# growth together is linear in the last buffer. A last line with no LF
# is read again with the next growth: its bytes, and whether it is empty or a
# status line, may change.
header_segments <- function(buffer, from = NULL) {
  kept <- if (is.null(from)) {
    list(bytes = 0L, count = 0L, state = unclassified)
  } else {
    from$resume
  }
  fresh <- seq_len(length(buffer) - kept$bytes) + kept$bytes
  read <- header_lines(buffer[fresh])
  prior <- seq_len(kept$count)
  lines <- c(from$lines[prior], read$lines)
  ends <- c(from$ends[prior], read$ends + kept$bytes)
  n <- length(lines)
  whole <- if (read$open) n - 1L else n
  state <- classify_lines(kept$state, lines, kept$count + 1L, whole)
  resume <- list(
    bytes = if (whole > 0L) ends[[whole]] else 0L,
    count = whole,
    state = state
  )
  state <- classify_lines(state, lines, whole + 1L, n)
  list(
    lines = lines,
    ends = ends,
    blocks = state$blocks,
    trailers = state$trailers,
    resume = resume
  )
}

# The lines of `bytes`, which start at the start of a line, for
# header_segments(): `lines` without their line endings, a NUL byte read as
# 0x7f, `ends` (the byte of `bytes` at which each ends, its LF included: the
# last byte for a last line with no LF) and `open`, whether the last line
# has no LF.
header_lines <- function(bytes) {
  bytes[bytes == as.raw(0L)] <- as.raw(0x7fL)
  lines <- strsplit(rawToChar(bytes), "\n", fixed = TRUE, useBytes = TRUE)
  lines <- lines[[1L]]
  size <- length(bytes)
  list(
    lines = sub("\r$", "", lines, useBytes = TRUE),
    ends = pmin(cumsum(nchar(lines, type = "bytes") + 1L), size),
    open = size > 0L && bytes[[size]] != as.raw(10L)
  )
}

# The classification of no line: header_segments()'s starting state.
unclassified <- list(
  mode = "start",
  blocks = list(
    start = integer(),
    end = integer(),
    status = integer(),
    complete = logical()
  ),
  trailers = integer()
)

# `state`, the classification of `lines` before line `from`, carried on
# through line `to`. It holds header_segments()'s `blocks` and `trailers`,
# and the `mode` the next line is read in: "start" (the start of the buffer
# or the line after an empty one), "block" (the last block, not yet ended by
# an empty line), "stray" (a stray line, and any up to the next empty line)
# or "trailer" (after the complete final block). Each block's end is looked
# up, never searched for, and each vector grows once a call.
classify_lines <- function(state, lines, from, to) {
  if (from > to) {
    return(state)
  }
  if (state$mode == "trailer") {
    state$trailers <- c(state$trailers, from:to)
    return(state)
  }
  span <- lines[from:to]
  n <- length(span)
  empties <- which(!nzchar(span))
  opens <- grepl(status_line, span, useBytes = TRUE)
  codes <- rep(NA_integer_, n)
  codes[opens] <- as.integer(sub(
    paste0(status_line, ".*$"),
    "\\1",
    span[opens],
    useBytes = TRUE
  ))
  scan <- list(
    n = n,
    skip = from - 1L,
    to = to,
    # The first empty line at or after line i, for i in 1..n+1, or NA.
    next_empty = empties[findInterval(seq_len(n + 1L) - 1L, empties) + 1L],
    opens = opens,
    codes = codes
  )
  classify_lines_walk(state, scan)
}

# classify_lines()'s walk over `scan`, the lines from its `from` through
# `to`, read once: `n` lines after the `skip` before them, the status-line
# `opens` with their `codes`, and each line's `next_empty`. Each block opens
# at a status line in mode "start", and ends at the next empty line, or
# runs on, not yet ended, through `to`; an ended final block turns the rest
# into trailer lines. Returns the state classify_lines() does.
classify_lines_walk <- function(state, scan) {
  n <- scan$n
  skip <- scan$skip
  to <- scan$to
  next_empty <- scan$next_empty
  opens <- scan$opens
  codes <- scan$codes
  blocks <- classify_lines_walk_grow(state$blocks, sum(opens))
  count <- length(state$blocks$start)
  trailers <- state$trailers
  mode <- state$mode
  at <- 1L
  while (at <= n) {
    if (mode == "start" && opens[[at]]) {
      mode <- "block"
      count <- count + 1L
      blocks$start[[count]] <- at + skip
      blocks$status[[count]] <- codes[[at]]
      # The block's end is looked up from the line after its status line.
      at <- at + 1L
    } else if (mode == "start") {
      mode <- "stray"
    }
    ended <- next_empty[[at]]
    if (is.na(ended)) {
      if (mode == "block") {
        blocks$end[[count]] <- to
      }
      break
    }
    if (mode == "block") {
      blocks$end[[count]] <- ended + skip
      blocks$complete[[count]] <- TRUE
      if (blocks$status[[count]] >= 200L) {
        trailers <- c(trailers, seq_len(n - ended) + ended + skip)
        mode <- "trailer"
        break
      }
    }
    mode <- "start"
    at <- ended + 1L
  }
  kept <- seq_len(count)
  list(
    mode = mode,
    blocks = lapply(blocks, `[`, kept),
    trailers = trailers
  )
}

# `blocks`, header_segments()'s blocks, each vector grown by `more` unset
# entries: the room classify_lines_walk() fills, one per status line.
classify_lines_walk_grow <- function(blocks, more) {
  list(
    start = c(blocks$start, integer(more)),
    end = c(blocks$end, integer(more)),
    status = c(blocks$status, integer(more)),
    complete = c(blocks$complete, logical(more))
  )
}

# The field `lines` of a header block as header_fields() returns them, values
# named by lowercase field name and marked by encoding, or NULL when a line is
# not a field line or an obsolete folding of one. A folded field that says where
# the body ends is no field line either: libcurl before 8.18.0 reads its first
# line alone, and so another end than the whole value names (ssrfr#60). Later
# versions join the lines before ssrfr sees them (ssrfr#63).
header_fields_parse <- function(lines) {
  field_line <- paste0("^", http_tchars, ":")
  fields <- character()
  values <- character()
  for (line in lines) {
    if (grepl("^[ \t]", line, useBytes = TRUE) && length(values)) {
      # An obsolete line folding continues the previous field (RFC 9112 §5.2).
      if (fields[length(fields)] %in% framing_fields) {
        return(NULL)
      }
      values[length(values)] <- paste(values[length(values)], trim_ows(line))
      next
    }
    if (!grepl(field_line, line, useBytes = TRUE)) {
      return(NULL)
    }
    fields <- c(fields, ascii_lower(sub(":.*$", "", line, useBytes = TRUE)))
    values <- c(values, trim_ows(sub("^[^:]*:", "", line, useBytes = TRUE)))
  }
  # A folding can leave a space at either end.
  values <- trim_ows(values)
  valid <- validUTF8(values)
  Encoding(values[valid]) <- "UTF-8"
  Encoding(values[!valid]) <- "bytes"
  stats::setNames(values, fields)
}

# The fields that say where a body ends (RFC 9112 §6).
framing_fields <- c("content-length", "transfer-encoding")

# A field value without its leading and trailing whitespace (RFC 9110 §5.5,
# OWS), matched byte by byte.
trim_ows <- function(x) {
  gsub("^[ \t]+|[ \t]+$", "", x, useBytes = TRUE)
}

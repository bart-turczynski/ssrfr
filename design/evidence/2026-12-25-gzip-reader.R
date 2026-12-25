# What base R's gzip readers do with a body a server chose, behind ADR 0010 and
# R/unpack.R (ssrfr-v1.md §5.3, §14; #36): which of them can run without end,
# what each says about a damaged body, and what one bounded step costs.
#
# Needs base R only: it reads R/unpack.R from the repository it is run in, and
# no installed ssrfr. A case that might not end runs in an R process of its
# own, with a limit of 10 seconds and 1 GB of vectors.
#
#   Rscript --vanilla design/evidence/2026-12-25-gzip-reader.R
#
# Captured output, on R 4.1.3 and 4.6.2: 2026-12-25-gzip-reader.txt.

unpack_r <- normalizePath("R/unpack.R")
sys.source(unpack_r, environment())
cat(sprintf(
  "%s | %s | zlib %s | libdeflate %s\n",
  R.version.string,
  R.version$platform,
  extSoftVersion()[["zlib"]],
  # Not reported before R 4.4.
  extSoftVersion()["libdeflate"]
))

gzip_bytes <- function(x) {
  path <- tempfile(fileext = ".gz")
  on.exit(unlink(path))
  con <- gzfile(path, "wb")
  writeBin(x, con)
  close(con)
  readBin(path, "raw", file.size(path))
}

# Runs `code` in its own R process and prints how it ended.
alone <- function(what, code) {
  file <- tempfile(fileext = ".R")
  on.exit(unlink(file))
  writeLines(code, file)
  seconds <- system.time(suppressWarnings(
    status <- system2(
      file.path(R.home("bin"), "Rscript"),
      c("--vanilla", shQuote(file)),
      stdout = FALSE,
      stderr = FALSE,
      timeout = 10,
      env = "R_MAX_VSIZE=1Gb"
    )
  ))[[3L]]
  ended <- if (status == 124) {
    "still running after 10 s, killed"
  } else if (status == 0) {
    sprintf("returned in %.1f s", seconds)
  } else {
    sprintf("failed after %.1f s (status %s)", seconds, status)
  }
  cat(sprintf("  %-52s %s\n", what, ended))
}

cat("\n1. Readers given a body as the server sent it\n")
body <- "body <- as.raw(c(0x1f, 0x8b, 8, %s, 0, 0, 0, 0, 0, 3, 0x61))"
open <- "con <- gzcon(rawConnection(body)); x <- readBin(con, 'raw', 10)"
alone("gzcon(), a file name that never ends, 11 bytes", c(sprintf(body, 8), open))
alone("gzcon(), a comment that never ends, 11 bytes", c(sprintf(body, 16), open))
packed <- gzip_bytes(raw(1000))
as_code <- function(x) {
  paste0("x <- as.raw(c(", paste(as.integer(x), collapse = ","), "))")
}
unzip <- "y <- memDecompress(x, 'gzip')"
alone("memDecompress(), a whole body", c(as_code(packed), unzip))
alone(
  "memDecompress(), the last 9 bytes missing",
  c(as_code(utils::head(packed, -9L)), unzip)
)
low <- packed
low[length(low) - 3:0] <- as.raw(c(1L, 0L, 0L, 0L))
alone("memDecompress(), 1,000 bytes that say they are 1", c(as_code(low), unzip))

# Reads `wire` as attempt_address_unpack() does, without a limit on the bytes:
# the CPU seconds of each step of both readings, the decoded `bytes`, of which
# there are `size`, and the `verdict`.
read_all <- function(wire) {
  out <- list(first = numeric(), second = numeric(), size = 0, bytes = raw())
  unpacker <- new_unpacker(wire)
  if (is.null(unpacker)) {
    out$verdict <- "not gzip"
    return(out)
  }
  on.exit(close_unpacker(unpacker))
  timed <- function(expr) system.time(expr, gcFirst = FALSE)[[1L]]
  chunks <- list()
  marked <- ended <- FALSE
  while (!marked && !ended) {
    out$first <- c(
      out$first,
      timed(step <- unpacker_read(unpacker, unpack_step_size))
    )
    chunks[[length(chunks) + 1L]] <- step$bytes
    marked <- step$right
    ended <- step$ended
  }
  out$bytes <- do.call(c, chunks)
  out$size <- unpacker$bytes
  if (marked) {
    out$verdict <- "refused: it holds the mark, right before other bytes"
  } else if (unpacker$bytes != unpacker$size) {
    out$verdict <- "refused: it states another size"
  } else {
    unpacker$goal <- unpacker$bytes
    whole <- NA
    while (is.na(whole)) {
      out$second <- c(out$second, timed(whole <- unpacker_confirm(unpacker)))
    }
    out$verdict <- if (whole) {
      "whole"
    } else {
      "refused: R did not name the mark and the sum it states"
    }
  }
  out
}

cat("\n2. What gzcon() prints about a body, and what R/unpack.R makes of it\n")
# What R prints while it reads `wire` with nothing changed.
prints <- function(wire) {
  con <- gzcon(rawConnection(wire))
  on.exit(close(con))
  said <- utils::capture.output(type = "message", {
    invisible(suppressWarnings(readBin(con, "raw", 1e6)))
  })
  if (length(said)) said else "nothing"
}
set.seed(36)
mark <- gzip_mark(raw(4))
plain <- as.raw(sample(0:255, 100000, replace = TRUE))
packed <- gzip_bytes(plain)
last <- length(packed)
flip <- function(x, at) {
  x[[at]] <- xor(x[[at]], as.raw(1L))
  x
}
cases <- list(
  `whole` = packed,
  `another sum` = flip(packed, last - 4L),
  `another size` = flip(packed, last - 3L),
  `a flipped bit in the data` = flip(packed, 5000L),
  `the last byte missing` = packed[-last],
  `half missing` = packed[1:50000],
  # R 4.1 prints the same line about these four bytes as about none.
  `four bytes before the sum` = c(
    packed[seq_len(last - 8L)],
    as.raw(c(0xff, 0xfe, 0xfe, 0xfe)),
    packed[last - 7:0]
  ),
  `the mark before the sum` = c(
    packed[seq_len(last - 8L)],
    mark,
    packed[last - 7:0]
  ),
  `9 bytes after it` = c(packed, as.raw(1:9)),
  `the same member again` = c(packed, packed),
  `another member` = c(packed, gzip_bytes(raw(10))),
  `an empty member before it` = c(gzip_bytes(raw()), packed),
  `an empty one, zeros after it` = c(gzip_bytes(raw()), raw(512)),
  # The text "0f54646dd2ab", in hex, with one bit of its data flipped. It makes
  # no sense after six bytes, and those are other ones.
  `another flipped bit` = c(
    gzip_plain_header,
    as.raw(c(0xe3, 0x0f, 0x49, 0xc9, 0xb5, 0xb4, 0x1a, 0x00)),
    as.raw(c(0xa7, 0x9f, 0x46, 0x8b, 0x06, 0x00, 0x00, 0x00))
  ),
  `the zlib format` = memCompress(plain, "gzip")
)
for (case in names(cases)) {
  wire <- cases[[case]]
  read <- read_all(wire)
  cat(sprintf(
    "  %-28s %6d bytes, %s\n",
    case,
    as.integer(read$size),
    read$verdict
  ))
  cat(sprintf("  %-28s   as it is, R prints %s\n", "", prints(wire)))
}
cat("  What R prints for a body with the mark in place of its CRC, by LANGUAGE:\n")
file <- tempfile(fileext = ".R")
small <- gzip_bytes(charToRaw("hello world"))
writeLines(
  c(
    as_code(c(utils::head(small, -8L), mark)),
    "invisible(readBin(gzcon(rawConnection(x)), 'raw', 100))"
  ),
  file
)
for (language in c("en", "de", "fr", "ja", "ru", "zh_CN")) {
  said <- system2(
    file.path(R.home("bin"), "Rscript"),
    c("--vanilla", shQuote(file)),
    stdout = TRUE,
    stderr = TRUE,
    env = paste0("LANGUAGE=", language)
  )
  cat(sprintf("    %-6s %s\n", language, said))
}
unlink(file)

cat("  The CRC R names when only some of the mark's bytes are left to read:\n")
data <- utils::head(small, -8L)
for (left in 4:0) {
  said <- prints(c(data, mark[seq_len(left)]))
  cat(sprintf("    %d of 4: %s\n", left, said))
}

cat("  A reader called again after it found a wrong CRC at the end of a step:\n")
# 11 bytes, a wrong sum of 4, what is in `after`, and then a member of 4 bytes.
again <- function(what, after) {
  con <- gzcon(rawConnection(c(
    data,
    as.raw(1:4),
    after,
    gzip_bytes(charToRaw("more"))
  )))
  on.exit(close(con))
  for (i in 1:2) {
    said <- utils::capture.output(type = "message", {
      bytes <- suppressWarnings(readBin(con, "raw", 11L))
    })
    cat(sprintf(
      "    %-26s call %d: %2d bytes, \"%s\", R prints %s\n",
      if (i == 1L) what else "",
      i,
      length(bytes),
      rawToChar(bytes),
      if (length(said)) said else "nothing"
    ))
  }
}
again("then the right one", utils::tail(small, 8L))
again("then another wrong one", raw(8))

cat("  What a finalizer that runs during a step can reach:\n")
heard <- character()
invisible(reg.finalizer(new.env(), function(x) {
  message("its message")
  warning("its warning")
}))
before <- options(warn = -1)
printed <- utils::capture.output(type = "message", {
  withCallingHandlers(
    invisible(gc()),
    warning = function(cnd) heard <<- c(heard, conditionMessage(cnd))
  )
})
options(before)
cat("    the message stream:", if (length(printed)) printed else "nothing", "\n")
cat("    a handler around the step:", if (length(heard)) heard else "nothing")
cat("\n")

cat("  Every flip of one bit, in 200 random bodies of up to 40 bytes:\n")
count <- c(refused = 0, right = 0, WRONG = 0)
for (i in 1:200) {
  sent <- as.raw(sample(0:255, sample(40L, 1L), replace = TRUE))
  wire <- gzip_bytes(sent)
  for (at in 11:length(wire)) {
    for (bit in 0:7) {
      bad <- wire
      bad[[at]] <- xor(bad[[at]], as.raw(bitwShiftL(1L, bit)))
      read <- read_all(bad)
      what <- if (read$verdict != "whole") {
        "refused"
      } else if (identical(read$bytes, sent)) {
        "right"
      } else {
        "WRONG"
      }
      count[[what]] <- count[[what]] + 1
    }
  }
}
cat(sprintf("    %-8s %6d\n", names(count), as.integer(count)), sep = "")

cat("\n3. The cost of a step, for bodies of 10 MiB on the wire or decoded\n")
# Blocks that decode to nothing, written by hand: a stored one, eight of ten
# bits with fixed codes, and four of 198 bits with codes of their own (RFC 1951
# §3.2), 60 of nine bits and 226 of eight, which cost the most to set up of all
# that were tried.
units <- list(
  stored = as.raw(c(0, 0, 0, 0xff, 0xff)),
  fixed = as.raw(c(2, 8, 0x20, 0x80, 0, 2, 8, 0x20, 0x80, 0)),
  dynamic = as.raw(c(
    0xec, 0x60, 0x02, 0x4c, 0xd8, 0x6d, 0xdb, 0xb6, 0xcd, 0x6c, 0xdb, 0xb6,
    0x6d, 0xdb, 0xb6, 0x6d, 0xdb, 0xb6, 0x6d, 0xdb, 0xb6, 0x6d, 0xdb, 0xd8,
    0x08, 0x3b, 0x98, 0x00, 0x13, 0x76, 0xdb, 0xb6, 0x6d, 0x33, 0xdb, 0xb6,
    0x6d, 0xdb, 0xb6, 0x6d, 0xdb, 0xb6, 0x6d, 0xdb, 0xb6, 0x6d, 0xdb, 0x36,
    0x36, 0xc2, 0x0e, 0x26, 0xc0, 0x84, 0xdd, 0xb6, 0x6d, 0xdb, 0xcc, 0xb6,
    0x6d, 0xdb, 0xb6, 0x6d, 0xdb, 0xb6, 0x6d, 0xdb, 0xb6, 0x6d, 0xdb, 0xb6,
    0x8d, 0x8d, 0xb0, 0x83, 0x09, 0x30, 0x61, 0xb7, 0x6d, 0xdb, 0x36, 0xb3,
    0x6d, 0xdb, 0xb6, 0x6d, 0xdb, 0xb6, 0x6d, 0xdb, 0xb6, 0x6d, 0xdb, 0xb6,
    0x6d, 0x63, 0x23
  ))
)
size <- 10 * 1024^2
wires <- lapply(units, function(unit) {
  data <- rep(unit, size %/% length(unit))
  c(gzip_plain_header, data, as.raw(c(3L, 0L)), raw(8))
})
wires$random <- gzip_bytes(as.raw(sample(0:255, size, replace = TRUE)))
wires$text <- gzip_bytes(rep_len(charToRaw("User-agent: *\nDisallow: /p\n"), size))
wires$zeros <- gzip_bytes(raw(size))
for (name in names(wires)) {
  read <- read_all(wires[[name]])
  cat(sprintf(
    paste(
      "  %-8s %8d on the wire, %8d decoded, %3d and %3d steps, %s,",
      "CPU %.3f and %.3f s, longest step %.3f s\n"
    ),
    name,
    length(wires[[name]]),
    as.integer(read$size),
    length(read$first),
    length(read$second),
    if (read$verdict == "whole") "whole" else "NOT WHOLE",
    sum(read$first),
    sum(read$second),
    max(read$first, read$second)
  ))
}
one <- gzip_bytes(raw(1))
cat(sprintf(
  "  %-8s %8d on the wire, CPU %.2f ms, on average, to learn R's words and read it\n",
  "one byte",
  length(one),
  system.time(for (i in 1:500) read_all(one))[[1L]] * 2
))

cat("\n4. Memory and connections, for the 10 MiB of random bytes\n")
wire <- wires$random
rm(wires)
# gc()'s last column is the most used since the reset, in MB, and its second
# what is in use now. The most includes what R has not collected yet.
most <- function(...) sum(gc(...)[, ncol(gc())])
base <- most(reset = TRUE)
report <- function(when) {
  used <- gc()
  cat(sprintf(
    "  %-26s %.0f MB at most, then %.0f MB, on top of the packed body\n",
    when,
    sum(used[, ncol(used)]) - base,
    sum(used[, 2L]) - base
  ))
}
unpacker <- new_unpacker(wire)
report("opening a body:")
cat(sprintf("  %d connections\n", nrow(showConnections())))
while (!unpacker_read(unpacker, unpack_step_size)$ended) {
}
unpacker$goal <- unpacker$bytes
invisible(gc(reset = TRUE))
whole <- unpacker_confirm(unpacker)
report("opening it again:")
while (is.na(whole)) {
  whole <- unpacker_confirm(unpacker)
}
cat(sprintf("  %d connections\n", nrow(showConnections())))
close_unpacker(unpacker)

cat("\n5. A CRC-32 in R code, over 1 MB\n")
# In two halves of 16 bits, which R's integers hold.
half <- function(n) {
  high <- 0L
  low <- n
  for (k in 1:8) {
    odd <- low %% 2L == 1L
    low <- low %/% 2L + 32768L * (high %% 2L)
    high <- high %/% 2L
    if (odd) {
      low <- bitwXor(low, 0x8320L)
      high <- bitwXor(high, 0xedb8L)
    }
  }
  c(high, low)
}
halves <- vapply(0:255, half, integer(2))
highs <- halves[1L, ]
lows <- halves[2L, ]
crc <- function(bytes) {
  high <- low <- 65535L
  for (byte in as.integer(bytes)) {
    at <- bitwXor(low %% 256L, byte) + 1L
    low <- bitwXor(low %/% 256L + 256L * (high %% 256L), lows[[at]])
    high <- bitwXor(high %/% 256L, highs[[at]])
  }
  sprintf("%04x%04x", 65535L - high, 65535L - low)
}
cat("  of \"123456789\": ", crc(charToRaw("123456789")), "\n", sep = "")
cat(sprintf("  CPU %.2f s\n", system.time(crc(raw(1e6)))[[1L]]))

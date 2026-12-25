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

# Reads `wire` as attempt_address_unpack() does, without a limit on the bytes,
# and prints what the reader said.
read_all <- function(wire) {
  unpacker <- new_unpacker(wire, Inf)
  if (is.null(unpacker)) {
    return("not gzip")
  }
  on.exit(close_unpacker(unpacker))
  repeat {
    step <- unpacker_read(unpacker, unpack_step_size)
    if (step$damaged || step$ended) {
      break
    }
  }
  sprintf(
    "%6d bytes, %s",
    as.integer(unpacker$bytes),
    if (step$whole) {
      "whole"
    } else if (step$damaged) {
      "damaged"
    } else {
      "the data does not end where it should"
    }
  )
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
  cat(sprintf("  %-28s %s\n", case, read_all(wire)))
  cat(sprintf("  %-28s   as it is, R prints %s\n", "", prints(wire)))
}
cat("  What R prints for a body with the mark in place of its CRC, by LANGUAGE:\n")
file <- tempfile(fileext = ".R")
small <- gzip_bytes(charToRaw("hello world"))
writeLines(
  c(
    as_code(c(utils::head(small, -8L), gzip_marks[[1L]])),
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

cat("  Every flip of one bit, in 200 random bodies of up to 40 bytes:\n")
count <- c(refused = 0, right = 0, WRONG = 0)
for (i in 1:200) {
  sent <- as.raw(sample(0:255, sample(40L, 1L), replace = TRUE))
  wire <- gzip_bytes(sent)
  for (at in 11:length(wire)) {
    for (bit in 0:7) {
      bad <- wire
      bad[[at]] <- xor(bad[[at]], as.raw(bitwShiftL(1L, bit)))
      unpacker <- new_unpacker(bad, Inf)
      step <- unpacker_read(unpacker, unpack_step_size)
      close_unpacker(unpacker)
      what <- if (!step$whole) {
        "refused"
      } else if (identical(step$bytes, sent)) {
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
  wire <- wires[[name]]
  unpacker <- new_unpacker(wire, Inf)
  took <- numeric()
  repeat {
    took <- c(
      took,
      system.time(
        step <- unpacker_read(unpacker, unpack_step_size),
        gcFirst = FALSE
      )[[1L]]
    )
    if (step$damaged || step$ended) {
      break
    }
  }
  cat(sprintf(
    "  %-8s %8d on the wire, %8d decoded, %3d steps, %s, CPU %.3f s, longest step %.3f s\n",
    name,
    length(wire),
    as.integer(unpacker$bytes),
    length(took),
    if (step$whole) "whole" else "NOT WHOLE",
    sum(took),
    max(took)
  ))
  close_unpacker(unpacker)
}

cat("\n4. Memory and connections, for the 10 MiB of random bytes\n")
wire <- wires$random
rm(wires)
# gc()'s last column is the most used since the reset, in MB.
most <- function(...) sum(gc(...)[, ncol(gc())])
base <- most(reset = TRUE)
unpacker <- new_unpacker(wire, Inf)
cat(sprintf(
  "  %d connections, and %.0f MB while opening, on top of the packed body\n",
  nrow(showConnections()),
  most() - base
))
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

# The list of root certificates that ssrfr brings for macOS (inst/cacert.pem,
# data-raw/update-cacert.R; ssrfr-v1.md §14.1), against what inst/NOTICE says of
# it. No test here compares a certificate with today's date: the list doesn't
# change after a release, and a root in it may expire.

ca_list <- function() {
  path <- system.file("cacert.pem", package = "ssrfr", mustWork = TRUE)
  readLines(path, encoding = "UTF-8")
}

notice_field <- function(name) {
  path <- system.file("NOTICE", package = "ssrfr", mustWork = TRUE)
  line <- grep(paste0("^", name, ": "), readLines(path), value = TRUE)
  sub("^[^:]+: +", "", line)
}

# The bytes of a Base64 text (RFC 4648 §4), whose end is padded with "=".
base64_bytes <- function(text) {
  digits <- c(LETTERS, letters, 0:9, "+", "/")
  code <- match(strsplit(text, "", fixed = TRUE)[[1L]], digits) - 1L
  padding <- is.na(code)
  stopifnot(sum(padding) <= 2L, length(code) %% 4L == 0L)
  code[padding] <- 0L
  three <- colSums(matrix(code, 4L) * c(262144, 4096, 64, 1))
  bytes <- rbind(three %/% 65536, three %/% 256 %% 256, three %% 256)
  as.integer(bytes)[seq_len(length(bytes) - sum(padding))]
}

# The certificates of a list, each as its bytes.
ca_certificates <- function(lines) {
  from <- which(lines == "-----BEGIN CERTIFICATE-----")
  to <- which(lines == "-----END CERTIFICATE-----")
  stopifnot(length(from) == length(to), from < to)
  Map(
    function(from, to) {
      base64_bytes(paste(lines[(from + 1L):(to - 1L)], collapse = ""))
    },
    from,
    to
  )
}

# The elements of the DER value `bytes` (X.690 §8.1), each a list of its `tag`
# and its `value`. An error when the lengths don't add up, as in a certificate
# that is cut off.
der_elements <- function(bytes) {
  elements <- list()
  at <- 1L
  while (at <= length(bytes)) {
    size <- bytes[[at + 1L]]
    start <- at + 2L
    if (size > 127L) {
      digits <- bytes[seq(start, length.out = size - 128L)]
      start <- start + length(digits)
      size <- Reduce(function(sum, digit) 256L * sum + digit, digits, 0L)
    }
    end <- start + size - 1L
    stopifnot(end <= length(bytes))
    value <- bytes[seq(start, length.out = size)]
    elements <- c(elements, list(list(tag = bytes[[at]], value = value)))
    at <- end + 1L
  }
  elements
}

# The first and the last day on which a certificate is valid (RFC 5280
# §4.1.2.5: UTCTime has two digits for the year, 50 and more are 19xx).
valid_days <- function(certificate) {
  whole <- der_elements(certificate)
  stopifnot(length(whole) == 1L)
  signed <- der_elements(der_elements(whole[[1L]]$value)[[1L]]$value)
  # The version, which the oldest certificates leave out, then serial number,
  # algorithm, issuer, and the two times.
  if (signed[[1L]]$tag == 160L) {
    signed <- signed[-1L]
  }
  times <- der_elements(signed[[4L]]$value)
  days <- vapply(
    times,
    function(time) {
      text <- rawToChar(as.raw(time$value))
      if (time$tag == 23L) {
        text <- paste0(if (substr(text, 1L, 2L) < "50") "20" else "19", text)
      }
      substr(text, 1L, 8L)
    },
    ""
  )
  as.Date(days, "%Y%m%d")
}

test_that("the list of root certificates is whole, and as recorded", {
  lines <- ca_list()
  certificates <- ca_certificates(lines)
  expect_length(certificates, as.integer(notice_field("Certificates")))
  expect_identical(anyDuplicated(certificates), 0L)
  stamp <- grep("Mozilla as of: ", lines, fixed = TRUE, value = TRUE)
  date <- as.Date(notice_field("Date"))
  # "Thu Dec  3 04:12:02 2026 GMT", with the month in English in any locale.
  words <- strsplit(sub("^.*as of: ", "", stamp), " +")[[1L]]
  expect_identical(
    c(as.integer(words[c(5L, 3L)]), match(words[[2L]], month.abb)),
    as.integer(format(date, c("%Y", "%d", "%m")))
  )
})

test_that("the list of root certificates has the published SHA-256", {
  skip_if(getRversion() < "4.5.0", "tools::sha256sum() is new in R 4.5.0")
  path <- system.file("cacert.pem", package = "ssrfr", mustWork = TRUE)
  sha256sum <- getExportedValue("tools", "sha256sum")
  expect_identical(unname(sha256sum(path)), notice_field("SHA-256"))
})

test_that("no root certificate had expired on the day of the list", {
  days <- lapply(ca_certificates(ca_list()), valid_days)
  date <- as.Date(notice_field("Date"))
  expect_false(anyNA(unlist(days)))
  expect_true(all(vapply(days, function(d) d[[1L]] <= date, NA)))
  expect_true(all(vapply(days, function(d) d[[2L]] >= date, NA)))
})

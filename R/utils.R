# General helpers with no home in one guard layer.

# `x`, or `default` when `x` is NULL. Base R has no such operator below 4.4.0.
default_if_null <- function(x, default) if (is.null(x)) default else x

# Whether each string of `x` is text: its bytes are valid in the encoding it is
# marked with, the session's when it has no mark. A string marked "bytes" has no
# encoding, so it is not. The bytes are read before anything converts them:
# enc2utf8() writes a byte it can't convert as the text "<ff>", in R 4.1 and in
# a session that is not UTF-8, and no check of its result sees that (ssrfr#42).
#
# R reads Latin-1 as Windows-1252, where five bytes have no character. In a
# UTF-8 session iconv() may let through what validUTF8() does not.
is_text <- function(x) {
  encoding <- Encoding(x)
  unmarked <- encoding == "unknown"
  session <- l10n_info()
  utf8 <- encoding == "UTF-8" | (unmarked & session[["UTF-8"]])
  latin1 <- encoding == "latin1" | (unmarked & session[["Latin-1"]])
  other <- unmarked & !utf8 & !latin1
  text <- logical(length(x))
  text[utf8] <- validUTF8(x[utf8])
  text[latin1] <- !grepl(
    "[\\x81\\x8d\\x8f\\x90\\x9d]",
    x[latin1],
    perl = TRUE,
    useBytes = TRUE
  )
  text[other] <- !is.na(iconv(x[other], from = "", to = "UTF-8"))
  text
}

# `x` in UTF-8. A string that is not text keeps its bytes and is marked "bytes",
# as a Location that is not UTF-8 is (R/header.R), and its reader refuses it.
as_utf8 <- function(x) {
  text <- is_text(x)
  x[text] <- enc2utf8(x[text])
  Encoding(x[!text]) <- "bytes"
  x
}

# Whether each string is marked "bytes": after as_utf8(), whether it is no text.
is_bytes <- function(x) Encoding(x) == "bytes"

# Every ssrfr class prints its format() method, one element per line. The
# methods share this one function rather than seven copies of its body.
print_formatted <- function(x, ...) {
  cat(format(x, ...), sep = "\n")
  invisible(x)
}

#' @export
print.ssrfr_binding <- print_formatted

#' @export
print.ssrfr_chain_result <- print_formatted

#' @export
print.ssrfr_hop_record <- print_formatted

#' @export
print.ssrfr_inspection <- print_formatted

#' @export
print.ssrfr_outcome <- print_formatted

#' @export
print.ssrfr_policy <- print_formatted

#' @export
print.ssrfr_response <- print_formatted

# General helpers with no home in one guard layer.

# `x`, or `default` when `x` is NULL. Base R has no such operator below 4.4.0.
default_if_null <- function(x, default) if (is.null(x)) default else x

# `x` as a plain vector, without names, class or any other attribute. A
# caller's value may have some, as `cfg["method"]` has a name. identical() then
# calls it another value than the same string without them. So each argument
# loses them where it is checked, and no later reader has to think of it.
plain <- function(x) {
  attributes(x) <- NULL
  x
}

# Whether each string of `x` is text: its bytes are valid in the encoding it is
# marked with, the session's when it has no mark. A string marked "bytes" has no
# encoding, so it is not. The bytes are read before anything converts them. For
# one it can't convert, enc2utf8() writes other text, such as "<ff>"; which one
# depends on the R version, the session and the platform, and no check of its
# result sees that (ssrfr#42, ssrfr#44).
#
# R reads Latin-1 as Windows-1252, where five bytes have no character.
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
  text[other] <- is_session_text(x[other])
  text
}

# is_text() for unmarked strings in a session that is neither UTF-8 nor Latin-1.
# A string of ASCII alone is text in all of them; R converts none. In a C
# session nothing else is, and no conversion is asked. In another, enc2utf8()
# must keep what it converts (converts_whole()).
is_session_text <- function(x) {
  text <- is_ascii(x)
  if (Sys.getlocale("LC_CTYPE") %in% c("C", "POSIX")) {
    return(text)
  }
  text[!text] <- vapply(x[!text], converts_whole, NA, USE.NAMES = FALSE)
  text
}

is_ascii <- function(x) {
  !grepl("[^\\x01-\\x7f]", x, perl = TRUE, useBytes = TRUE)
}

# Whether enc2utf8() keeps every character of `string`: the way back gives the
# same bytes, and what was ASCII is ASCII still. A Shift-JIS session can read
# "\\" as a yen sign and "~" as an overline, and writes both back as they were.
# A letter that the session's encoding holds under two codes can come back under
# the other, and such a string counts as no text.
converts_whole <- function(string) {
  catch_error(
    {
      utf8 <- enc2utf8(string)
      codes <- utf8ToInt(utf8)
      letters <- intToUtf8(codes[codes > 0x7f], multiple = TRUE)
      identical(charToRaw(enc2native(utf8)), charToRaw(string)) &&
        !any(is_ascii(enc2native(letters)))
    },
    function(cnd) FALSE
  )
}

# `x` in UTF-8. A string that is not text keeps its bytes and is marked "bytes",
# as a Location that is not UTF-8 is (R/header.R), and its reader refuses it.
as_utf8 <- function(x) {
  text <- is_text(x)
  # R 4.1 on Linux reads the bytes 80 to 9f of an unmarked string as control
  # characters in a Latin-1 session, and those of a marked one as R 4.6 does.
  if (l10n_info()[["Latin-1"]]) {
    Encoding(x[text & Encoding(x) == "unknown"]) <- "latin1"
  }
  x[text] <- enc2utf8(x[text])
  Encoding(x[!text]) <- "bytes"
  x
}

# Whether each string is marked "bytes": after as_utf8(), whether it is no text.
is_bytes <- function(x) Encoding(x) == "bytes"

# `expr`, or what `failed` makes of the error it raises. Every handler of any
# error goes through here, because a caller's time limit (setTimeLimit()) is
# one, and it has to end the call. R lifts a limit as it raises it, so one that
# is caught is lost: the fetch would fail and the call go on (ssrfr#39). An
# interrupt is no error and needs no help. Nor does a handler that
# suspendInterrupts() surrounds, where R raises no limit.
catch_error <- function(expr, failed) {
  tryCatch(expr, error = function(cnd) {
    if (is_time_limit(cnd)) stop(cnd) else failed(cnd)
  })
}

# catch_error() for a reading that must have no effect at all: a warning or a
# message stops it as well.
catch_condition <- function(expr, failed) {
  tryCatch(catch_error(expr, failed), warning = failed, message = failed)
}

# Whether `cnd` is what R raises when a time limit is reached. It has no class,
# so its text tells, which R translates.
is_time_limit <- function(cnd) {
  text <- .subset2(cnd, "message")
  is_string(text) &&
    text %in%
      gettext(
        "reached elapsed time limit",
        "reached session elapsed time limit",
        "reached CPU time limit",
        "reached session CPU time limit",
        domain = "R"
      )
}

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

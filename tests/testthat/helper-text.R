# Strings whose bytes are not text, and some that are, for the tests of what
# ssrfr does with either. `text` says whether R can read the string in a UTF-8
# session; an unmarked one that is not ASCII is no text in a C session. On CRAN
# five stand for the rest (r-binding.md §7, "CRAN's core").
marked <- function(bytes, encoding) {
  x <- rawToChar(as.raw(bytes))
  Encoding(x) <- encoding
  x
}

odd_strings <- function() {
  row <- function(name, bytes, encoding, text, c_session = text) {
    list(
      name = name,
      x = marked(bytes, encoding),
      text = text,
      c_session = c_session
    )
  }
  rows <- list(
    row("ASCII", 0x61, "unknown", TRUE),
    row("UTF-8", c(0xc3, 0xa9), "UTF-8", TRUE),
    row("UTF-8, unmarked", c(0xc3, 0xa9), "unknown", TRUE, FALSE),
    row("Latin-1", 0xe9, "latin1", TRUE),
    row("a noncharacter", c(0xef, 0xbf, 0xbf), "UTF-8", TRUE),
    row("a stray byte", 0xff, "unknown", FALSE),
    row("a stray byte marked UTF-8", 0xff, "UTF-8", FALSE),
    row("Latin-1, unmarked", 0xe9, "unknown", FALSE),
    row("half a character", 0xc3, "UTF-8", FALSE),
    row("half a character, unmarked", 0xc3, "unknown", FALSE),
    row("an overlong form", c(0xc0, 0xaf), "UTF-8", FALSE),
    row("a surrogate", c(0xed, 0xa0, 0x80), "UTF-8", FALSE),
    row("past U+10FFFF", c(0xf4, 0x90, 0x80, 0x80), "unknown", FALSE),
    row("no character of Windows-1252", 0x81, "latin1", FALSE),
    row("bytes that are UTF-8", c(0xc3, 0xa9), "bytes", FALSE),
    row("bytes that are not", 0xff, "bytes", FALSE)
  )
  core <- c(
    "ASCII",
    "UTF-8",
    "UTF-8, unmarked",
    "Latin-1, unmarked",
    "bytes that are not"
  )
  keep <- !on_cran() | vapply(rows, `[[`, "", "name") %in% core
  rows[keep]
}

# `x` between two ASCII strings, with the mark it has.
between <- function(before, x, after = "") {
  marked(
    c(charToRaw(before), charToRaw(x), charToRaw(after)),
    Encoding(x)
  )
}

# Calls `check(string, name, text)` for every odd string, in the test's own
# session, which must be UTF-8, and in a C session.
each_odd_string <- function(check) {
  skip_if_not(l10n_info()[["UTF-8"]], "the session is not UTF-8")
  for (row in odd_strings()) {
    check(row$x, row$name, row$text)
  }
  withr::local_locale(LC_CTYPE = "C")
  for (row in odd_strings()) {
    check(row$x, paste0(row$name, ", C session"), row$c_session)
  }
}

# Calls `code()` in a session of `locale` and says whether this machine has it.
# Windows warns about every code page but UTF-8.
in_locale <- function(locale, code) {
  old <- Sys.getlocale("LC_CTYPE")
  on.exit(suppressWarnings(Sys.setlocale("LC_CTYPE", old)))
  has <- nzchar(suppressWarnings(Sys.setlocale("LC_CTYPE", locale)))
  if (has) {
    code()
  }
  has
}

# The code that a help page's examples run only in an interactive session: what
# is inside their one `if (interactive()) { ... }`.
interactive_example <- function(topic) {
  file <- paste0(topic, ".Rd")
  rd_file <- system.file("man", file, package = "ssrfr")
  rd <- if (nzchar(rd_file)) {
    tools::parse_Rd(rd_file)
  } else {
    tools::Rd_db("ssrfr")[[file]]
  }
  is_examples <- function(node) identical(attr(node, "Rd_tag"), "\\examples")
  examples <- paste(unlist(Filter(is_examples, rd)), collapse = "")
  guarded <- Filter(
    function(expr) {
      is.call(expr) &&
        identical(expr[[1L]], quote(`if`)) &&
        identical(expr[[2L]], quote(interactive()))
    },
    as.list(parse(text = examples, keep.source = FALSE))
  )
  if (length(guarded) != 1L) {
    stop("?", topic, " needs exactly one `if (interactive())` example")
  }
  deparse1(guarded[[1L]][[3L]], collapse = "\n")
}

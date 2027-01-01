#!/usr/bin/env Rscript
# Fetches the list of root certificates that ssrfr brings for macOS
# (standard_ca_file(), R/helper-process.R): Mozilla's, in the form that curl.se
# publishes. Run by hand before each release (design/release-deltas.md), from
# the package root, with R 4.5 or later:
#
#   Rscript data-raw/update-cacert.R
#
# Writes two files, and only when the list has the SHA-256 that curl.se
# publishes beside it:
#
#   inst/cacert.pem   the list, byte for byte
#   inst/NOTICE       its license, and its date, number of certificates and
#                     SHA-256, with which test-root-certificates.R compares it
#
# It prints the roots that came and went. Read them before you commit.

list_path <- file.path("inst", "cacert.pem")
stopifnot(file.exists("DESCRIPTION"), getRversion() >= "4.5.0")

fetched <- function(url) {
  path <- tempfile()
  curl::curl_download(url, path, mode = "wb")
  path
}

# What the list says of itself: its date, and the name above each certificate.
read_list <- function(path) {
  lines <- readLines(path, encoding = "UTF-8")
  mark <- "^## Certificate data from Mozilla as of: "
  stamp <- sub(mark, "", grep(mark, lines, value = TRUE))
  words <- strsplit(stamp, " +")[[1L]]
  month <- match(words[[2L]], month.abb)
  date <- as.Date(sprintf("%s-%d-%s", words[[5L]], month, words[[3L]]))
  # A name with a line of "=" under it, then its certificate, and so on.
  under <- grep("^=+$", lines)
  starts <- which(lines == "-----BEGIN CERTIFICATE-----")
  ends <- which(lines == "-----END CERTIFICATE-----")
  names <- trimws(lines[under - 1L])
  stopifnot(
    !is.na(date),
    length(starts) > 0L,
    length(under) == length(starts),
    length(ends) == length(starts),
    !is.unsorted(rbind(under, starts, ends), strictly = TRUE),
    nzchar(names)
  )
  list(date = date, names = names)
}

new_path <- fetched("https://curl.se/ca/cacert.pem")
published <- readLines(fetched("https://curl.se/ca/cacert.pem.sha256"))
sha256 <- unname(tools::sha256sum(new_path))
if (!identical(strsplit(published, " +")[[1L]][[1L]], sha256)) {
  stop("the list does not have the SHA-256 that curl.se publishes")
}

new <- read_list(new_path)
if (file.exists(list_path)) {
  old <- read_list(list_path)
  if (new$date < old$date) {
    stop("the list is older than the one the package has")
  }
  show <- function(what, names) {
    cat(what, if (length(names)) names else "none", sep = "\n  ")
    cat("\n")
  }
  show("new:", setdiff(new$names, old$names))
  show("removed:", setdiff(old$names, new$names))
}
stopifnot(file.copy(new_path, list_path, overwrite = TRUE))

notice <- c(
  "NOTICE: the list of root certificates in ssrfr",
  "==============================================",
  "",
  "The code of ssrfr is under the MIT License (DESCRIPTION, LICENSE). The",
  "package also brings one file that others wrote, unchanged:",
  "",
  "File:         cacert.pem (inst/cacert.pem in the sources)",
  "Content:      the root certificates that Mozilla trusts for websites",
  paste0("Source:       https://curl.se/ca/cacert-", new$date, ".pem"),
  paste0("Date:         ", new$date),
  paste0("Certificates: ", length(new$names)),
  paste0("SHA-256:      ", sha256),
  "License:      Mozilla Public License 2.0, https://mozilla.org/MPL/2.0/",
  "",
  "The curl project makes the file from Mozilla's certdata.txt. Its first",
  "lines name the source. https://curl.se/docs/caextract.html describes it.",
  "",
  "The Mozilla Public License covers this file only, and the MIT License",
  "everything else."
)
con <- file(file.path("inst", "NOTICE"), "wb")
writeLines(notice, con)
close(con)
cat("wrote the list of", format(new$date), "with", length(new$names), "roots\n")

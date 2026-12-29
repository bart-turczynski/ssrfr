# How many addresses hold a provider endpoint's IPv4 address at a position of
# RFC 6052 section 2.2, whatever their prefix (ssrfr-v1.md §5, gate 2; #80).
#
# Run: Rscript design/evidence/2026-12-29-rfc6052-positions.R
# Needs ssrfr (or pkgload in the source tree) for its table, and R alone for
# the count. No network.
#
# Bits are counted from 0, the most significant. An address is a hit when one of
# the table's IPv4 addresses stands at one of the six positions; bits 64-71 and
# the suffix may be anything. Each pair of an endpoint and a position fixes 32
# bits, so it is a set of 2^96 addresses. The sets overlap, so the union is
# counted by inclusion and exclusion over the pairs that agree with each other.

if (requireNamespace("pkgload", quietly = TRUE) && file.exists("DESCRIPTION")) {
  pkgload::load_all(quiet = TRUE)
  table <- ssrf_vocabulary("provider_endpoints")$address
} else {
  table <- ssrfr::ssrf_vocabulary("provider_endpoints")$address
}
endpoints <- grep(":", table, fixed = TRUE, invert = TRUE, value = TRUE)

# The octets of an address, from 1, that hold the four octets of the IPv4 one.
positions <- list(
  "32" = 5:8,
  "40" = c(6:8, 10L),
  "48" = c(7:8, 10:11),
  "56" = c(8L, 10:12),
  "64" = 10:13,
  "96" = 13:16
)

pairs <- list()
for (endpoint in endpoints) {
  octets <- as.integer(strsplit(endpoint, ".", fixed = TRUE)[[1L]])
  for (at in positions) {
    fixed <- rep(NA_integer_, 16L)
    fixed[at] <- octets
    pairs[[length(pairs) + 1L]] <- fixed
  }
}

# The share of the union of the pairs from `i` on, within the addresses that
# have the octets of `fixed`: the sum over non-empty sets of pairs that agree,
# with alternating signs, of 2^-(bits fixed). `first` is TRUE for no pair yet.
share <- 0
overlaps <- 0L
walk <- function(i, fixed, sign) {
  while (i <= length(pairs)) {
    p <- pairs[[i]]
    both <- !is.na(p) & !is.na(fixed)
    if (all(p[both] == fixed[both])) {
      joined <- ifelse(is.na(fixed), p, fixed)
      share <<- share + sign * 2^(-8 * sum(!is.na(joined)))
      if (sign < 0) {
        overlaps <<- overlaps + 1L
      }
      walk(i + 1L, joined, -sign)
    }
    i <- i + 1L
  }
}
walk(1L, rep(NA_integer_, 16L), 1)

cat("IPv4 endpoints:", length(endpoints), "\n")
cat("pairs of an endpoint and a position:", length(pairs), "\n")
cat("upper bound, no overlaps:", format(length(pairs) / 2^32, digits = 10), "\n")
cat("share of 2000::/3:", format(share, digits = 10), "\n")
cat("one address in", format(round(1 / share), big.mark = ","), "\n")
# Bits 0-2 are fixed in 2000::/3, and every position begins at bit 32 or later,
# so the share of 2000::/3 is the share of any prefix up to a /32.

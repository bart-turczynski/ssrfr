# A provider endpoint under any NAT64 prefix (ssrfr-v1.md §5, gate 2; #80): an
# IPv6 address that has a table address at a position of RFC 6052 §2.2 refuses,
# whatever else it holds: as cloud-metadata, unless tier 1 refuses it before.

# The IPv6 address that carries `endpoint` under a prefix of `length` bits, by
# the layout of RFC 6052 §2.2: `fill` gives the 16 octets around it, bits 64-71
# included.
carrying <- function(endpoint, length, fill) {
  at <- list(
    "32" = 5:8,
    "40" = c(6:8, 10L),
    "48" = c(7:8, 10:11),
    "56" = c(8L, 10:12),
    "64" = 10:13,
    "96" = 13:16
  )[[as.character(length)]]
  fill[at] <- as.integer(strsplit(endpoint, ".", fixed = TRUE)[[1L]])
  groups <- fill[c(TRUE, FALSE)] * 256L + fill[c(FALSE, TRUE)]
  paste(sprintf("%x", groups), collapse = ":")
}

lengths <- c(32L, 40L, 48L, 56L, 64L, 96L)
# Octets that no endpoint has, in 2600::/16: around the address nothing, or all
# bits 64-71 and a suffix.
fills <- list(
  zero = c(0x26L, 0L, 0x1fL, rep(0L, 13L)),
  set = c(0x26L, 0L, 0x1fL, rep(0x77L, 5L), 0xffL, rep(0x77L, 7L))
)

inspect_address <- function(address, policy = ssrf_policy()) {
  ssrf_inspect_url(paste0("http://[", address, "]/"), policy)
}

test_that("every IPv4 endpoint refuses at every position", {
  table <- ssrf_vocabulary("provider_endpoints")$address
  endpoints <- table[!grepl(":", table, fixed = TRUE)]
  expect_length(endpoints, 8L)
  for (endpoint in if (on_cran()) endpoints[1L] else endpoints) {
    for (length in lengths) {
      for (fill in if (on_cran()) fills["set"] else fills) {
        address <- carrying(endpoint, length, fill)
        label <- paste(endpoint, length, address)
        res <- inspect_address(address)
        expect_identical(res$code, "cloud-metadata", label = label)
        expect_identical(res$step, 8L, label = label)
        expect_identical(res$detail$gate, "2", label = label)
        expect_identical(res$detail$tier, 1L, label = label)
        expect_identical(res$detail$endpoint, endpoint, label = label)
        expect_identical(res$detail$prefix_length, length, label = label)
      }
    }
  }
})

test_that("an address one octet away from an endpoint is admitted", {
  skip_on_cran()
  for (length in lengths) {
    for (near in c("169.254.169.253", "168.254.169.254", "254.169.254.169")) {
      for (fill in fills) {
        address <- carrying(near, length, fill)
        expect_identical(
          inspect_address(address)$code,
          NA_character_,
          label = paste(near, length, address)
        )
      }
    }
  }
})

test_that("the reading holds for an answer and a redirect too", {
  policy <- ssrf_policy()
  address <- carrying("169.254.169.254", 48L, fills$zero)
  mock_answers(c("93.184.216.34", address))
  hop <- ssrf_prepare_hop("http://name.example/", policy, request = list())
  expect_identical(hop$code, "cloud-metadata")
  expect_identical(hop$address, address)
  mock_answers("93.184.216.34")
  from <- ssrf_prepare_hop("http://name.example/", policy, request = list())
  to <- paste0("http://[", address, "]/")
  set_state(
    from,
    fetchable = FALSE,
    fetched = TRUE,
    status = 302L,
    location = to,
    location_count = 1L,
    outcome = "response"
  )
  expect_identical(
    ssrf_prepare_hop(to, policy, from = from)$code,
    "cloud-metadata"
  )
})

test_that("no allow rule reopens an address that carries an endpoint", {
  address <- carrying("169.254.169.254", 96L, fills$zero)
  policies <- list(
    ssrf_policy(allow_provider_endpoints = "169.254.169.254"),
    ssrf_policy(allow_ranges = c("2600::/16", "169.254.0.0/16")),
    ssrf_policy(
      allow_provider_endpoints = "169.254.169.254",
      allow_ranges = sprintf("%s/128", address)
    ),
    # Tier 1 comes before the ranges a caller denies.
    ssrf_policy(deny_ranges = "2600::/16")
  )
  for (policy in policies) {
    expect_identical(inspect_address(address, policy)$code, "cloud-metadata")
  }
})

test_that("a table row is judged as itself, and tier 1 keeps its codes", {
  skip_on_cran()
  # Both have 169.254.169.254 in their last 32 bits.
  for (row in c("fe80::a9fe:a9fe", "fd00:c1::a9fe:a9fe")) {
    res <- inspect_address(row)
    expect_identical(res$code, "cloud-metadata", label = row)
    expect_identical(res$detail$tier, 4L, label = row)
    expect_null(res$detail$prefix_length, label = row)
    open <- ssrf_policy(allow_provider_endpoints = row)
    expect_identical(inspect_address(row, open)$code, NA_character_)
  }
  kept <- c(
    "2002:a9fe:a9fe::1" = "6to4",
    "2001:0:a83f:8110::1" = "teredo",
    "2600::5efe:a9fe:a9fe" = "isatap",
    "64:ff9b:1::a9fe:a9fe" = "nat64"
  )
  for (address in names(kept)) {
    expect_identical(
      inspect_address(address)$code,
      kept[[address]],
      label = address
    )
  }
  # Another address in a private block refuses for what it carries.
  expect_identical(inspect_address("fd00:c2::a9fe:a9fe")$code, "cloud-metadata")
})

# INV-11: a reading that fails refuses, and is never "no endpoint".
test_that("raddr failing on the reading refuses as malformed-address", {
  failure_modes <- list(
    stop = function(...) stop("dependency failed"),
    null = function(...) NULL,
    wrong_shape = function(...) list(unexpected = 42)
  )
  carries <- carrying("169.254.169.254", 32L, fills$zero)
  # One that has every octet of an endpoint, and none at a position.
  scattered <- "2600:a9:fe00:0:0:a900::"
  expect_identical(inspect_address(scattered)$code, NA_character_)
  for (wrapper in c(
    "dep_raddr_bytes",
    "dep_raddr_from_bytes",
    "dep_raddr_nat64"
  )) {
    for (mode in if (on_cran()) "stop" else names(failure_modes)) {
      for (address in c(carries, scattered)) {
        local({
          do.call(
            local_mocked_bindings,
            stats::setNames(failure_modes[mode], wrapper)
          )
          res <- NULL
          expect_no_error(res <- inspect_address(address))
          expect_identical(
            res$code,
            "malformed-address",
            label = paste(wrapper, mode, address)
          )
        })
      }
    }
  }
})

# A record of the right class whose address is none, or no IPv4 one, is a
# failed reading as well.
test_that("an answer that is no IPv4 address refuses as malformed-address", {
  skip_on_cran()
  address <- carrying("169.254.169.254", 96L, fills$zero)
  record <- raddr::addr_embeddings(raddr::addr_pton("64:ff9b::a9fe:a9fe"))[[1L]]
  answer <- function(value) {
    rows <- unclass(record)
    rows["address"] <- list(value)
    list(structure(rows, class = class(record)))
  }
  bad <- list(
    "NA" = NA,
    "an empty text" = "",
    "a number" = 5L,
    "a list" = list(NULL),
    "an NA address" = raddr::addr_pton("no address"),
    "an IPv6 address" = raddr::addr_pton("::ffff:169.254.169.254")
  )
  # The mock is read like raddr's own answer when its address is one.
  local({
    local_mocked_bindings(dep_raddr_nat64 = function(x, prefix) {
      answer(raddr::addr_pton("9.9.9.9"))
    })
    expect_identical(inspect_address(address)$code, NA_character_)
  })
  for (name in names(bad)) {
    local({
      local_mocked_bindings(dep_raddr_nat64 = function(x, prefix) {
        answer(bad[[name]])
      })
      res <- NULL
      expect_no_error(res <- inspect_address(address))
      expect_identical(res$code, "malformed-address", label = name)
    })
  }
})

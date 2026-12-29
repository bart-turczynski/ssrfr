# Gates 1-3 of ssrfr-v1.md §5 on one address, with the address dimension of
# §5.0's precedence and §6.5's mapping from raddr facts to a reason code.
#
# address_gates() takes one address as canonical text: a literal host from
# libcurl's parse with its brackets removed (L0), or one answer of the
# resolver (L1). raddr parses it (r-binding.md §2.6) and classifies it;
# ssrfr only reads the facts and applies policy. Every raddr call goes through
# a guarded reading (R/dependencies.R); one that fails refuses the address as
# `malformed-address` (§5.1, §6.5, INV-11), never as an R error.

# The embedding kinds whose extracted address is the destination, which gate 2
# reads (§5). 6to4, Teredo and ISATAP carry tunnel underlay instead; gates 1
# and 3 read those too.
destination_embedding_kinds <- c(
  "ipv4_mapped",
  "ipv4_translated",
  "ipv4_compatible",
  "nat64_wk",
  "nat64_local",
  "nat64_nsp"
)

# The prefix lengths a NAT64 prefix may have (RFC 6052 §2.2), which gate 2
# reads every IPv6 address under (§5).
nat64_prefix_lengths <- c(32L, 40L, 48L, 56L, 64L, 96L)

# raddr embedding kinds and their codes (§6.5).
embedding_kind_codes <- c(
  ipv4_mapped = "ipv4-mapped",
  ipv4_translated = "ipv4-translated",
  ipv4_compatible = "ipv4-compatible",
  nat64_wk = "nat64",
  nat64_local = "nat64",
  nat64_nsp = "nat64",
  "6to4" = "6to4",
  teredo = "teredo",
  isatap = "isatap"
)

# raddr categories with a code of their own (§6.5); every other category that
# refuses maps to `reserved`.
named_category_codes <- c(
  loopback = "loopback",
  private = "private",
  link_local = "link-local",
  unspecified = "unspecified",
  this_network = "this-network",
  shared = "shared",
  multicast = "multicast"
)

# A finding: the reason code the facts carry under the policy, and operator
# detail naming the lifecycle step (§12), the gate and tier (§5, §5.0), and
# the facts behind the code (§6.4). Only values ssrfr derives go into
# `detail`, never a value the caller supplied.
new_finding <- function(
  code,
  step,
  host = NA_character_,
  address = NA_character_,
  ...
) {
  list(
    code = code,
    host = host,
    address = address,
    detail = c(list(step = as.integer(step)), list(...))
  )
}

# Classifies one address (canonical text) and applies gates 1-3. Returns a
# list:
#   finding    NULL when no gate refuses
#   facts      what raddr reported, NULL when raddr failed
#   admission  what admitted the address: "provider" (an
#              allow_provider_endpoints entry), "range" (a caller allow range)
#              or "reachable" (the built-ins); NULL on a refusal. It is for
#              the private observations (§6.9) and never one of the `facts`,
#              which ssrf_inspect_url() returns
#   readable   TRUE when raddr read the address, NA when that reading failed
address_gates <- function(text, policy) {
  addr <- read_address(text)
  read <- if (!is.null(addr)) address_gates_read(text, addr)
  out <- if (is.null(read)) {
    address_gates_malformed(text)
  } else {
    address_gates_decide(read, policy)
  }
  out$readable <- if (is.null(addr)) NA else TRUE
  out
}

# Gates 1-3 on an address raddr read whole.
address_gates_decide <- function(read, policy) {
  refused <- address_gates_tier1(read)
  if (!is.null(refused)) {
    return(refused)
  }
  address_gates_policy(read, policy)
}

# address_gates()'s `malformed-address` result: gate 1b, tier 1, with the
# facts raddr reported, or NULL when it failed before reporting them.
address_gates_malformed <- function(text, facts = NULL) {
  list(
    finding = new_finding(
      "malformed-address",
      8L,
      address = text,
      gate = "1b",
      tier = 1L
    ),
    facts = facts
  )
}

# What raddr reports about `addr`, its parsed value of `text`: `family`,
# `reach`, `category`, `embeddings`, the `carried` addresses in them, parsed,
# its own provider `endpoint` (NA when none), the `embedded` provider
# endpoints, all `endpoints` together, and the `facts` address_gates()
# returns. NULL when any raddr reading fails.
address_gates_read <- function(text, addr) {
  own <- address_gates_classify(addr)
  if (is.null(own)) {
    return(NULL)
  }
  carried <- carried_addresses(own$embeddings)
  is_destination <- own$embeddings$kind %in% destination_embedding_kinds
  embedded <- if (!is.null(carried)) {
    embedded_endpoints(carried[is_destination])
  }
  if (is.null(embedded)) {
    return(NULL)
  }
  endpoint <- own$endpoint
  c(
    list(text = text, addr = addr, carried = carried),
    own,
    list(
      embedded = embedded,
      endpoints = c(endpoint[!is.na(endpoint)], embedded),
      facts = list(
        address = text,
        family = own$family,
        reachability = own$reach,
        category = own$category,
        embeddings = own$embeddings,
        provider_endpoint = endpoint
      )
    )
  )
}

# raddr's facts about the parsed address `addr` itself: `reach`,
# `category`, `family`, `embeddings` and its provider `endpoint` (NA when
# none). NULL when any reading fails.
address_gates_classify <- function(addr) {
  reach <- read_reachability(addr)
  category <- read_category(addr)
  family <- read_family(addr)
  embeddings <- read_embeddings(addr)
  endpoint <- if (is.null(family)) NULL else provider_endpoint_of(addr, family)
  if (
    is.null(reach) ||
      is.null(category) ||
      is.null(embeddings) ||
      is.null(endpoint)
  ) {
    return(NULL)
  }
  list(
    reach = reach,
    category = category,
    family = family,
    embeddings = embeddings,
    endpoint = endpoint
  )
}

# address_gates()'s refusal as `code` at `gate` and `tier`, with the detail
# the facts in `read` carry: the category, the first embedding's kind, and
# for `cloud-metadata` the provider kind of the first endpoint. `...` adds to
# the detail.
address_gates_refuse <- function(read, code, gate, tier, ...) {
  detail <- list(gate = gate, tier = tier, category = read$category)
  if (nrow(read$embeddings)) {
    detail$embedding_kind <- read$embeddings$kind[[1L]]
  }
  if (identical(code, "cloud-metadata") && length(read$endpoints)) {
    detail$provider_kind <- provider_kind(read$endpoints[[1L]])
  }
  detail <- c(detail, list(...))
  finding <- do.call(
    new_finding,
    c(list(code, 8L, address = read$text), detail)
  )
  list(finding = finding, facts = read$facts)
}

# §5.1: multicast is a determinate outer refusal even when raddr reports
# NA. Preserve the raw reading in facts and grade embeddings separately.
outer_reachability <- function(read) {
  if (read$category == "multicast") FALSE else read$reach
}

# Tier 1 (§5.0) refuses indeterminate reachability, an unreachable embedding
# or an embedded provider endpoint, then a provider endpoint under any NAT64
# prefix. Return NULL when tier 1 passes.
address_gates_tier1 <- function(read) {
  embeddings <- read$embeddings
  if (is.na(outer_reachability(read)) || anyNA(embeddings$reachability)) {
    code <- fact_code(embeddings, read$category, read$endpoints)
    return(address_gates_refuse(read, code, "1b", 1L))
  }
  if (length(read$embedded)) {
    return(address_gates_refuse(read, "cloud-metadata", "2", 1L))
  }
  if (!all(embeddings$reachability)) {
    code <- fact_code(embeddings, read$category, read$endpoints)
    return(address_gates_refuse(read, code, "1c", 1L))
  }
  address_gates_nat64(read)
}

# Gate 2's reading of an IPv6 address under any NAT64 prefix (§5), the last
# check of tier 1: a refusal when a provider endpoint stands where a translator
# would find an IPv4 address, or NULL. An address that is a provider endpoint
# itself is judged as that at tier 4.
address_gates_nat64 <- function(read) {
  if (identical(read$family, "v4") || !is.na(read$endpoint)) {
    return(NULL)
  }
  found <- nat64_endpoint(read$addr)
  if (is.null(found)) {
    return(address_gates_malformed(read$text, read$facts))
  }
  if (!length(found)) {
    return(NULL)
  }
  read$endpoints <- found$endpoint
  address_gates_refuse(
    read,
    "cloud-metadata",
    "2",
    1L,
    endpoint = found$endpoint,
    prefix_length = found$prefix_length
  )
}

# Tiers 2-4 (§5.0) on an address tier 1 passed: the caller's deny ranges,
# then its allow ranges against the built-ins. A refusal, or the admission.
address_gates_policy <- function(read, policy) {
  refused <- address_gates_tier2(read, policy)
  if (!is.null(refused)) {
    return(refused)
  }
  address_gates_tiers34(read, policy)
}

# Tier 2: a caller deny range. A refusal, or NULL when no deny range holds
# the address or one embedded in it.
address_gates_tier2 <- function(read, policy) {
  for (addr in c(list(read$addr), read$carried)) {
    denied <- read_within_any(addr, policy$deny_ranges)
    if (is.null(denied)) {
      return(address_gates_malformed(read$text, read$facts))
    }
    if (denied) {
      return(address_gates_refuse(read, "range-denied", "3", 2L))
    }
  }
  NULL
}

# Tiers 3 and 4 on an address no deny range holds: a refusal, or the
# admission.
address_gates_tiers34 <- function(read, policy) {
  endpoint <- read$endpoint

  # A provider endpoint (gate 2): only allow_provider_endpoints reopens it at
  # tier 3, never an allow range.
  if (!is.na(endpoint)) {
    if (endpoint %in% policy$allow_provider_endpoints) {
      return(address_gates_admit(read, "provider"))
    }
    return(address_gates_refuse(read, "cloud-metadata", "2", 4L))
  }

  # Tier 3: a caller allow range overrides tier 4 for this address.
  allowed <- read_within_any(read$addr, policy$allow_ranges)
  if (is.null(allowed)) {
    return(address_gates_malformed(read$text, read$facts))
  }

  # Tier 4: the built-ins, gate 1a.
  if (allowed || outer_reachability(read)) {
    return(address_gates_admit(read, if (allowed) "range" else "reachable"))
  }
  code <- fact_code(read$embeddings, read$category, read$endpoints)
  address_gates_refuse(read, code, "1a", 4L)
}

# address_gates()'s admission, by `admission`.
address_gates_admit <- function(read, admission) {
  list(finding = NULL, facts = read$facts, admission = admission)
}

# §6.5's mapping for a refusal that the reachability facts carry. The most
# specific fact wins: a provider endpoint (gate 2), then the embedding kind,
# then the category; a category without a code of its own is `reserved`.
fact_code <- function(embeddings, category, endpoints) {
  if (length(endpoints)) {
    return("cloud-metadata")
  }
  if (nrow(embeddings)) {
    code <- embedding_kind_codes[embeddings$kind[[1L]]]
    if (!is.na(code)) {
      return(unname(code))
    }
  }
  code <- named_category_codes[category]
  if (is.na(code)) "reserved" else unname(code)
}

# The address of each row of `embeddings`, parsed: a list, or NULL when raddr
# fails on one.
carried_addresses <- function(embeddings) {
  out <- lapply(embeddings$address, read_address)
  if (any(vapply(out, is.null, logical(1L)))) NULL else out
}

# The provider-endpoint rows among the `carried` addresses (§5, gate 2): a
# character vector, or NULL when raddr fails on one.
embedded_endpoints <- function(carried) {
  out <- character()
  for (e in carried) {
    family <- read_family(e)
    hit <- if (is.null(family)) NULL else provider_endpoint_of(e, family)
    if (is.null(hit)) {
      return(NULL)
    }
    out <- c(out, hit[!is.na(hit)])
  }
  out
}

# The provider endpoint that the IPv6 address `addr` carries under any NAT64
# prefix: a list of the `endpoint`, a row of the table, and the `prefix_length`,
# the first in the order of nat64_prefix_lengths. An empty list when it carries
# none, NULL when raddr fails.
nat64_endpoint <- function(addr) {
  bytes <- read_bytes(addr)
  rows <- domain_provider_endpoints()$address
  rows <- rows[!grepl(":", rows, fixed = TRUE)]
  if (length(bytes) != 16L) {
    return(NULL)
  }
  # Every position is a run of whole octets, so an address without all four
  # octets of an endpoint, wherever they are, carries none. That spares nearly
  # every address the six readings below, which take longer than all else here.
  octets <- lapply(strsplit(rows, ".", fixed = TRUE), as.integer)
  held <- vapply(octets, function(x) all(x %in% as.integer(bytes)), NA)
  if (!any(held)) {
    return(list())
  }
  carried <- read_nat64_addresses(bytes, nat64_prefix_lengths)
  if (is.null(carried)) {
    return(NULL)
  }
  at <- which(carried %in% rows)
  if (!length(at)) {
    return(list())
  }
  list(
    endpoint = carried[[at[[1L]]]],
    prefix_length = nat64_prefix_lengths[[at[[1L]]]]
  )
}

# The provider-endpoint row that `addr` is, by value: its key, NA_character_
# when it is none, or NULL when raddr fails. A row is written as canonical
# text, so the block for it is the row with a /32 or /128 prefix. raddr is
# asked about every row of the family in one call, and row by row only once
# that call says that one of them holds the address.
provider_endpoint_of <- function(addr, family) {
  rows <- domain_provider_endpoints()$address
  v4 <- identical(family, "v4")
  rows <- rows[grepl(":", rows, fixed = TRUE) != v4]
  blocks <- paste0(rows, if (v4) "/32" else "/128")
  hit <- read_within_any(addr, blocks)
  if (is.null(hit)) {
    return(NULL)
  }
  if (!hit) {
    return(NA_character_)
  }
  provider_endpoint_row(addr, rows, blocks)
}

# The first of `rows` whose block holds `addr`, when raddr has said that one of
# `blocks` does. NULL when raddr fails on any of them, or now says that none
# does.
provider_endpoint_row <- function(addr, rows, blocks) {
  hits <- lapply(blocks, function(block) read_within_any(addr, block))
  if (any(vapply(hits, is.null, logical(1L)))) {
    return(NULL)
  }
  held <- rows[unlist(hits)]
  if (length(held)) held[[1L]] else NULL
}

provider_kind <- function(row) {
  table <- domain_provider_endpoints()
  table$kind[match(row, table$address)]
}

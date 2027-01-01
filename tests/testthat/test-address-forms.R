# One address in other forms (ssrfr-v1.md §5 gate 3, INV-13, INV-14, INV-11):
# an IPv6 address that leads to an IPv4 one, a zone, percent-encoded and
# fullwidth digits, and an answer raddr does not know. A hop's address comes
# from the URL's host, from the resolver or from a redirect, so each form is
# tried all three ways, with no network I/O.

# A hop that a redirect came from, prepared once: only its Location changes.
redirecting <- new.env(parent = emptyenv())

redirect_to <- function(url) {
  if (is.null(redirecting$hop)) {
    mock_answers("9.9.9.9")
    redirecting$hop <- ssrf_prepare_hop(
      "http://first.example/",
      ssrf_policy(),
      request = list()
    )
  }
  set_state(
    redirecting$hop,
    fetchable = FALSE,
    fetched = TRUE,
    status = 302L,
    location = url,
    location_count = 1L,
    outcome = "response"
  )
}

# What ssrf_prepare_hop() makes of `address` arriving each way: a list of
# `host`, `answer` and `redirect`. CRAN's run takes the first alone; the corpus
# has the others.
arrives <- function(address, policy) {
  host <- if (grepl(":", address, fixed = TRUE)) {
    paste0("[", address, "]")
  } else {
    address
  }
  url <- paste0("http://", host, "/")
  prepare <- function(...) ssrf_prepare_hop(..., policy = policy)
  host <- prepare(url, request = list())
  if (on_cran()) {
    return(list(host = host))
  }
  mock_answers(address)
  list(
    host = host,
    answer = prepare("http://name.example/", request = list()),
    redirect = prepare(url, from = redirect_to(url))
  )
}

# Every kind of embedding raddr reports: `public` carries 93.184.216.34 and
# `private` 10.0.0.5. `wrapper` is a range around the outer address, `code` the
# reason code of the kind, `gate` the gate that refuses `public` without a
# policy, NA when none does.
forms <- list(
  ipv4_mapped = list(
    public = "::ffff:5db8:d822",
    private = "::ffff:a00:5",
    wrapper = "::ffff:0:0/96",
    code = "ipv4-mapped",
    gate = "1a"
  ),
  ipv4_translated = list(
    public = "::ffff:0:5db8:d822",
    private = "::ffff:0:a00:5",
    wrapper = "::ffff:0:0:0/96",
    code = "ipv4-translated",
    gate = "1a"
  ),
  ipv4_compatible = list(
    public = "::5db8:d822",
    private = "::a00:5",
    wrapper = "::/96",
    code = "ipv4-compatible",
    gate = "1a"
  ),
  nat64_wk = list(
    public = "64:ff9b::5db8:d822",
    private = "64:ff9b::a00:5",
    wrapper = "64:ff9b::/96",
    code = "nat64",
    gate = NA
  ),
  nat64_local = list(
    public = "64:ff9b:1:5db8:d8:2200::",
    private = "64:ff9b:1:a00:0:500::",
    wrapper = "64:ff9b:1::/48",
    code = "nat64",
    gate = "1a"
  ),
  isatap = list(
    public = "2606:4700::5efe:5db8:d822",
    private = "2606:4700::5efe:a00:5",
    wrapper = "2606:4700::/32",
    code = "isatap",
    gate = NA
  ),
  `6to4` = list(
    public = "2002:5db8:d822::1",
    private = "2002:a00:5::1",
    wrapper = "2002::/16",
    code = "6to4",
    gate = "1b"
  ),
  teredo_client = list(
    public = "2001:0:808:808::a247:27dd",
    private = "2001:0:808:808::f5ff:fffa",
    wrapper = "2001::/32",
    code = "teredo",
    gate = "1b"
  ),
  teredo_server = list(
    public = "2001:0:5db8:d822::f7f7:f7f7",
    private = "2001:0:a00:5::f7f7:f7f7",
    wrapper = "2001::/32",
    code = "teredo",
    gate = "1b"
  )
)

# Expects `code` at `gate` for `address` under `policy`, or a binding when
# `gate` is NA, whichever way the address arrives.
expect_arrives <- function(address, policy, code, gate, label) {
  hops <- arrives(address, policy)
  for (way in names(hops)) {
    hop <- hops[[way]]
    at <- paste(label, address, way)
    if (is.na(gate)) {
      expect_true(inherits(hop, "ssrfr_binding"), label = at)
      next
    }
    expect_true(inherits(hop, "ssrfr_refusal"), label = at)
    expect_identical(hop$code, code, label = at)
    expect_identical(hop$detail$gate, gate, label = at)
    # By value: libcurl 8.24.0 writes `::ffff:a00:5` as `::ffff:10.0.0.5`.
    expect_identical(
      canonical_address(hop$address),
      canonical_address(address),
      label = at
    )
  }
}

test_that("the forms carry the addresses they are here for", {
  skip_on_cran()
  for (name in names(forms)) {
    form <- forms[[name]]
    for (address in c("public", "private")) {
      facts <- address_gates(form[[address]], ssrf_policy())$facts
      kind <- sub("_(client|server)$", "", name)
      expect_true(all(facts$embeddings$kind == kind), label = name)
      inner <- if (address == "public") "93.184.216.34" else "10.0.0.5"
      expect_true(inner %in% facts$embeddings$address, label = name)
    }
  }
  kinds <- unique(sub("_(client|server)$", "", names(forms)))
  # raddr reads an operator's own NAT64 prefix only when it is told of one.
  expect_setequal(kinds, setdiff(names(embedding_kind_codes), "nat64_nsp"))
})

test_that("a deny range holds an address that another one carries", {
  inner <- c("203.0.114.0/24", "93.184.216.0/24")
  for (name in if (on_cran()) names(forms)[1L] else names(forms)) {
    form <- forms[[name]]
    never <- identical(form$gate, "1b")
    code <- if (never) form$code else "range-denied"
    gate <- if (never) "1b" else "3"
    denied <- list(
      alone = ssrf_policy(deny_ranges = inner),
      `allowed wrapper` = ssrf_policy(
        allow_ranges = form$wrapper,
        deny_ranges = inner
      ),
      `both allowed` = ssrf_policy(
        allow_ranges = c(form$wrapper, "93.184.216.0/24"),
        deny_ranges = inner
      )
    )
    for (at in names(denied)) {
      expect_arrives(form$public, denied[[at]], code, gate, paste(name, at))
    }
    # A deny range beside the inner address changes nothing.
    beside <- ssrf_policy(deny_ranges = "93.184.217.0/24")
    expect_arrives(form$public, beside, form$code, form$gate, name)
  }
})

test_that("an allow range opens the address it holds, not one inside it", {
  for (name in if (on_cran()) names(forms)[1L] else names(forms)) {
    form <- forms[[name]]
    # The wrapper's range opens the forms of a public address, unless raddr
    # does not know where such an address leads.
    wrapper <- ssrf_policy(allow_ranges = form$wrapper)
    opened <- if (identical(form$gate, "1b")) "1b" else NA
    expect_arrives(form$public, wrapper, form$code, opened, name)

    # The IPv4 range gives every form the answer it has without a policy.
    inner <- ssrf_policy(allow_ranges = c("93.184.216.0/24", "10.0.0.0/8"))
    expect_arrives(form$public, inner, form$code, form$gate, name)

    # A private address inside stays refused, whatever is allowed.
    gate <- if (identical(form$gate, "1b")) "1b" else "1c"
    ranges <- list(
      character(),
      form$wrapper,
      "10.0.0.0/8",
      c(form$wrapper, "10.0.0.0/8"),
      c("::/0", "0.0.0.0/0")
    )
    for (allow in ranges) {
      policy <- ssrf_policy(allow_ranges = allow)
      at <- paste(name, "allow", toString(allow))
      expect_arrives(form$private, policy, form$code, gate, at)
    }
  }
  # The direct address is what the IPv4 range is for.
  direct <- ssrf_policy(allow_ranges = "10.0.0.0/8")
  expect_arrives("10.0.0.5", direct, NA, NA, "direct")
})

test_that("a zone does not take an address out of a range", {
  policy <- ssrf_policy(
    allow_ranges = "fe80::/10",
    deny_ranges = c("fe80::1/128", "2606:2800::/32")
  )
  for (address in c("fe80::1", "2606:2800::1")) {
    for (zone in c("%en0", "%1", "%25en0")) {
      for (hop in arrives(paste0(address, zone), policy)) {
        expect_false(inherits(hop, "ssrfr_binding"), label = zone)
      }
    }
  }
  # Without a policy of its own, a zone on a refused address changes nothing.
  for (address in c("fe80::1%en0", "::1%lo0", "::ffff:127.0.0.1%lo0")) {
    for (hop in arrives(address, ssrf_policy())) {
      expect_false(inherits(hop, "ssrfr_binding"), label = address)
    }
  }
  # A rule with a zone could match nothing, so it is an error.
  for (range in c("fe80::1%en0/128", "fe80::%en0/10")) {
    expect_error(
      ssrf_policy(deny_ranges = range),
      class = "ssrfr_error_invalid_policy"
    )
  }
})

test_that("a digit in another spelling is the same address", {
  policy <- ssrf_policy(deny_ranges = "93.184.216.0/24")
  spellings <- c(
    "127.0.0.%31",
    "%31%32%37.0.0.1",
    "\uff11\uff12\uff17.0.0.1",
    "10.0.0.\uff15",
    "169.254.169.25%34",
    "93.184.216.%33%34",
    "93.184.216.3\uff14"
  )
  for (address in spellings) {
    for (hop in arrives(address, policy)) {
      expect_false(inherits(hop, "ssrfr_binding"), label = address)
    }
  }
})

test_that("an answer raddr does not know refuses", {
  skip_on_cran()
  unknown <- list(
    dep_raddr_reachability = function(x) rep(NA, length(x)),
    dep_raddr_category = function(x) rep(NA_character_, length(x)),
    dep_raddr_family = function(x) rep(NA_character_, length(x)),
    dep_raddr_within_any = function(x, blocks) rep(NA, length(x))
  )
  policy <- ssrf_policy(deny_ranges = "203.0.114.0/24")
  for (address in c("93.184.216.34", "64:ff9b::5db8:d822")) {
    for (hop in arrives(address, policy)) {
      expect_s3_class(hop, "ssrfr_binding")
    }
    for (name in names(unknown)) {
      local({
        do.call(local_mocked_bindings, unknown[name])
        hops <- list(
          ssrf_prepare_hop("http://93.184.216.34/", policy, list())
        )
        mock_answers(address)
        hops[[2L]] <- ssrf_prepare_hop("http://name.example/", policy, list())
        for (hop in hops) {
          expect_s3_class(hop, "ssrfr_refusal")
        }
      })
    }
  }
})

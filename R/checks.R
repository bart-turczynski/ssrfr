# Steps 6-8 of the request lifecycle (ssrfr-v1.md §12) for a hop that
# parse_hop() (R/parse.R) passed: the one set of checks that
# ssrf_inspect_url() (R/inspect.R) and ssrf_prepare_hop() (R/binding.R) both
# run, so what inspection reports is what the guard decides. The parse before
# it, a redirect hop's plan, and everything after it stay with the callers.

# The host rules (step 6), then gates 1-3 on an address literal, or for a name
# the lookup and gates 1-3 on every answer (steps 7 and 8). With `resolve`
# FALSE a name is never looked up (L0, §1.1). Returns a list:
#   finding     the first refusal or failure, or NULL
#   validated   the addresses a connection may use (INV-5), character() on a
#               finding and for a name that was not looked up
#   received    host_policy()'s reading
#   literal     check_literal()'s record, for a literal step 6 passed
#   resolution  resolve_hop()'s list, for a name that was looked up
# `late` says whether the hop's time has run out, which resolve_hop() asks.
check_hop <- function(hop, policy, resolve = TRUE, late = never_late) {
  out <- host_policy(hop, policy)
  out$validated <- character()
  if (!is.null(out$finding)) {
    return(out)
  }
  if (hop$host_kind %in% c("ipv4", "ipv6")) {
    out$literal <- check_literal(hop, policy)
    out$finding <- out$literal$finding
    out$validated <- out$literal$validated
  } else if (resolve) {
    out$resolution <- resolve_hop(hop, policy, late)
    out$finding <- out$resolution$finding
    out$validated <- out$resolution$validated
  }
  out
}

# Step 8 for an address literal: gates 1-3 on the address, then its canonical
# text, the pin target (r-binding.md §2.6). Returns address_gates()'s list
# with `address`, the literal, and `validated`; its `finding` carries the
# hop's host, and is `malformed-address` as well when raddr read the address
# but cannot write it back.
check_literal <- function(hop, policy) {
  out <- address_gates(hop$address, policy)
  out$address <- hop$address
  out$validated <- character()
  if (is.null(out$finding)) {
    canonical <- canonical_address(hop$address)
    if (is_string(canonical)) {
      out$validated <- canonical
    } else {
      out$finding <- address_gates_malformed(hop$address)$finding
    }
  }
  if (!is.null(out$finding)) {
    out$finding$host <- hop$host
  }
  out
}

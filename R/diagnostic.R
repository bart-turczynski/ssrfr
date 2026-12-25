#' Collect private observations for one guarded hop
#'
#' These opt-in variants of [ssrf_prepare_hop()] and [ssrf_fetch()] run the
#' same checks once. Pass only the binding in `value` to fetch or as `from`.
#' A fetch spends the binding. Either variant can be used alone.
#'
#' Keep the pair private. Serialization can expose network facts and the
#' entire ordinary result, including secrets. Use [ssrf_public_reason()] on
#' a refusal or failure before crossing a trust boundary. No automatic logging.
#'
#' @inheritParams ssrf_prepare_hop
#' @param request A first-hop plan as in [ssrf_prepare_hop()]. Use `list()`
#'   for a plain GET. Supply exactly one of `request` and `from`.
#' @param binding An unspent binding from a successful preparation.
#' @return A private pair with the ordinary `value` and `observations`.
#'   Preparation reports parser checks, literal facts or `dns` with the
#'   absolute question, elapsed seconds and ordered answer rows. Fetch reports
#'   `attempts` with validated indices, pin checks, limits, decoded byte
#'   counts and available curl times in seconds. Pinned name lookup time
#'   does not measure upstream DNS. Missing groups were never reached,
#'   `NA` means unavailable. A failed measurement or omission sets
#'   `complete` to false. At most 64 rows survive, including a decisive
#'   refusal or final attempt. Original positions and omission counts remain.
#'   Each address keeps up to eight embeddings. Up to 32 diagnostic tokens
#'   and 255 bytes per string are retained. Measurement uses elapsed budget.
#' @examples
#' result <- ssrf_prepare_hop_diagnostic(
#'   "http://127.0.0.1/", ssrf_policy(), request = list()
#' )
#' result$observations
#' if (inherits(result$value, "ssrfr_binding")) {
#'   fetched <- ssrf_fetch_diagnostic(result$value)
#' }
#' @export
ssrf_prepare_hop_diagnostic <- function(
  url,
  policy,
  request = NULL,
  from = NULL
) {
  prepared <- prepare_entry(url, policy, request, from)
  obs <- new_observations()
  observe_preparation(obs, prepared$hop, prepared$checks)
  private_pair(prepare_outcome(prepared), obs)
}

#' @rdname ssrf_prepare_hop_diagnostic
#' @export
ssrf_fetch_diagnostic <- function(binding) {
  obs <- new_observations()
  obs$attempts <- list()
  value <- fetch_entry(binding, obs)
  private_pair(value, obs)
}

new_observations <- function() {
  obs <- new.env(parent = emptyenv())
  obs$complete <- TRUE
  obs$omitted <- 0L
  obs
}

private_pair <- function(value, obs) {
  data <- as.list(obs)
  data <- data[!vapply(data, is.null, logical(1))]
  structure(
    list(
      value = value,
      observations = structure(data, class = "ssrfr_observations")
    ),
    class = "ssrfr_diagnostic"
  )
}

#' @export
format.ssrfr_observations <- function(x, ...) {
  if (isTRUE(x$complete)) {
    "<private observations>"
  } else {
    "<private observations: incomplete>"
  }
}

#' @export
format.ssrfr_diagnostic <- function(x, ...) format(x$observations)

#' @export
print.ssrfr_diagnostic <- function(x, ...) print_formatted(x, ...)
#' @export
print.ssrfr_observations <- function(x, ...) print_formatted(x, ...)

#' @exportS3Method utils::str
str.ssrfr_diagnostic <- function(object, ...) cat(format(object), "\n")
#' @exportS3Method utils::str
str.ssrfr_observations <- str.ssrfr_diagnostic

# The observations of a preparation (§6.9), built from what the steps read
# before the hop's elapsed time is taken, so they count against it: `hop`,
# parse_hop()'s list, and `checks`, check_hop()'s, or NULL for a hop that did
# not reach it. A fault in one group loses that group and no other.
observe_preparation <- function(obs, hop, checks) {
  observe_parse(obs, hop$readings)
  if (is.null(checks)) {
    return(invisible(NULL))
  }
  # On a first hop the string received is the one parsed, already observed.
  if (!identical(hop$received, hop$url)) {
    observe(obs, obs$received <- diagnostic_tokens(obs, checks$received))
  }
  literal <- checks$literal
  if (!is.null(literal)) {
    observe(
      obs,
      obs$literal <- address_row(
        obs,
        1L,
        literal$address,
        literal$readable,
        literal
      )
    )
  }
  if (!is.null(checks$resolution)) {
    observe(obs, observe_dns(obs, checks$resolution))
  }
}

# The observations of parse_boundary()'s `readings`, NULL when the hop did not
# reach it. A reading that was never made leaves no observation; one that
# failed is NULL there, and unavailable here.
observe_parse <- function(obs, readings) {
  read <- function(name, expr) {
    if (name %in% names(readings)) observe(obs, expr)
  }
  read("verdicts", {
    verdicts <- readings$verdicts
    obs$syntax <- obs_token(obs, verdicts$layer1, c("pass", "fail"))
    obs$policy <- obs_token(
      obs,
      verdicts$layer2,
      c(
        "admitted",
        "admitted-ftp",
        "rejected-scheme",
        "admitted-scheme-relative"
      )
    )
  })
  read("input", obs$input <- diagnostic_tokens(obs, readings$input))
  read("is_ip", obs$is_ip <- plain_flag(readings$is_ip))
  read("wire", obs$wire <- diagnostic_tokens(obs, readings$wire))
  read("agree", observe_agreement(obs, readings$agree, readings$hosts))
}

# Whether the two parsers agreed on the host, and the `hosts` they read, which
# are kept only on agreement and when both are safe to retain.
observe_agreement <- function(obs, agree, hosts) {
  obs$agreement <- if (is.na(agree)) {
    "indeterminate"
  } else if (agree) {
    "agree"
  } else {
    "disagree"
  }
  if (isTRUE(agree)) {
    hosts <- c(obs_text(obs, hosts[[1L]]), obs_text(obs, hosts[[2L]]))
    if (!anyNA(hosts)) obs$hosts <- hosts
  }
}

# Only force observation expressions here. Guard work runs outside this scope.
observe <- function(obs, expr) {
  if (!is.null(obs)) {
    failed <- function(cnd) obs$complete <- FALSE
    tryCatch(force(expr), warning = failed, error = failed, message = failed)
  }
  invisible(NULL)
}

plain_flag <- function(x) {
  if (is.logical(x) && length(x) == 1L) .subset2(x, 1L) else NA
}

obs_token <- function(obs, x, allowed) {
  if (is.character(x) && length(x) == 1L) {
    value <- .subset2(x, 1L)
    if (
      !is.na(value) &&
        nchar(value, type = "bytes") <= 255L &&
        value %in% allowed
    ) {
      return(allowed[[match(value, allowed)]])
    }
  }
  obs$complete <- FALSE
  NA_character_
}

obs_text <- function(obs, x, ip = FALSE) {
  if (is.character(x) && length(x) == 1L) {
    text <- .subset2(x, 1L)
    pattern <- if (ip) "^[0-9a-fA-F:.]+$" else "^[][a-zA-Z0-9._:-]+$"
    if (
      !is.na(text) &&
        nchar(text, type = "bytes") <= 255L &&
        grepl(pattern, text, useBytes = TRUE)
    ) {
      return(text)
    }
  }
  obs$complete <- FALSE
  NA_character_
}

diagnostic_tokens <- function(obs, x) {
  if (is.null(x)) {
    return(NA_character_)
  }
  keep <- min(length(x), 32L - length(obs$input) - length(obs$wire))
  obs$tokens_omitted <- default_if_null(obs$tokens_omitted, 0L) +
    length(x) -
    keep
  if (keep < length(x)) {
    obs$complete <- FALSE
  }
  allowed <- c(
    numeric_literal_shapes,
    ace_label_failure,
    empty_label_diagnostic,
    "explicit-default-port",
    "invalid-credentials",
    "ipv6-non-canonical",
    "ipv6-embedded-ipv4",
    "invalid-url-unit",
    "reverse-solidus",
    "special-scheme-missing-following-solidus",
    "invalid-reverse-solidus"
  )
  vapply(
    seq_len(keep),
    function(i) obs_token(obs, .subset2(x, i), allowed),
    character(1)
  )
}

embedding_rows <- function(obs, e) {
  n <- min(8L, nrow(e))
  if (n < nrow(e)) {
    obs$complete <- FALSE
  }
  lapply(seq_len(n), function(i) {
    list(
      kind = obs_token(obs, e$kind[[i]], names(embedding_kind_codes)),
      role = obs_token(
        obs,
        e$role[[i]],
        c("embedded", "server", "client", "prefix", "interface")
      ),
      address = obs_text(obs, e$address[[i]], TRUE),
      reachable = plain_flag(e$reachability[[i]])
    )
  })
}

address_row <- function(obs, i, text, readable, record) {
  if (is.na(plain_flag(readable))) {
    obs$complete <- FALSE
  }
  row <- list(
    index = i,
    readable = plain_flag(readable),
    address = if (isTRUE(readable)) obs_text(obs, text, TRUE) else NA_character_
  )
  if (is.null(record)) {
    return(row)
  }
  finding <- record$finding
  row$decision <- default_if_null(finding$code, "admitted")
  row$gate <- finding$detail$gate
  row$tier <- finding$detail$tier
  f <- record$facts
  if (is.null(f)) {
    return(row)
  }
  row$admission <- record$admission
  row$family <- obs_token(obs, f$family, c("v4", "v6", "v6_4in6"))
  row$category <- obs_token(
    obs,
    f$category,
    c(
      names(named_category_codes),
      "global",
      "protocol",
      "documentation",
      "benchmarking",
      "future_use",
      "broadcast",
      "anycast",
      "dummy",
      "discovery",
      "special",
      "unallocated",
      "discard"
    )
  )
  row$reachable <- plain_flag(f$reachability)
  row$embeddings <- embedding_rows(obs, f$embeddings)
  row$omitted <- max(0L, nrow(f$embeddings) - 8L)
  row
}

# The lookup's observation, from resolve_hop()'s list `out`: at most 64 answer
# rows, the decisive one among them (§6.9).
observe_dns <- function(obs, out) {
  n <- length(out$answers)
  indices <- seq_len(min(n, 64L))
  if (isTRUE(out$decided_by > 64L)) {
    indices[[64L]] <- out$decided_by
  }
  obs$omitted <- n - length(indices)
  if (obs$omitted > 0L || is.null(out$seconds)) {
    obs$complete <- FALSE
  }
  obs$dns <- list(
    query = obs_text(obs, out$query),
    seconds = out$seconds,
    result = default_if_null(
      out$finding$detail$check,
      if (is.null(out$finding)) "validated" else "refused"
    ),
    answers = list()
  )
  obs$dns$answers <- lapply(indices, function(i) {
    row <- list(index = i, unavailable = TRUE)
    observe(
      obs,
      row <- address_row(
        obs,
        i,
        .subset2(out$answers, i),
        out$readable[[i]],
        out$addresses[[i]]
      )
    )
    row
  })
}

# Counts the decoded bytes of every delivery, and of every step of unpacking
# (§6.9), apart from the bytes the guard accepts. `bytes` turns NA, for good,
# when a count fails, and `complete` FALSE; the callback goes on either way.
new_delivery_counter <- function() {
  counter <- new.env(parent = emptyenv())
  counter$bytes <- 0
  counter$complete <- TRUE
  counter
}

count_delivery <- function(counter, x) {
  if (!is.null(counter)) {
    previous <- counter$bytes
    counter$bytes <- NA_real_
    observe(counter, counter$bytes <- delivery_total(previous, x))
  }
}

delivery_total <- function(previous, x) previous + length(x)

# Adds the row of the fetch's attempt number `i` (§6.9), once it has ended:
# what was measured, from the `attempt` and its `transfer`, then what its
# `account` says. A fault in the measurements loses only those.
observe_attempt <- function(obs, i, attempt, transfer, account) {
  if (is.null(obs)) {
    return(invisible(NULL))
  }
  if (!attempt$counter$complete) {
    obs$complete <- FALSE
  }
  row <- NULL
  observe(obs, row <- attempt_metrics(attempt, transfer))
  observe(obs, keep_attempt(obs, i, attempt_row(obs, i, row, account)))
}

attempt_metrics <- function(attempt, transfer) {
  seen <- attempt$seen
  list(
    connect_ms = attempt$opts$connecttimeout_ms,
    total_ms = attempt$opts$timeout_ms,
    protocols = if (is.null(attempt$opts$protocols_str)) "mask" else "string",
    retained = seen$body$bytes,
    observed = if (is.null(transfer) && !seen$body_started) {
      NA_real_
    } else {
      attempt$counter$bytes
    },
    times = attempt_times(transfer),
    stopped = isTRUE(transfer$aborted),
    # The limit a callback stopped the transfer at, which need not be what
    # ended the attempt.
    check = seen$abort$check,
    limit = seen$abort$limit
  )
}

# The seconds curl reports for each phase of `transfer`, NA for one it does
# not. No reading establishes the TLS handshake's (§6.9).
attempt_times <- function(transfer) {
  times <- transfer$times
  if (is.null(times)) {
    times <- c(connect = transfer$connect[[1L]])
  }
  phases <- c(
    "redirect",
    "namelookup",
    "connect",
    "pretransfer",
    "starttransfer",
    "total"
  )
  read <- vapply(
    phases,
    function(key) {
      x <- times[key]
      if (is.numeric(x) && length(x) == 1L && is.finite(x)) {
        .subset2(x, 1L)
      } else {
        NA_real_
      }
    },
    numeric(1)
  )
  c(read, handshake = NA_real_)
}

# `row`, an attempt's measurements, with what its `account` says.
attempt_row <- function(obs, i, row, account) {
  row$index <- i
  row$pin <- if (account$ending == "pin-mismatch") account$check else "match"
  row$ending <- account$ending
  row$step <- account$step
  row$check <- default_if_null(account$check, row$check)
  row$limit <- default_if_null(account$limit, row$limit)
  row$cause <- account$cause
  row$callback <- vapply(
    seq_len(min(3L, length(account$callback))),
    function(j) {
      obs_token(obs, account$callback[[j]], c("debug", "progress", "data"))
    },
    character(1)
  )
  row$measurement <- if (is.null(row$observed) || is.na(row$observed)) {
    "unavailable"
  } else if (!is.null(account$response) && !account$cut_short) {
    "exact"
  } else {
    "lower-bound"
  }
  row
}

# Keeps `row` as attempt number `i`'s: the first 63 rows and the last one.
keep_attempt <- function(obs, i, row) {
  obs$attempts[[min(i, 64L)]] <- row
  obs$omitted <- max(0L, i - 64L)
  if (i > 64L) {
    obs$complete <- FALSE
  }
}

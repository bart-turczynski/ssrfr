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
  obs <- new_observations()
  value <- prepare_entry(url, policy, request, from, obs)
  private_pair(value, obs)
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
  obs$seconds <- obs$literal_read <- NULL
  obs$start <- obs$current <- obs$delivery <- NULL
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
  row$admission <- f$admission
  row$family <- obs_token(obs, f$family, c("v4", "v6", "v6_4in6"))
  row$category <- obs_token(
    obs,
    f$category,
    c(
      names(named_category_codes),
      "global",
      "protocol",
      "documentation",
      "reserved",
      "benchmarking",
      "future_use",
      "broadcast",
      "anycast",
      "dummy",
      "discovery",
      "special",
      "unallocated",
      "unique_local",
      "discard",
      "translation",
      "deprecated"
    )
  )
  row$reachable <- plain_flag(f$reachability)
  row$embeddings <- embedding_rows(obs, f$embeddings)
  row$omitted <- max(0L, nrow(f$embeddings) - 8L)
  row
}

observe_dns <- function(obs, out, readable) {
  n <- length(out$answers)
  decisive <- NULL
  if (!is.null(out$finding) && n > 0L) {
    for (i in seq_len(n)) {
      if (isFALSE(readable[[i]]) || !is.null(out$addresses[[i]]$finding)) {
        decisive <- i
        break
      }
    }
  }
  indices <- seq_len(min(n, 64L))
  if (isTRUE(decisive > 64L)) {
    indices[[64L]] <- decisive
  }
  obs$omitted <- n - length(indices)
  if (obs$omitted > 0L) {
    obs$complete <- FALSE
  }
  obs$dns <- list(
    query = obs_text(obs, out$query),
    seconds = obs$seconds,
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
        readable[[i]],
        out$addresses[[i]]
      )
    )
    row
  })
  obs$seconds <- NULL
}

delivery_total <- function(previous, x) previous + length(x)

attempt_metrics <- function(obs, opts, seen, transfer) {
  phases <- c(
    "redirect",
    "namelookup",
    "connect",
    "pretransfer",
    "starttransfer",
    "total",
    "handshake"
  )
  times <- vapply(
    phases,
    function(key) {
      if (key == "handshake") {
        return(NA_real_)
      }
      x <- transfer$times[key]
      if (key == "connect" && is.null(transfer$times)) {
        x <- transfer$connect
      }
      if (is.numeric(x) && length(x) == 1L && is.finite(x)) {
        .subset2(x, 1L)
      } else {
        NA_real_
      }
    },
    numeric(1)
  )
  list(
    connect_ms = opts$connecttimeout_ms,
    total_ms = opts$timeout_ms,
    protocols = if (is.null(opts$protocols_str)) "mask" else "string",
    retained = seen$bytes,
    observed = if (is.null(transfer) && !seen$body_started) {
      NA_real_
    } else {
      obs$delivery
    },
    times = times,
    stopped = isTRUE(transfer$aborted),
    check = seen$abort$check,
    limit = seen$abort$limit
  )
}

finish_attempt <- function(obs, i, attempt) {
  row <- obs$current
  row$index <- i
  row$pin <- if (attempt$ending == "pin-mismatch") attempt$check else "match"
  row$ending <- attempt$ending
  row$step <- if (!is.null(attempt$redirect_limit)) {
    13L
  } else if (attempt$ending == "pin-mismatch") {
    11L
  } else if (attempt$ending != "connected") {
    10L
  } else {
    default_if_null(attempt$step, 12L)
  }
  row$check <- default_if_null(attempt$check, row$check)
  row$limit <- default_if_null(attempt$limit, row$limit)
  row$cause <- attempt$cause
  row$callback <- vapply(
    seq_len(min(3L, length(attempt$callback))),
    function(j) {
      obs_token(obs, attempt$callback[[j]], c("debug", "progress", "data"))
    },
    character(1)
  )
  row$measurement <- if (is.null(row$observed) || is.na(row$observed)) {
    "unavailable"
  } else if (
    !is.null(attempt$response) &&
      !isTRUE(attempt$response$truncated) &&
      !isTRUE(row$stopped)
  ) {
    "exact"
  } else {
    "lower-bound"
  }
  obs$attempts[[min(i, 64L)]] <- row
  obs$omitted <- max(0L, i - 64L)
  if (i > 64L) obs$complete <- FALSE
}

# The loop helper (ssrfr-v1.md §2.2 "The loop helper", §2.3, §2.6, §8 item
# 25): ssrf_fetch_chain() follows a redirect chain through the public
# primitives, as a caller's loop would, and returns what the chain's last
# call returned. The servers, the resolver mock and the test policy are
# helper-redirect.R's and helper-transport.R's; the chain tests below are
# test-redirect.R's, run through the helper instead of a hand loop.

# --- built on the primitives only ---------------------------------------------

# §2.2: the helper is built only on ssrf_prepare_hop(), ssrf_fetch() and
# ssrf_hop_record(), and takes no argument they do not but `records` and
# `record_query` (§8 item 35). Every symbol its body reads, bar its own
# arguments and locals and the field names after `$`, is one of those three,
# one of its steps in R/chain.R, held to the same rule, or base R, and none is
# another ssrfr internal (a copy of `followed_statuses`, say, or a base name
# ssrfr masks).
test_that("ssrf_fetch_chain() reads nothing but the primitives and base R", {
  # covr instruments a body with calls to its own counter (covr_counter,
  # helper-transport.R).
  counter <- covr_counter
  read_symbols <- function(expr) {
    if (is.name(expr)) {
      return(as.character(expr))
    }
    if (!is.call(expr) || identical(expr[[1L]], counter)) {
      return(character())
    }
    parts <- as.list(expr)
    if (identical(parts[[1L]], as.name("$"))) {
      parts <- parts[1:2]
    }
    unique(unlist(lapply(parts, read_symbols)))
  }
  assigned <- function(expr) {
    if (!is.call(expr)) {
      return(character())
    }
    parts <- as.list(expr)
    own <- if (identical(parts[[1L]], as.name("<-")) && is.name(parts[[2L]])) {
      as.character(parts[[2L]])
    }
    unique(c(own, unlist(lapply(parts[-1L], assigned))))
  }
  # The walk sees a symbol wherever it is read, in call position or not.
  expect_contains(
    read_symbols(quote(x$status %in% followed_statuses)),
    "followed_statuses"
  )
  expect_identical(read_symbols(quote(x$status)), c("$", "x"))
  expect_identical(read_symbols(as.call(list(counter, "k"))), character())

  fn <- ssrf_fetch_chain
  # §2.2 as amended by §8 item 35: the two primitives' arguments, and the
  # opt-in records with its query choice.
  expect_named(
    formals(fn),
    c("url", "policy", "request", "records", "record_query")
  )
  expect_false(formals(fn)$records)
  expect_identical(
    eval(formals(fn)$record_query),
    c("omit", "include_sensitive")
  )
  # §2.2: `request` has no default, as a first hop's plan has none.
  expect_identical(formals(fn)$request, quote(expr = ))
  expect_identical(environment(fn), asNamespace("ssrfr"))

  ns <- asNamespace("ssrfr")
  steps <- c("fetch_chain_misuse", "fetch_chain_query", "fetch_chain_followed")
  # Each function's own arguments and locals are taken out of its own reads.
  free <- unlist(lapply(c("ssrf_fetch_chain", steps), function(name) {
    f <- get(name, envir = ns)
    expect_identical(environment(f), ns)
    # Only the body is walked, so a step has no default that could read more.
    if (name %in% steps) {
      defaults <- Filter(function(x) !identical(x, quote(expr = )), formals(f))
      expect_length(defaults, 0L)
    }
    reads <- read_symbols(body(f))
    setdiff(reads[nzchar(reads)], c(names(formals(f)), assigned(body(f))))
  }))
  expect_contains(free, steps)
  free <- setdiff(free, steps)
  exports <- getNamespaceExports("ssrfr")
  expect_setequal(
    intersect(free, exports),
    c("ssrf_prepare_hop", "ssrf_fetch", "ssrf_hop_record")
  )
  rest <- setdiff(free, exports)
  internals <- setdiff(ls(ns, all.names = TRUE), exports)
  expect_identical(intersect(rest, internals), character())
  on_base <- vapply(
    rest,
    exists,
    logical(1),
    envir = baseenv(),
    inherits = FALSE
  )
  expect_identical(rest[!on_base], character())
})

# The calls the helper makes, recorded through mocked primitives: the first
# hop gets `request`, every later hop `from` and the Location that binding
# recorded, as the same bytes, and every hop the same policy.
test_that("each hop is prepared from the recorded Location, as a loop would", {
  hop <- function(location = NULL, count = 1L) {
    structure(
      list(state = list(location = location, location_count = count)),
      class = "ssrfr_binding"
    )
  }
  response <- function(status) {
    structure(
      list(status = status, headers = character(), body = raw()),
      class = "ssrfr_response"
    )
  }
  # A Location that is not UTF-8: the helper must not re-encode it.
  odd <- "/caf\xe9?q=%zz#f"
  Encoding(odd) <- "latin1"
  b1 <- hop(odd)
  b2 <- hop("https://other.example/final")
  b3 <- hop(count = 0L)
  final <- response(302L)
  log <- new.env(parent = emptyenv())
  log$prepare <- list()
  log$fetch <- list()
  outcomes <- list(
    prepare = list(b1, b2, b3),
    fetch = list(
      response(307L),
      response(301L),
      final
    )
  )
  local_mocked_bindings(
    ssrf_prepare_hop = function(url, policy, request = NULL, from = NULL) {
      n <- length(log$prepare) + 1L
      log$prepare[[n]] <- list(
        url = url,
        policy = policy,
        request = request,
        from = from
      )
      outcomes$prepare[[n]]
    },
    ssrf_fetch = function(binding) {
      n <- length(log$fetch) + 1L
      log$fetch[[n]] <- binding
      outcomes$fetch[[n]]
    }
  )
  policy <- ssrf_policy(max_redirects = 7)
  plan <- list(method = "POST", body = "x")
  out <- ssrf_fetch_chain("https://example.com/start", policy, plan)
  # A 302 without Location is a final response (§2.3), returned as is.
  expect_identical(out, final)
  expect_length(log$prepare, 3L)
  expect_identical(log$fetch, list(b1, b2, b3))
  first <- log$prepare[[1L]]
  expect_identical(first$url, "https://example.com/start")
  expect_identical(first$request, plan)
  expect_null(first$from)
  for (i in 2:3) {
    call <- log$prepare[[i]]
    from <- list(b1, b2)[[i - 1L]]
    expect_identical(call$from, from)
    expect_null(call$request)
    # §2.6: the Location as `from` recorded it, byte for byte.
    expect_identical(charToRaw(call$url), charToRaw(from$state$location))
    expect_identical(Encoding(call$url), Encoding(from$state$location))
  }
  for (call in log$prepare) {
    expect_identical(call$policy, policy)
  }

  # `request` has no default, as a first hop's plan has none (§2.2): a call
  # without it prepares nothing. A refused first hop is returned without a
  # fetch.
  log$prepare <- list()
  log$fetch <- list()
  expect_error(ssrf_fetch_chain("http://10.0.0.1/", policy), "request")
  expect_length(log$prepare, 0L)
  refused <- new_ssrf_refusal("private", 1L)
  outcomes$prepare <- list(refused)
  expect_identical(
    ssrf_fetch_chain("http://10.0.0.1/", policy, request = list()),
    refused
  )
  expect_identical(log$prepare[[1L]]$request, list())
  expect_length(log$fetch, 0L)

  # A fetch that ends in a failure after its binding recorded a followed
  # redirect's status and Location, as when total_timeout runs out after
  # the body is decoded (§5.3), ends the chain: only a response is followed.
  log$prepare <- list()
  log$fetch <- list()
  late <- new_ssrf_failure("timeout", 1L)
  outcomes$prepare <- list(hop("/next"))
  outcomes$fetch <- list(late)
  expect_identical(
    ssrf_fetch_chain("https://example.com/", policy, request = list()),
    late
  )
  expect_length(log$prepare, 1L)
  expect_length(log$fetch, 1L)
})

# The helper adds no misuse of its own and hides none: ssrf_prepare_hop()'s
# errors reach the caller unchanged.
test_that("misuse errors propagate from ssrf_prepare_hop() unchanged", {
  policy <- ssrf_policy()
  same_error <- function(chain, hop) {
    a <- tryCatch(chain, error = identity)
    b <- tryCatch(hop, error = identity)
    expect_s3_class(a, class(b), exact = TRUE)
    expect_identical(conditionMessage(a), conditionMessage(b))
  }
  same_error(
    ssrf_fetch_chain(1, policy),
    ssrf_prepare_hop(1, policy, request = list())
  )
  same_error(
    ssrf_fetch_chain("http://example.com/", "policy"),
    ssrf_prepare_hop("http://example.com/", "policy", request = list())
  )
  same_error(
    ssrf_fetch_chain("http://example.com/"),
    ssrf_prepare_hop("http://example.com/", request = list())
  )
  same_error(
    ssrf_fetch_chain("http://example.com/", policy, request = NULL),
    ssrf_prepare_hop("http://example.com/", policy, request = NULL)
  )
  expect_error(
    ssrf_fetch_chain(
      "http://example.com/",
      policy,
      request = list(headers = c(Host = "internal.example"))
    ),
    class = "ssrfr_error_invalid_request"
  )
})

# The vignette's ssrf_fetch_chain() chunk is not evaluated (eval = FALSE):
# each call in it is matched against the helper's arguments, so a renamed or
# dropped argument cannot leave it stale.
test_that("the vignette's ssrf_fetch_chain() calls match the helper", {
  source_rmd <- test_path("..", "..", "vignettes", "introduction.Rmd")
  rmd_file <- if (file.exists(source_rmd)) {
    source_rmd
  } else {
    system.file("doc", "introduction.Rmd", package = "ssrfr")
  }
  skip_if_not(file.exists(rmd_file), "the vignette is not installed")
  rmd <- readLines(rmd_file, encoding = "UTF-8")
  ends <- which(rmd == "```")
  code <- unlist(lapply(which(startsWith(rmd, "```{r")), function(opens) {
    rmd[seq(opens + 1L, ends[ends > opens][[1L]] - 1L)]
  }))
  found <- new.env(parent = emptyenv())
  found$calls <- list()
  walk <- function(e) {
    if (is.call(e)) {
      if (identical(e[[1L]], as.name("ssrf_fetch_chain"))) {
        found$calls <- c(found$calls, list(e))
      }
      for (x in as.list(e)) {
        if (!missing(x)) walk(x)
      }
    }
  }
  for (e in parse(text = code, keep.source = FALSE)) {
    walk(e)
  }
  expect_gt(length(found$calls), 0L)
  for (call in found$calls) {
    matched <- match.call(ssrf_fetch_chain, call)
    expect_true(
      all(c("url", "policy", "request") %in% names(matched)),
      label = deparse1(call)
    )
  }
})

# --- chains through a real server ---------------------------------------------

test_that("a redirect chain returns the final response", {
  skip_if_no_webfakes()
  web <- local_redirect_server()
  port <- web$get_port()
  seen <- mock_answers("127.0.0.1")
  policy <- loopback_policy(port)
  r <- ssrf_fetch_chain(
    pinned_url(port, "/r/301?to=/r/308%3Fto%3D/echo"),
    policy,
    request = list()
  )
  expect_s3_class(r, "ssrfr_response")
  expect_identical(r$status, 200L)
  expect_identical(echo_of(r)$method, "GET")
  # INV-5, INV-7: one resolution per hop, three hops.
  expect_identical(seen$queries, rep(paste0(pinned_host, "."), 3L))
  # A relative Location resolved against the previous hop's URL (§3.2):
  # /a/b/c redirects to ../echo, that is /a/echo, which redirects to
  # ../echo again, that is /echo.
  seen$queries <- character()
  r <- ssrf_fetch_chain(
    pinned_url(port, "/a/b/c"),
    policy,
    request = list(headers = c(`X-Corpus-Location` = "../echo?q=1#frag"))
  )
  expect_identical(r$status, 200L)
  expect_identical(body_text(r), "echo")
  expect_length(seen$queries, 3L)
  # The first-hop plan travels the chain: a 307 keeps POST and its body.
  r <- ssrf_fetch_chain(
    pinned_url(port, "/r/307?to=/echo"),
    policy,
    request = list(method = "POST", body = "payload")
  )
  expect_identical(echo_of(r)$method, "POST")
  expect_identical(echo_of(r)$body, "payload")
})

test_that("the redirect budget ends a self-redirect as redirect-limit", {
  skip_if_no_webfakes()
  mock_answers("127.0.0.1")
  for (budget in c(0, 3, 20)) {
    local({
      web <- local_redirect_server()
      port <- web$get_port()
      r <- ssrf_fetch_chain(
        pinned_url(port, "/loop"),
        loopback_policy(port, max_redirects = budget),
        request = list()
      )
      label <- paste("max_redirects =", budget)
      expect_s3_class(r, "ssrfr_refusal")
      expect_identical(r$code, "redirect-limit", label = label)
      # `budget` redirects followed, and the next 3xx refused.
      expect_identical(r$hop, as.integer(budget + 1), label = label)
      expect_identical(r$detail$step, 13L)
      expect_identical(r$detail$limit, "max_redirects")
      # Each hop's request reached the server once.
      expect_identical(
        loop_hits(port),
        as.character(budget + 1),
        label = label
      )
    })
  }
})

test_that("every dimension is revalidated on every hop of the chain", {
  skip_if_no_webfakes()
  web <- local_redirect_server()
  port <- web$get_port()
  seen <- mock_answers(function(q) {
    if (identical(q, "imds.example.invalid.")) {
      "169.254.169.254"
    } else {
      "127.0.0.1"
    }
  })
  policy <- loopback_policy(
    port,
    deny_hosts = "denied.example.invalid",
    total_timeout = 60
  )
  targets <- list(
    "http://10.0.0.5/" = "private",
    "http://imds.example.invalid/latest/meta-data/" = "cloud-metadata",
    "ftp://files.example.invalid/" = "scheme",
    "http://other.example.invalid:6379/" = "port",
    "http://denied.example.invalid/" = "host-denied",
    "http://user:pw@other.example.invalid/" = "userinfo",
    "http://0177.0.0.1/" = "numeric-literal"
  )
  for (target in names(targets)) {
    seen$queries <- character()
    to <- utils::URLencode(target, reserved = TRUE)
    second <- utils::URLencode(
      pinned_url(port, paste0("/r/307?to=", to), host = other_host),
      reserved = TRUE,
      repeated = TRUE
    )
    r <- ssrf_fetch_chain(
      pinned_url(port, paste0("/r/302?to=", second)),
      policy,
      request = list()
    )
    expect_s3_class(r, "ssrfr_refusal")
    expect_identical(r$code, targets[[target]], label = target)
    # The third hop was refused: two hops were fetched before it.
    expect_identical(r$hop, 3L, label = target)
    resolved <- c(paste0(pinned_host, "."), paste0(other_host, "."))
    if (identical(target, "http://imds.example.invalid/latest/meta-data/")) {
      resolved <- c(resolved, "imds.example.invalid.")
    }
    expect_identical(seen$queries, resolved, label = target)
  }
})

test_that("an https to http redirect ends the chain as downgrade", {
  skip_if_no_webfakes()
  mock_answers("127.0.0.1")
  tls <- local_redirect_server(tls = TRUE)
  tport <- tls$get_port()
  local_trust_test_ca()
  tpolicy <- loopback_policy(tport)
  r <- ssrf_fetch_chain(
    paste0("https://legit.example:", tport, "/"),
    tpolicy,
    request = list(
      headers = c(`X-Corpus-Location` = paste0("http://legit.example:", tport))
    )
  )
  expect_s3_class(r, "ssrfr_refusal")
  expect_identical(r$code, "downgrade")
  expect_identical(r$hop, 2L)
  expect_identical(r$detail$step, 3L)
})

test_that("a failure on a later hop ends the chain", {
  skip_if_no_webfakes()
  web <- local_redirect_server()
  port <- web$get_port()
  dead <- free_port()
  mock_answers("127.0.0.1")
  to <- utils::URLencode(pinned_url(dead, "/gone"), reserved = TRUE)
  r <- ssrf_fetch_chain(
    pinned_url(port, paste0("/r/302?to=", to)),
    loopback_policy(c(port, dead)),
    request = list()
  )
  expect_s3_class(r, "ssrfr_failure")
  expect_identical(r$cause, "connect-failed")
  expect_identical(r$hop, 2L)
})

# §2.3: while budget remains, a 3xx that is not a followed redirect is
# whatever ssrf_fetch() returned: a final response, or protocol-error for a
# second Location.
test_that("a 3xx that is not a followed redirect is returned as is", {
  skip_if_no_webfakes()
  web <- local_redirect_server()
  port <- web$get_port()
  mock_answers("127.0.0.1")
  policy <- loopback_policy(port, max_redirects = 5)
  finals <- c(
    "/r/304",
    "/r/304?to=/echo",
    "/r/302",
    "/r/300?to=/echo",
    "/r/399?to=/echo"
  )
  for (path in finals) {
    r <- ssrf_fetch_chain(pinned_url(port, path), policy, request = list())
    direct <- guarded_get(pinned_url(port, path), policy)
    expect_s3_class(r, "ssrfr_response")
    expect_identical(r$status, as.integer(substr(path, 4L, 6L)), label = path)
    expect_identical(r$status, direct$status, label = path)
    expect_identical(
      r$headers[names(r$headers) == "location"],
      direct$headers[names(direct$headers) == "location"],
      label = path
    )
  }
  two <- local_raw_server(wire(
    "HTTP/1.1 302 Found\r\nLocation: /a\r\nLocation: /b\r\n",
    "Content-Length: 0\r\nConnection: close\r\n\r\n"
  ))
  r <- ssrf_fetch_chain(
    pinned_url(two$port),
    loopback_policy(two$port, max_redirects = 5),
    request = list()
  )
  expect_s3_class(r, "ssrfr_failure")
  expect_identical(r$cause, "protocol-error")
  expect_identical(r$hop, 1L)
})

# --- INV-8 and the status table through the helper ----------------------------

test_that("credentials are absent after a cross-origin hop in the raw bytes", {
  skip_if_no_webfakes()
  web <- local_redirect_server()
  port <- web$get_port()
  landing <- local_raw_server(wire(
    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
  ))
  mock_answers("127.0.0.1")
  secrets <- c(
    "s3cret-token",
    "s3cret-cookie",
    "s3cret-proxy",
    "s3cret-key",
    "s3cret-body"
  )
  request <- list(
    method = "POST",
    headers = c(
      Authorization = "Bearer s3cret-token",
      Cookie = "session=s3cret-cookie",
      `Proxy-Authorization` = "Basic s3cret-proxy",
      `X-Api-Key` = "s3cret-key",
      `X-Trace` = "trace-1",
      `Content-Type` = "text/plain"
    ),
    body = "s3cret-body",
    carry = c("X-Trace", "Content-Type")
  )
  to <- pinned_url(landing$port, "/landing", host = other_host)
  r <- ssrf_fetch_chain(
    pinned_url(port, paste0("/r/307?to=", utils::URLencode(to, TRUE))),
    loopback_policy(c(port, landing$port)),
    request
  )
  expect_identical(r$status, 200L)
  text <- rawToChar(landing$request())
  for (s in secrets) {
    expect_false(grepl(s, text, fixed = TRUE), label = s)
  }
  head <- recorded_head(landing)
  expect_identical(head[[1L]], "POST /landing HTTP/1.1")
  expect_setequal(
    ascii_lower(sub(":.*$", "", head[-1L])),
    c("host", "user-agent", "accept-encoding", "content-length", "x-trace")
  )
  expect_true("Content-Length: 0" %in% head)
  expect_true("X-Trace: trace-1" %in% head)
})

test_that("the chain applies the status table on the wire", {
  skip_if_no_webfakes()
  web <- local_redirect_server()
  port <- web$get_port()
  mock_answers("127.0.0.1")
  policy <- loopback_policy(port)
  secret <- c("authorization", "cookie", "x-api-key")
  content <- c("content-language", "content-type")
  for (status in c(301L, 302L, 303L, 307L, 308L)) {
    for (cross in c(FALSE, TRUE)) {
      for (method in c("GET", "HEAD", "POST")) {
        label <- paste(status, if (cross) "cross-origin" else "same", method)
        request <- list(
          method = method,
          headers = c(
            Authorization = "Bearer t",
            Cookie = "c=1",
            `X-Api-Key` = "k",
            `X-Trace` = "t1",
            `Content-Type` = "text/plain",
            `Content-Language` = "en"
          ),
          body = if (method == "POST") "payload",
          carry = c("X-Trace", "Content-Type", "Content-Language")
        )
        to <- if (cross) {
          pinned_url(port, "/echo", host = other_host)
        } else {
          "/echo"
        }
        r <- ssrf_fetch_chain(
          pinned_url(port, paste0("/r/", status, "?to=", URLencode(to, TRUE))),
          policy,
          request
        )
        expect_identical(r$status, 200L, label = label)
        echo <- echo_of(r)
        want_method <- if (status %in% c(307L, 308L)) {
          method
        } else if (status == 303L) {
          if (method == "HEAD") "HEAD" else "GET"
        } else if (method == "POST") {
          "GET"
        } else {
          method
        }
        body_dropped <- cross ||
          status == 303L ||
          (status %in% c(301L, 302L) && method == "POST")
        expect_identical(echo$method, want_method, label = label)
        want_body <- if (method == "POST" && !body_dropped) "payload" else ""
        expect_identical(echo$body, want_body, label = label)
        fields <- setdiff(
          echo$fields,
          c("host", "user-agent", "accept-encoding", "content-length")
        )
        expect_setequal(
          fields,
          c(if (!cross) secret, "x-trace", if (!body_dropped) content)
        )
      }
    }
  }
})

# --- hop records (§2.2, §6.8; SSRF-lejbcwtz) ----------------------------------

# Under the default the helper's return is the last outcome itself, with
# nothing attached; `records` and `record_query` are checked up front.
test_that("records = FALSE returns the last outcome unchanged", {
  policy <- ssrf_policy()
  url <- "http://169.254.169.254/latest/?token=s3cret"
  plain <- ssrf_fetch_chain(url, policy, request = list())
  expect_identical(
    ssrf_fetch_chain(url, policy, list(), records = FALSE),
    plain
  )
  expect_identical(
    ssrf_fetch_chain(url, policy, list(), record_query = "include_sensitive"),
    plain
  )
  expect_identical(plain, ssrf_prepare_hop(url, policy, request = list()))
  expect_setequal(names(attributes(plain)), c("names", "class"))
  for (bad in list(NA, "yes", 1, c(TRUE, TRUE), NULL)) {
    expect_error(
      ssrf_fetch_chain(url, policy, list(), records = bad),
      class = "ssrfr_error_invalid_argument"
    )
  }
  for (bad in list("all", NA_character_, 1, NULL)) {
    expect_error(
      ssrf_fetch_chain(url, policy, list(), records = TRUE, record_query = bad),
      class = "ssrfr_error_invalid_argument"
    )
  }
})

# A three-hop chain: a cross-origin 302, a 301, then a 200 whose URL holds a
# query secret. Every hop's record matches its binding, and a caller's own
# loop calling ssrf_hop_record() builds the same records.
test_that("records = TRUE returns the chain of hop records beside the result", {
  skip_if_no_webfakes()
  web <- local_redirect_server()
  port <- web$get_port()
  mock_answers("127.0.0.1")
  policy <- loopback_policy(port)
  third <- "/echo?token=s3cret"
  second <- pinned_url(
    port,
    paste0("/r/301?to=", utils::URLencode(third, reserved = TRUE)),
    host = other_host
  )
  start <- pinned_url(
    port,
    paste0(
      "/r/302?to=",
      utils::URLencode(second, reserved = TRUE, repeated = TRUE)
    )
  )
  # A credential and a body: no record holds a request-plan value.
  request <- list(
    method = "POST",
    headers = c(Authorization = "Bearer tok-s3cret"),
    body = "body-s3cret"
  )
  out <- ssrf_fetch_chain(start, policy, request = request, records = TRUE)
  held <- c(deparse(out$chain), format(out), utils::capture.output(print(out)))
  for (s in c("tok-s3cret", "body-s3cret", "s3cret")) {
    expect_false(any(grepl(s, held, fixed = TRUE)), label = s)
  }
  expect_identical(
    out$chain[[2L]]$redirect$method,
    c(from = "POST", to = "GET")
  )
  expect_s3_class(out, "ssrfr_chain_result")
  expect_s3_class(out$result, "ssrfr_response")
  expect_identical(out$result$status, 200L)
  chain <- out$chain
  expect_length(chain, 3L)
  expect_identical(vapply(chain, `[[`, integer(1), "hop"), 1:3)
  expect_identical(
    vapply(chain, `[[`, integer(1), "status"),
    c(302L, 301L, 200L)
  )
  expect_identical(
    vapply(chain, `[[`, character(1), "url"),
    c(
      pinned_url(port, "/r/302"),
      pinned_url(port, "/r/301", host = other_host),
      pinned_url(port, "/echo", host = other_host)
    )
  )
  for (record in chain) {
    expect_identical(record$result, "response")
    # The connected address: records contain network facts.
    expect_identical(record$pin_used, "127.0.0.1")
    expect_identical(record$attempts, "127.0.0.1 connected")
    expect_identical(
      record$accept_encoding,
      accept_encoding_value(session_curl_capabilities())
    )
    expect_false(record$downgrade)
  }
  expect_null(chain[[1L]]$redirect)
  expect_identical(chain[[2L]]$redirect$status, 302L)
  expect_true(chain[[2L]]$redirect$cross_origin)
  expect_identical(chain[[3L]]$redirect$status, 301L)
  expect_false(chain[[3L]]$redirect$cross_origin)

  # The query is kept only on request; fetching used it either way.
  kept <- ssrf_fetch_chain(
    start,
    policy,
    request = request,
    records = TRUE,
    record_query = "include_sensitive"
  )
  expect_identical(
    kept$chain[[3L]]$url,
    pinned_url(port, third, host = other_host)
  )
  shown <- c(format(kept), utils::capture.output(print(kept)))
  expect_false(any(grepl("s3cret", shown, fixed = TRUE)))

  # A caller's own loop builds the same records.
  records <- list()
  result <- ssrf_prepare_hop(start, policy, request = request)
  repeat {
    binding <- result
    result <- ssrf_fetch(binding)
    records[[length(records) + 1L]] <- ssrf_hop_record(binding, result)
    if (!identical(binding$state$location_count, 1L)) {
      break
    }
    result <- ssrf_prepare_hop(binding$state$location, policy, from = binding)
  }
  expect_identical(records, chain)
})

test_that("a hop refused at prepare ends the chain with a bare record", {
  skip_if_no_webfakes()
  web <- local_redirect_server()
  port <- web$get_port()
  mock_answers("127.0.0.1")
  to <- utils::URLencode("http://10.0.0.5/admin?k=s3cret", reserved = TRUE)
  out <- ssrf_fetch_chain(
    pinned_url(port, paste0("/r/302?to=", to)),
    loopback_policy(port),
    request = list(),
    records = TRUE
  )
  expect_s3_class(out$result, "ssrfr_refusal")
  expect_length(out$chain, 2L)
  expect_identical(out$chain[[2L]], ssrf_hop_record(NULL, out$result))
  last <- out$chain[[2L]]
  expect_identical(last$hop, 2L)
  expect_identical(last$code, "private")
  expect_identical(last$url, "http://10.0.0.5/admin")
  expect_identical(
    last$origin,
    list(scheme = NA_character_, host = "10.0.0.5", port = NA_integer_)
  )
  expect_identical(last$pin_used, NA_character_)
  expect_identical(last$status, NA_integer_)
  expect_identical(last$attempts, character())
  expect_identical(last$accept_encoding, NA_character_)
  expect_null(last$redirect)
  expect_identical(last$downgrade, NA)
  expect_identical(
    out$chain[[1L]]$accept_encoding,
    accept_encoding_value(session_curl_capabilities())
  )
})

test_that("a failure on a later hop is recorded with its cause and check", {
  skip_if_no_webfakes()
  web <- local_redirect_server()
  port <- web$get_port()
  dead <- free_port()
  mock_answers("127.0.0.1")
  to <- utils::URLencode(pinned_url(dead, "/gone"), reserved = TRUE)
  out <- ssrf_fetch_chain(
    pinned_url(port, paste0("/r/302?to=", to)),
    loopback_policy(c(port, dead)),
    request = list(),
    records = TRUE
  )
  expect_identical(out$result$cause, "connect-failed")
  last <- out$chain[[2L]]
  expect_identical(last$result, "failure")
  expect_identical(last$cause, "connect-failed")
  expect_identical(last$check, "failover-exhausted")
  expect_identical(last$pin_used, NA_character_)
  expect_identical(last$attempts, "127.0.0.1 connect-failed")
  expect_identical(last$origin$port, as.integer(dead))
  # No connection opened, so no request was sent: no value, as no pin (§6.8).
  expect_identical(last$accept_encoding, NA_character_)
})

# SSRF-odvnbocc: a record's accept_encoding is the field the server received,
# and it is the value kept when the connection opened: a record
# built after the session's capabilities change still says what was sent.
test_that("a record's accept_encoding is what the hop sent", {
  skip_if_no_webfakes()
  web <- local_test_server()
  port <- web$get_port()
  mock_answers("127.0.0.1")
  policy <- loopback_policy(port)
  received <- function(response) {
    lines <- strsplit(body_text(response), "\n", fixed = TRUE)[[1L]]
    field <- grep("^accept-encoding=", lines, value = TRUE, ignore.case = TRUE)
    sub("^[^=]*=", "", field)
  }
  cache <- curl_capabilities_cache
  saved <- cache$value
  withr::defer(assign("value", saved, envir = cache))
  caps <- session_curl_capabilities()
  skip_if(is.null(caps), "libcurl's capabilities cannot be read")
  for (zlib in c(TRUE, FALSE)) {
    cache$value <- utils::modifyList(caps, list(zlib = zlib))
    b <- ssrf_prepare_hop(
      pinned_url(port, "/echo-headers"),
      policy,
      request = list()
    )
    r <- ssrf_fetch(b)
    expect_identical(r$status, 200L)
    rec <- ssrf_hop_record(b, r)
    expect_identical(rec$accept_encoding, received(r), label = zlib)
    expect_identical(
      rec$accept_encoding,
      if (zlib) "gzip, deflate" else "identity"
    )
    # The capabilities change after dispatch; the record does not.
    cache$value <- utils::modifyList(caps, list(zlib = !zlib))
    expect_identical(ssrf_hop_record(b, r), rec)
  }
})

# §2.5: https -> http -> https under allow_downgrade ends on https, and
# only the record of hop 2 says it was downgraded.
test_that("only the downgraded hop of a chain is flagged", {
  skip_if_no_webfakes()
  mock_answers("127.0.0.1")
  plain <- local_redirect_server()
  hport <- plain$get_port()
  tls <- local_redirect_server(tls = TRUE)
  tport <- tls$get_port()
  local_trust_test_ca()
  back <- paste0("https://legit.example:", tport, "/echo")
  down <- paste0(
    "http://legit.example:",
    hport,
    "/r/302?to=",
    utils::URLencode(back, reserved = TRUE)
  )
  start <- paste0(
    "https://legit.example:",
    tport,
    "/r/302?to=",
    utils::URLencode(down, reserved = TRUE, repeated = TRUE)
  )
  out <- ssrf_fetch_chain(
    start,
    loopback_policy(c(tport, hport), allow_downgrade = TRUE),
    request = list(),
    records = TRUE
  )
  expect_identical(out$result$status, 200L)
  expect_identical(
    vapply(out$chain, `[[`, logical(1), "downgrade"),
    c(FALSE, TRUE, FALSE)
  )
  expect_identical(
    vapply(out$chain, function(r) r$origin$scheme, character(1)),
    c("https", "http", "https")
  )
})

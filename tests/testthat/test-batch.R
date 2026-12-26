# ssrf_fetch_batch() (ssrfr-v1.md §2.7): the list it takes, what it refuses
# and what it returns, then several hops at once against real servers. The
# engine under it has its own tests (test-engine.R).

# A hop for each of `hosts`, not fetched, with `addresses` as the answer to
# each name.
batch_hops <- function(
  hosts,
  policy = loopback_policy(),
  addresses = "127.0.0.1",
  request = list(),
  env = parent.frame()
) {
  mock_answers(addresses, env = env)
  lapply(stats::setNames(nm = hosts), function(host) {
    ssrf_prepare_hop(
      paste0("http://", host, ".example.invalid/"),
      policy,
      request = request
    )
  })
}

ok_script <- function(...) {
  transfer_script(headers = wire("HTTP/1.1 200 OK\r\n\r\n"), ...)
}

test_that("outcomes come back in order, with the names of the hops", {
  hops <- batch_hops(c("a", "b", "c", "d"))
  # The later a hop, the sooner it ends.
  fake <- local_fake_transfer(function(opts, i) {
    host <- sub("[.].*$", "", curl::curl_parse_url(opts$url)$host)
    ok_script(
      body = list(charToRaw(host)),
      waits = 2L * (4L - match(host, c("a", "b", "c", "d")))
    )
  })
  results <- ssrf_fetch_batch(hops, max_active = 4)
  expect_named(results, names(hops))
  expect_type(results, "list")
  expect_null(attributes(results)[["class"]])
  expect_identical(
    vapply(results, body_text, ""),
    stats::setNames(nm = names(hops))
  )
  expect_identical(fake$most_open, 4L)
  # Each binding records its own fetch, and makes a hop record with it.
  for (name in names(hops)) {
    expect_false(hops[[name]]$state$fetchable)
    record <- ssrf_hop_record(hops[[name]], results[[name]])
    expect_identical(record$pin_used, "127.0.0.1")
    expect_match(record$url, paste0("//", name, "[.]"))
  }

  # Names come back as they were: none, some or repeated.
  for (given in list(NULL, c("x", ""), c("x", "x"), c("x", NA))) {
    hops <- unname(batch_hops(c("a", "b")))
    names(hops) <- given
    results <- ssrf_fetch_batch(hops, 1L)
    expect_identical(attributes(results), attributes(hops))
  }
})

test_that("an empty list gives an empty list", {
  expect_identical(ssrf_fetch_batch(list(), max_active = 1), list())
})

test_that("a refusal or failure of ssrf_prepare_hop() comes back unchanged", {
  policy <- loopback_policy()
  mock_answers(function(query) {
    if (startsWith(query, "gone")) character() else "127.0.0.1"
  })
  prepare <- function(url) ssrf_prepare_hop(url, policy, request = list())
  hops <- list(
    refused = prepare("http://10.0.0.1/"),
    one = prepare("http://one.example.invalid/"),
    parse = prepare("not a url"),
    failed = prepare("http://gone.example.invalid/"),
    two = prepare("http://two.example.invalid/")
  )
  expect_s3_class(hops$failed, "ssrfr_failure")
  fake <- local_fake_transfer(ok_script(waits = 1L))
  # A refusal takes no slot: two slots hold both bindings at once.
  results <- ssrf_fetch_batch(hops, max_active = 2)
  expect_named(results, names(hops))
  still <- c("refused", "parse", "failed")
  expect_identical(results[still], hops[still])
  expect_s3_class(results$one, "ssrfr_response")
  expect_s3_class(results$two, "ssrfr_response")
  expect_length(fake$options, 2L)
  expect_identical(fake$most_open, 2L)

  # With nothing to fetch, nothing opens.
  fake <- local_fake_transfer(ok_script())
  expect_identical(ssrf_fetch_batch(hops[still], 1), hops[still])
  expect_length(fake$options, 0L)
})

# §2.7: the whole list is checked before any connection, and a call that is
# refused spends no binding.
test_that("a call that is wrong in any way fetches and spends nothing", {
  skip_on_cran()
  hops <- batch_hops(c("a", "b", "c"))
  fake <- local_fake_transfer(ok_script())
  spent <- batch_hops("spent")[[1L]]
  mismatch <- ssrf_fetch(spent)
  fetched <- ssrf_prepare_hop(
    "http://slow.example.invalid/",
    loopback_policy(),
    request = list()
  )
  local_fake_transfer(unconnected_script())
  fetch_failure <- ssrf_fetch(fetched)
  expect_identical(fetch_failure$detail$step, 10L)
  fake <- local_fake_transfer(ok_script())

  refused <- function(hops, max_active, class) {
    cond <- tryCatch(ssrf_fetch_batch(hops, max_active), error = identity)
    expect_s3_class(
      cond,
      c(class, "ssrfr_error", "error", "condition"),
      exact = TRUE
    )
    expect_identical(conditionCall(cond), quote(ssrf_fetch_batch()))
    conditionMessage(cond)
  }
  invalid <- "ssrfr_error_invalid_argument"
  made <- function(state) {
    x <- new.env(parent = emptyenv())
    x$state <- state
    structure(x, class = "ssrfr_binding")
  }
  prepared <- function(detail) new_ssrf_refusal("private", 1L, detail = detail)
  others <- list(
    "a string" = "http://example.com/",
    "NULL" = NULL,
    "an environment" = new.env(),
    "a class without a binding" = structure(list(), class = "ssrfr_binding"),
    # Spending one of these would fail, after the hops before it were spent.
    "a binding with no state" = made(NULL),
    "a binding whose state is a list" = made(list(fetchable = TRUE)),
    "a binding whose state is empty" = made(emptyenv()),
    "a binding whose state has no store" = made(
      list2env(list(fetchable = TRUE), parent = emptyenv())
    ),
    "a response" = mismatch,
    "a failure of ssrf_fetch()" = fetch_failure,
    "a refusal of ssrf_fetch()" = new_ssrf_refusal(
      "redirect-limit",
      1L,
      detail = list(step = 13L)
    ),
    "a refusal that names no step" = new_ssrf_refusal("private", 1L),
    "a refusal with a step in between" = prepared(list(step = 1.9)),
    "a refusal just past the last step" = prepared(list(step = 8.5)),
    "a refusal with two steps" = prepared(list(step = 1:2)),
    "a refusal with a longer name" = prepared(list(steps = 1L)),
    "a class without a refusal" = structure("x", class = "ssrfr_refusal"),
    "a list of hops" = list(hops$a)
  )
  for (name in names(others)) {
    expect_match(
      refused(c(hops, others[name]), 2, invalid),
      "^`hops\\[\\[4\\]\\]` is not a binding, refusal or failure",
      label = name
    )
  }
  # The same binding twice is one connection the caller asked for twice.
  expect_match(
    refused(list(hops$a, hops$b, hops$c, hops$b), 2, invalid),
    "`hops[[4]]` is a binding the list already holds",
    fixed = TRUE
  )
  # So is a copy that shares the state of the original.
  copy <- structure(
    list2env(as.list.environment(hops$b), parent = emptyenv()),
    class = "ssrfr_binding"
  )
  expect_match(
    refused(list(hops$a, hops$b, copy), 2, invalid),
    "`hops[[3]]` is a binding the list already holds",
    fixed = TRUE
  )
  caps <- list(
    0,
    -1,
    101,
    1.5,
    NA,
    NA_integer_,
    NaN,
    Inf,
    "8",
    TRUE,
    NULL,
    c(1, 2),
    numeric(),
    list(8),
    factor(8),
    as.difftime(8, units = "secs")
  )
  for (cap in caps) {
    expect_match(refused(hops, cap, invalid), "from 1 to 100")
    # Checked even when nothing is to be fetched.
    expect_match(refused(list(), cap, invalid), "from 1 to 100")
  }
  expect_error(ssrf_fetch_batch(hops), class = invalid)
  expect_error(ssrf_fetch_batch(max_active = 1), class = invalid)
  for (bad in list(NULL, hops$a, "x", 1)) {
    expect_match(refused(bad, 2, invalid), "must be a list")
  }

  # A spent binding is the more specific kind, whatever else is wrong.
  is_spent <- "ssrfr_error_spent_binding"
  expect_match(
    refused(c(hops, list(spent)), 2, is_spent),
    "`hops[[4]]` was already fetched",
    fixed = TRUE
  )
  refused(list(hops$a, "other", spent), 2, is_spent)
  refused(list(hops$a, hops$a, spent), 2, is_spent)
  refused(list(spent, spent), 2, is_spent)
  refused(list(hops$a, spent), 0, is_spent)
  expect_error(ssrf_fetch_batch(list(spent)), class = is_spent)

  expect_length(fake$options, 0L)
  for (hop in hops) {
    expect_true(hop$state$fetchable)
  }
  # So the same hops can still be fetched.
  expect_s3_class(ssrf_fetch_batch(hops, 2)$c, "ssrfr_response")
  refused(hops, 2, is_spent)
})

# A method of an element could fetch a binding the check has already passed,
# which would then be fetched again (§2.5).
test_that("checking the list runs no method of what it holds", {
  hops <- batch_hops(c("a", "b"))
  local_fake_transfer(ok_script())
  ran <- new.env(parent = emptyenv())
  ran$calls <- 0L
  generics <- c("$", "[[", "[", "length", "names", "as.list", "Ops", "xtfrm")
  # Dispatch from inside the package finds a method in the global environment.
  for (generic in generics) {
    local({
      method <- paste0(generic, ".ssrfr_test_odd")
      assign(
        method,
        function(x, ...) {
          ran$calls <- ran$calls + 1L
          NULL
        },
        envir = globalenv()
      )
    })
  }
  withr::defer(
    rm(list = paste0(generics, ".ssrfr_test_odd"), envir = globalenv())
  )
  odd <- function(x) structure(x, class = c("ssrfr_test_odd", class(x)))
  refusal <- new_ssrf_refusal("private", 1L, detail = list(step = 5L))
  refusal$detail <- odd(refusal$detail)
  given <- list(hops$a, odd(refusal), hops$b)
  results <- ssrf_fetch_batch(given, 2)
  expect_identical(ran$calls, 0L)
  expect_s3_class(results[[3L]], "ssrfr_response")
  # The methods do run when something dispatches on such an element.
  expect_null(given[[2L]]$code)
  expect_identical(ran$calls, 1L)
})

# The same of a binding, whose class can be changed though it is locked. The
# engine does read it with `$`, but by then every binding is spent.
test_that("no method of a binding runs before the whole list is spent", {
  hops <- batch_hops(c("a", "b"))
  fake <- local_fake_transfer(ok_script())
  ran <- new.env(parent = emptyenv())
  ran$early <- 0L
  assign(
    "$.ssrfr_test_odd",
    function(x, name) {
      if (hops$b$state$fetchable) {
        ran$early <- ran$early + 1L
      }
      .subset2(x, name)
    },
    envir = globalenv()
  )
  withr::defer(rm(list = "$.ssrfr_test_odd", envir = globalenv()))
  class(hops$a) <- c("ssrfr_test_odd", class(hops$a))
  results <- ssrf_fetch_batch(hops, 2)
  expect_identical(ran$early, 0L)
  expect_s3_class(results$a, "ssrfr_response")
  expect_length(fake$options, 2L)
})

# §2.3: a message names a position, never a value or a name.
test_that("no message quotes what the list holds", {
  secret <- "SECRET123"
  hops <- batch_hops("a", request = list(headers = c(`X-Key` = secret)))
  local_fake_transfer(ok_script())
  bad <- list(
    stats::setNames(list(hops$a, secret), c("a", secret)),
    stats::setNames(list(hops$a, hops$a), c("a", secret))
  )
  for (hops in bad) {
    cond <- tryCatch(ssrf_fetch_batch(hops, 1), error = identity)
    shown <- c(conditionMessage(cond), utils::capture.output(print(cond)))
    expect_false(any(grepl(secret, shown, fixed = TRUE)))
  }
})

test_that("evaluating max_active cannot slip a spent binding through", {
  hops <- batch_hops("a")
  fake <- local_fake_transfer(ok_script())
  expect_error(
    ssrf_fetch_batch(hops, max_active = {
      ssrf_fetch(hops$a)
      1
    }),
    class = "ssrfr_error_spent_binding"
  )
  expect_length(fake$options, 1L)
})

test_that("a list of a class of its own is read once, as a plain list", {
  reads <- new.env(parent = emptyenv())
  reads$n <- 0L
  first <- function(x, i) {
    reads$n <- reads$n + 1L
    unclass(x)[[1L]]
  }
  registerS3method("[[", "ssrfr_test_list", first, envir = baseenv())
  hops <- structure(batch_hops(c("a", "b")), class = "ssrfr_test_list")
  local_fake_transfer(ok_script())
  results <- ssrf_fetch_batch(hops, 2)
  expect_identical(reads$n, 0L)
  expect_named(results, c("a", "b"))
  expect_null(attr(results, "class"))
})

# §2.7: the range of `max_active`, integer or double.
test_that("max_active accepts 1 to 100 and is the most that run at once", {
  skip_on_cran()
  for (cap in list(1L, 1, 2, 5L, 100, 100L)) {
    hops <- batch_hops(letters[1:5])
    fake <- local_fake_transfer(ok_script(waits = 3L))
    ssrf_fetch_batch(hops, max_active = cap)
    expect_identical(fake$most_open, min(5L, as.integer(cap)))
  }
})

# §2.7: a hop's time is its own. Its clock starts with its slot, and hops that
# end at once, however many are queued, hold up none that is running.
test_that("a hop is charged neither for its wait nor for a queue behind it", {
  skip_on_cran()
  clock <- new.env(parent = emptyenv())
  clock$at <- 0
  local_mocked_bindings(
    now = function() clock$at,
    elapsed_since = function(start) clock$at - start
  )
  # One slot: each hop takes 9 of its 10 seconds.
  hops <- batch_hops(c("a", "b", "c"), loopback_policy(total_timeout = 10))
  local_fake_transfer(ok_script(on_end = function() clock$at <- clock$at + 9))
  results <- ssrf_fetch_batch(hops, max_active = 1)
  expect_identical(clock$at, 27)
  for (name in names(hops)) {
    expect_s3_class(results[[name]], "ssrfr_response")
    expect_identical(hops[[name]]$state$elapsed, 9)
  }

  # Two slots: "slow" needs one more round, while each hop of a long queue
  # ends in its first and takes a second.
  clock$at <- 0
  quick <- paste0("quick", 1:20)
  hops <- batch_hops(c("slow", quick), loopback_policy(total_timeout = 5))
  local_fake_transfer(function(opts, i) {
    if (startsWith(opts$url, "http://slow")) {
      return(ok_script(waits = 1L))
    }
    unconnected_script(on_end = function() clock$at <- clock$at + 1)
  })
  results <- ssrf_fetch_batch(hops, max_active = 2)
  expect_s3_class(results$slow, "ssrfr_response")
  expect_identical(hops$slow$state$elapsed, 1)
  for (name in quick) {
    expect_identical(results[[name]]$cause, "connect-failed")
    expect_lte(hops[[name]]$state$elapsed, 1)
  }
})

# §2.7: `state$started` counts from the call to the hop's own start.
test_that("a binding says when its fetch started", {
  skip_on_cran()
  clock <- new.env(parent = emptyenv())
  clock$at <- 100
  local_mocked_bindings(
    now = function() clock$at,
    elapsed_since = function(start) clock$at - start
  )
  # One slot, and each hop takes 9 seconds.
  hops <- batch_hops(c("a", "b", "c"), loopback_policy(total_timeout = 10))
  local_fake_transfer(ok_script(on_end = function() clock$at <- clock$at + 9))
  expect_null(hops$a$state$started)
  # A refusal among them takes no slot and holds up nothing.
  refused <- ssrf_prepare_hop("ftp://a.test/", ssrf_policy(), request = list())
  ssrf_fetch_batch(c(hops[1:2], list(refused), hops[3]), max_active = 1)
  started <- vapply(hops, function(hop) hop$state$started, 0)
  expect_identical(started, c(a = 0, b = 9, c = 18))
  # What a hop took says nothing about when it started.
  expect_identical(hops$b$state$elapsed, 9)

  # The time counts from the call, so preparing the hops inside it is in it.
  slowly <- function() {
    hop <- batch_hops("d")$d
    clock$at <- clock$at + 5
    hop
  }
  ssrf_fetch_batch(list(d <- slowly()), max_active = 1)
  expect_identical(d$state$started, 5)
  for (fetch in list(ssrf_fetch, ssrf_fetch_diagnostic, ssrf_fetch_private)) {
    fetch(d <- slowly())
    expect_identical(d$state$started, 5)
  }
})

test_that("a hop that never started says so", {
  hops <- batch_hops(c("a", "b", "c"))
  local_fake_transfer(ok_script())
  whole <- dep_curl_transfer
  local_mocked_bindings(dep_curl_transfer = function(...) {
    transfer <- whole(...)
    transfer$round <- function() rlang::interrupt()
    transfer
  })
  got <- tryCatch(ssrf_fetch_batch(hops, 2), interrupt = function(c) "stopped")
  expect_identical(got, "stopped")
  expect_type(hops$a$state$started, "double")
  expect_null(hops$c$state$started)
  expect_false(hops$c$state$fetchable)
})

# --- real transfers -----------------------------------------------------------

# A server that answers only while `slots` requests are open, or all that are
# left, and gives one more connection the time to arrive before it answers
# the oldest. So a client that opens fewer at a time than `slots` waits until
# it times out, and one that opens more is caught. result() is the most that
# were open at once.
local_barrier_server <- function(slots, total, env = parent.frame()) {
  server <- local_server_process(
    function(s, io, slots, total) {
      open <- new.env()
      open$cons <- list()
      open$paths <- character()
      most <- 0L
      accept <- function() {
        con <- socketAccept(s, blocking = TRUE, open = "r+b", timeout = 20)
        head <- rawToChar(io$head(con))
        open$cons <- c(open$cons, list(con))
        open$paths <- c(open$paths, sub("^GET (/[^ ]*) .*$", "\\1", head))
      }
      for (left in total:1) {
        while (length(open$cons) < min(slots, left)) {
          accept()
        }
        if (length(open$cons) < left && socketSelect(list(s), timeout = 0.3)) {
          accept()
        }
        most <- max(most, length(open$cons))
        writeBin(
          charToRaw(paste0(
            "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n",
            open$paths[[1L]]
          )),
          open$cons[[1L]]
        )
        close(open$cons[[1L]])
        open$cons <- open$cons[-1L]
        open$paths <- open$paths[-1L]
      }
      most
    },
    args = list(slots = slots, total = total),
    env = env
  )
  list(
    port = server$port,
    result = function() {
      server$process$wait(20000)
      server$process$get_result()
    }
  )
}

test_that("max_active transfers overlap, and never more", {
  skip_on_cran()
  mock_answers("127.0.0.1")
  for (slots in c(1L, 3L)) {
    server <- local_barrier_server(slots, total = 7L)
    policy <- loopback_policy(server$port, total_timeout = 20)
    paths <- paste0("/", 1:7)
    hops <- lapply(paths, function(path) {
      ssrf_prepare_hop(pinned_url(server$port, path), policy, request = list())
    })
    results <- ssrf_fetch_batch(hops, max_active = slots)
    expect_identical(lapply(results, body_text), as.list(paths))
    expect_identical(server$result(), slots)
  }
})

# What a fetch came to, as far as two fetches of one URL must agree: not the
# time it took, nor how the body was cut into deliveries.
fetch_facts <- function(hop, result) {
  state <- as.list(hop$state)
  if (!is.null(result$detail$observed_bytes)) {
    over <- result$detail$observed_bytes > hop$policy$max_response_size
    result$detail$observed_bytes <- over
  }
  if (!is.null(result$observed_bytes)) {
    over <- result$observed_bytes > hop$policy$max_response_size
    result$observed_bytes <- over
  }
  result$headers <- result$headers[names(result$headers) != "date"]
  own <- !names(state) %in% c("started", "elapsed")
  list(result = result, state = state[own])
}

test_that("each hop of a batch ends as ssrf_fetch() ends it", {
  skip_on_cran()
  skip_if_no_webfakes()
  # "/slow" holds a thread for 30 seconds, also once its client is gone, and is
  # asked for four times: with fewer threads the other hops would wait for it.
  web <- local_test_server(threads = 8)
  port <- web$get_port()
  closed <- free_port()
  # Nothing listens on ::1, the first address of a "dead" name.
  mock_answers(function(query) {
    if (startsWith(query, "dead")) c("::1", "127.0.0.1") else "127.0.0.1"
  })
  hop <- function(path, request = list(), at = port, host = pinned_host, ...) {
    list(
      url = pinned_url(at, path, host = host),
      # Longer than a busy machine keeps one hop of 17 from its turn.
      policy = loopback_policy(c(port, closed), connect_timeout = 20, ...),
      request = request
    )
  }
  cases <- list(
    plain = hop("/"),
    post = hop("/post", list(method = "POST", body = "a=1")),
    headers = hop("/echo-headers", list(headers = c(`X-Of` = "headers"))),
    gzip = hop("/gzip"),
    # A coding `ssrfr` never asks for: a protocol-error.
    deflate = hop("/deflate"),
    missing = hop("/no-such-path"),
    redirect = hop("/redirect"),
    budget = hop("/redirect", max_redirects = 0),
    two_locations = hop("/two-locations"),
    same_location = hop("/repeated-location"),
    chunked = hop("/chunked", max_response_size = 20000),
    bomb = hop("/bomb", max_response_size = 10000),
    cut = hop("/chunked", max_response_size = 20000, truncate_body = TRUE),
    fields = hop("/many-headers", max_header_fields = 20),
    slow = hop("/slow", total_timeout = 2),
    closed = hop("/", at = closed),
    failover = hop("/", host = "dead.example.invalid")
  )
  prepare <- function() {
    lapply(cases, function(case) {
      ssrf_prepare_hop(case$url, case$policy, request = case$request)
    })
  }
  hops <- prepare()
  alone <- Map(fetch_facts, hops, lapply(hops, ssrf_fetch))
  outcomes <- vapply(alone, function(x) x$state$outcome, "")
  expect_setequal(
    outcomes,
    c(
      "response",
      "redirect-limit",
      "protocol-error",
      "response-too-large",
      "timeout",
      "connect-failed"
    )
  )
  for (max_active in c(1, 4, 100)) {
    hops <- prepare()
    together <- Map(fetch_facts, hops, ssrf_fetch_batch(hops, max_active))
    expect_identical(together, alone, label = paste(max_active, "at once"))
  }
})

# INV-5, INV-8: nothing of one hop reaches another.
test_that("no header, body, cookie or limit of one hop shows in another", {
  skip_on_cran()
  skip_if_no_webfakes()
  app <- webfakes::new_app()
  app$use(webfakes::mw_text())
  app$post("/echo/:id", function(req, res) {
    h <- req$headers
    res$set_header("X-Id", req$params$id)
    res$set_header("Set-Cookie", paste0("session=", req$params$id))
    res$send(paste0(
      paste0(names(h), "=", unlist(h), collapse = "\n"),
      "\nbody=",
      req$text
    ))
  })
  web <- local_test_server(app)
  port <- web$get_port()
  mock_answers("127.0.0.1")
  ids <- sprintf("secret-%02d", 1:12)
  sizes <- ifelse(seq_along(ids) %% 3 == 0, 10, 10000)
  hops <- Map(
    function(id, size) {
      ssrf_prepare_hop(
        pinned_url(port, file.path("/echo", id)),
        loopback_policy(port, max_response_size = size),
        request = list(
          method = "POST",
          headers = c(
            Authorization = paste("Bearer", id),
            `X-Own` = id,
            `Content-Type` = "text/plain"
          ),
          body = id
        )
      )
    },
    ids,
    sizes
  )
  results <- ssrf_fetch_batch(hops, max_active = 6)
  for (i in seq_along(ids)) {
    if (sizes[[i]] == 10) {
      expect_identical(results[[i]]$cause, "response-too-large")
      next
    }
    expect_identical(results[[i]]$headers[["x-id"]], ids[[i]])
    text <- body_text(results[[i]])
    found <- unique(regmatches(text, gregexpr("secret-[0-9]+", text))[[1L]])
    expect_identical(found, ids[[i]])
    expect_match(text, paste0("body=", ids[[i]]), fixed = TRUE)
    expect_no_match(text, "cookie", ignore.case = TRUE)
  }
})

# INV-5: each connection goes to an address its own binding validated, and a
# batch looks nothing up. An address another hop validated is no better than
# any other.
test_that("no hop connects to an address another hop validated", {
  addresses <- list(
    a = c("127.0.0.1", "127.0.0.2"),
    b = c("127.0.1.1", "127.0.1.2"),
    c = "127.0.2.1"
  )
  names <- mock_answers(function(query) addresses[[substr(query, 1, 1)]])
  hops <- lapply(stats::setNames(nm = names(addresses)), function(host) {
    ssrf_prepare_hop(
      paste0("http://", host, ".example.invalid/"),
      loopback_policy(),
      request = list()
    )
  })
  expect_length(names$queries, 3L)
  script <- function(misled) {
    function(opts, i) {
      host <- sub("[.].*$", "", curl::curl_parse_url(opts$url)$host)
      if (misled && host == "c") {
        # libcurl says it dialed what "a" validated.
        ok_script(address = "127.0.0.1", waits = 1L)
      } else {
        unconnected_script(waits = 1L)
      }
    }
  }
  fake <- local_fake_transfer(script(FALSE))
  results <- ssrf_fetch_batch(hops, max_active = 3)
  dialed <- split(
    fake$addresses,
    vapply(
      fake$options,
      function(opts) {
        sub("[.].*$", "", curl::curl_parse_url(opts$url)$host)
      },
      ""
    )
  )
  expect_identical(dialed, addresses)
  expect_length(names$queries, 3L)
  for (host in names(hops)) {
    tried <- sub(" .*$", "", hops[[host]]$state$attempts)
    expect_identical(tried, addresses[[host]])
  }

  hops <- lapply(stats::setNames(nm = names(addresses)), function(host) {
    ssrf_prepare_hop(
      paste0("http://", host, ".example.invalid/"),
      loopback_policy(),
      request = list()
    )
  })
  local_fake_transfer(script(TRUE))
  results <- ssrf_fetch_batch(hops, max_active = 3)
  expect_identical(results$c$cause, "pin-mismatch")
  expect_identical(results$c$detail$check, "other-address")
  expect_identical(results$a$cause, "connect-failed")
  expect_identical(results$b$cause, "connect-failed")
})

# The server chooses how many deliveries a body takes. Kept in one list, they
# took R longer the more there were, and the hops beside timed out meanwhile.
test_that("a body in very many deliveries is kept in few pieces", {
  skip_on_cran()
  body <- new_body()
  bytes <- as.raw(seq_len(3000L) %% 256L)
  most <- 0L
  for (byte in seq_along(bytes)) {
    body_keep(body, bytes[[byte]])
    most <- max(most, length(body$recent), length(body$chunks))
    # Whole after every delivery, on both sides of a merge.
    if (byte %% 256L %in% c(0L, 1L, 255L)) {
      expect_identical(do.call(c, body_chunks(body)), bytes[seq_len(byte)])
    }
  }
  expect_lt(most, 256L)
  expect_identical(body$bytes, 3000)
  body_keep_cut(body, bytes, 3002)
  expect_identical(do.call(c, body_chunks(body)), c(bytes, bytes[1:2]))
  # As one response, too. A hop of a batch also reads less in a round, which
  # one fetched by itself has no reason to.
  hops <- batch_hops(c("a", "b", "c"))
  fake <- local_fake_transfer(ok_script(body = as.list(bytes)))
  expect_identical(ssrf_fetch(hops$c)$body, bytes)
  expect_null(fake$options[[1L]]$buffersize)
  hops$c <- NULL
  for (result in ssrf_fetch_batch(hops, 2)) {
    expect_identical(result$body, bytes)
  }
  for (opts in fake$options[2:3]) {
    expect_identical(opts$buffersize, 4096L)
  }
})

# §2.7: an interrupt closes every open connection, returns no outcomes and
# leaves every binding spent, one still waiting for a slot included. The
# server sends each of three clients a first chunk and reports what became of
# the connections.
test_that("an interrupt closes every connection of a batch", {
  skip_on_cran()
  skip_if_not_installed("callr")
  skip_on_os("windows")
  sent <- tempfile("chunks-sent-")
  closed <- tempfile("all-closed-")
  server <- local_server_process(
    function(s, io, sent, closed) {
      cons <- lapply(1:3, function(i) {
        con <- socketAccept(s, blocking = TRUE, open = "r+b", timeout = 30)
        io$head(con)
        writeBin(
          charToRaw(paste0(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
            "5\r\nfirst\r\n"
          )),
          con
        )
        flush(con)
        con
      })
      file.create(sent)
      ends <- vapply(cons, function(con) length(readBin(con, raw(), 1L)), 0L)
      file.create(closed)
      list(ends = ends, more = socketSelect(list(s), timeout = 0.5))
    },
    args = list(sent = sent, closed = closed)
  )
  interrupter <- callr::r_bg(
    function(pid, sent) {
      t0 <- Sys.time()
      while (!file.exists(sent)) {
        if (difftime(Sys.time(), t0, units = "secs") > 30) {
          return("no chunk")
        }
        Sys.sleep(0.05)
      }
      Sys.sleep(0.3)
      tools::pskill(pid, tools::SIGINT)
      "sent"
    },
    args = list(pid = Sys.getpid(), sent = sent)
  )
  withr::defer(interrupter$kill())
  mock_answers("127.0.0.1")
  policy <- loopback_policy(server$port, total_timeout = 60)
  hops <- lapply(1:4, function(i) {
    ssrf_prepare_hop(pinned_url(server$port), policy, request = list())
  })
  got <- tryCatch(ssrf_fetch_batch(hops, 3), interrupt = function(c) {
    "interrupt"
  })
  # At once, not when the garbage collector finds the abandoned handles.
  t0 <- Sys.time()
  while (!file.exists(closed) && difftime(Sys.time(), t0, units = "secs") < 3) {
    Sys.sleep(0.05)
  }
  closed_at_once <- file.exists(closed)
  expect_identical(got, "interrupt")
  expect_true(closed_at_once)
  for (hop in hops) {
    expect_error(
      ssrf_fetch_batch(list(hop), 1),
      class = "ssrfr_error_spent_binding"
    )
    expect_null(hop$state$outcome)
  }
  server$process$wait(25000)
  expect_identical(
    server$process$get_result(),
    list(ends = c(0L, 0L, 0L), more = FALSE)
  )
})

# §2.7: so does an R error, and it ends a batch of one hop as it ends any.
test_that("an R error while a batch waits closes it with no outcomes", {
  local_mocked_bindings(wait_for = function(seconds) stop("a defect"))
  for (hosts in list("a", c("a", "b"))) {
    hops <- batch_hops(hosts)
    fake <- local_fake_transfer(ok_script())
    whole <- dep_curl_transfer
    local_mocked_bindings(dep_curl_transfer = function(...) {
      transfer <- whole(...)
      transfer$round <- function() 30
      transfer
    })
    expect_error(ssrf_fetch_batch(hops, 2), "a defect", fixed = TRUE)
    expect_identical(fake$most_open, length(hosts))
    expect_identical(fake$open, integer())
    for (hop in hops) {
      expect_false(hop$state$fetchable)
    }
  }
})

# A pool keeps files open until R frees it (R/dependencies.R), so a long batch
# must not leave that to chance: a process without files cannot connect.
test_that("the pools of ended transfers do not pile up", {
  skip_on_cran()
  # The real limit would hardly show: R also collects by itself. Whatever an
  # earlier test still holds counts too.
  gc()
  before <- curl_pools_held()
  local_mocked_bindings(
    most_curl_pools = before + 6,
    # Those of the helper process are not counted here.
    needs_helper = function(url) FALSE
  )
  most <- new.env(parent = emptyenv())
  most$held <- 0L
  open <- open_transfer
  local_mocked_bindings(open_transfer = function(...) {
    transfer <- open(...)
    most$held <- max(most$held, curl_pools_held())
    transfer
  })
  mock_answers("127.0.0.1")
  port <- free_port()
  # Nothing listens there, so each transfer is real and ends at once.
  hops <- lapply(1:60, function(i) {
    ssrf_prepare_hop(pinned_url(port), loopback_policy(port), request = list())
  })
  results <- ssrf_fetch_batch(hops, max_active = 4)
  expect_identical(
    unique(vapply(results, function(x) x$cause, "")),
    "connect-failed"
  )
  expect_identical(most$held, before + 6)
  gc()
  expect_lte(curl_pools_held(), before)
})

# --- the documented loop ------------------------------------------------------

# The example of ?ssrf_fetch_batch and the vignette's, run as they are
# written: a round of two redirects and a response, then a round of what the
# redirects led to, one of them a refusal.
test_that("the documented rounds end on each chain's final outcome", {
  rd_file <- system.file("man", "ssrf_fetch_batch.Rd", package = "ssrfr")
  rd <- if (nzchar(rd_file)) {
    tools::parse_Rd(rd_file)
  } else {
    tools::Rd_db("ssrfr")[["ssrf_fetch_batch.Rd"]]
  }
  tagged <- function(x, tag) {
    Filter(function(node) identical(attr(node, "Rd_tag"), tag), x)[[1L]]
  }
  dontrun <- unlist(tagged(tagged(rd, "\\examples"), "\\dontrun"))
  codes <- list(example = paste(dontrun, collapse = ""))
  source_rmd <- test_path("..", "..", "vignettes", "introduction.Rmd")
  rmd_file <- if (file.exists(source_rmd)) {
    source_rmd
  } else {
    system.file("doc", "introduction.Rmd", package = "ssrfr")
  }
  # covr installs the package without its vignettes: the Rd half still runs.
  if (file.exists(rmd_file)) {
    rmd <- readLines(rmd_file, encoding = "UTF-8")
    title <- which(rmd == "## Fetching several URLs at once")
    section <- rmd[seq(title, length(rmd))]
    opens <- which(startsWith(section, "```{r"))[[1L]]
    ends <- which(section == "```")
    closes <- ends[ends > opens][[1L]]
    codes$vignette <- paste(
      section[seq(opens + 1L, closes - 1L)],
      collapse = "\n"
    )
  }
  mock_answers(function(query) {
    if (startsWith(query, "inside")) "10.0.0.1" else "93.184.216.34"
  })
  location <- function(to) {
    transfer_script(
      headers = wire("HTTP/1.1 302 Found\r\nLocation: ", to, "\r\n\r\n"),
      status = 302L
    )
  }
  fake <- local_fake_transfer(function(opts, i) {
    switch(
      curl::curl_parse_url(opts$url)$path,
      "/a.xml" = location("/moved.xml"),
      "/b.xml" = location("https://inside.example.com/"),
      "/moved.xml" = ok_script(body = list(charToRaw("moved")))
    )
  })
  for (code in codes) {
    fake$options <- list()
    env <- new.env(parent = asNamespace("ssrfr"))
    env$policy <- ssrf_policy()
    eval(parse(text = code), env)
    expect_length(env$results, 2L)
    expect_identical(body_text(env$results[[1L]]), "moved")
    expect_identical(env$results[[2L]]$code, "private")
    expect_identical(env$results[[2L]]$hop, 2L)
    expect_length(fake$options, 3L)
  }
})

# The caller's own clock plus `state$started` is when a hop started: after the
# call, before the server heard from it, and for one that waited for a slot,
# after the server let the one before go. Two at a time, 0.3 seconds each.
test_that("the starts of a batch lie between the call and the first byte", {
  skip_on_cran()
  server <- local_server_process(function(s, io) {
    heard <- new.env(parent = emptyenv())
    let_go <- numeric()
    for (pair in 1:3) {
      cons <- lapply(1:2, function(i) {
        con <- socketAccept(s, blocking = TRUE, open = "r+b", timeout = 30)
        hop <- sub("^GET /([0-9]).*", "\\1", rawToChar(io$head(con)))
        assign(hop, as.numeric(Sys.time()), envir = heard)
        con
      })
      Sys.sleep(0.3)
      let_go[[pair]] <- as.numeric(Sys.time())
      for (con in cons) {
        writeBin(charToRaw("HTTP/1.1 204 No Content\r\n\r\n"), con)
        close(con)
      }
    }
    list(heard = unlist(as.list(heard)), let_go = let_go)
  })
  mock_answers("127.0.0.1")
  policy <- loopback_policy(server$port, total_timeout = 60)
  hops <- lapply(1:6, function(i) {
    ssrf_prepare_hop(
      pinned_url(server$port, paste0("/", i)),
      policy,
      request = list()
    )
  })
  called <- as.numeric(Sys.time())
  results <- ssrf_fetch_batch(hops, max_active = 2)
  took <- as.numeric(Sys.time()) - called
  for (result in results) {
    expect_identical(result$status, 204L)
  }
  started <- vapply(hops, function(hop) hop$state$started, 0)
  server$process$wait(25000)
  server <- server$process$get_result()
  # R rounds its clock.
  slack <- 0.05
  # With a helper process for each, the one that is ready first starts first.
  if (!needs_helper("http://a.test/")) {
    expect_false(is.unsorted(started))
  }
  expect_gte(min(started), 0)
  expect_lte(max(started), took)
  expect_true(all(called + started <= server$heard[paste(1:6)] + slack))
  expect_true(all(
    called + started[3:6] >= server$let_go[c(1, 1, 2, 2)] - slack
  ))
})

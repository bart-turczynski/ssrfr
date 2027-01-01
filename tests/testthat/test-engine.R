# The engine (R/engine.R) with several fetches at once: each runs on its own
# clock, ends as it would alone, and shares nothing. What a single fetch does
# is the other fetch tests' subject; they run on the same engine.

# A binding for each of `hosts`, prepared under `policy` and spent, as the
# engine takes them, with `addresses` as the answer to each name.
spent_bindings <- function(
  hosts,
  policy = loopback_policy(),
  addresses = "127.0.0.1",
  env = parent.frame()
) {
  mock_answers(addresses, env = env)
  bindings <- lapply(hosts, function(host) {
    b <- ssrf_prepare_hop(
      paste0("http://", host, ".example.invalid/"),
      policy,
      request = list()
    )
    expect_s3_class(b, "ssrfr_binding")
    spend_binding(b)
  })
  stats::setNames(bindings, hosts)
}

# The host label an attempt's options name.
script_host <- function(opts) {
  sub("[.].*$", "", curl::curl_parse_url(opts$url)$host)
}

run_bindings <- function(bindings, slots) {
  run_fetches(lapply(bindings, new_fetch), slots)
}

# §2.7: waiting for a slot is not charged, and `total_timeout` runs from the
# hop's own start.
test_that("a hop that is spent but not started uses none of its time", {
  clock <- new.env(parent = emptyenv())
  clock$at <- 0
  local_mocked_bindings(
    now = function() clock$at,
    elapsed_since = function(start) clock$at - start
  )
  bindings <- spent_bindings(
    c("a", "b", "c"),
    loopback_policy(total_timeout = 10)
  )
  seen <- new.env(parent = emptyenv())
  fake <- local_fake_transfer(function(opts, i) {
    transfer_script(
      headers = wire("HTTP/1.1 200 OK\r\n\r\n"),
      # Each transfer takes 9 of its hop's 10 seconds.
      on_end = function() {
        clock$at <- clock$at + 9
        if (i == 1L) {
          seen$states <- lapply(bindings, function(b) {
            list(b$state$fetchable, b$state$elapsed - b$budget$elapsed)
          })
        }
      }
    )
  })
  results <- run_bindings(bindings, slots = 1L)
  expect_identical(clock$at, 27)
  for (i in 1:3) {
    expect_s3_class(results[[i]], "ssrfr_response")
    expect_identical(bindings[[i]]$state$elapsed, 9)
    # libcurl is given the whole budget too.
    expect_identical(fake$options[[i]]$timeout_ms, 10000L)
  }
  # While the first ran, every hop was spent and none had been charged.
  expect_identical(unique(unname(seen$states)), list(list(FALSE, 0)))
  expect_identical(fake$most_open, 1L)
})

test_that("a hop is charged for the hops that run beside it", {
  clock <- new.env(parent = emptyenv())
  clock$at <- 0
  local_mocked_bindings(
    now = function() clock$at,
    elapsed_since = function(start) clock$at - start
  )
  bindings <- spent_bindings(c("a", "b"), loopback_policy(total_timeout = 10))
  local_fake_transfer(function(opts, i) {
    transfer_script(
      headers = wire("HTTP/1.1 200 OK\r\n\r\n"),
      waits = i,
      on_end = function() clock$at <- clock$at + 6
    )
  })
  results <- run_bindings(bindings, slots = 2L)
  expect_s3_class(results[[1L]], "ssrfr_response")
  expect_identical(results[[2L]]$cause, "timeout")
  expect_identical(results[[2L]]$detail$step, 12L)
  expect_identical(bindings$a$state$elapsed, 6)
  expect_identical(bindings$b$state$elapsed, 12)
})

# §5.3: libcurl counts the time an attempt has left from its first round, so
# nothing that takes time may come between that and the opening: not another
# hop's start, nor, on failover, another hop's round.
test_that("a transfer's first round follows its opening at once", {
  clock <- new.env(parent = emptyenv())
  clock$at <- 0
  local_mocked_bindings(
    now = function() clock$at,
    elapsed_since = function(start) clock$at - start
  )
  bindings <- spent_bindings(
    c("a", "b", "c"),
    loopback_policy(total_timeout = 10),
    c("127.0.0.1", "127.0.0.2")
  )
  local_fake_transfer(function(opts, i) unconnected_script(waits = 2L))
  whole <- dep_curl_transfer
  late <- new.env(parent = emptyenv())
  late$first <- numeric()
  local_mocked_bindings(dep_curl_transfer = function(opts, ...) {
    # Opening a transfer takes a second, and so does a round.
    clock$at <- clock$at + 1
    transfer <- whole(opts, ...)
    opened <- clock$at
    round <- transfer$round
    first <- new.env(parent = emptyenv())
    first$due <- TRUE
    transfer$round <- function() {
      if (first$due) {
        first$due <- FALSE
        late$first <- c(late$first, clock$at - opened)
      }
      clock$at <- clock$at + 1
      round()
    }
    transfer
  })
  run_bindings(bindings, slots = 3L)
  expect_identical(late$first, numeric(length(late$first)))
  expect_gt(length(late$first), 3L)
})

# Each turn a hop makes one attempt at most, so one with many addresses that
# fail at once does not keep the others waiting.
test_that("a failover takes its turn like anything else", {
  log <- new.env(parent = emptyenv())
  log$rounds <- character()
  addresses <- list(a = paste0("127.0.0.", 1:4), b = "127.0.0.1")
  bindings <- c(
    spent_bindings("a", addresses = addresses$a),
    spent_bindings("b", addresses = addresses$b)
  )
  local_fake_transfer(function(opts, i) {
    unconnected_script(waits = if (script_host(opts) == "a") 0L else 3L)
  })
  whole <- dep_curl_transfer
  local_mocked_bindings(dep_curl_transfer = function(opts, ...) {
    transfer <- whole(opts, ...)
    round <- transfer$round
    host <- script_host(opts)
    transfer$round <- function() {
      log$rounds <- c(log$rounds, host)
      round()
    }
    transfer
  })
  results <- run_bindings(bindings, slots = 2L)
  expect_identical(log$rounds, rep(c("a", "b"), 4))
  for (i in 1:2) {
    expect_identical(results[[i]]$cause, "connect-failed")
  }
  expect_length(results[[1L]]$detail$attempts, 4L)
})

# A turn starts no more hops than there are free slots, so a queue of hops that
# end at once does not keep a running transfer waiting.
test_that("hops that end at once do not hold up a running transfer", {
  skip_on_cran()
  clock <- new.env(parent = emptyenv())
  clock$at <- 0
  local_mocked_bindings(
    now = function() clock$at,
    elapsed_since = function(start) clock$at - start
  )
  hosts <- c("a", "b", "c", "d", "e")
  bindings <- spent_bindings(hosts, loopback_policy(total_timeout = 3))
  log <- new.env(parent = emptyenv())
  log$started <- character()
  local_fake_transfer(function(opts, i) {
    host <- script_host(opts)
    log$started <- c(log$started, host)
    if (host == "a") {
      return(transfer_script(
        headers = wire("HTTP/1.1 200 OK\r\n\r\n"),
        waits = 1L,
        on_end = function() log$before <- log$started
      ))
    }
    unconnected_script(on_end = function() clock$at <- clock$at + 1)
  })
  results <- run_bindings(bindings, slots = 2L)
  expect_s3_class(results[[1L]], "ssrfr_response")
  expect_identical(log$before, c("a", "b"))
  expect_identical(log$started, hosts)
})

# A wait counts from the round that asked for it, not from the end of the turn.
test_that("the wait between turns leaves out the time the turn took", {
  clock <- new.env(parent = emptyenv())
  clock$at <- 0.25
  local_mocked_bindings(elapsed_since = function(start) clock$at - start)
  expect_identical(rest_of_wait(0.5, NULL), 0.5)
  expect_identical(rest_of_wait(0.5, 0), 0.25)
  expect_lt(rest_of_wait(0.125, 0), 0)
  expect_identical(rest_of_wait(0, 0), 0)
})

# Freeing the pools of ended transfers takes time, so it comes before a hop's
# clock starts, and before a failover's time left is read.
test_that("pools are freed before a hop's time is read", {
  clock <- new.env(parent = emptyenv())
  clock$at <- 0
  clock$due <- c(TRUE, FALSE, TRUE)
  local_mocked_bindings(
    now = function() clock$at,
    elapsed_since = function(start) clock$at - start,
    free_curl_pools = function() {
      clock$at <- clock$at + if (clock$due[[1L]]) 4 else 0
      clock$due <- clock$due[-1L]
    }
  )
  bindings <- spent_bindings(
    "a",
    loopback_policy(total_timeout = 10),
    c("127.0.0.1", "127.0.0.2")
  )
  fake <- local_fake_transfer(unconnected_script())
  run_bindings(bindings, slots = 1L)
  expect_length(clock$due, 0L)
  expect_identical(
    vapply(fake$options, function(opts) opts$timeout_ms, 0L),
    c(10000L, 6000L)
  )
  expect_identical(bindings$a$state$elapsed, 4)
})

# The one test here with real transfers. The server answers neither request
# before it has read both, so a second transfer that waited for the first
# would leave both to time out.
test_that("two real transfers overlap, each with its own response", {
  server <- local_server_process(function(s, io) {
    accept <- function() {
      socketAccept(s, blocking = TRUE, open = "r+b", timeout = 30)
    }
    cons <- list(accept(), accept())
    paths <- lapply(cons, function(con) {
      sub("^GET (/[a-z]*) .*$", "\\1", rawToChar(io$head(con)), useBytes = TRUE)
    })
    for (i in 2:1) {
      writeBin(
        charToRaw(paste0(
          "HTTP/1.1 200 OK\r\nX-Path: ",
          paths[[i]],
          "\r\nConnection: close\r\n\r\nbody of ",
          paths[[i]]
        )),
        cons[[i]]
      )
      close(cons[[i]])
    }
  })
  mock_answers("127.0.0.1")
  paths <- c("/one", "/two")
  bindings <- lapply(paths, function(path) {
    spend_binding(ssrf_prepare_hop(
      pinned_url(server$port, path),
      loopback_policy(server$port, total_timeout = 20),
      request = list()
    ))
  })
  results <- run_bindings(bindings, slots = 2L)
  for (i in 1:2) {
    expect_s3_class(results[[i]], "ssrfr_response")
    expect_identical(results[[i]]$headers[["x-path"]], paths[[i]])
    expect_identical(body_text(results[[i]]), paste("body of", paths[[i]]))
  }
})

# Every kind of ending beside the others: the outcome and the binding's state
# are those of the same fetch alone, whatever the number of slots.
test_that("each fetch ends beside others as it does alone", {
  skip_on_cran()
  scripts <- list(
    response = transfer_script(
      headers = wire("HTTP/1.1 200 OK\r\nX-Of: response\r\n\r\n"),
      body = list(wire("res"), wire("ponse")),
      waits = 3L
    ),
    redirect = transfer_script(
      headers = wire("HTTP/1.1 302 Found\r\nLocation: /next\r\n\r\n"),
      status = 302L,
      waits = 1L
    ),
    toolarge = transfer_script(
      headers = wire("HTTP/1.1 404 Not Found\r\nX-Of: toolarge\r\n\r\n"),
      body = list(raw(8), raw(8)),
      status = 404L,
      waits = 1L
    ),
    header = transfer_script(
      headers = wire("HTTP/1.1 200 OK\r\nX: ", strrep("v", 200), "\r\n\r\n"),
      body = list(raw(1)),
      waits = 2L
    ),
    refused = unconnected_script(waits = 1L),
    slow = unconnected_script("curl_error_operation_timedout", waits = 5L),
    mismatch = transfer_script(
      headers = wire("HTTP/1.1 200 OK\r\n\r\n"),
      address = "10.0.0.7",
      waits = 1L
    ),
    tls = transfer_script(
      status = 0L,
      error = "curl_error_ssl_connect_error",
      waits = 1L
    ),
    defect = transfer_script(
      headers = wire("HTTP/1.1 200 OK\r\n\r\n"),
      failed = "data",
      waits = 2L
    )
  )
  # "127.0.0.2" follows the first address, so a fetch that fails over makes
  # a second attempt beside the others' first.
  policy <- loopback_policy(max_response_size = 10, max_header_bytes = 150)
  addresses <- c("127.0.0.1", "127.0.0.2")
  hosts <- names(scripts)
  facts <- function(result, binding) {
    force(result)
    state <- as.list(binding$state)
    list(result, state[!names(state) %in% c("started", "elapsed")])
  }
  fake <- local_fake_transfer(function(opts, i) scripts[[script_host(opts)]])
  alone <- lapply(spent_bindings(hosts, policy, addresses), function(b) {
    facts(run_bindings(list(b), 1L)[[1L]], b)
  })
  causes <- vapply(alone, function(x) x[[2L]]$outcome, "")
  expect_length(unique(causes), 7L)
  for (slots in c(1L, 2L, 4L, 100L)) {
    fake$most_open <- 0L
    bindings <- spent_bindings(hosts, policy, addresses)
    results <- run_bindings(bindings, slots)
    expect_identical(
      Map(facts, results, bindings),
      alone,
      label = paste(slots, "slots")
    )
    expect_identical(fake$most_open, min(slots, length(hosts)))
    expect_identical(fake$open, integer())
  }
})

# §2.7, r-binding.md §7: an interrupt, or an R error inside ssrfr, closes
# every open transfer, and every binding stays spent. The clocks of the hops
# that had started are stopped; a hop still waiting is charged nothing.
test_that("an interrupt or an R error closes every transfer", {
  skip_on_cran()
  clock <- new.env(parent = emptyenv())
  local_mocked_bindings(
    now = function() clock$at,
    elapsed_since = function(start) clock$at - start
  )
  interrupt <- structure(
    class = c("interrupt", "condition"),
    list(message = "", call = NULL)
  )
  connected <- connected_result
  for (how in c("interrupt", "error")) {
    local({
      clock$at <- 0
      bindings <- spent_bindings(c("a", "b", "c", "d"))
      fake <- local_fake_transfer(function(opts, i) {
        transfer_script(
          headers = wire("HTTP/1.1 200 OK\r\n\r\n"),
          waits = if (i == 2L) 2L else 50L,
          on_end = function() {
            clock$at <- 5
            if (how == "interrupt") signalCondition(interrupt)
          }
        )
      })
      local_mocked_bindings(connected_result = function(...) {
        if (how == "error") stop("a defect") else connected(...)
      })
      got <- tryCatch(
        run_bindings(bindings, slots = 3L),
        interrupt = function(c) "interrupt",
        error = function(e) conditionMessage(e)
      )
      expect_identical(got, if (how == "error") "a defect" else "interrupt")
      expect_identical(fake$most_open, 3L, label = how)
      expect_identical(fake$open, integer(), label = how)
      elapsed <- vapply(bindings, function(b) b$state$elapsed, numeric(1))
      expect_identical(unname(elapsed), c(5, 5, 5, 0), label = how)
      for (b in bindings) {
        expect_error(ssrf_fetch(b), class = "ssrfr_error_spent_binding")
      }
    })
  }
})

# `f`, which fails the first time it is called.
fails_once <- function(f) {
  force(f)
  state <- new.env(parent = emptyenv())
  state$failed <- FALSE
  function() {
    if (!state$failed) {
      state$failed <- TRUE
      stop("a defect")
    }
    f()
  }
}

# A wrapper that fails after the transfer opened, in a round, in reading it or
# in closing it, ends that fetch as `pin-mismatch` and leaves the others alone.
test_that("a transfer that fails once open ends its own fetch, closed", {
  skip_on_cran()
  faults <- list(
    "a round that fails" = list(round = function() stop("a defect")),
    "a round with no answer" = list(round = function() NULL),
    "a round with a bad answer" = list(round = function() -1),
    # Only NA says that a transfer has ended: read before that, a response
    # still under way would look whole.
    "a round that answers NaN" = list(round = function() NaN),
    "a round that answers Inf" = list(round = function() Inf),
    "a transfer opened without its result" = list(result = NULL),
    "a result that fails" = list(result = function() stop("a defect")),
    "a result of the wrong shape" = list(result = function() list()),
    # `$` would find its round() under the longer name.
    "a transfer opened with a longer name" = "rename",
    "a transfer of a class that can't be read" = "class",
    "a close that fails" = list(close = function() stop("a defect")),
    "a first close that fails" = list(close = "once"),
    "a round and the first close that fail" = list(
      round = function() stop("a defect"),
      close = "once"
    )
  )
  # Dispatch from inside the package finds a method in the global environment.
  odd <- "[[.ssrfr_test_odd"
  assign(odd, function(x, ...) stop("a defect"), envir = globalenv())
  withr::defer(rm(list = odd, envir = globalenv()))
  for (name in names(faults)) {
    local({
      bindings <- spent_bindings(c("a", "b"))
      fake <- local_fake_transfer(transfer_script(
        headers = wire("HTTP/1.1 200 OK\r\n\r\n")
      ))
      whole <- dep_curl_transfer
      local_mocked_bindings(dep_curl_transfer = function(opts, ...) {
        transfer <- whole(opts, ...)
        if (script_host(opts) == "a") {
          fault <- faults[[name]]
          if (is.list(fault) && identical(fault$close, "once")) {
            fault$close <- fails_once(transfer$close)
          }
          if (identical(fault, "rename")) {
            names(transfer)[names(transfer) == "round"] <- "rounds"
            return(transfer)
          }
          if (identical(fault, "class")) {
            transfer$result <- NULL
            return(structure(transfer, class = "ssrfr_test_odd"))
          }
          transfer[names(fault)] <- fault
        }
        transfer
      })
      results <- run_bindings(bindings, slots = 2L)
      expect_identical(results[[1L]]$cause, "pin-mismatch", label = name)
      expect_identical(results[[1L]]$detail$check, "no-transfer", label = name)
      expect_null(bindings$a$state$status, label = name)
      expect_s3_class(results[[2L]], "ssrfr_response")
      if (name != "a close that fails") {
        expect_identical(fake$open, integer(), label = name)
      }
    })
  }
})

test_that("each open transfer gets one round a turn, until it has ended", {
  log <- new.env(parent = emptyenv())
  log$rounds <- character()
  log$left <- list(a = 2L, b = 0L, c = 1L)
  local_mocked_bindings(
    dep_curl_transfer = function(opts, ...) {
      host <- script_host(opts)
      list(
        round = function() {
          log$rounds <- c(log$rounds, host)
          log$left[[host]] <- log$left[[host]] - 1L
          if (log$left[[host]] < 0L) NA_real_ else 0
        },
        result = function() NULL,
        close = function() NULL
      )
    },
    # Nor does a hop wait for a helper process.
    needs_helper = function(url) FALSE
  )
  run_bindings(spent_bindings(c("a", "b", "c")), slots = 2L)
  # "c" takes the slot "b" left.
  expect_identical(log$rounds, c("a", "b", "a", "c", "a", "c"))
  expect_identical(run_fetches(list()), list())
})

test_that("a transfer runs to its end only when it is alone", {
  answers <- function(...) {
    left <- new.env(parent = emptyenv())
    left$waits <- list(...)
    left$transfer <- list(round = function() {
      wait <- left$waits[[1L]]
      left$waits <- left$waits[-1L]
      wait
    })
    left
  }
  x <- answers(0, 0.001, NA_real_, 0)
  expect_identical(run_round(x$transfer), 0)
  expect_length(x$waits, 3L)
  expect_identical(run_round(x$transfer, alone = TRUE), NA_real_)
  expect_length(x$waits, 1L)
  # An answer that is no time and no end stops it there, as it does a round.
  classed <- structure(NA_real_, class = "ssrfr_test_odd")
  for (bad in list(NaN, Inf, -1, NULL, "0", c(0, 0), classed)) {
    x <- answers(0, bad, 0)
    expect_null(run_round(x$transfer, alone = TRUE))
    expect_length(x$waits, 1L)
  }

  # The engine says so of a run of one fetch only. The last one left of several
  # still waits outside dep_call(): there an R error leaves no outcomes (§2.7).
  one <- run_round
  seen <- new.env(parent = emptyenv())
  local_mocked_bindings(run_round = function(transfer, alone) {
    seen$alone <- c(seen$alone, alone)
    one(transfer, alone)
  })
  local_fake_transfer(function(opts, i) {
    transfer_script(headers = wire("HTTP/1.1 200 OK\r\n\r\n"), waits = i)
  })
  run_bindings(spent_bindings(c("a", "b")), slots = 2L)
  expect_length(seen$alone, 5L)
  expect_false(any(seen$alone))
  seen$alone <- NULL
  run_bindings(spent_bindings("a"), slots = 1L)
  expect_true(seen$alone)
})

# Every answer of a dependency is checked for its type, its length and missing
# values before ssrfr uses it (§6.5, INV-11; r-binding.md §7). One table: each
# wrapper of R/dependencies.R, and each field ssrfr reads of an answer that has
# fields, gives each wrong answer of wrong_answers(). A row's `run` calls the
# wrapper as a hop, a policy or a record does, more than once in most rows, so
# the wrong answer comes at each of the calls in turn, and then at all of them.
# The end is always a refusal, a failure or a condition that is documented:
# never a plain error, a warning, or the ending of the right answer.

# The value `x` without what it holds, twice what it holds, and as many missing
# values: for the vectors a wrapper returns, raddr's records included.
is_record <- function(x) is.data.frame(x) || is.list(x) && !is.null(names(x))

shorter <- function(x) {
  if (is.data.frame(x)) {
    x[0L, , drop = FALSE]
  } else if (is_record(x) || is.function(x) || is.environment(x)) {
    list()
  } else {
    x[0L]
  }
}

longer <- function(x) {
  if (is.data.frame(x)) {
    x[c(1L, 1L), , drop = FALSE]
  } else if (is_record(x) || is.function(x) || is.environment(x)) {
    list(x, x)
  } else if (is.raw(x)) {
    c(x, as.raw(0L))
  } else if (length(x)) {
    rep(x, 2L)
  } else {
    x[1L]
  }
}

missing_of <- function(x) {
  if (is.data.frame(x)) {
    x[NA_integer_, , drop = FALSE]
  } else if (is_record(x) || is.function(x) || is.environment(x) || is.raw(x)) {
    NA
  } else if (is.list(x) && !is.object(x)) {
    rep(list(NA), length(x))
  } else if (all(is.na(x))) {
    x
  } else {
    rep(x[NA_integer_], length(x))
  }
}

# As long as `x`, so that only the type is wrong.
other_type <- function(x) {
  if (is_record(x) || is.function(x) || is.environment(x)) {
    "text"
  } else if (is.character(x) || is.factor(x)) {
    rep(5L, length(x))
  } else {
    rep("text", length(x))
  }
}

# What a wrapper can do instead of answering `x`, each as a function of `x`.
wrong_answers <- list(
  null = function(x) NULL,
  short = shorter,
  long = longer,
  missing = missing_of,
  type = other_type,
  # Right but for its dimensions.
  matrix = function(x) {
    if ((is.vector(x) || is.factor(x)) && length(x)) {
      # Keep the field names, especially the transfer's close function.
      attr(x, "dim") <- c(length(x), 1L)
    }
    x
  },
  class = function(x) {
    if (
      is.vector(x) ||
        is.function(x) ||
        is.data.frame(x) ||
        is.factor(x) ||
        inherits(x, "vctrs_list_of")
    ) {
      class(x) <- c("ssrfr_test_answer", class(x))
    }
    x
  },
  error = function(x) stop("a defect"),
  warning = function(x) {
    warning("a warning")
    other_type(x)
  }
)

# `answer` with `change` applied to it, or to what is at `path` in it, whatever
# class the records on the way have. A step of the path that ends in `()` is a
# function, and what is changed then is what it gives.
change_answer <- function(answer, path, change) {
  if (!length(path)) {
    return(change(answer))
  }
  fields <- unclass(answer)
  name <- path[[1L]]
  called <- endsWith(name, "()")
  if (called) {
    name <- sub("()", "", name, fixed = TRUE)
  }
  # raddr's list of one record has no names.
  if (name == "1") {
    name <- 1L
  }
  field <- fields[[name]]
  changed <- if (called) {
    function(...) change_answer(field(...), path[-1L], change)
  } else {
    change_answer(field, path[-1L], change)
  }
  # A field set to NULL stays, with no value in it.
  fields[name] <- list(changed)
  kept <- attributes(answer)
  # A field that was absent has a name now.
  kept$names <- names(fields)
  attributes(fields) <- kept
  fields
}

# What ended `run()`, as one word: a refusal's code, a failure's cause, the
# class of an ssrfr error, what a reader said, or `admitted`.
ending <- function(run) {
  out <- withCallingHandlers(
    tryCatch(run(), error = function(e) {
      ours <- grep("^ssrfr_error_", class(e), value = TRUE)
      if (length(ours)) {
        ours[[1L]]
      } else {
        paste("a plain error:", conditionMessage(e))
      }
    }),
    warning = function(w) stop("a warning got out: ", conditionMessage(w))
  )
  if (inherits(out, "ssrfr_failure")) {
    out$cause
  } else if (inherits(out, "ssrfr_refusal")) {
    out$code
  } else if (inherits(out, "ssrfr_inspection") && !is.na(out$code)) {
    out$code
  } else if (is.character(out)) {
    out
  } else {
    "admitted"
  }
}

# Runs `row` with each wrong answer. `row` is a list:
#
#   wrapper  the wrapper's name
#   run      what calls it, admitted with the right answers
#   ends     how a run with a wrong answer may end
#   path     the field read, when the answer has fields
#   answers  how it may end with a wrong answer that is also a right one for
#            something else, by the name of that wrong answer
#   more     wrong answers of this row alone
#   admitted the ending with the right answers, when it isn't `admitted`
expect_wrong_answers_end <- function(row, label) {
  whole <- get(row$wrapper, envir = asNamespace("ssrfr"))
  state <- new.env(parent = emptyenv())
  # The wrong answer, and whether it differed from the right one: it can equal
  # that, such as twice nothing.
  wrong <- function(x) {
    state$differs <- TRUE
    out <- state$change(x)
    state$differs <- !identical(out, x)
    out
  }
  answering <- function(...) {
    right <- whole(...)
    state$n <- state$n + 1L
    if (state$at %in% c(0L, state$n)) {
      change_answer(right, state$path, wrong)
    } else {
      right
    }
  }
  do.call(local_mocked_bindings, stats::setNames(list(answering), row$wrapper))
  run <- function(change, at, path = row$path) {
    state$change <- change
    state$path <- path
    state$at <- at
    state$n <- 0L
    state$differs <- FALSE
    ending(row$run)
  }
  right <- if (is.null(row$admitted)) "admitted" else row$admitted
  expect_identical(run(identity, 0L), right, label = label)
  calls <- state$n
  answers <- c(wrong_answers, row$more)
  paths <- rep(list(row$path), length(answers))
  field <- row$path[length(row$path)]
  if (length(field) && field != "1" && !endsWith(field, "()")) {
    # The field under a longer name, which `$` would find: no field at all.
    answers$renamed <- function(x) {
      names(x)[names(x) == field] <- paste0(field, "_more")
      x
    }
    paths <- c(paths, list(row$path[-length(row$path)]))
    row$answers$renamed <- row$answers[["null"]]
  }
  names(paths) <- names(answers)
  tried <- 0L
  unexpected <- character()
  for (name in names(answers)) {
    ends <- if (is.null(row$answers[[name]])) row$ends else row$answers[[name]]
    # At all of the calls, then at each.
    for (at in if (calls > 1L) seq(0L, calls) else 0L) {
      end <- run(answers[[name]], at, paths[[name]])
      if (state$differs) {
        tried <- tried + 1L
        if (!end %in% ends) {
          unexpected <- c(unexpected, sprintf("%s at %d: %s", name, at, end))
        }
      }
    }
  }
  expect_gt(tried, 0L, label = label)
  expect_identical(unexpected, character(), label = label)
}

# `x` with a class of its own, for which these `methods` are found until the
# calling test ends. Dispatch from inside the package finds a method in the
# global environment.
local_odd_methods <- function(..., env = parent.frame()) {
  methods <- list(...)
  names(methods) <- sprintf("%s.ssrfr_test_answer", names(methods))
  list2env(methods, globalenv())
  withr::defer(rm(list = names(methods), envir = globalenv()), envir = env)
  function(x) structure(x, class = c("ssrfr_test_answer", class(x)))
}

# The rows' names say which wrapper, and which field of its answer.
expect_table_ends <- function(rows) {
  for (row in rows) {
    label <- toString(c(row$wrapper, row$path, row$about))
    expect_wrong_answers_end(row, label)
  }
}

prepare <- function(url, ...) {
  policy <- ssrf_policy(...)
  function() ssrf_prepare_hop(url, policy, request = list())
}

test_that("a parser's wrong answer refuses as parse", {
  skip_on_cran()
  mock_answers("93.184.216.34")
  named <- prepare("http://a.example:8080/b?c", allow_ports = 8080)
  literal <- prepare("http://93.184.216.34/")
  redirected <- function() {
    ssrf_inspect_url("/next", base = "https://a.example/a")
  }
  row <- function(wrapper, ..., run = named, ends = "parse") {
    list(wrapper = wrapper, path = c(...), run = run, ends = ends)
  }
  expect_table_ends(list(
    row("dep_rurl_verdicts"),
    row("dep_rurl_verdicts", "layer1_syntax_verdict"),
    row("dep_rurl_verdicts", "layer2_policy_verdict"),
    row("dep_rurl_parse"),
    row("dep_rurl_parse", "host"),
    row("dep_rurl_parse", "host", run = literal),
    row("dep_rurl_parse", "is_ip_host"),
    row("dep_rurl_parse", "is_ip_host", run = literal),
    row("dep_rurl_serialize"),
    row("dep_rurl_resolve", run = redirected),
    # A clean URL has no diagnostics, or some that don't refuse.
    c(
      row("dep_rurl_diagnostics"),
      list(answers = list(short = "admitted", long = "admitted"))
    ),
    row("dep_curl_parse"),
    row("dep_curl_parse", "scheme"),
    row("dep_curl_parse", "host"),
    row("dep_curl_parse", "user"),
    row("dep_curl_parse", "password"),
    c(
      row("dep_curl_parse", "port"),
      list(
        # curl gives no port when the URL has none, or its scheme's own.
        answers = list(null = "port"),
        more = list(
          fraction = function(x) "8080.5",
          empty = function(x) "",
          words = function(x) "a port",
          signed = function(x) "+8080",
          hexadecimal = function(x) "0x1F90",
          beyond = function(x) "65536",
          large = function(x) "99999999999"
        )
      )
    )
  ))
})

# The components a record's URL and a hostname rule are made of. rurl gives NA
# for one that is absent.
test_that("a wrong component makes no record URL and no rule", {
  skip_on_cran()
  url <- "http://u:p@a.example:8080/b?c#d"
  recorded <- function() record_url(url, "include_sensitive")
  shown <- "http://a.example:8080/b?c"
  ruled <- function() ssrf_policy(deny_hosts = "a.example")
  invalid <- "ssrfr_error_invalid_policy"
  components <- c(
    "scheme",
    "host",
    "port",
    "path",
    "user",
    "password",
    "query",
    "fragment"
  )
  absent <- list(
    port = "http://a.example/b?c",
    path = "http://a.example:8080/?c",
    user = shown,
    password = shown,
    query = "http://a.example:8080/b",
    fragment = shown
  )
  records <- lapply(components, function(component) {
    list(
      wrapper = "dep_rurl_parse",
      path = component,
      about = "record",
      run = recorded,
      admitted = shown,
      ends = NA_character_,
      answers = list(missing = c(absent[[component]], NA))
    )
  })
  ports <- list(
    infinite = function(x) Inf,
    fraction = function(x) 1.5,
    negative = function(x) -1L,
    large = function(x) 65536L,
    nan = function(x) NaN
  )
  records[[match("port", components)]]$more <- ports
  # A method that fails, in an answer that is whole.
  odd <- local_odd_methods("[" = function(x, ...) stop("a defect"))
  classed <- function(run, right, ends) {
    list(
      wrapper = "dep_rurl_parse",
      about = "class",
      run = run,
      admitted = right,
      ends = ends,
      more = list(odd = odd)
    )
  }
  rules <- lapply(components, function(component) {
    list(
      wrapper = "dep_rurl_parse",
      path = component,
      about = "rule",
      run = ruled,
      ends = invalid
    )
  })
  whole <- list(
    list(
      wrapper = "dep_rurl_parse",
      run = recorded,
      admitted = shown,
      ends = NA_character_
    ),
    list(
      wrapper = "dep_rurl_parse",
      path = "is_ip_host",
      about = "record",
      run = recorded,
      admitted = shown,
      ends = NA_character_
    ),
    list(
      wrapper = "dep_rurl_parse",
      path = "is_ip_host",
      about = "rule",
      run = ruled,
      ends = invalid
    ),
    classed(recorded, shown, NA_character_),
    classed(ruled, "admitted", invalid),
    list(wrapper = "dep_rurl_verdicts", run = ruled, ends = invalid),
    list(
      wrapper = "dep_rurl_format",
      run = function() redact_url("http://a.example/b"),
      admitted = "http://a.example/b",
      ends = "<withheld: not a parseable URL>"
    )
  )
  expect_table_ends(c(records, rules, whole))
})

# A list of rules is read in one call. What that call doesn't answer soundly,
# for all of the rules or for one, is read again for a rule alone, and that
# reading decides.
test_that("a wrong answer about a list of rules changes no rule", {
  skip_on_cran()
  rules <- c("A.example", ".b\u00fccher.example", "a.example")
  stored <- c("a.example", ".xn--bcher-kva.example", "a.example")
  wrong <- c("a.example", "a..b", "10.0.0.1")
  refusal <- tryCatch(ssrf_policy(deny_hosts = wrong), error = identity)
  expect_match(conditionMessage(refusal), "[2]` is not a valid", fixed = TRUE)
  # The answer about the second rule alone.
  second <- function(change) {
    function(x) {
      if (is.data.frame(x)) {
        x[] <- lapply(x, function(column) {
          column[[2L]] <- change(column[[2L]])
          column
        })
      } else {
        x[2L] <- list(change(x[[2L]]))
      }
      x
    }
  }
  answers <- c(
    wrong_answers,
    list(
      one_missing = second(function(x) x[NA_integer_]),
      no_names = unname,
      columns = function(x) lapply(x, as.list)
    )
  )
  # A mock ends with the call that made it.
  expect_same <- function(wrapper, name) {
    label <- paste(wrapper, name)
    whole <- get(wrapper, envir = asNamespace("ssrfr"))
    state <- new.env()
    state$changed <- 0L
    answering <- function(url) {
      right <- whole(url)
      if (length(url) == 1L) {
        return(right)
      }
      state$changed <- state$changed + 1L
      answers[[name]](right)
    }
    do.call(local_mocked_bindings, stats::setNames(list(answering), wrapper))
    policy <- NULL
    expect_no_condition(policy <- ssrf_policy(deny_hosts = rules))
    expect_identical(policy$deny_hosts, stored, label = label)
    again <- tryCatch(ssrf_policy(deny_hosts = wrong), error = conditionMessage)
    expect_identical(again, conditionMessage(refusal), label = label)
    expect_identical(state$changed, 2L, label = label)
  }
  for (name in names(answers)) {
    expect_same("dep_rurl_parses", name)
    expect_same("dep_rurl_verdicts", name)
    expect_same("dep_rurl_diagnostics", name)
  }
})

test_that("each rule of a list meets its own verdict", {
  whole <- dep_rurl_verdicts
  refused <- "http://b.example:1/"
  local_mocked_bindings(dep_rurl_verdicts = function(url) {
    v <- whole(url)
    v$layer1_syntax_verdict[url == refused] <- "fail"
    v
  })
  stored <- ssrf_policy(deny_hosts = c("a.example", "c.example"))$deny_hosts
  expect_identical(stored, c("a.example", "c.example"))
  expect_error(
    ssrf_policy(deny_hosts = c("a.example", "b.example", "c.example")),
    "`deny_hosts[2]` is not a valid hostname rule: it is not a single",
    fixed = TRUE,
    class = "ssrfr_error_invalid_policy"
  )
})

test_that("a caller's time limit ends the reading of a list", {
  limit <- gettext("reached elapsed time limit", domain = "R")
  ends <- function(...) stop(limit, call. = FALSE)
  expect_limit <- function(wrapper) {
    do.call(local_mocked_bindings, stats::setNames(list(ends), wrapper))
    raised <- tryCatch(
      ssrf_policy(deny_hosts = c("a.example", "b.example")),
      error = identity
    )
    expect_identical(conditionMessage(raised), limit, label = wrapper)
    expect_false(inherits(raised, "ssrfr_error"), label = wrapper)
  }
  expect_limit("dep_rurl_parses")
  expect_limit("dep_rurl_verdicts")
  expect_limit("dep_rurl_diagnostics")
})

# raddr is asked about the host, each address the resolver gives, and each
# address one of those carries.
test_that("raddr's wrong answer refuses as malformed-address", {
  skip_on_cran()
  mock_answers(c("93.184.216.34", "64:ff9b::808:808"))
  named <- prepare("http://a.example/", allow_ranges = "10.0.0.0/8")
  literal <- prepare("http://[64:ff9b::808:808]/")
  # It has each octet of an endpoint, but not in their order.
  carrying <- prepare("http://[2600:1f00::fea9:fea9]/")
  row <- function(wrapper, ..., run = named, answers = list(), more = list()) {
    list(
      wrapper = wrapper,
      path = c(...),
      run = run,
      ends = "malformed-address",
      answers = answers,
      more = more
    )
  }
  # A factor whose labels are lost, unless it has none to lose.
  broken <- list(broken = function(x) {
    if (!length(x)) {
      return(x)
    }
    levels <- factor(rep("a", length(x)))
    attributes(levels)$levels <- character()
    levels
  })
  odd <- local_odd_methods(
    is.na = function(x) 0L,
    as.character = function(x, ...) character()
  )
  broken$odd <- function(x) if (length(x)) odd(x) else x
  list_matrix <- function(x) matrix(unclass(x))
  other <- c(broken, list(other = function(x) rep("v5", length(x))))
  # An address can carry none, and what it carries can have two readings. The
  # reading under a prefix is always one.
  any_number <- list(
    short = c("admitted", "malformed-address"),
    long = c("admitted", "malformed-address")
  )
  record <- function(wrapper, run, answers = list()) {
    list(
      # raddr's list of one, right but for its dimensions.
      row(wrapper, run = run, more = list(list_matrix = list_matrix)),
      row(wrapper, "1", run = run, answers = answers),
      row(wrapper, "1", "kind", run = run, more = broken),
      row(wrapper, "1", "role", run = run, more = broken),
      row(wrapper, "1", "address", run = run)
    )
  }
  expect_table_ends(c(
    list(
      # NA says that a text is no address, which is so for a name.
      row(
        "dep_raddr_pton",
        more = list(odd = odd),
        answers = list(missing = c("malformed-address", "unresolvable"))
      ),
      row(
        "dep_raddr_pton",
        run = literal,
        more = list(odd = odd),
        answers = list(missing = c("malformed-address", "parse"))
      ),
      row(
        "dep_raddr_pton",
        run = carrying,
        more = list(odd = odd),
        answers = list(missing = c("malformed-address", "parse"))
      ),
      # NA says that the reachability is unknown, which refuses.
      row(
        "dep_raddr_reachability",
        answers = list(missing = c("reserved", "nat64"))
      ),
      row("dep_raddr_category", more = broken),
      row("dep_raddr_family", more = other),
      row("dep_raddr_family", run = carrying, more = other),
      # It carries two addresses. Its own reachability is unknown, so it ends
      # in the same refusal with the right answers.
      c(
        row(
          "dep_raddr_reachability",
          run = prepare("http://[2001:0:5db8:d822::1]/"),
          answers = list(missing = "teredo")
        ),
        list(admitted = "teredo")
      ),
      row("dep_raddr_within_any"),
      row("dep_raddr_format"),
      row("dep_raddr_format", run = literal),
      row("dep_raddr_format", run = carrying),
      row(
        "dep_raddr_bytes",
        run = carrying,
        more = list(list_matrix = list_matrix)
      ),
      row(
        "dep_raddr_bytes",
        "1",
        run = carrying,
        more = list(fewer = function(x) x[-1L])
      ),
      row("dep_raddr_from_bytes", run = carrying)
    ),
    record("dep_raddr_embeddings", run = named, answers = any_number),
    record("dep_raddr_embeddings", run = literal, answers = any_number),
    record("dep_raddr_nat64", run = carrying)
  ))
})

test_that("raddr's wrong answer makes no range and no endpoint", {
  skip_on_cran()
  ranges <- function() ssrf_policy(deny_ranges = "10.0.0.0/8")
  endpoints <- function() {
    ssrf_policy(allow_provider_endpoints = "169.254.169.254")
  }
  row <- function(wrapper, run) {
    list(wrapper = wrapper, run = run, ends = "ssrfr_error_invalid_policy")
  }
  expect_table_ends(list(
    row("dep_raddr_pton", ranges),
    row("dep_raddr_within_any", ranges),
    row("dep_raddr_pton", endpoints),
    row("dep_raddr_family", endpoints),
    row("dep_raddr_within_any", endpoints)
  ))
})

test_that("the resolver's wrong answer refuses as unresolvable", {
  skip_on_cran()
  mock_answers("93.184.216.34")
  expect_table_ends(list(
    list(
      wrapper = "dep_nslookup",
      run = prepare("http://a.example/"),
      ends = "unresolvable",
      # A resolver may give an address twice.
      answers = list(long = "admitted")
    )
  ))
})

# The transfer's two readings, an answer that is a list of functions and what
# its functions give.
test_that("a transfer's wrong answer ends as pin-mismatch", {
  skip_on_cran()
  mock_answers("93.184.216.34")
  prepared <- prepare("http://a.example/")
  fetched <- function() ssrf_fetch(prepared())
  row <- function(
    ...,
    answers = list(),
    more = list(),
    run = fetched,
    admitted = "admitted"
  ) {
    list(
      wrapper = "dep_curl_transfer",
      path = c(...),
      run = run,
      ends = "pin-mismatch",
      answers = answers,
      more = more,
      admitted = admitted
    )
  }
  local({
    local_fake_transfer(transfer_script(
      headers = charToRaw("HTTP/1.1 200 OK\r\n\r\n")
    ))
    expect_table_ends(list(
      row(),
      row("round"),
      row("result"),
      row("close"),
      row("round()", answers = list(missing = "admitted")),
      row("result()"),
      row("result()", "aborted"),
      # Libcurl's refusal of a second Location field; NULL is none.
      row(
        "result()",
        "multiple_location",
        answers = list(null = "admitted")
      ),
      row("result()", "overdue", more = list(unknown = function(x) NA)),
      row("result()", "status"),
      # Bytes of any length can be a header. These hold no whole one.
      row(
        "result()",
        "headers",
        answers = list(short = "protocol-error", long = "protocol-error")
      ),
      row("result()", "connect")
    ))
  })
  # Here a callback failed. Any number of them can, and a transfer without an
  # error is judged by the rest, which is no response.
  local({
    local_fake_transfer(transfer_script(
      status = 0L,
      failed = "data",
      stopped = TRUE,
      error = "curl_error_write_error"
    ))
    ended <- "protocol-error"
    any_number <- list(null = ended, short = ended, long = ended)
    expect_table_ends(list(
      row("result()", "failed", admitted = ended, answers = any_number),
      row("result()", "error", admitted = ended, answers = any_number["null"])
    ))
  })
})

# The timers say how far an attempt that failed came.
test_that("wrong timers end as pin-mismatch", {
  skip_on_cran()
  mock_answers("93.184.216.34")
  local_fake_transfer(transfer_script(
    status = 0L,
    error = "curl_error_operation_timedout",
    connect = 0.01
  ))
  prepared <- prepare("http://a.example/")
  expect_table_ends(list(
    list(
      wrapper = "dep_curl_transfer",
      path = c("result()", "times"),
      run = function() ssrf_fetch(prepared()),
      admitted = "timeout",
      ends = "pin-mismatch",
      # A timer that isn't there, or that is no number, is not known.
      answers = list(
        null = "timeout",
        short = "timeout",
        long = "timeout",
        missing = "timeout"
      ),
      more = list(frame = function(x) data.frame(connect = 1))
    )
  ))
})

# Without what libcurl says of itself a fetch goes on: it takes the option
# forms that every libcurl has.
test_that("a wrong answer about libcurl leaves a fetch as it is", {
  skip_on_cran()
  mock_answers("93.184.216.34")
  local_fake_transfer(transfer_script(
    headers = charToRaw("HTTP/1.1 200 OK\r\n\r\n")
  ))
  prepared <- prepare("http://a.example/")
  cache <- curl_capabilities_cache
  saved <- cache$value
  withr::defer(assign("value", saved, envir = cache))
  fetched <- function() {
    cache$value <- NULL
    r <- ssrf_fetch(prepared())
    if (inherits(r, "ssrfr_response") && is.null(cache$value)) {
      "admitted, libcurl unknown"
    } else {
      r
    }
  }
  row <- function(
    wrapper,
    ...,
    ends = "admitted, libcurl unknown",
    more = NULL
  ) {
    list(
      wrapper = wrapper,
      path = c(...),
      run = fetched,
      ends = ends,
      more = more,
      # A list of option names can have any length.
      answers = if (wrapper == "dep_curl_options") {
        list(short = "admitted", long = "admitted")
      }
    )
  }
  expect_table_ends(list(
    row("dep_curl_version"),
    row(
      "dep_curl_version",
      "version",
      more = list(
        empty = function(x) "",
        words = function(x) "a version",
        large = function(x) "8.2147483648.0",
        larger = function(x) "99999999999999999999.0.0"
      )
    ),
    row("dep_curl_options")
  ))
})

# A helper process that didn't start as it should, or can't say whether it is
# ready, is lost, and without one the transfer does not start.
test_that("a helper's wrong answer about its start is no helper", {
  sound <- list(
    owner = Sys.getpid(),
    lost = FALSE,
    busy = FALSE,
    clean = TRUE
  )
  helper <- list2env(sound)
  # The helper without one of these, or with a wrong one.
  faulty <- list(empty = function(x) new.env())
  for (field in names(sound)) {
    for (how in setdiff(names(wrong_answers), c("error", "warning"))) {
      faulty[[paste(field, how)]] <- local({
        fields <- sound
        fields[field] <- list(wrong_answers[[how]](sound[[field]]))
        function(x) list2env(fields)
      })
    }
  }
  local_mocked_bindings(
    needs_helper = function(url) TRUE,
    has_ca_file = function() TRUE,
    helper_from_idle = function() NULL,
    helper_kill = function(helper) NULL,
    helper_start = function() helper,
    helper_started = function(helper, ms) TRUE
  )
  asked <- function() {
    fetch <- new.env(parent = emptyenv())
    fetch$binding <- list(url = "https://a.example/")
    helper$lost <- FALSE
    pool <- helper_pool()
    says <- helper_for(fetch, pool)
    if (isTRUE(says)) {
      "ready"
    } else if (isFALSE(says)) {
      "none"
    } else {
      "wait"
    }
  }
  expect_table_ends(list(
    list(
      wrapper = "helper_started",
      run = asked,
      admitted = "ready",
      ends = "none"
    ),
    list(
      wrapper = "helper_start",
      run = asked,
      admitted = "ready",
      ends = "none",
      more = faulty
    )
  ))
})

test_that("the port and version can reach their upper bounds", {
  expect_identical(read_curl_parse("https://a.test:65535/")$port, "65535")
  local_mocked_bindings(
    dep_curl_version = function() list(version = "8.2147483647.0-DEV")
  )
  expect_identical(
    read_curl_capabilities()$version,
    numeric_version("8.2147483647.0")
  )
})

test_that("a refused transfer is closed, including one with dimensions", {
  mock_answers("93.184.216.34")
  prepared <- prepare("http://a.test/")
  check <- function(change) {
    fake <- local_fake_transfer(transfer_script(
      headers = charToRaw("HTTP/1.1 200 OK\r\n\r\n")
    ))
    whole <- dep_curl_transfer
    local_mocked_bindings(dep_curl_transfer = function(...) change(whole(...)))
    expect_identical(ending(function() ssrf_fetch(prepared())), "pin-mismatch")
    expect_identical(fake$open, integer())
  }
  check(wrong_answers$matrix)
  check(wrong_answers$class)
  check(function(x) {
    x$round <- matrix(0)
    x
  })
})

test_that("a round gives a short wait or the end, even when running alone", {
  seen <- new.env()
  local_mocked_bindings(wait_for = function(seconds) {
    seen$slept <- TRUE
  })
  for (wait in list(matrix(0), 2, wrong_answers$class(0))) {
    seen$slept <- FALSE
    seen$count <- 0L
    transfer <- list(round = function() {
      seen$count <- seen$count + 1L
      if (seen$count == 1L) wait else NA_real_
    })
    expect_null(run_round(transfer, alone = TRUE))
    expect_false(seen$slept)
    expect_identical(seen$count, 1L)
    seen$count <- 0L
    expect_null(run_round(transfer))
  }
  expect_identical(run_round(list(round = function() 0.008)), 0.008)
})

test_that("curl may suggest a longer wait than the wrapper takes", {
  due <- 30000L
  local_mocked_bindings(
    multi_fdset = function(pool) list(timeout = due),
    .package = "curl"
  )
  outcome <- dep_curl_transfer_outcome()
  outcome$nap <- 0.008
  transfer <- list(round = function() {
    dep_curl_transfer_pause(NULL, outcome, TRUE)
  })
  expect_identical(run_round(transfer), 0.008)
  due <- matrix(1L)
  expect_null(run_round(transfer))
  due <- wrong_answers$class(1L)
  expect_null(run_round(transfer))
})

test_that("a helper's pipe returns plain bytes and a flag", {
  local_mocked_bindings(
    conn_write = function(...) bytes,
    conn_read_bytes = function(...) {
      if (length(helper$inbox)) raw() else bytes
    },
    conn_is_incomplete = function(...) incomplete,
    poll = function(...) NULL,
    .package = "processx"
  )
  helper <- new.env()
  helper$process <- list(
    get_input_connection = function() NULL,
    get_output_connection = function() NULL
  )
  helper$inbox <- raw()
  transfer <- list(round = function() {
    helper_exchange(helper, 0)
    0
  })
  incomplete <- TRUE
  for (change in list(wrong_answers$class, wrong_answers$matrix)) {
    bytes <- change(raw(1))
    helper$lost <- FALSE
    helper$outbox <- list(as.raw(1))
    helper_flush(helper)
    expect_true(helper$lost)
    helper$outbox <- list()
    helper$lost <- FALSE
    expect_null(run_round(transfer))
    expect_identical(helper$inbox, raw())
    bytes <- raw()
    incomplete <- change(TRUE)
    expect_null(run_round(transfer))
    incomplete <- TRUE
    expect_identical(run_round(transfer), 0)
  }
})

test_that("a helper is reused only with a plain answer from processx", {
  helper <- list(
    owner = Sys.getpid(),
    lost = FALSE,
    clean = TRUE,
    watched = Sys.getenv(helper_watched, NA),
    process = list(is_alive = function() alive)
  )
  alive <- TRUE
  expect_true(helper_usable(helper))
  alive <- wrong_answers$class(TRUE)
  expect_false(helper_usable(helper))
  alive <- matrix(TRUE)
  expect_false(helper_usable(helper))
})

test_that("a helper's time to wait is checked before it is used", {
  state <- new.env()
  local_mocked_bindings(
    helper_ask = function(helper, ...) {
      asked <- helper_new_ask()
      asked$done <- TRUE
      asked$answer <- state$answer
      asked
    },
    now = function() 0
  )
  round_of <- function(wait) {
    state$answer <- list(wait = wait, result = list(headers = NULL))
    helper <- list2env(list(lost = FALSE, clean = TRUE, alone = FALSE))
    opened <- helper_transfer(
      list(),
      on_body = function(...) TRUE,
      debug = function(...) NULL,
      progress = function(...) TRUE,
      helper = helper,
      remaining = function() 10
    )
    list(wait = run_round(opened), clean = helper$clean)
  }
  expect_identical(round_of(0.008), list(wait = 0.008, clean = FALSE))
  expect_identical(round_of(NA_real_), list(wait = NA_real_, clean = TRUE))
  wrong <- list(NULL, numeric(), c(0, 0), "text", NaN, -1, matrix(0), NA, 2)
  for (wait in c(wrong, list(wrong_answers$class(NA_real_)))) {
    expect_identical(
      round_of(wait),
      list(wait = NULL, clean = FALSE),
      label = deparse(wait)
    )
  }
})

# A check can run a method of the answer's class, which can warn as well.
test_that("a warning or message from the check of an answer is muffled", {
  checked <- function(x) {
    warning("a warning")
    message("a message")
    TRUE
  }
  expect_no_condition(out <- dep_call(function() 1, valid = checked))
  expect_identical(out, 1)
})

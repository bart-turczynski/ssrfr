# The default address rules on a closed network (r-binding.md §7, "The closed
# network"). The other offline tests that fetch reopen loopback first; here the
# policy is ssrf_policy() with nothing changed, its ports included. A server
# listens at 93.184.216.34 on port 80, an address the guard sees as an ordinary
# public one, and a listener stands at loopback on port 443.
#
# The real 93.184.216.34 is somebody's server, so nothing here may run where a
# packet could leave. Every test calls closed_network() first. It skips unless
# SSRFR_CLOSED_NETWORK is `true`, and is an error when that is set and the
# network is open after all. scripts/closed-network.sh makes such a network in
# a container and runs this file there; .Rbuildignore keeps the file out of the
# built package, so neither R CMD check nor CRAN ever sees it.

public_address <- "93.184.216.34"
public_host <- "public.example.invalid"
moving_host <- "moving.example.invalid"

closed_network <- function() {
  skip_if_not(
    isTRUE(as.logical(Sys.getenv("SSRFR_CLOSED_NETWORK"))),
    "SSRFR_CLOSED_NETWORK not set to true"
  )
  openings <- network_openings()
  if (length(openings)) {
    stop("this network is not closed: ", toString(openings), call. = FALSE)
  }
}

# What could let a packet out, or character(). What the Linux kernel says
# decides, and reading it sends nothing: the public address is this machine's
# own, there is no routing table but the usual two, and no route by another
# interface than loopback, but for the eight addresses that the script's own
# Docker network has. When that holds, a second look: connections to addresses
# reserved for documentation (RFC 5737, RFC 3849) must fail at once.
network_openings <- function(proc = "/proc/net") {
  files <- file.path(proc, c("fib_trie", "route", "ipv6_route"))
  if (!all(file.exists(files[1:2]))) {
    return("not a Linux machine with IPv4")
  }
  found <- character()
  trie <- trimws(readLines(files[[1L]]))
  at <- which(trie == paste("|--", public_address))
  if (!any(trie[at + 1L] == "/32 host LOCAL")) {
    found <- c(found, paste(public_address, "is not this machine's address"))
  }
  if (any(grepl("^Id ", trie))) {
    found <- c(found, "a routing table of its own")
  }
  # Interface, destination, gateway, flags, reference count, use, metric, mask,
  # and more. Addresses are little-endian here: 93.184.216.32/29, no gateway.
  own <- c("20D8B85D", "00000000", "F8FFFFFF")
  v4 <- strsplit(trimws(readLines(files[[2L]]))[-1L], "[ \t]+")
  leaves <- function(r) r[[1L]] != "lo" && !identical(r[c(2L, 3L, 8L)], own)
  if (any(vapply(v4, leaves, NA))) {
    found <- c(found, "an IPv4 route that leads out")
  }
  # Destination, its prefix length, source, its length, next hop, metric,
  # reference count, use, flags, interface. An interface has routes of its own
  # for link-local and multicast addresses.
  v6 <- if (file.exists(files[[3L]])) {
    strsplit(trimws(readLines(files[[3L]])), "[ \t]+")
  }
  leaves <- function(r) {
    r[[10L]] != "lo" &&
      !(grepl("^(fe80|ff)", r[[1L]]) && r[[5L]] == strrep("0", 32L))
  }
  if (any(vapply(v6, leaves, NA))) {
    found <- c(found, "an IPv6 route that leads out")
  }
  if (length(found)) {
    return(found)
  }
  for (host in c("192.0.2.1", "[2001:db8::1]")) {
    error <- reach(paste0("http://", host, "/"))
    if (!inherits(error, "curl_error_couldnt_connect")) {
      found <- c(found, paste("a connection to", host, "did not fail at once"))
    }
  }
  found
}

# What an application without the guard does with `url`: it follows redirects
# and resolves names by itself, here with the answers in `resolve`. Returns the
# error, or NULL.
reach <- function(url, resolve = NULL) {
  handle <- curl::new_handle(
    followlocation = TRUE,
    timeout = 3L,
    noproxy = "*"
  )
  if (!is.null(resolve)) {
    curl::handle_setopt(handle, resolve = resolve)
  }
  tryCatch(
    {
      curl::curl_fetch_memory(url, handle = handle)
      NULL
    },
    error = identity
  )
}

# The redirect app at the public address, on port 80. It binds that address
# alone. webfakes starts a server only when somebody asks for its port.
local_public_server <- function(env = parent.frame()) {
  web <- local_app_server(
    redirect_app(),
    port = 80L,
    opts = webfakes::server_opts(
      num_threads = 2,
      interfaces = public_address,
      error_log_file = FALSE
    ),
    env = env
  )
  web$get_port()
}

# The forbidden listener on port 443, which the default policy allows as a
# port. serverSocket() binds every address, loopback among them.
local_forbidden_listener <- function(env = parent.frame()) {
  listener <- serverSocket(443L)
  withr::defer(close(listener), envir = env)
  listener
}

redirect_url <- function(host, to) {
  paste0(
    "http://",
    host,
    "/r/302?to=",
    utils::URLencode(to, reserved = TRUE)
  )
}

# The guarded loop written out, and the loop helper.
loops <- list(
  follow_chain = function(url) follow_chain(url, ssrf_policy())$result,
  ssrf_fetch_chain = function(url) {
    ssrf_fetch_chain(url, ssrf_policy(), request = list())
  }
)

# That `r` refused hop 2 as loopback, and that `listener` saw no connection.
expect_stopped <- function(r, listener, label) {
  expect_s3_class(r, "ssrfr_refusal")
  expect_identical(r$code, "loopback", label = label)
  expect_identical(r$hop, 2L, label = label)
  expect_false(connection_arrives(listener, 1), label = label)
}

# The control: `listener` does see the unguarded request for the same URL.
expect_reached <- function(url, listener, resolve = NULL) {
  reach(url, resolve)
  arrived <- connection_arrives(listener, 3)
  if (arrived) {
    close(socketAccept(listener, timeout = 5))
  }
  expect_true(arrived)
}

test_that("a name with a public address is fetched", {
  closed_network()
  local_public_server()
  seen <- mock_answers(public_address)
  r <- guarded_get(paste0("http://", public_host, "/echo"), ssrf_policy())
  expect_s3_class(r, "ssrfr_response")
  expect_identical(r$status, 200L)
  expect_identical(echo_of(r)$method, "GET")
  expect_identical(attr(r, "binding")$state$pin_used, public_address)
  expect_identical(seen$queries, paste0(public_host, "."))
})

test_that("a redirect from a public address to loopback is refused", {
  closed_network()
  local_public_server()
  listener <- local_forbidden_listener()
  expect_reached(
    redirect_url(public_address, "http://127.0.0.1:443/"),
    listener
  )
  url <- redirect_url(public_host, "http://127.0.0.1:443/")
  for (loop in names(loops)) {
    seen <- mock_answers(public_address)
    expect_stopped(loops[[loop]](url), listener, loop)
    expect_identical(seen$queries, paste0(public_host, "."), label = loop)
  }
})

test_that("a name that moves to loopback is looked up once per hop", {
  closed_network()
  local_public_server()
  listener <- local_forbidden_listener()
  # The public address for the first query, loopback for every later one.
  moving_answers <- function(env = parent.frame()) {
    asked <- 0L
    mock_answers(
      function(query) {
        asked <<- asked + 1L # nolint: undesirable_operator_linter.
        if (asked == 1L) public_address else "127.0.0.1"
      },
      env = env
    )
  }

  # Within a hop: the name has moved before the fetch, which still goes to the
  # address that was checked.
  seen <- moving_answers()
  r <- guarded_get(paste0("http://", moving_host, "/echo"), ssrf_policy())
  expect_identical(r$status, 200L)
  expect_identical(attr(r, "binding")$state$pin_used, public_address)
  expect_identical(seen$queries, paste0(moving_host, "."))

  # Across hops: the second hop goes to the same name and finds loopback.
  url <- redirect_url(moving_host, paste0("http://", moving_host, ":443/"))
  expect_reached(
    url,
    listener,
    resolve = c(
      paste0(moving_host, ":80:", public_address),
      paste0(moving_host, ":443:127.0.0.1")
    )
  )
  for (loop in names(loops)) {
    seen <- moving_answers()
    expect_stopped(loops[[loop]](url), listener, loop)
    expect_identical(
      seen$queries,
      rep(paste0(moving_host, "."), 2L),
      label = loop
    )
  }
})

# The test harness's own helpers (helper-transport.R).

# Holds `host`:`port` with an httpuv server in a background process, killed
# when the calling test ends. Returns whether the server answered within 15 s.
local_held_port <- function(host, port, env = parent.frame()) {
  skip_if_not_installed("httpuv")
  skip_if_not_installed("callr")
  server <- callr::r_bg(
    function(host, port) {
      httpuv::startServer(
        host,
        port,
        list(call = function(req) {
          list(status = 501L, headers = list(), body = "stranger")
        })
      )
      repeat {
        httpuv::service(100)
      }
    },
    args = list(host = host, port = port)
  )
  withr::defer(server$kill(), envir = env)
  target <- if (grepl(":", host, fixed = TRUE)) paste0("[", host, "]") else host
  t0 <- Sys.time()
  repeat {
    up <- tryCatch(
      {
        curl::curl_fetch_memory(
          paste0("http://", target, ":", port, "/"),
          handle = curl::new_handle(timeout = 1, noproxy = "*")
        )
        TRUE
      },
      error = function(e) FALSE
    )
    waited <- difftime(Sys.time(), t0, units = "secs")
    if (up || !server$is_alive() || waited > 15) {
      return(up)
    }
    Sys.sleep(0.1)
  }
}

# SSRF-diqojrtv: serverSocket() binds every address, and on macOS that bind
# succeeds while another process listens on 127.0.0.1 alone. A test that then
# connects to 127.0.0.1 reaches the stranger.
test_that("free_port() skips a port another process holds on 127.0.0.1", {
  skip_on_cran()
  held <- free_port()
  expect_true(local_held_port("127.0.0.1", held))
  spare <- free_port(setdiff(port_candidates(), held))
  expect_identical(free_port(c(held, spare)), spare)
})

test_that("free_port() skips a port another process holds on ::1", {
  skip_on_cran()
  skip_if_not(isTRUE(curl::curl_version()$ipv6), "libcurl has no IPv6")
  held <- free_port()
  skip_if_not(local_held_port("::1", held), "could not serve on ::1")
  spare <- free_port(setdiff(port_candidates(), held))
  expect_identical(free_port(c(held, spare)), spare)
})

test_that("processes that run side by side look for ports of their own", {
  mine <- port_candidates(1000L)
  expect_gte(length(mine), 225L)
  expect_true(all(mine >= 10000L & mine < 32768L))
  for (pid in 1000L + c(1L, 4L, 100L)) {
    expect_length(intersect(mine, port_candidates(pid)), 0L)
  }
})

test_that("free_port() gives a port again only after all the others", {
  skip_on_cran()
  first <- free_port()
  expect_identical(utils::tail(port_candidates(), 1L), first)
  # Once each port was given, the one given longest ago comes first.
  order <- port_candidates()
  expect_identical(anyDuplicated(order), 0L)
  for (port in order) {
    give_port(port)
  }
  expect_identical(port_candidates(), order)
  again <- free_port()
  expect_identical(utils::tail(port_candidates(), 1L), again)
})

test_that("a raw server takes the next port when its first one is taken", {
  skip_on_cran()
  skip_if_not_installed("callr")
  held <- local_listener()
  spare <- free_port()
  # Every port counts as free, so the server finds the taken one first.
  server <- local_server_process(
    function(s, io) Sys.sleep(30),
    candidates = c(held$port, spare),
    find = function(candidates) candidates[[1L]]
  )
  expect_identical(server$port, spare)
})

# SSRF-ptkasofy: a raw server that is never ready fails the test naming the
# wait, and one that exits first fails at once, not after the whole wait.
test_that("wait_for_ready() fails naming the wait", {
  skip_on_cran()
  skip_if_not_installed("callr")
  ready <- tempfile("listening-")
  slow <- callr::r_bg(function() Sys.sleep(30))
  withr::defer(slow$kill())
  withr::local_envvar(SSRFR_TEST_START_TIMEOUT = "200")
  expect_error(
    wait_for_ready(ready, slow),
    "the raw server's readiness wait ran out after 0.2 s",
    fixed = TRUE
  )

  gone <- callr::r_bg(function() NULL)
  gone$wait(10000)
  withr::local_envvar(SSRFR_TEST_START_TIMEOUT = "60000")
  t0 <- Sys.time()
  expect_error(wait_for_ready(ready, gone), "exited before it was ready")
  broken <- callr::r_bg(function() stop("no luck"))
  broken$wait(10000)
  expect_error(
    wait_for_ready(ready, broken),
    "exited before it was ready: no luck",
    fixed = TRUE
  )
  # Half the 60 s wait still proves "at once, not after the whole wait",
  # with room a loaded runner cannot use up.
  expect_lt(as.numeric(difftime(Sys.time(), t0, units = "secs")), 30)
})

test_that("outer multicast follows range precedence on literals and DNS", {
  ranges <- c("224.0.0.0/4", "ff00::/8")
  allow <- ssrf_policy(allow_ranges = ranges)
  deny <- ssrf_policy(allow_ranges = ranges, deny_ranges = ranges)
  local_mocked_bindings(dep_nslookup = function(query) ip)
  for (ip in c("224.0.0.1", "ff02::1")) {
    host <- if (ip == "ff02::1") "[ff02::1]" else ip
    for (url in paste0("http://", c(host, "mc.example"), "/")) {
      out <- ssrf_prepare_hop(url, ssrf_policy(), request = list())
      expect_identical(out$code, "multicast")
      expect_identical(out$detail$gate, "1a")
      expect_identical(out$detail$tier, 4L)
      expect_s3_class(ssrf_prepare_hop(url, allow, list()), "ssrfr_binding")
      out <- ssrf_prepare_hop(url, deny, list())
      expect_identical(out$code, "range-denied")
      expect_identical(out$detail$tier, 2L)
    }
  }
})

test_that("multicast policy leaves raw reachability and embeddings intact", {
  policy <- ssrf_policy(allow_ranges = c("0.0.0.0/0", "::/0"))
  local_mocked_bindings(dep_raddr_reachability = function(x) rep(NA, length(x)))
  out <- address_gates("224.0.0.1", policy)
  expect_null(out$finding)
  expect_identical(out$facts$reachability, NA)
  for (ip in c("8.8.8.8", "::ffff:224.0.0.1")) {
    out <- address_gates(ip, policy)
    expect_identical(out$finding$detail$gate, "1b")
  }
})

test_that("an allowed multicast answer cannot exempt other DNS answers", {
  policy <- ssrf_policy(allow_ranges = c("0.0.0.0/0", "::/0"))
  local_mocked_bindings(dep_nslookup = function(query) c("224.0.0.1", ip))
  for (ip in c("192.88.99.1", "2002:808:808::1", "::ffff:224.0.0.1")) {
    out <- ssrf_prepare_hop("http://mc.example/", policy, request = list())
    expect_s3_class(out, "ssrfr_refusal")
    expect_identical(out$address, ip)
    expect_identical(out$detail$tier, 1L)
  }
})


<!-- README.md is generated from README.Rmd. Please edit that file -->

# ssrfr <img src="man/figures/logo.png" align="right" height="139" alt="hex logo, white on black" />

<!-- badges: start -->

<!-- The row follows seor's design/fleet-standard.md, "Badge row". The FOSSA
     pair is slot 17: ssrfr is one of the three FOSSA packages. FOSSA keys the
     project under the account's custom+62973/ prefix. -->

[![CRAN
status](https://www.r-pkg.org/badges/version/ssrfr)](https://CRAN.R-project.org/package=ssrfr)
[![CRAN
downloads](https://cranlogs.r-pkg.org/badges/ssrfr)](https://CRAN.R-project.org/package=ssrfr)
[![CRAN
checks](https://badges.cranchecks.info/worst/ssrfr.svg)](https://cran.r-project.org/web/checks/check_results_ssrfr.html)
[![r-universe](https://bart-turczynski.r-universe.dev/ssrfr/badges/version)](https://bart-turczynski.r-universe.dev/ssrfr)
[![Pipeline](https://gitlab.com/bart-turczynski/ssrfr/badges/main/pipeline.svg)](https://gitlab.com/bart-turczynski/ssrfr/-/pipelines)
[![Coverage](https://gitlab.com/bart-turczynski/ssrfr/badges/main/coverage.svg)](https://gitlab.com/bart-turczynski/ssrfr/-/pipelines)
[![Docs](https://img.shields.io/website?url=https%3A%2F%2Fbart-turczynski.gitlab.io%2Fssrfr%2F&label=docs&logo=gitlab&logoColor=white&up_message=pkgdown&up_color=1f75cb)](https://bart-turczynski.gitlab.io/ssrfr/)
[![Latest
release](https://img.shields.io/gitlab/v/release/bart-turczynski%2Fssrfr)](https://gitlab.com/bart-turczynski/ssrfr/-/releases)
[![Lifecycle:
experimental](https://img.shields.io/badge/lifecycle-experimental-orange.svg)](https://lifecycle.r-lib.org/articles/stages.html#experimental)
[![Project Status:
Active](https://www.repostatus.org/badges/latest/active.svg)](https://www.repostatus.org/#active)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.24539098.svg)](https://doi.org/10.5281/zenodo.24539098)
[![Zenodo](https://img.shields.io/badge/Zenodo-all_software-1682D4?logo=zenodo&logoColor=white)](https://zenodo.org/search?q=metadata.creators.person_or_org.identifiers.identifier:0000-0002-8788-7980)
[![OpenSSF Best
Practices](https://www.bestpractices.dev/projects/15191/badge)](https://www.bestpractices.dev/projects/15191)
[![License](https://img.shields.io/gitlab/license/bart-turczynski%2Fssrfr)](https://gitlab.com/bart-turczynski/ssrfr/-/blob/main/LICENSE.md)
[![Dependencies](https://tinyverse.netlify.app/badge/ssrfr)](https://CRAN.R-project.org/package=ssrfr)
[![Last
commit](https://img.shields.io/gitlab/last-commit/bart-turczynski%2Fssrfr)](https://gitlab.com/bart-turczynski/ssrfr/-/commits/main)
[![FOSSA
license](https://app.fossa.com/api/projects/custom%2B62973%2Fgit%2Bgitlab.com%2Fbart-turczynski%2Fssrfr.svg?type=shield&issueType=license)](https://app.fossa.com/projects/custom%2B62973%2Fgit%2Bgitlab.com%2Fbart-turczynski%2Fssrfr?ref=badge_shield&issueType=license)
[![FOSSA
security](https://app.fossa.com/api/projects/custom%2B62973%2Fgit%2Bgitlab.com%2Fbart-turczynski%2Fssrfr.svg?type=shield&issueType=security)](https://app.fossa.com/projects/custom%2B62973%2Fgit%2Bgitlab.com%2Fbart-turczynski%2Fssrfr?ref=badge_shield&issueType=security)
<!-- badges: end -->

Server-side request forgery (SSRF) protection for R applications that
fetch URLs an attacker can influence: `plumber` endpoints, Shiny apps,
webhook receivers, crawlers following redirects.

`ssrfr` guards one hop at a time. `ssrf_prepare_hop()` parses a URL,
resolves its name once, classifies every address the name resolves to,
and returns a refusal with a stable reason code, an operational failure,
or a binding pinned to the validated addresses. `ssrf_fetch()` fetches
through that binding and connects only to a validated address, so the
name cannot be rebound between the check and the connection. A redirect
is followed by preparing the next hop from the previous one, which
checks it from the start, or by `ssrf_fetch_chain()`, which runs that
loop for you.

By default only `http` and `https` on ports 80 and 443 are allowed, and
every address a name resolves to must be public: loopback, private,
link-local, multicast and reserved addresses, cloud metadata endpoints
and hostnames, and addresses that embed or translate to such an address
are refused, as are URLs with credentials and URLs the two parsers read
differently. One refused address refuses the whole answer.
`ssrf_policy()` opens or closes schemes, ports, hosts and address
ranges, and sets the redirect, time and size limits.

Parsing comes from [`rurl`](https://gitlab.com/bart-turczynski/rurl) and
libcurl, address classification from
[`raddr`](https://gitlab.com/bart-turczynski/raddr).

## Installation

Install the released version from CRAN:

``` r
install.packages("ssrfr")
```

Or install the development version from r-universe:

``` r
install.packages(
  "ssrfr",
  repos = c("https://bart-turczynski.r-universe.dev", "https://cloud.r-project.org")
)
```

Or from GitLab:

``` r
# install.packages("remotes")
remotes::install_gitlab("bart-turczynski/ssrfr")
```

## Usage

``` r
library(ssrfr)

policy <- ssrf_policy(max_redirects = 5)

# Follow a whole redirect chain through the guard.
result <- ssrf_fetch_chain("https://example.com/", policy, request = list())

# A refusal is a value with a reason code, not an error.
refused <- ssrf_fetch_chain(
  "http://169.254.169.254/latest/",
  policy,
  request = list()
)
refused$code
#> [1] "cloud-metadata"

# Show an untrusted party only the public projection.
ssrf_public_reason(refused)
#> [1] "refused"
```

`ssrf_inspect_url()` reports what a URL is under a policy, with no
network I/O or with one resolution. It is a pre-filter and a way to lint
a configuration, not a defense. Inspection checks only the URL you give
it. It does not contact the server, so it cannot see where the URL
redirects. Use `ssrf_fetch_chain()` to follow redirects with every hop
checked.

`ssrf_fetch_batch()` fetches several prepared hops at once, without
following their redirects. `ssrf_fetch_chain(records = TRUE)` also
returns a record of every hop for your log.
`ssrf_policy(truncate_body = TRUE)` keeps the start of a `2xx` body that
is too large, instead of failing.

`ssrf_vocabulary()` lists the reason codes, operational causes and error
classes, which are a closed, versioned vocabulary you can log and match
on.

The
[introduction](https://bart-turczynski.gitlab.io/ssrfr/articles/introduction.html)
walks through the policy, the guarded hop, redirects and testing against
a local server. It is also the package vignette, but `install_gitlab()`
builds no vignettes unless you pass `build_vignettes = TRUE`. The
documentation site is <https://bart-turczynski.gitlab.io/ssrfr/>.

## What it does not protect

`ssrfr` is defense in depth. It does not replace egress firewalls or
network isolation, and it cannot protect code that fetches through R’s
unguarded primitives (`download.file()`, `url()`, direct `curl` or
`httr2` calls). Only requests made through a binding are guarded.

The contract `ssrfr` implements is its [v1
specification](https://gitlab.com/bart-turczynski/ssrfr/-/blob/main/design/specs/ssrfr-v1.md).
To report a vulnerability, see
[`SECURITY.md`](https://gitlab.com/bart-turczynski/ssrfr/-/blob/main/SECURITY.md).

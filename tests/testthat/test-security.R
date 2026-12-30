# OSS Index dependency vulnerability audit (Sonatype Guide).
#
# `guide_audit_description()` (helper-guide.R) resolves the installed
# DESCRIPTION and audits the package's hard dependencies against Sonatype
# Guide's OSS Index compatibility endpoint. Until SEOR-xrxmvpnd this file
# called oysteR::audit_description(), whose CRAN release (0.1.4) is fixed to
# the OSS Index endpoint Sonatype shuts down on 2026-12-31; the helper builds
# the same set of components. It is a network test that requires the
# credentials OSSINDEX_USER / OSSINDEX_TOKEN (a Guide personal access token):
# the API rejects unauthenticated requests with HTTP 401.
#
# Scope: hard dependencies only -- `Depends` + `Imports`, never `Suggests`.
#
# The audit once ran through `oysteR::expect_secure()`, which audits `Depends`
# + `Imports` + `Suggests`, and `Suggests` drags in the recursive dependency
# trees of the dev tooling -- including oysteR's own, which reaches `curl`
# through httr. So the gate was failing on a vulnerability in the auditor
# rather than in anything a user of ssrfr installs.
#
# Measured in seor 2026-09-10, same machine and credentials:
#
#     fields = Depends+Imports             12 packages audited, clean
#     fields = Depends+Imports+Suggests    87 packages audited, reports curl
#
# ssrfr imports `curl` directly, so its hard closure does carry it, and the
# curl advisories it reports are dispositioned in helper-security.R.
#
# A package's security posture is what it makes users install, so the audit
# passes the narrower `fields`, and names the CRAN mirror whose metadata
# expands the closure (`repos`).
#
# WHERE THIS RUNS, AND WHY THE PRECONDITIONS ARE NOT ALWAYS SKIPS.
#
# Everywhere ordinary, such as a local `testthat::test_local()`, a missing
# precondition is a skip. `R CMD check` never sees this file: .Rbuildignore
# keeps it out of the built package.
# That is right: a developer without OSS Index credentials is not a security
# regression.
#
# In the ONE place that exists to run this audit, it is not right. seor's
# `security-audit` CI job once had no credentials (measured 2026-09-11 in
# seor: the project carried zero CI/CD variables), so `skip_if()` fired, the
# job reported success, and nothing had been audited -- the failure
# `PUNY-rsxtbbln` records in punycoder. A green job that audited nothing is
# worse than no job, because it answers the question it was never asked.
#
# So that job now sets OSSINDEX_AUDIT_REQUIRED=true, and under that flag every
# precondition below becomes a hard failure with a message naming what is
# missing. The flag is set by fleet-ci's `security-audit` job template (included
# from `.gitlab-ci.yml`) and nowhere else, so no other context changes behavior.
#
# NOTE ON THE LOCAL GATE. `.fleet-ci.yml`'s `exclude_tests` drops this file
# from the T1 gate, whose test run fails on any skipped test
# (`allowed_skips: []`): a developer without credentials would otherwise be
# blocked, and this audit is the scheduled `security-audit` job's to run. That
# job runs this file with OSSINDEX_AUDIT_REQUIRED=true. The offline allow-list
# tests are in test-security-allowlist.R, which the gate does run, through
# scripts/check-audit-tests.R.

test_that("hard dependencies report only allow-listed OSS Index advisories", {
  # The dedicated, credentialed audit job. A precondition it cannot meet is a
  # failure there, never a skip -- see the header.
  required <- identical(Sys.getenv("OSSINDEX_AUDIT_REQUIRED"), "true")
  no_credentials <- Sys.getenv("OSSINDEX_USER") == "" ||
    Sys.getenv("OSSINDEX_TOKEN") == ""

  client <- c("curl", "jsonlite")

  if (required) {
    missing <- client[!vapply(client, requireNamespace, NA, quietly = TRUE)]
    if (length(missing) > 0) {
      stop(
        "OSSINDEX_AUDIT_REQUIRED is set but the audit client's packages ",
        "are not installed (",
        toString(missing),
        "), so this job cannot ",
        "audit anything. Install them or unset the flag; do not let the job ",
        "report success."
      )
    }
    if (no_credentials) {
      stop(
        "OSSINDEX_AUDIT_REQUIRED is set but OSSINDEX_USER / OSSINDEX_TOKEN ",
        "are absent, so Sonatype Guide would reject every request with HTTP ",
        "401 and this job would report success having audited nothing. Add ",
        "both as CI/CD variables (project Settings > CI/CD > Variables); the ",
        "commands are in fleet-ci's `security-audit` job template."
      )
    }
    # Deliberately no skip_if_offline() on this path: a network the job cannot
    # reach is the same vacuous green as a credential it does not have, so let
    # the audit attempt the call and fail on the transport error.
  } else {
    skip_on_cran()
    for (package in client) {
      skip_if_not_installed(package)
    }
    skip_if_offline()
    skip_if(
      no_credentials,
      "OSS Index credentials (OSSINDEX_USER / OSSINDEX_TOKEN) not set"
    )
  }

  audit <- guide_audit_description(
    dirname(system.file("DESCRIPTION", package = "ssrfr")),
    fields = c("Depends", "Imports"),
    repos = c(CRAN = "https://cran.rstudio.com")
  )
  found <- oss_index_reported(audit)
  findings <- oss_index_rule_findings(
    found,
    oss_index_rows_at(oss_index_allowlist, audit)
  )

  # An audit that resolved nothing is not a clean audit. Without this an empty
  # result satisfies rules A and B vacuously, which is the same green-on-
  # nothing failure the credential guard above exists to stop.
  expect_gt(nrow(audit), 0)

  # Rule A -- an advisory reported and not allow-listed.
  expect_identical(findings$unexpected, character())

  # Rule B -- an allow-listed advisory no longer reported. The list may not
  # over-permit, so a row that has outlived its justification fails here. A
  # row whose `reported_from` is later than the audited version is not in
  # force, so it is neither stale here nor an excuse under rule A.
  expect_identical(findings$stale, character())

  # Rule C -- drift warns, never fails. See helper-security.R.
  oss_index_warn_drift(found, oss_index_allowlist)
})

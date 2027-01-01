# ssrfr's CRAN release deltas

The fleet checklist is rseo's
[`design/release-checklist.md`](https://gitlab.com/bart-turczynski/seor/-/blob/main/design/release-checklist.md).
The checklist below moved here from `CONTRIBUTING.md` (SEOR-ogreubsr); only
step 3's `BugReports:` bullet changed (SEOR-sptibjph). It predates the fleet
checklist and still lists every step, not only ssrfr's deltas. Steps 9 and 10
(`CRAN-SUBMISSION`) differ from the fleet checklist's step 8, pending
reconciliation.

## CRAN release checklist

Follow these steps in order for every CRAN release. `X.Y.Z` is the release
version. Before step 1, every `Imports` floor in `DESCRIPTION` (`curl`, `processx`,
`raddr`, `rurl`) must already be on CRAN.

Steps 1 and 2 change files the tarball carries. Land them on `main` through a
merge request before step 4, so the tarball you check and the tarball you
submit are built from the same package files. Steps 3 and 8 touch only
`cran-comments.md` and `design/`, which `.Rbuildignore` keeps out of the
tarball, so they do not invalidate the checks before them. Land them on `main`
too before step 9, so the commit you submit and tag is on `main` and carries
both.

1. **Refresh the list of root certificates** that `ssrfr` brings for macOS:
   `Rscript data-raw/update-cacert.R`, with R 4.5 or later. It writes
   `inst/cacert.pem` and `inst/NOTICE` and prints the roots that came and went. If
   the list changed, run `tests/testthat/test-root-certificates.R`, and on a Mac
   fetch a few public sites. The list stays as it is in users' installations until
   the next release, so this comes before every one, patch releases too. In the
   same merge request, **set the release version** in `DESCRIPTION`: `Version: X.Y.Z`, with the
   `.9000` dropped.
2. **Update the NEWS heading** in the same commit. The top `NEWS.md` heading
   becomes `# ssrfr X.Y.Z`, and every unreleased item goes under it. The
   gate's NEWS heading check (`scripts/check-news-version.R`) fails unless that
   heading is `(development version)` or the `DESCRIPTION` Version, so bump
   the two together.
3. **Rewrite `cran-comments.md`** for this submission:
   - Test environments: list only the ones steps 4 to 7 actually ran (OS, R
     version, and where it ran: local, win-builder, R-hub, the GitLab
     `RELEASE=1` pipeline's check jobs). There is no GitHub Actions CI. Finish the list once
     step 7 reports, before step 9.
   - The NOTEs: say what each one is. On a first submission that is "New
     submission". R's incoming check also says the `BugReports` field "should
     likely be" an `/issues` path. `DESCRIPTION` names `/-/work_items`, which
     answers 200, because GitLab serves `/-/issues` as 404 to a non-browser
     client, and CRAN invited the `/-/work_items` form on 2026-10-23
     ([rseo ADR 0011](https://gitlab.com/bart-turczynski/seor/-/blob/main/design/adr/0011-bugreports-names-work-items.md)).
     Keep the `BugReports` section of `cran-comments.md`, which says this;
     the `check-bugreports` hook holds every tracker link on
     `/-/work_items`. Before you submit, check each URL again with
     `curl -s -o /dev/null -w '%{http_code}\n' <url>`.
4. **Run the gate and the release checks** on the release commit:
   `.fleet-ci/gate full`, which runs spelling, docs drift, lint, README
   drift, the NEWS heading, the URL check, and `R CMD check --as-cran` with
   the tests under `NOT_CRAN=true` and incoming checks off, in the fleet
   image. Then start the release checks from **Build > Pipelines > Run
   pipeline** on GitLab: ref `main`, variable `RELEASE=1`. That web pipeline
   runs `t2-check-release`, `t2-check-oldrel`, `t2-check-devel`, `x-floor`,
   `t2-locale`, `t2-ascran` (incoming feasibility and URLs on), `coverage`,
   `osv-audit`, `security-audit`, `citation-version`, `x-fossa` and
   `t3-manual`, without `pages`; it must pass for the exact commit you
   submit (rseo ADR 0012). An API pipeline (`glab ci run`) creates nothing.
   If the gate is red on a tree nobody changed, see `AGENTS_LANG.md`, "A red
   gate on an untouched tree".
5. **Check the tarball you will submit**:

   ```sh
   R CMD build .
   R CMD check --as-cran ssrfr_X.Y.Z.tar.gz
   ```

   Read every NOTE yourself. Nothing beyond the notes step 3 explains should
   appear. Read the URL paragraph with extra care: a URL whose host did not
   resolve or timed out looks exactly like a dead domain. It needs HTML Tidy
   5.0.0 or later, or it skips the HTML validation CRAN runs.
   Leave `NOT_CRAN` unset, as CRAN does, and read the time of the tests in the
   log. It may not be longer than the last release's on the same machine: CRAN
   warns from ten minutes for the whole check, and its Windows and Intel Macs
   take two to three times a Linux server's time. Shorten CRAN's core
   (`design/specs/r-binding.md` §7), never the suite.
6. **Check every URL**: `urlchecker::url_check()`, online. It reports dead and
   moved links in `DESCRIPTION`, `man/`, the vignette, README and NEWS,
   including any `scripts/check-urls.R` let through as unreachable.
7. **Check other platforms.**
   - win-builder, all three flavors: `devtools::check_win_devel()`,
     `devtools::check_win_release()` and `devtools::check_win_oldrelease()`.
     Results arrive by email to the `DESCRIPTION` maintainer.
   - R-hub: `rhub::rc_submit(path = <tarball>, platforms = ..., confirmation = TRUE)`,
     with Windows among the platforms (see `rhub::rhub_platforms()`). R-hub
     takes one submission every five minutes.
   - The R-version matrix on Linux: the `RELEASE=1` pipeline of step 4
     (`t2-check-release`, `t2-check-oldrel`, `t2-check-devel`, `x-floor`).

   On Windows, R-hub gets the corpus fixtures wrong unless you prepare the
   tarball. R-hub checks the tarball out with git, and on Windows git's
   `core.autocrlf` gives the corpus files CRLF endings, so their checksums
   fail. `.gitattributes` (`* text=auto eol=lf`) prevents that, but
   `.Rbuildignore` leaves it out of the built tarball. For the R-hub Windows
   run, add `.gitattributes` to the built tarball by hand. On macOS, repack it
   with `COPYFILE_DISABLE=1 tar --no-xattrs --format ustar`, or `rc_submit()`
   cannot read its `DESCRIPTION`. The evidence is in `design/specs/r-binding.md`
   §7, "Harness notes", the R-hub paragraph. The repacked tarball is for R-hub
   only; CRAN gets the one step 5 built.
8. **Record the conformance results**: run
   `Rscript scripts/conformance-results.R` on the release candidate. It writes
   `design/evidence/<YYYY-MM-DD>-conformance-results.txt`. Commit that file
   where `design/specs/r-binding.md` says, before submission. Published results
   name the corpus version and the dependency versions (`ssrfr-v1.md` §7), and
   they are what backs a conformance claim (`ssrfr-v1.md` §15).
9. **Submit to CRAN** with `devtools::submit_cran()` and confirm through the
   link CRAN emails to the maintainer. `devtools::submit_cran()` writes
   `CRAN-SUBMISSION`, which records the submitted commit. Do not commit it.
10. Once CRAN accepts, **tag the released commit** and push the tag:
    `git tag -a vX.Y.Z <sha> -m "ssrfr X.Y.Z"`, then `git push origin vX.Y.Z`.
    Use the commit `CRAN-SUBMISSION` names, which must be on `main`:
    `git merge-base --is-ancestor vX.Y.Z main` exits 0. Then delete
    `CRAN-SUBMISSION`.
11. **Create the GitLab release** from the tag:
    `glab release create vX.Y.Z --notes-file <file>`, where the file holds that
    version's `NEWS.md` section. The GitHub repository is a read-only mirror;
    do not create a release there.
12. **Mark the spec shipped**, per `design/README.md`, only now that CRAN has
    accepted: a CRAN review can force changes, and a shipped spec is never
    updated again. Distill the durable facts into `ARCHITECTURE.md` and the
    load-bearing choices into an ADR, then set `status: shipped` in the front
    matter of `design/specs/ssrfr-v1.md`. `python3 scripts/check-design.py`
    must still pass. Land it on `main` through a merge request, its own or
    step 13's. None of these files is in the tarball, so the tag still matches
    what CRAN has.
13. **Open a post-release merge request** that:
    - bumps `DESCRIPTION` to `X.Y.Z.9000`: the release just published plus a
      fourth component, not the next patch number;
    - adds a fresh `# ssrfr (development version)` heading at the top of
      `NEWS.md`;
    - adds `https://CRAN.R-project.org/package=ssrfr` to the `DESCRIPTION`
      `URL:` field, which only exists once CRAN has accepted the package.

    Leave `cran-comments.md` alone here: it describes the submission that just
    landed, and step 3 of the next release rewrites it. The gate runs its
    check with incoming off, so the `.9000` "Version contains large
    components" NOTE never reaches it; `t2-ascran` reports it as a NOTE,
    which does not fail the job.
14. **Sanity check**: diff the published CRAN tarball
    (`https://cran.r-project.org/src/contrib/ssrfr_X.Y.Z.tar.gz`) against
    `R CMD build` of the tag. Only the `DESCRIPTION` fields CRAN adds should
    differ.

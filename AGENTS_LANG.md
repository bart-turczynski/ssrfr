This is an R package built the way CRAN verifies it. Follow the tidyverse
[style guide](https://style.tidyverse.org) and
[design guide](https://design.tidyverse.org).

### Dev loop

Install the dev tools locally (`devtools`, `lintr`, `rcmdcheck`); they are not
package dependencies, so they are not in `DESCRIPTION`.

- Load for interactive work: `devtools::load_all()` (or `pkgload::load_all()`).
- Run tests: `testthat::test_local(reporter = "check")`; a single file with
  `testthat::test_local(filter = "corpus")` (matches `test-corpus.R`).
- Regenerate docs: `devtools::document()` — rebuilds `man/` and `NAMESPACE` from
  the roxygen comments in `R/`.
- Verify gate: `.fleet-ci/gate auto`, fleet-ci's local gate, in the fleet
  image; the pre-push hook runs it. Its checks are in `.fleet-ci.yml`, and
  `design/agent-workflow.md` lists the tiers.
- When no R REPL is available, run snippets with `Rscript -e "..."`.

### Formatting

Format R code with [Air](https://posit-dev.github.io/air/):

```bash
air format .
```

Air is a fast, R-free formatter configured in `air.toml` (80 columns, 2-space
indent — the tidyverse style this package targets). The `air-format` pre-commit
hook runs it on every commit and bootstraps its own binary, so you do not need a
global install.

Air owns **layout**; `lintr` owns **logic and best-practice** lints — the two do
not overlap. Do not reformat code unrelated to your change: keep the diff to the
lines you actually touched.

### The linter set

`.lintr` is intentionally aligned with the linter set `goodpractice::gp()` runs
(`goodpractice:::linters_to_lint()`), so the lint gate surfaces the same
findings as the goodpractice report reviewers run. Regenerate the list after a
goodpractice upgrade, comparing against `names(goodpractice:::linters_to_lint())`.

**Keep `.lintr` free of `#` comments.** It is parsed with `read.dcf()`, which
only learned to skip comment lines in R 4.6. On R 4.5 and older, which CI runs,
a single comment makes `lint_package()` abort with `Invalid DCF format`, so the
rationale lives here instead. Keep it ASCII too: a non-ASCII byte in `.lintr`
comes back `bytes`-encoded on older R and makes any config error surface as a
confusing `sprintf()` failure instead of the real message.

Documented deviations from the goodpractice set:

- `object_name_linter` / `object_usage_linter`: not part of the goodpractice set
  and deliberately NOT added. The testthat helpers read as undefined globals to
  `object_usage_linter`.
- `expect_identical_linter`: off. A test about base `identical()` itself asserts
  `expect_true(identical(...))`, which the linter would rewrite.
- `implicit_assignment_linter`: off. Tests use the standard
  `expect_warning(res <- f(), "msg")` idiom.
- `library_require_linter`: off. `tests/testthat.R` and vignette setup chunks
  legitimately call `library()`.
- `undesirable_operator_linter`: configured to keep flagging `<<-`/`->>` but
  allow `:::`. Tests call internal functions by name: they run with the
  namespace as parent. Code a test runs in a subprocess has no such parent,
  and reaches them through `asNamespace("ssrfr")`. It also flags
  `%||%`, which base R has only from 4.4: on the R 4.1 floor it is undefined,
  so spell out the `is.null()` check instead.
- `case_folding_linter`: an addition. It bans `tolower()`, `toupper()` and
  `casefold()`, which follow `LC_CTYPE`: a Turkish or Azeri locale maps `I` to
  a dotless `ı`. Use `ascii_lower()` (`R/policy.R`), or `chartr()` over `a-z`
  where it is out of reach, as in the webfakes apps, which run in another
  process. Tests are not exempt: lintr 3.4 turns a directory key in
  `exclusions` into a whole-file exclusion for every linter.

`strings_as_factors_linter` is off, as in goodpractice, which dropped it in 1.2.0
(ropensci-review-tools/goodpractice#321). The R >= 4.0 floor already defaults
`stringsAsFactors = FALSE`.

### Code style

- `DESCRIPTION` sets the floor at R 4.1.0, the floor `rurl` and `raddr`
  need. The `x-floor` CI job, in the weekly `deep-check` pipeline and every
  release pipeline, checks on R 4.1.3, so nothing newer than R 4.1 may be
  used.
- `snake_case` for functions and arguments; explicit `pkg::fn()` prefixes.
- Layout is automated by Air (see [Formatting](#formatting)).

### Tests

- testthat edition 3. `R/foo.R` is tested by `tests/testthat/test-foo.R`.
- Keep all code inside `test_that()` blocks; shared setup lives in `helper-*.R` /
  `setup-*.R`.
- Test files run side by side in two or more R processes
  (`Config/testthat/parallel`), so none may use a fixed port or a file name
  outside its own temporary folder. Get a port from `free_port()`, which gives
  each process ports of its own, and leave a time limit seconds of room.
  `TESTTHAT_PARALLEL=false` runs the files one at a time, as `tests/testthat.R`
  does on CRAN.
- Prefer specific expectations over `expect_true()` / `expect_false()`.
- Use `expect_snapshot()` for printed output and `expect_snapshot(error = TRUE)`
  for errors.
- A skipped test, or one with no expectation, fails the gate
  (`ssrfr-v1.md` §7.2).
- New code requires tests.
- A proof under load, such as a timing fix, uses `scripts/load-test.sh`. It runs
  the test files that start processes N times in one container capped below
  the Docker VM's CPU count, under a load it generates inside that container,
  and counts the failures by class; its header lists the options. 1x and 2x
  are too light to reproduce the webfakes start timeout; 16x does
  (`design/evidence/2026-10-02-load-test-results.txt`). Never start
  load processes (`yes`, busy loops, parallel test runs) on the host by hand:
  other sessions share the machine. Commit the summary under `design/evidence/`
  with the command line at its top.

### Documentation

- Roxygen2 with markdown (`Roxygen: list(markdown = TRUE)`). `man/` and
  `NAMESPACE` are **generated — never edit them by hand**; edit the roxygen
  comments in `R/` and re-run `devtools::document()`.
- Every exported function needs a title, a `@param` per argument, `@return`, and
  runnable `@examples`. Internal helpers stay unexported and undocumented.
- Wrap roxygen comments at 80 columns. Add new help topics to `_pkgdown.yml`
  once it lists them; do not hand-edit the generated site in `docs/`.

### New functions

Ship each new user-facing function with: runnable examples, tests, full argument
docs, `snake_case` arguments with sensible defaults, and argument validation.
Where a `...` separates required from optional arguments, guard it against
unexpected (e.g. misspelled) arguments.

### NEWS

A `NEWS.md` bullet goes only to a change a package user would act on or
notice: behavior, API, dependencies, R or system requirements, installation.
One terse line, no wrapping, no rationale prose; where a standard decides it,
a short clause citation such as "(RFC 3986 §2.2)"; at most one issue or MR
reference, in parentheses, at the end. No bullet for logos, image or repository
metadata, badges, README cosmetics, CI, gates, lint sets, spelling sweeps,
agent files or other housekeeping, and no `## Internal` section (rseo's
`AGENTS_LANG.md`). The pre-push `news-terse` hook (`scripts/check-news.py`)
enforces it. The gate's `scripts/check-news-version.R` checks that the top `NEWS.md` heading is `(development version)` or the
`DESCRIPTION` `Version`, so bump both together.

### A red gate on an untouched tree

The gate runs in the image the fleet-ci pin names, so this machine's R
library cannot turn it red. A dependency that moved on CRAN can: the gate
resolves the dependencies afresh on every run. The pre-push
`check-toolchain` hook (`scripts/check-toolchain.R`) still checks this
machine, roxygen2 and pandoc against the pins, so that a local
`devtools::document()` or README knit writes what the gate accepts
(SEOR-tcytizic).

If the gate is red on a tree you have not touched, say so and keep the
evidence (`FLEET_GATE_KEEP=<dir>` keeps the container's output) rather than
assuming your change caused it.

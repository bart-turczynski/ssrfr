R package: SSRF guard for apps fetching attacker-supplied URLs (`plumber`, Shiny, webhooks).

- L0/L1/L2 = guard layers (structural, resolved, guarded fetch; only L2 defends); `r-binding.md` §7 L0–L4 = test layers.
- Binding = guarded-hop result (`ssrfr-v1.md` §2), not an R language binding.
- Only normative document: `design/specs/ssrfr-v1.md`; implement only `[ratified]` sections.
- Check diffs against INV-1–INV-14 (`ssrfr-v1.md` §13).
- Reason codes are public API; downstream packages publish them (`ssrfr-v1.md` §6.5).
- A new reason code or cause: before ssrfr is released with it, a released robotstxtr that uses ssrfr has to know it. robotstxtr stops on one that is missing from its `R/acquire-map.R`.
- No vendored parser or classifier: `rurl` and libcurl parse, `raddr` classifies.
- New top-level tooling files need a `.Rbuildignore` entry.
- `_scratch/` is disposable, uncited; durable notes in `design/`, ideas in `[PARKED]` GitLab issues.
- Issues: [ssrfr GitLab Issues](https://gitlab.com/bart-turczynski/ssrfr/-/work_items); cross-repo: seor's tracker. New issue: `confidential=true`, one status label (`status-todo` or `status-in-progress`). fp: read-only archive; moved issues keep their fp ID.
- Git follows the `agent-workflow` skill.

## Verification

Gate: local
Verify: .fleet-ci/gate auto
Pushes and MRs start no CI pipeline; an empty pipeline list is not a pass.

For dev setup, roxygen-generated `NAMESPACE` and `man/`, R style, tests, lints, formatting, `NEWS.md` and a red gate on an untouched tree, see AGENTS_LANG.md.
For local gate setup, tiers, hooks, CI jobs, the Pages keep-list and fleet-ci migration gaps, see design/agent-workflow.md.
For the document map and package ownership across the stack, see ARCHITECTURE.md.
For the design-doc lifecycle and ADRs, see design/README.md.
For status markers, evidence tags, open v1 decisions (§8) and compliance claims (§15), see design/specs/ssrfr-v1.md.

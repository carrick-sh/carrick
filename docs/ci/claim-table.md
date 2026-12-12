# The PR claim table

A PR body's claim table maps each claim the PR makes to the witness that proves
it, a named mutant of the fix that the witness kills, the lane it runs on, and
the evidence. `carrick-xtask claim-table check` (#3288) reads the PR's current
body and reports where the table doesn't describe the pushed head. The checks
are mechanical; they don't judge whether a witness is a good one. The
pre-draft self-check and the witness audit still do that.

## Format

```markdown
Mutant script: `scripts/mutants/3232.sh`

| # | Claim | Witness | Mutant | Lane | Evidence |
|---|---|---|---|---|---|
| 1 | A sibling never reaches a staged leaf before the commit | `a_sibling_never_reaches_a_relinked_destination_before_the_commit` | `A1` (install the source word live) | aarch64 soft, x86 KVM | run 46221565793; red on base run 46208427285 |
```

- **The table.** Any rendered markdown table (outer pipes optional, inside a
  blockquote too, never inside a fenced code block) whose header has a
  `Claim` column and a `Witness` column is a claim table. It must have all
  five columns, each once: `Claim`, `Witness`, `Mutant`, `Lane` and
  `Evidence`. A header cell names a column by its first word (`Claims`,
  `Witnesses`, `Mutant it catches`, `Mutation the witness catches`), and the
  Lane column by any word (`ISA / Lane`). Other columns (`#`) are ignored. A
  body may have more than one claim table.
- **Witness:** each backticked test name, `name`, `path::name` or
  `path::{a, b}`, whose last segment is an identifier with an `_`. Each must
  be defined as `fn <name>` in a tracked `*.rs` file at the checked
  revision: a mention in a comment, a doc or `.github/retired-tests/` doesn't
  count. Backticked code without an `_` (`Forward`) and commit SHAs are
  skipped. A module or test binary (`x86_kvm_run`: a tracked `<name>.rs`
  or `<name>/mod.rs`, or a `mod <name>`) says where a test lives and is
  never reported. Once the cell names one test `fn`, a bare span that is no
  `fn` (a helper or field such as `refused_ops`) is context; a path span
  (`path::name`) is always checked. A witness can be a run on the head
  instead (`run 46221565793`), never a `base run`. A cell with neither a
  test `fn` nor a head run is a finding.
- **Mutant:** at least one backticked mutant id, a word that carries a digit
  (`A1`, `CT3`, `X2-live`), or any backticked whole word the script has
  (`serving-forward`). Each id with a digit must be a whole word in the
  mutant script that the body names on a `` Mutant script: `scripts/...` ``
  line outside an HTML comment (the PR template's example is one). That
  script must be a file committed under `scripts/` at the checked revision.
  Prose after the id is free.
- **Lane:** the ISA and lane, for example `aarch64 soft`, `x86 KVM`, `HVF`.
  It must not be empty.
- **Evidence:** must not be empty, and must cite a run, an `https://` link
  (a PR comment) or a backticked commit SHA. Every run the row cites
  (`run <id>`, `runs <id>, <id> and <id>`, an `actions/runs/<id>` link, or
  a link whose label is the id; ids are at least seven digits) must exist
  and have finished. A run on the head is the evidence; cite another
  commit's run, such as main's red, as `base run <id>` or `main run <id>`.
  At most 40 distinct runs are looked up per body.
- **Owed rows fail.** The Witness, Mutant, Lane and Evidence cells, outside
  backticks, must not give a status of `owed` (`owed`, `still owed`,
  `owed:`), `no witness yet`, `none yet`, `still to add`, `not yet run`,
  `to be added`, `TBD` or `TODO`. The domain word ("the owed return") is
  fine. Narrow the claim or delete the row instead.

A body with no claim table passes with a notice.

## Warnings and enforcement

Until `ENFORCE_FROM_UNIX` in `crates/carrick-xtask/src/claim_table.rs` is
set (the director announces the cutoff on #231, once the open PRs' bodies
use this format), every finding is a `::warning` and the check passes. So is an
infrastructure error (a `gh` 5xx or rate limit, a `git` failure): in
warn-only mode one API blip must not turn `ci-ok` red.

A run that isn't on the head (`RunNotOnHead`) stays a warning even after
the cutoff. A fix-round push or a rebase changes the head, and nothing yet
carries a patch-identical head's runs, so that finding would otherwise turn
every push red until the body was edited. **After a push, update the
Evidence runs and re-run ci-ok:** ci-ok reads the body when it runs, and a
body edit alone doesn't start a run.

## Running it

```sh
gh api repos/carrick-sh/carrick/pulls/<n> --jq '.body // ""' > body.md
just xtask claim-table check --body body.md \
  --head-sha "$(gh pr view <n> --json headRefOid --jq .headRefOid)" \
  --rev "$(gh pr view <n> --json headRefOid --jq .headRefOid)"
```

Witness names and the mutant script are read at `--rev` (default `HEAD`).
Pass the PR head, so that a test that only main added doesn't count. Runs
are looked up through `gh api`. A 404 is an unknown run; any other API
error is infrastructure, which fails the command once findings are
enforced and is a warning before. `--run-heads <json>` takes an
object of run id to `{"head_sha": ..., "conclusion": ...}` instead, for
offline known answers.

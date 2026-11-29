# The PR claim table

A PR body's claim table maps each claim the PR makes to the witness that proves
it, a named mutant of the fix that the witness kills, the lane it runs on, and
the evidence. `carrick-xtask claim-table check` (#3288) reads the PR's current
body and fails when the table doesn't describe the pushed head. The checks are
mechanical; they don't judge whether a witness is a good one. The pre-draft
self-check and the witness audit still do that.

## Format

```markdown
Mutant script: `scripts/mutants/3232.sh`

| # | Claim | Witness | Mutant | Lane | Evidence |
|---|---|---|---|---|---|
| 1 | A sibling never reaches a staged leaf before the commit | `a_sibling_never_reaches_a_relinked_destination_before_the_commit` | `A1` (install the source word live) | aarch64 soft, x86 KVM | run 46221565793; red on base run 46208427285 |
```

- **The table.** Any markdown table whose header has a `Claim` column and a
  `Witness` column is a claim table, and it must have all five columns:
  `Claim`, `Witness`, `Mutant`, `Lane` and `Evidence`. A header cell matches
  by its first word, so `Mutant it catches` is the `Mutant` column. Other
  columns (`#`) are ignored. A body may have more than one claim table.
- **Witness:** each backticked test name (`name` or `path::name`) must occur
  as a whole word in a tracked file at the checked revision (its last `::`
  segment is searched). A witness can be a run instead (`run 46221565793`),
  which is checked like an evidence run. A cell with neither is a finding.
- **Mutant:** at least one backticked mutant id (`A1`, `X2-live`), each a
  whole word in a mutant script that the body names on a
  `` Mutant script: `path` `` line and that is committed at the checked
  revision. Prose after the id is free.
- **Lane:** the ISA and lane, for example `aarch64 soft`, `x86 KVM`, `HVF`.
  It must not be empty.
- **Evidence:** must not be empty. Every run it cites (`run <id>`,
  `runs <id>, <id> and <id>`, or an `actions/runs/<id>` link; ids are at
  least seven digits) must have the PR head as its `head_sha`. Cite another
  commit's run, such as main's red, as `base run <id>` or `main run <id>`:
  those aren't checked against the head.
- **Owed rows fail.** The Witness, Mutant, Lane and Evidence cells, outside
  backticks, must not say `owed`, `no witness yet`, `none yet`,
  `still to add`, `not yet run`, `to be added`, `TBD` or `TODO`. Narrow the
  claim or delete the row instead.

A body with no claim table passes with a notice.

## Running it

```sh
gh api repos/carrick-sh/carrick/pulls/<n> --jq .body > body.md
just xtask claim-table check --body body.md \
  --head-sha "$(gh pr view <n> --json headRefOid --jq .headRefOid)"
```

Witness names and the mutant script are read at `--rev` (default `HEAD`, the
checkout). In CI that is the PR's merge checkout, so it holds every file the
head adds. Runs are looked up through `gh api`. `--run-heads <json>` takes an
object of run id to head SHA instead, for offline known answers.

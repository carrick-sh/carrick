# Signed gate in the merge queue

`Signed gate` runs signed acceptance on every `checks_requested` merge group
for this repository's `main` queue. On one assigned Mac, it builds, signs and accepts the event's **base_sha** and then the exact
group head, compares the two receipts, and posts `signed-gate` as a commit
status. The **Signed queue gate** check requires successful authorization, the
trusted base fixture fetch, the candidate probe build, execution and verdict
publication; skipped, cancelled or failed dependencies fail it. Main's merge ruleset must require this GitHub Actions check. Its
PR-only placeholder permits enqueueing without a separate PR signed run.
There are no path filters that could leave a required group check missing.

Queue authorization is owner-approved by #1750 / #231. It requires this
repository, `checks_requested`, `base_ref=refs/heads/main`, a main queue ref
matching `GITHUB_REF`, and an exact `head_sha=GITHUB_SHA`. The event base must
be an ancestor of main. Manual gates still require `tjfontaine` as actor and
rerun actor; the agent-held `carrick-workers` App remains refused (#654).

## Paired base execution

A signed receipt depends on the Mac that ran it: a test can fail
deterministically on one gate Mac and pass on another. A base receipt from a
different host would report such a failure as NEW and eject every group
(#1884). The gate job therefore runs the merge base itself, before the
candidate, on the same Mac in the same job, with exclusive `gate` admission
for guest execution. The receipts record the execution host and fixture content
identity, and publication compares the candidate only with this paired base.
A pair whose host or fixture evidence still differs is reported as
**INCOMPARABLE BASE — BLOCKED**, never as NEW (an incomplete base is not
that case; see below). No receipt from another host, macOS build, fixture
bundle or toolchain is ever used. When an admitted `main` or canonical merge-group candidate run of
`signed-gate.yml` already published a sealed `signed-base-reuse-<base>-<key_sha256>`
artifact for the exact same Mac, macOS build, fixture bundle, `rust-toolchain.toml`
and `scripts/entitlements.plist` (#1918), `reuse-lookup` verifies the seal on
that Mac before tokenless `execute` runs and reuses the `base/` evidence; any
miss or verification doubt falls back to executing `PairSide::Base` in-job.
The xtask subcommands (`reuse-lookup`, `prepare-reuse-upload`, `--reuse-base`)
landed first (#2061) because the gate builds xtask from trusted `main` (#2092);
`signed-gate.yml` now calls them.

**Fixture authority is verified by trusted main tooling.** Before asking
main's `kernel-runtime.yml` publisher, `base-fixtures` looks for the successful
canonical merge-group run whose head equals the landed base SHA. If that run
preserved its executed archive as `signed-fixtures-<base>`, the tool verifies
its full input identity against a detached checkout of the landed commit.
A changed input, missing archive or invalid producer logs a miss and uses the
normal main publisher. The workflow must upload the original archive after
successful candidate seal preparation; it must never rebuild that archive.
Both sides restore the selected bundle. Receipt reuse still requires exact
archive, manifest and content hashes, along with the same host, hardware,
macOS build, toolchain, signing inputs and verified binary identity. The
archive's publishing SHA is provenance, not input identity. Added-probe
candidates cannot seed reuse until their fixture inputs match a base bundle.

**Added probes are built from candidate code** (owner decision, #1980). The
`candidate-probes` job runs trusted `main` code on the publisher's runner
class (`ubuntu-24.04-arm`). It checks out the candidate itself and compares
its fixture inputs with the base bundle's manifest. When the only difference
is added probes (defined below), it builds just those probes, for both ARM
libc sets, with the publisher's own snapshot, build environment, policy and
probe build commands. It also requires the bundle's exact toolchain record
and that the compiler read only the added sources and unchanged bundle
inputs. The result is a content-addressed *candidate probe set*. The gate
serves it beside the base bundle to the candidate run only, after
re-checking the candidate checkout independently on the Mac. Both receipts
keep the base bundle's `inputs_sha256` and `content_sha256`, so publication
compares them exactly as before. The candidate receipt's `fixture_validation`
also records `candidate_probes`: each added probe's name and source SHA-256
(`hash_source`), plus the set's digest. The job's `candidate-probes.json`
records `equal`, `built` or `refused`. A refusal builds nothing, and the Mac
reports the same input identity refusal on the PR as before.

**An incomplete base is advisory when the candidate completed** (owner,
2026-11-10, #231, #2045). Completed tests with known failures stay
comparable, because the gate is differential. A base step that did not run
to completion (a killed or unfinished binary, a build failure, zero tests
selected), tests skipped after the binary budget expired, or a failing
acceptance exit that no completed failure explains is a base gap. The
candidate still runs. A base gap never reads as FIXED, because the
comparison classifies against what the base started. The gate then:

- blocks on any failure the candidate introduced, and on any candidate-side
  interruption, missing step or `not-run:` entry;
- otherwise passes with a warning in the comment and the status description
  that names the gap, for example `step el1-embed interrupted before 7
  test(s) ran`.

A candidate failure in a test the base never started counts as introduced
and blocks. This holds end to end: a base step killed before it reported
any test or binary population (the empty-population shape of #1974) is a
recorded gap, so neither the base's own admission in `execute_one` nor
`publish` refuses it, and the candidate still runs. Only the empty-population
check is relaxed, and only for a base step the receipt itself records as a
gap. The candidate is always checked for its own gaps, whatever the base
looks like, and its receipt validation stays strict (an empty population is a
refusal). Host or fixture mismatch, artifact identity, a bad seal or
cleanup, an unreadable or unsealed base, missing exit evidence, an
unsuccessful execution job and cancellation stay blocking. When both sides complete, nothing
changes.

**The base evidence is sealed before candidate code runs.** Immediately after
the base run the executor records a SHA-256 inventory of every file under
`base/` in its own memory. After the candidate run and its cleanup it
re-inventories `base/` and refuses any changed, missing or added file; only
then does it write `base-seal.json`, replacing anything planted at that path.
Publication checks that record against the base evidence it loads. This
protects the baseline against candidate-phase writes, including accidental
ones; a candidate process that outlives its run and rewrites both the
evidence and the record before upload would need process or storage
isolation, which this lane does not provide.

### Owner exception: PRs that change fixture inputs

**Added probes no longer need this exception** (#1980). A PR qualifies when,
relative to the base bundle's manifest (not git history), its fixture inputs
differ only by:

- new `conformance-probes/src/bin/<name>.rs` files, each with a valid probe
  name and nothing else added, removed or edited; and
- one new row per added probe in `conformance-probes/probe-inventory.json`,
  in a class the publisher builds (`conformance`, `helper` or `performance`)
  and not `excluded`, with every existing row unchanged.

The predicate is `fixtures::candidate_probes::classify_inputs`. A dedicated
runner row goes in `crates/carrick-xtask/src/probe_runners.rs`, which is not
a fixture input. The added probe may read, at compile time, only its own
source and unchanged bundle inputs (such as `src/lib.rs`). Because rustc's
dep-info does not list files the assembler or linker reads, each added
probe's source is parsed with `syn` and refused before anything is built
(`candidate_probes::unlisted_reader`) when it:

- does not parse as Rust;
- names `asm`, `global_asm`, `naked_asm` or `link_args` anywhere, raw
  (`r#asm`) or not, as a macro, path, `use` or rename;
- has `link` (raw or not) in any attribute, outer or inner, at any
  `cfg_attr` depth, on any item, extern block, field, statement, expression
  or closure, in any nested module;
- defines `macro_rules!` or other syntax `syn` keeps verbatim (generated
  tokens can't be inspected), calls `include!`, `include_bytes!` or
  `include_str!`, or declares an out-of-line `mod name;`;
- has any of those identifiers, `link` or `mod` anywhere in a macro call's
  tokens, which `syn` leaves opaque (so `assert!(libc::link(..) == 0)` is
  refused too; bind the call outside the macro).

Comments and string literals are not tokens and never refuse a probe. Such
probes go through a normal fixture republish. The refusal comes from
planning, which reads only the checkout and the bundle: a refused probe
runs no `cargo fetch`, builds nothing and publishes nothing. Dependency
fetching starts only once the build is admitted, in the publisher's
snapshot step. Existing probe sources are never scanned; they are bundle
inputs. The dep-info check still runs on every admitted build.

Every other fixture-input change still needs the exception and is refused by
the gate with its input identity message. That covers edits to or removals
of existing probe sources or rows, fixture `Cargo.toml`/`Cargo.lock` files,
the `rust-toolchain.toml` pin, build policy, the publisher's own sources, and
any added file that is not a probe source. The same holds for an added probe
combined with any of these. Such a PR cannot pass this gate: main has no
bundle for its inputs, and comparability is never relaxed for it. Do not
retry, rebuild the bundle from candidate code inside the gate, or edit the
comparison. Land such a change only through this owner-approved exception:

1. Keep the fixture-input change in its own small PR, with no unrelated
   runtime changes, so the unverified surface is only the fixtures.
2. The owner records the exception on the PR and in the decision log (#231),
   naming the exact head SHA.
3. Independent fixture evidence: publish a bundle for that exact head on a
   trusted Linux ARM host (`just fixtures-publish <sha>`), restore and verify
   it on a gate Mac (`just fixtures-restore`, `just fixtures-verify`), and
   attach the bundle's manifest and content SHA-256 to the PR.
4. Exact-head signed validation on that Mac with that bundle:
   `just accept --profile no-docker --phase signed` on a detached checkout of
   the head, with every step finished (no `NotRun`, no unfinished binary)
   and its itemized failures reviewed by the owner against main's latest
   signed results from the same Mac. This is owner review, not a gate PASS.
5. The owner lands the PR by explicit admin direction (the AGENTS.md
   admin-merge rules apply). The landing push makes main publish its own
   bundle for the new inputs.
6. Post-landing queue validation: the next merge group's **Signed queue
   gate** must pass on the new base with main's new bundle. If it does not,
   fix forward on main before landing anything else.

Every push to `main` still runs the signed phase, admits its receipt against
itself and uploads `signed-baseline-<sha>-<attempt>` (90-day retention) as
main's own evidence. Queue and PR requests do not consume it.

PRs in a batch receive the verdict comment, found through the comparison's
commits and their associated PRs. The group status and Actions summary also
link the itemized comparison and logs. A NEW failure that is a test or binary
the group itself introduced fails **Signed queue gate**, so the required check
ejects the group instead of landing it (owner, 2026-11-10, #231, #2035). Every
other NEW failure is advisory: the comment lists it, the check passes. "Introduced"
means the failing test is absent from the base's `started_tests` (or the
unfinished binary is absent from the base's finished and unfinished binaries) in
the same step; the base is the merge-group's `base_sha` run in the same job, so
"pre-existing" means failing on main, not on a PR's base.

## Optional PR gates and recovery

PR-time signed gates remain available on request, not as a landing
prerequisite. As the owner, apply (or remove and reapply) `gate:signed` to an
open PR targeting `main`, or dispatch the current exact head from main:

```sh
gh workflow run signed-gate.yml --ref main -f pr=123 -f sha=<40-character-sha>
```

Label authorization also checks the latest transition's actor through the
API. A stale label does not authorize a new head. A PR request executes its exact
merge base beside the head; its evidence belongs only to the requested head.
A main receipt can be regenerated, owner-only, with:

```sh
gh workflow run signed-gate.yml --ref main -f pr=main -f sha=<main-ancestor-sha>
```

## Rollout and director verification

Keep this change draft until #1668, #1572, #1736 and #1741 have their
required proofs; do not mask flipping tests. The host-read prerequisite #847
is closed, with its fix and signed population evidence on admitted main.
#1732 proposes a separate coalescing baseline dispatcher. This workflow
supplies automatic baselines directly from push events and replaces that
proposal's dispatch-token requirement. Do not enable both producers or
coalesce away a base the queue needs. Land the Rust support on trusted main
before activating the required queue check: authorization checks out main. The
director announces the shared CI change on #231 and adds **Signed queue gate**
to main's required checks (GitHub Actions source),
removing any mandatory per-PR `signed-gate` status requirement. The queue
check-response budget must cover the paired base and candidate runs.
Repo settings are not changed by this patch.

Validate on GitHub with an ARM-touching group that passes and lands, a group
whose NEW test failure is named in the PR comment and ejects it, and two
consecutive landings whose bases are supplied automatically. Linux fixtures
cover the control path; they cannot certify queue policy or live HVF runs.
The retired `gate.sh`, sweep prompt and D38 choreography are not present in
this repository; their external owners must remove that per-PR prerequisite.

## Runners and prerequisites

Register the director Mac and cloudmac with all these labels:

```text
self-hosted, macOS, ARM64, carrick-signed-gate
```

Each runner needs Apple Silicon macOS, the repository's pinned Rust toolchain
and cross targets, `cargo`, `just`, `git`, `codesign`, `dwarfdump`, `otool`,
and the same scoped sudo/cleanup configuration as the existing signed lane.
Keep Apple ld64 and debuginfo. The workflow neither installs runner software
nor changes host permissions. The runner pool serves whichever Mac is free.

The conventional scratch mount `/Volumes/carrick` is automatically considered
only when cached mount metadata identifies a local filesystem and public
volume properties identify internal, non-removable storage (#1727). External
USB storage is skipped without creating the case-probe file there. Unknown
or timed-out classification also falls through to the existing scratch default.
On cloudmac, set `CARRICK_HOME` to an internal case-sensitive directory so
`$CARRICK_HOME/scratch` is usable; explicitly configured roots are not classified.

main's Linux ARM fixture job (`kernel-runtime.yml`) publishes an exact-SHA
archive on every push to main. The `base-fixtures` job fetches the merge
base's archive from that authenticated run; the Mac verifies its producing
SHA and each checkout's fixture input identity before restoration. No
manually provisioned archive or Docker is needed on the Mac.

GitHub assigns one job at a time to a runner. For each side, the Rust executor
restores fixtures and performs disk admission under a short `gate` lease,
then releases it fully. Fixture publication already requires gate and must
never attempt to upgrade shared admission. It runs the signed `just _build`
body under shared `carrick`, then releases that lease fully. It invokes signed `accept` without inherited admission:
accept builds under shared `carrick`, releases it, takes `gate`, and re-verifies
that the admitted artifacts are unchanged before running guests (#2013).
After accept returns, independent scoped cleanup and artifact inspection take
`gate` again. No shared lease is upgraded and no exclusive lease spans both
sides or their release builds. Both runners must share their local lease path
with all other gate participants on that host. A per-SHA Actions concurrency group with
`cancel-in-progress: false` queues duplicate requests. GitHub does not expose
`runner.name` when job concurrency is evaluated, so host serialization uses
the lease rather than an invalid runner-name expression (director ruling on
#634).

Authorization, comparison and status/comment publication
run on Ubuntu using trusted `main` code. The execution job has read-only
permissions, persists no checkout credential, and passes no GitHub token to
candidate commands. It fetches each admitted commit (base, then candidate)
into a fresh detached worktree and removes the worktree and its target
directory after copying logs. Runner operators must still treat approved PR code as code executing
on that machine.

## Cancelled checkout recovery (#2302)

The executor allocates its build checkout under
`$TMPDIR/carrick-gate/<GITHUB_RUN_ID>-<GITHUB_RUN_ATTEMPT>/checkout`
(the manual fallback uses the executor PID). Before allocation it removes
prior run directories whose permanent sidecar file lock can be acquired.
A live gate holds its lock before creating the directory and through normal
removal, so another gate leaves it alone. SIGKILL releases the lock in the
kernel; the next executor start reclaims the abandoned directory. No age or
process-name heuristic authorizes deletion. Lock files are never unlinked.
The root is owned by the runner user and may not be group/other writable.

Normal worktree removal and drop-time directory cleanup remain in place.
A startup cleanup error fails execution; a drop-time removal failure leaves
the directory discoverable for the next start. The existing host lease
continues to contain and clean up supervised build/guest processes.
This recovery does not search legacy anonymous `.tmp*/checkout` paths;
operators must handle those separately after verifying they are unused.
Deployment and a real cancelled-job known-answer on both gate Macs remain
director operations.

## Evidence and verdict

`accept` performs its own signed build before testing and records the exact
artifact's SHA-256, CDHash, LC_UUID, hypervisor entitlement and
`__dof_carrick`. The executor verifies the post-gate artifact against that
receipt before releasing the lease. It independently reaps every recorded
run ID and requires an explicit zero remaining count, retaining `cleanup.json`
and per-reap logs. This avoids treating an older receipt's unknown-cleanup
zero as evidence. Missing fixture validation, required steps or scoped
cleanup counts fail receipt admission.

The trusted publication job uses the same Rust comparison as:

```sh
cargo run -p carrick-xtask -- ci-receipt signed-diff \
  --base base.json --candidate candidate.json --json diff.json
```

The CLI prints Markdown and exits nonzero for FAIL. Every step reports base
and candidate started-test counts, finished binaries, unfinished binaries,
unitemized failures, and itemized `failed_tests` NEW/FIXED sets. EL1
`failed_tests` and `unexpected_failures` are included separately. Keys come
from structured fields, never human `failures` strings. FIXED is an observed
set difference and is not proof that a killed binary recovered.

PASS requires no introduced failure: no NEW failed test absent from the base's
started tests and no NEW unfinished binary the base never ran. Evidence
completeness also blocks: a missing or not-run step, skipped steps, a dirty
checkout and a missing EL1 comparison. NEW failures of tests the base already
started, unitemized failures, smaller started-test or finished-binary
populations, disappeared completed binaries, probe diffs, cleanup counts and
EL1 set differences are advisory: they appear under `ADVISORY=` in the comment
and `diff.json` (`blocking` / `advisory`) and the status reads `PASS (advisory
NEW only)`. The execution job must finish successfully and its receipt
must pass admission, and the paired base must match its seal (a base gap is advisory, above). Existing main test failures do not alone reject a PR.

Artifacts are `signed-request-<attempt>`, `signed-base-fixtures-<attempt>`
(the trusted base bundle and its `provenance.json`), `signed-result-<attempt>`
(candidate receipt, identity and logs; the paired base's in `base/`, sealed by
`base-seal.json`), and `signed-verdict-<attempt>` (comparison JSON and PR
comment Markdown). Evidence is retained 30 days; main baselines 90 days.
The PR comments and Actions summary link the run and name NEW/FIXED tests.
A failed execution with no receipt still gets a failure status and an explanatory comment when the publication job runs.
An authorization failure cannot publish a verdict. A cancelled workflow can
prevent publication; inspect the Actions conclusion and dispatch again.

The first live signed run is the director's macOS validation. Linux tests
cover the receipt and Actions control logic; they cannot validate HVF,
codesigning, local fixture provisioning or runner registration.

## Disk admission and build leases (#1693)

Disk admission now takes exclusive host custody before measuring free space.
Shared builds drain before the floor is checked; a shortage on the admitted
host still fails with free GiB and floor GiB. The HVF checkout bootstrap and
PR bootstrap use the installed `/usr/local/bin/carrick-xtask` supervisor;
install it before enabling this workflow on a gate host. The HVF checkout
xtask lives in `target/lease-tools` so the debug-tree prune cannot remove it.

See [build admission and remaining direct-script limits](../host-lease-containment-follow-up.md#disk-admission-and-build-leases-1693)
for the lock order, standalone build admission, and the direct signed-script
bootstrap gap still requiring closure before cloudmac returns to the pool.

## Note on `just test-embed`

Moved from `AGENTS.md` (#2118): `just test-embed` (`scripts/test-signed.sh carrick-embed`) is not in `just ci`, and it doesn't run in the merge queue either: the queue's signed gate runs `just accept --phase signed`. It runs in `kernel-runtime.yml`'s `hvf-kernel` job (the nightly schedule and owner dispatches on main), followed by `just conformance-probes`. Both suites always run, and the step fails if either did.

<!-- #2818: the carried-failure gate's red-path known answer was seeded by three pushes (red, carried, resolved). -->

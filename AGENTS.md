# AGENTS.md

The rules every agent and human in **Carrick** follows, each stated once,
in at most 12 KiB: an unread rule doesn't bind. Depth lives in `docs/`, `.agents/skills/` and the `justfile`. Owner decisions are logged on
#231 and change this file the same day.

## Non-negotiables

1. **Codesign before you run on macOS.** Use `just build` or `just run`; a
   bare `cargo build` drops the hypervisor entitlement and the run dies with
   `HV_DENIED` (`0xfae94007`). Rebuild `-p carrick-cli` after changing
   `carrick-runtime`. VM-booting tests run only through signed recipes
   (`just test-embed`, `scripts/test-signed.sh`), where `HV_DENIED` is a
   failure, never a skip. → `docs/build-maintenance.md#signing`.
2. **Never strip debuginfo or link with `lld`.** `lld` drops
   `__DATA,__dof_carrick` and `carrick trace` fires nothing. Keep Apple `ld64`
   (`otool -l target/release/carrick | grep dof`).
3. **Git:** never `git stash` (any form; it's shared across worktrees), never
   `git add -A` (it commits the `conformance-probes/target` symlink), never
   `git merge --ff-only` in a worktree, never `--no-verify` without owner
   approval on the PR (except `worker salvage` pushes to `salvage/*`).
4. **Clean room.** Never read GPL, LGPL or other copyleft source (Linux,
   QEMU, Wine); use man pages, specs and the Docker oracle. Permissive prior
   art (FreeBSD linuxulator, gVisor, NetBSD compat, Go runtime) is fine after
   checking its LICENSE. Every brief that points at outside code says so.
5. **Never run carrick and Docker at once on one Mac or VM.** They starve
   each other and the verdicts are wrong.
6. **Be honest about status.** Carrick is experimental, coverage is partial
   (`SupportLevel::BringUp` in `carrick-abi`), and there has been no
   adversarial security review. Never run untrusted code;
   never say "complete" or "production-ready".
7. **Fix forward.** Never `git revert`, reset or force-push `main`.
8. **Reap by run id.** Stamp `CARRICK_RUN_ID`; reap with
   `scripts/sudo/kill.sh <run-id>`, never `pkill -f carrick`. Never
   lldb-attach to a process descended from your own terminal session.
9. **Gate and harness output goes to a durable file,** never through `tail`,
   `grep` or `head`. Check the exit status and the file. Chain a commit on
   its test with `&&`.
10. **Base on GitHub main,** never a host mirror.
    Commit each step: a red witness on the production entry point (never a
    test-only helper), the fix, the proof.
11. **Flaky is a defect; a load-sensitive one is architectural** (a missing
    ordering, ownership or wake edge): fix the structure. Never fix anything
    with a wait, sleep, retry, timeout, poll, serialization or weaker budget.
    File `flaky` with run ids; never add it to `known_gaps`. A PR that
    provably cannot reach the flaky code may rerun its failed job once,
    with the result added to the `flaky` issue; never twice, and never
    for a PR that touches that code (owner, 2026-12-12).
12. **Never shut down cloudmac;** CI shares it.

## What Carrick is

Unmodified Linux binaries, one VM carrier per run, on Carrick's own guest
kernel (ARM EL1, x86 CPL0, one crate set). Under **HVPatch** (default)
tasks, address spaces, waits and signals live in its kernel graph; a guest
`fork` makes no host process. Hosts: HVF, KVM, bhyve, NVMM, soft CPU. Maps:
`crates/README.md`, `docs/architecture-overview.md`.

## Priorities

In order: **red main**, **landing approved work**, the **Go, Python and Node
blockers**, the **x86 single lane**, then **≤2x native-arm64 Docker** (once
the language suites meet their bar). A pathological ratio (5x, 30x) is a
correctness bug now; a row on its timeout is a hang. The milestone is the
languages' own suites against the Docker oracle.

## Engineering rules

- **Guest-visible change → red-first conformance contract;**
  guest-visible correctness includes Linux semantics and non-pathological
  cost. A semantic pass cannot excuse a budget or ratio failure.
  → `.agents/skills/carrick-conformance-contract`,
  `docs/conformance-contracts.md`.
- **The compat zone is ours.** Guest AF_UNIX, ptys, pipes, futexes, pgrps,
  sessions, signals, identity, rlimits and the netns view live in Carrick's
  kernel; host objects serve only real crossings (files, network, the CLI
  terminal, CPU, clock). No host readiness pipe for an in-zone object: enrol
  on its wait queue, then probe once. → `docs/host-facility-boundary.md`.
- **Ring-first.** A routed call is served exactly in ring or left unrouted (a
  counted ENOSYS). Forward-only arms are a second path; personalities never
  Forward. The crossing allowlist (`crossing.rs`, `arm-ring-first-flip.tsv`)
  is director-owned; changes need an independent review and the signed gate.
- **One lane.** Logic lives in ISA-neutral crates; per-arch code holds only
  ISA mechanics (register frames, trap and IRQ entry, page-table formats).
  Either ISA may land first; the other follows as a tracked `seam`. KVM and
  the soft CPU are the landing evidence; HVF follows. A neutral-logic gap is
  a P0.
- **One implementation.** Fix root causes in shared layers (`no_std`
  `*-core` crates). Search before writing; move code, never copy it. No
  shims, no V2 beside V3, no fake backends (doubles stay in `cfg(test)`).
  New work is ON with an exact `=0` opt-out; delete what measures worse. New
  tooling is Rust (`carrick trace` profile, `carrick debug` subcommand).
- **Contention is "not now",** never fatal or an errno. On `Busy`: keep the
  owned operation, release the lease, enrol on the holder's release, probe
  once, rerun. Only `Stale`, `Invalid` or `Quarantined` is fatal. Witness
  "Busy once, then success".
- **A guest wait releases execution capacity:** an owned continuation keeps
  its offset and completion authority. Test by exhausting the default pool.
- **Authority follows the execution lane.** Linux semantics key on
  `TaskKey`/generation, never a host pid, timer or lock owner. The neutral
  owner decides retirement and terminal state; backends apply verdicts.
- **Types over comments.** Typed domains at every semantic boundary
  (`just lint-domains`); a prose rule that failed twice becomes a type. ABI
  constants live in `carrick-abi`; ABI test storage uses `TestEl1Region`.
  HVPatch guest VA, IPA, global-frame IPA and owner generation are separate
  domains.
- **Two live processes or threads beat many single-process cases.** Cover a
  non-last thread's raw `exit` and `exit_group` beside a running worker.
- **EL1 and CPL0 stacks are small:** no large by-value locals or returns
  (checker: `carrick-el1-image/frame_budget.rs`).
- **On a contained fast path only ENOENT is authoritative;** fall back on any
  errno a Carrick-added flag could cause.
- **Authority debt** rises only through a recorded cohort admission with its
  reason and retiring issue (`xtask authority-debt --base <merge-base>`).
- **No new line-pinned inventories or SHA-pinned receipts;** use types or
  counts.

## Evidence

- **Run `just test`, never bare `cargo test --workspace --lib`.** Before
  review run `just test-touched <main-sha>`, `just check-contract-change
  <main-sha> HEAD`, `just xtask authority-debt --source-only` and the
  platform checks your diff needs (→ `docs/director-playbook.md`).
- **macOS-only diffs run on a Mac** (`RUST_TEST_THREADS=1 cargo test -p
  <crate> --lib`, or a green macOS CI shard on the exact head) before review
  counts.
- **Done means live-verified:** clean build, tests, a runtime demo on the
  exact binary; rebuild after every merge you claim.
- **One signed result, one artifact.** Record HEAD, SHA-256, CDHash, LC_UUID,
  the entitlement and `__dof_carrick`; attach the `just smoke-signed`
  receipt. Compare populations, not failure names. HVF cadence and
  required-job headroom: `docs/director-playbook.md#landing-mechanics`.
- **Pre-existing means it fails on current GitHub main,** not the PR's base.
- **Tooling passes a known-answer run** before anything relies on it; a
  workflow PR records `Known-answer run: <id>`.
- **Correctness holds under load;** never wait for a quiet box. Perf claims
  need a paired, interleaved A/B on one host, else say "suggests".
- **Oracle and probe rules:** `docs/conformance-testing.md#rules-for-agents`,
  skill `ltp-conformance`.

## Debugging

Real debuggers, never `eprintln!`; extend `carrick trace`, keep
`scripts/dtrace/`. Zero events means the probe didn't fire. A diagnosis is a
hypothesis until you read real values: a stuck row first gets a read-only
pass naming its cause, and fix briefs cite it. →
`docs/diagnostics-and-debugging.md#quick-map`, skills `carrick-trace`,
`carrick-lldb`.

## Shared machines

Lock order: checkout lock, host lease, work. Never upgrade a shared lease
(release `carrick`, then request `gate`) or unlink a live lock file. Worker
VMs lease themselves, never the physical host. Re-add admitted checkouts,
never copy them. Deliberate load needs `CARRICK_ALLOW_LOAD=1`; bound every
`dtrace -Z`. → `docs/host-lease-containment-follow-up.md#rules-for-agents`.

## Workflow

- **GitHub is the system of record.** Issue first (plan, acceptance); a
  draft PR from the first code commit with `Closes #N`; evidence as PR
  comments; facts as labelled issues, searched first. Rules go here, not in
  agent memory.
- **Write for people:** what happened and why it matters first; raw data in
  `<details>`.
- **Seam ledger (#3866).** Shared layers land in its order, bottom-up;
  nothing lands above an unlanded lower seam on its track. Every lane names
  its `Seam: <id>`. Each track names the code it retires; the sharing report counts net
  deletions, and a track isn't done until its deletions land.
- **One PR per issue, against `main`.** Only a deliberate `gh stack` bases
  elsewhere; it lands collapsed, never as a merge commit (skill
  `carrick-stacked-prs`). Size PRs as coherent landables, not line counts.
- **One owner per syscall family and mechanism.** Search open PRs, issues
  and the ring-coverage registry (#1906) first. Two open PRs changing one
  production function overlap: reuse, stack or close one.
- **Commits:** `type(scope): subject`, imperative, lowercase, no period, ~72
  characters (`feat`, `fix`, `refactor`, `docs`, `test`, `diagnostics`,
  `chore`, `ci`), with a body: why, what, how verified. One
  `Co-Authored-By:` per agent (`noreply@anthropic.com`, `@openai.com`,
  `@google.com`); preserve others'.
- **Hooks:** pre-commit `fmt-check`, pre-push `clippy`. Run `just ci` in full before pushing.

## Review and landing

- **A worker's result is a claim:** re-verify from the diff and evidence,
  grep for out-of-fence edits. A verdict counts only as a published review
  on the current head (or a patch-identical earlier head with green CI).
- **Large or shared-kernel PRs need a published independent review,** and
  each fix round a re-review. A zero-finding review of a large change done in
  minutes counts only once a second vendor confirms. Designs carry an
  existing-mechanism inventory.
- **Only P0s block:** a wrong guest-visible result, crash or hang, data loss,
  security hole, broken invariant, a weakened gate, or no witness for the
  PR's own claim. P1s and P2s become linked `follow-up` issues; a P1
  blocks only on evidence.
- **Weakening a gate to pass is a P0** (owner, 2026-12-11): a diff that
  makes a gate pass without making the behaviour pass. Examples: shrinking a
  test, skipping it on a lane where the behaviour exists, loosening a check
  or invariant, raising a budget or capacity until a witness stops covering
  its case, a new `known_gaps`/allowlist/exclusion entry, or renaming to stay
  under a debt count. Not weakening: deleting a test with the code it
  covers, replacing it with a strictly stronger one, or a ceiling rise
  recorded with its reason and retiring issue. Authors list every gate the
  PR touches in its body; reviewers diff each one.
- **Mechanism fixes start from a written design.** A fix to an ordering,
  lifecycle or ownership mechanism writes its state machine (states,
  transitions, one owner each) and the existing-mechanism inventory in the
  issue or PR body before the fix commit (a red witness may come first).
  Two consecutive review rounds with a P0 in the same mechanism mean a
  redesign, which is reviewed afresh.
- **Follow-ups are bounded.** A review nit idle 14 days is closed with a
  note; a real defect (leak, wrong semantics, hang, pathological cost)
  becomes tracked work.
- **Flaky or crash fixes land on population evidence:** 10 runs base vs head,
  one signed artifact each, plus a signed A/B showing the crash gone.
- **Land through the merge queue:** `ci-ok` and **Signed queue gate**
  (`docs/ci/signed-gate.md`). **Admin merges** need a published review, green
  `ci-ok` on the exact head rebased on main, a #231 note naming lanes to
  watch, and a gap between merge groups; never for a flaky or crash fix.
  Standing cases and after-evidence: same `#landing-mechanics`.
- **WIP limit: 12 open PRs** (`worker start` enforces it). Above it only
  finishing work starts, bar a logged override that fixes the project.
- **Personality split.** The shared kernel is personality-neutral and names
  no out-of-tree personality. Neutral crates must not depend on
  `carrick-personality-linux`; `carrick-el1`, `carrick-hal`, `carrick-kernel`
  and `carrick-runtime` still do, `carrick-core` only as a dev-dependency
  (#237; `just xtask neutral-debt`). Seam PRs take the lighter gate
  (`docs/director-playbook.md#seams`).

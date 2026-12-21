# Neutral debt ratchet

The shared kernel is meant to be personality-neutral and single-lane. The
split is not finished (#3734, #237), so `just xtask neutral-debt` stops the
remaining debt from growing while the cuts land. It runs inside
`xtask lint-source`, which `just lint-domains-source` and the hosted
`lint-domains` job run on every change.

## Two layers

The check has two layers with different authority (director ruling on #3736,
after two review rounds found seven evasions each in a hand-written parser).

**Layer 1 is the hard boundary.** It reads only what Cargo and rustc resolve,
so no spelling of a manifest or of Rust source can hide from it:

| Family | Source | Counts |
| --- | --- | --- |
| `personality_edge` | `cargo metadata --all-features` | One per resolved (dependency, kind, target) from a crate onto a personality crate or a binder. All platforms, all features, dev and build, renames, `workspace = true`, `[patch]` and `[replace]` are already resolved. |
| `personality_reach` | `cargo metadata` | One per resolved (dependency, kind, target) whose dependency is one of those, or ships one through its normal/build closure. A crate's dev edge onto itself adds none. |
| `codegen_edge` | `cargo metadata` | One per local (path or git) proc-macro an edge reaches, directly or through non-member packages, whose output no source census reads. |
| `external_crate` | `cargo metadata` | One per local (path or git) package that is not a workspace member, reached by an edge directly or through other non-members. |
| `external_load` | the policy file, checked against dep-info | Each file a crate's compiled units, build scripts included, read from outside the crate's own directory, listed in `external_loads`. |
| `gate_host_unbuilt` | the policy file, checked against the build | Each crate the gate host cannot compile, listed in `gate_host_unbuilt` with a reason and a retiring issue. |

Layer-1 counters are sets, not numbers. An edge is its dependency (by
package), the direct dependency it is reached through, its kind (normal, dev
or build) and its target; a load is its exact path. An item the base lacks
is a rise even when the count holds: promoting a dev edge to a normal one,
or swapping one listed load for another, needs an admission.

A neutral crate with no edge onto the personality cannot name it, so edges
and reach are the boundary; the source families below only measure debt
behind an edge that already exists.

Loads come from the compiler. After the counters hold, the check runs
`cargo check --workspace --all-targets --keep-going` and reads the `.d`
dep-info rustc wrote for every unit, fresh or rebuilt, build scripts
included (Cargo reports a build script as `build-script-build`, or its custom
`build = "..."` name, in a directory of its own, where rustc wrote
`build_script_<name>-<hash>.d`): every file rustc read,
whatever made it read it (`mod`, `#[path]`, `include!` under any alias, a
symlink, a build script's `OUT_DIR`). Paths are resolved through symlinks,
and a file in a crate nested inside another belongs to the nested one. Each
file outside its reader's directory must be listed under `external_loads`
(as a repository path, or `$OUT_DIR/<path>` for the crate's own build-script
output). Crates whose default features do not build on the gate host get a
second pass with `--no-default-features --features <gate_host_features>`
(the features the Linux lanes build with). A crate is built only when one
pass compiled every unit `--all-targets` asks of it: each target in check
mode, each tested target in test mode, its build script, and each target
whose required features are on. A crate with one failing unit (a binary, a
test, a `#[cfg(test)]` arm) has unread loads, so it must be listed under
`gate_host_unbuilt`, and that entry is itself an admission: it carries a
`reason` and a retiring `issue`. A unit Cargo reports with no dep-info to
read fails the check outright. An entry of either list that
the compiler no longer needs is refused as stale, so it cannot pre-admit a
load. The check compiles in `<target>/neutral-debt/<checkout key>`: Cargo
names a member's units relative to the workspace root, so two checkouts
sharing a `CARGO_TARGET_DIR` would otherwise read each other's dep-info.
`CARRICK_NEUTRAL_DEBT_LOADS=0` skips the compile; only the two tests that
run on a copy of the real tree set it (the counter witness, and the
lint-source reporting-order witness in `tests/cli.rs`).

**Layer 2 is a trend counter.** The source census still counts, per crate:

| Family | Counts |
| --- | --- |
| `personality_ref` | Source references to a personality crate, tests included: one per imported `use` leaf, one per other path mention, and one per use of every name the crate binds from a personality path, unless the path leads to a definition in a neutral crate. See [Names](#names). |
| `backend_cfg` | Production backend selectors: each `target_arch`, backend- or ISA-named feature (raw strings decoded), backend-named custom cfg and macro metavariable inside a `cfg`, `cfg_attr` (applied attributes included) or `cfg!`; and each `target_arch` or backend feature written anywhere else, such as a macro argument a `#[cfg($p)]` applies. |
| `backend_item` | Production items (`mod`, `fn`, types, constants) whose name, raw or not, carries an ISA or backend word (`x86`, `aarch64`, `a64`, `kvm`, `hvf`, `cpl0`, …). |
| `external_path` | A `#[path]`, `cfg_attr` path or `include!` the parser sees leave `crates/`, or whose path is computed. Unlike dep-info, it also sees loads under a cfg the gate host does not enable. |

A rise in a layer-2 counter still fails CI. A way around a layer-2 counter is
a P1 follow-up, not a P0, because layer 1 already stops the structural leak.
Known layer-2 gaps are tracked in #3774.

### Which files

Layer 2 follows each crate's module tree from every Cargo target root
(`[lib]`, `[[bin]]`, the build script, tests, examples, benches; default or
declared): `mod`, `#[path]`, a `cfg_attr`'s `path`, and literal `include!`,
wherever they lead inside `crates/`. A file is counted for the crate that
loads it, even when it lives in another crate's directory. A file is
production when a production root reaches it through code that is not proven
test-only (`#[cfg(test)]` and other proven-false predicates). File and
directory names exempt nothing. A file of the crate that no root reaches is
production unless it is under the crate's `tests`, `examples` or `benches`.
So every file of the crate's directory is counted, which covers every file
dep-info names inside it; every file outside it is layer 1's.

### Names

A `use` is order-independent and visible to the whole module tree, so the
census first collects, across all of a crate's files and to a fixed point,
every name bound from a personality path: `use p as x`, `use p::{self as x}`,
`use p::{mm as m}`, `use p::mm` (binds `mm`), `extern crate p as x`, and the
raw forms (`r#name`). In each file it then counts every use of a name bound
in that file, every use of one a local glob (`use super::*`) brings in, and
every use of any of them reached by path (`crate::x`, `super::x`). A
dependency's `pub use` of a personality path is the personality too:
`dependency::reexport::Item` counts.

What counts is the crate that defines a name, not the crate a path starts in
(#4319). `carrick-personality-linux` re-exports `carrick-el1-abi`'s thread and
entry types, so `carrick_personality_linux::abi::thread::ThreadControlSlot` is
not debt, and importing it binds no personality name. Before a path counts,
the census follows it through the module tables of the workspace's own
library sources (`neutral_debt/names.rs`): every `use`, rename and glob, from
crate to crate, to the definition. There is no list of exempt types. The path
counts if any definition it may have is on the personality's side, a type
alias or a module of the personality included. It also counts if no
definition is found, for example when a macro may generate the name or it
comes from a crate outside the workspace, so a gap in the tables counts too
much, not too little. The dependency the path goes through is still a
`personality_edge`.

## Membership

`scripts/migrate/neutral-debt-policy.json` puts every workspace member on
exactly one list: `personality_crates` (the personality and its
Linux-specific kernel crates), `personality_binders` (crates that bind a
personality to the kernel), `backend_crates` (ISA and backend crates, exempt
from the backend families only) or `neutral_crates`. A member on no list, a
listed crate that is not a member, and a member named like a personality
(`*personality*` in any letter case, except `carrick-personality-api`) that
is not in `personality_crates` all fail the check.

Any change of side is a recorded admission: joining any list but
`neutral_crates`, leaving one, or moving between them, delisting included.
The admission names the side the crate moves to (`personality_side`,
`binder_side`, `backend_side` or `neutral_side`), with a ceiling of 1. A new
crate may join `neutral_crates` without one, because that exempts nothing.

Membership is keyed on package identity, not the package name alone. A head
crate is the base crate in its directory and the base crate with its name,
so renaming a personality crate's package (or moving its directory) cannot
carry it to the neutral side unadmitted. A personality crate or binder that
leaves the workspace (both its directory and its name gone, as when it is
moved and renamed at once) needs a `neutral_side` admission under its base
name.

The backend families are a mechanical proxy for backend-specific copies of
neutral logic. They don't see a copy that lives in a backend crate under a
neutral name; `authority-debt` already keys host threads, waits and timers by
owner and lane for those crates. `el1` is not a backend word, because the
shared kernel modules still carry it in their names.

## What it does not see

- Dep-info covers the gate host's build: Linux x86_64, default features,
  all targets. A load under a cfg or feature that build does not enable is
  unread by layer 1, and so is `carrick-vmm-hvf`, which only builds on
  macOS; layer 2's `external_path` still sees one that leaves `crates/`
  (#3775).
- A glob import of a personality path (`use personality::mm::*`) counts once,
  whatever it brings in (#3756).
- A macro defined in a backend crate that expands to a backend `cfg` is not
  seen where a neutral crate invokes it; its definition is counted in the
  backend crate, which is exempt (#3757).
- Name binding is per crate and per file, not per module: a name bound from a
  personality path is counted wherever that file uses it, and a same-named
  unrelated item reached by path in the same crate also counts. This
  over-counts; it never under-counts a binding.
- Moving debt from one neutral crate to another reads as a rise and needs
  an admission.
- A build script that reads a file at run time (`std::fs`) and hands it to
  rustc as data (`cargo:rustc-env`, `env!`) leaves no dep-info; only code a
  build script writes to `OUT_DIR` and the crate `include!`s is read.

## How it ratchets

There is no ceilings file. The check counts the PR base from the base's own
sources and graph, with the head's scanner and the head's sides, and
compares. A crate is its directory as well as its name: the base is counted
with each base crate's head side, and its counters carried to the head's
name, so a rename that keeps a crate's side moves nothing. Every
counter may only fall, so retired debt leaves no room to add it back. The
policy's `external_loads` and `gate_host_unbuilt` are counted from each
side's own policy file, so adding an entry is a rise. Membership is compared
by change, as above.

## Admitting a rise

Move the code to the shared path instead. If it truly cannot go there yet, add
an entry to `neutral_debt_admissions` in `scripts/migrate/authority-moves.json`:

```json
{
  "family": "personality_ref",
  "crate_name": "carrick-hal",
  "ceiling": 84,
  "reason": "why the shared path cannot take this code now",
  "issue": 3734
}
```

`issue` is the issue that retires the debt. The entry admits the rise only in
the change that adds it. Once it is in the base it is spent: a later rise
of the same counter needs that entry's ceiling and reason rewritten. An
entry that admits nothing, or lacks a reason or an issue, fails the check.

## Executor census and structural ratchet (#3948 / #3950)

Program #3948 unifies guest execution across every ISA and backend onto one
neutral executor. `just xtask executor-census` measures each layer's progress
against a fixed baseline, and `just xtask executor-census --check` runs inside
`xtask lint-source` (so `just lint-domains-source` and CI's `lint-domains`
enforce it on every PR).

### Classification policy

`scripts/migrate/executor-census-policy.json` classifies every production
`.rs` file under the tracked executor and backend roots (`tracked_roots`) by
explicit `file_rules` (exact repo-relative path) and `module_rules` (longest
directory prefix), never by heuristics. An unclassified production file under
a tracked root fails closed.

Test code is excluded strictly by AST and module-tree proof (crate-level
`#![cfg(test)]`, `#[cfg(test)] mod ...`, `#[cfg(all(..., test, ...))]`,
`#[test]`, and Cargo `tests/`/`benches/`/`examples/` targets), never by
filename. Roles follow #3948 design v1 (`r1_run_loop` through
`r11_fatal_terminal`) plus the critique's three additions
(`r12_host_control_debug`, `r13_shutdown_teardown`,
`r14_residency_deferred`).

### Trend report vs structural ratchet

- **Trend report only (never ratcheted):** production (non-test) line counts
  by backend, role, and kind (`shared`, `duplicate`, `mechanics`,
  `memory_owner`, `probe_bin`), `IsaExitService` implementor sizes, and net
  moves/deletions against `--base <sha>` (including git-detected moves into
  `shared` and deleted/added files). Raw line counts never enter
  `AuthorityDebtCeilings`.
- **Ratcheted structural counts (may only fall against `--base`):**
  1. `dispatch_outcome_match` — production `DispatchOutcome` match sites
     (`match`, `if let`/`while let`, `let ... else`, `matches!`, including
     file-local `use ...::DispatchOutcome as Alias` renames) outside
     `shared_lowering_files` and `non_executor_crates`.
  2. `isa_exit_service_impl` — production `impl IsaExitService` blocks (their
     line sizes are reported alongside them for trend tracking).
  3. `service_loop_entry` — non-`CarrierExecutor` `impl PersistentExecutor`
     blocks, `IsaExitService::{service_loaded_stop,service_idle_stop}` methods,
     production `.next_syscall()` callers outside `impl SyscallTrap`, and
     verified `named_service_loop_entries`.
  4. `carrier_bypass_entry` — live standalone VMM binary `fn main` items
     outside `probe_binary_files`, public APIs invoking legacy runners, and
     verified `carrier_bypass_entries`.
- **Policy-exemption ratchets:** adding a new path to `shared_lowering_files`,
  `non_executor_crates`, or `probe_binary_files` is also treated as a rise.
  Stale entries in `named_service_loop_entries` or `carrier_bypass_entries`
  whose symbols no longer exist fail closed so retired entries are deleted
  with their code. Against a base containing the policy, the ratchet also
  checks for removed live named entries and tracked roots that still exist
  without equivalent root coverage. Changing the assigned backend on a
  file with surviving structural sites also requires an admission.

### Admitting an executor-census rise

A rise in any ratcheted structural count or a reduction in policy coverage requires an
`executor_census_admissions` entry in `scripts/migrate/authority-moves.json`
with the same rules as `neutral_debt_admissions` (valid only in the change
that adds it, spent once inherited from the base, non-empty `reason`, nonzero
retiring `issue`, stale entries refused):

```json
{
  "family": "dispatch_outcome_match",
  "subject": "hvf",
  "ceiling": 18,
  "reason": "why this site cannot go through the shared lowering yet",
  "issue": 3948
}
```

Policy admissions use a ceiling of `1` for each affected item. Use
`tracked_root` with the directory path, `structural_backend` with the file
path, and `named_service_loop_entry` or `named_carrier_bypass_entry` with
`path::symbol`. These entries authorize the policy change. If a structural
count also rises, its backend still needs a count admission.

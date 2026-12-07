# Neutral debt ratchet

The shared kernel is meant to be personality-neutral and single-lane. The
split is not finished (#3734, #237), so `just xtask neutral-debt` stops the
remaining debt from growing while the cuts land. It runs inside
`xtask lint-source`, which `just lint-domains-source` and the hosted
`lint-domains` job run on every change.

## What it counts

Per workspace crate, from source alone (`just xtask neutral-debt --list`):

| Family | Counts |
| --- | --- |
| `personality_edge` | Declared Cargo edges (normal, dev, build in either spelling, any target table, renamed or workspace-inherited) onto a personality crate or a binder. A binder sits above the kernel, so depending on one is depending on the personality. |
| `personality_reach` | One per declared edge (by target and kind) that reaches a personality crate: directly, through a binder, or through the normal/build closure behind it. |
| `personality_ref` | Source references to a personality crate, tests included: one per imported `use` leaf, one per other path mention, and one per use of every name the crate binds from a personality path. See [Names](#names). |
| `backend_cfg` | Production backend selectors: each `target_arch`, backend- or ISA-named feature (raw strings decoded), backend-named custom cfg and macro metavariable inside a `cfg`, `cfg_attr` (applied attributes included) or `cfg!`; and each `target_arch` or backend feature written anywhere else, such as a macro argument a `#[cfg($p)]` applies. |
| `backend_item` | Production items (`mod`, `fn`, types, constants) whose name, raw or not, carries an ISA or backend word (`x86`, `aarch64`, `a64`, `kvm`, `hvf`, `cpl0`, …). |
| `external_path` | Code the crate compiles from outside the census: a `path` dependency that is not a workspace crate under `crates/`, and a `#[path]`, `cfg_attr` path or `include!` that leaves `crates/` or whose path is computed. The workspace root's `[workspace.dependencies]`, `[patch]` and `[replace]` count under `(workspace root)`. |
| `personality_side`, `backend_side` | Membership of the exemption lists below. |

### Which files

The census follows each crate's module tree from every Cargo target root
(`[lib]`, `[[bin]]`, the build script, tests, examples, benches; default or
declared): `mod`, `#[path]`, a `cfg_attr`'s `path`, and literal `include!`,
wherever they lead inside `crates/`. A file is counted for the crate that
loads it, even when it lives in another crate's directory. A file is
production when a production root reaches it through code that is not proven
test-only (`#[cfg(test)]` and other proven-false predicates). File and
directory names exempt nothing. A file of the crate that no root reaches is
production unless it is under the crate's `tests`, `examples` or `benches`.
A declared target path outside `crates/`, and any symlinked source file or
directory on the way to one, fail the check: the census follows no symlink.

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

`scripts/migrate/neutral-debt-policy.json` names the crates that are exempt:
the personality and its clients, the crates that bind a personality to the
kernel, and the ISA and backend crates. A crate that is not listed is neutral.
An out-of-tree personality is recognised by name (`*personality*` in any
letter case, except `carrick-personality-api`), and a crate so named counts
as a member of the personality side, so adding one needs an admission too.
A crate the base lists as a personality stays one for the comparison while it
exists: dropping it from the list cannot drop the edges onto it.

The backend families are a mechanical proxy for backend-specific copies of
neutral logic. They don't see a copy that lives in a backend crate under a
neutral name; `authority-debt` already keys host threads, waits and timers by
owner and lane for those crates. `el1` is not a backend word, because the
shared kernel modules still carry it in their names.

## What it does not see

- A glob import of a personality path (`use personality::mm::*`) counts once,
  whatever it brings in (follow-up issue linked on #3736).
- A macro defined in a backend crate that expands to a backend `cfg` is not
  seen where a neutral crate invokes it; its definition is counted in the
  backend crate, which is exempt.
- Name binding is per crate and per file, not per module: a name bound from a
  personality path is counted wherever that file uses it, and a same-named
  unrelated item reached by path in the same crate also counts. This
  over-counts; it never under-counts a binding.
- An out-of-tree personality whose name lacks `personality` must be listed in
  `personality_crates`.
- Only `crates/*` is scanned, so the check fails when the workspace lists a
  member anywhere else, or when the workspace root is itself a package.
- Counters are keyed by crate name. Renaming a crate, or moving debt from one
  neutral crate to another, reads as a rise and needs an admission.

## How it ratchets

There is no ceilings file. The check counts the PR base from the base's own
sources, with the head's scanner and policy, and compares. Every counter may
only fall, so retired debt leaves no room to add it back, and a crate cannot
leave the census by being added to an exemption list.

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

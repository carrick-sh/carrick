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
| `personality_edge` | Declared Cargo edges (normal, dev, build, any target table, renamed or workspace-inherited) onto a personality crate. |
| `personality_reach` | 1 when the crate reaches a personality crate through its own edges and the normal/build closure behind them. |
| `personality_ref` | Source references to a personality crate: one per imported `use` leaf, one per other path mention, and each use of a file-local `as` alias. Tests count. |
| `backend_cfg` | Production `cfg`, `cfg_attr` and `cfg!` predicates that select on `target_arch` or a backend- or ISA-named feature. |
| `backend_item` | Production items (`mod`, `fn`, types, constants) whose name carries an ISA or backend word (`x86`, `aarch64`, `a64`, `kvm`, `hvf`, `cpl0`, …). |
| `personality_side`, `backend_side` | Membership of the exemption lists below. |

`scripts/migrate/neutral-debt-policy.json` names the crates that are exempt:
the personality and its clients, the crates that bind a personality to the
kernel, and the ISA and backend crates. A crate that is not listed is neutral.
An out-of-tree personality is recognised by name (`*personality*`, except
`carrick-personality-api`), and a crate so named counts as a member of the
personality side, so adding one needs an admission too.

The backend families are a mechanical proxy for backend-specific copies of
neutral logic. They don't see a copy that lives in a backend crate under a
neutral name; `authority-debt` already keys host threads, waits and timers by
owner and lane for those crates. `el1` is not a backend word, because the
shared kernel modules still carry it in their names.

## What it does not see

- A glob import (`use personality::mm::*`) counts once, whatever it brings in.
- A personality item re-exported by another crate is not a reference where it
  is used. `personality_reach` still records that the crate reaches it.
- An out-of-tree personality whose name lacks `personality` must be listed in
  `personality_crates`.
- Only `crates/*` is scanned, so the check fails when the workspace lists a
  member anywhere else.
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
of the same counter needs that entry's ceiling and reason rewritten. An entry that admits nothing, or lacks a reason or an
issue, fails the check.

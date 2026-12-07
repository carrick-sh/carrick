# Soft x86 native chaining

Status: design note, not implemented. Written for #3710 (acceptance: "a design
note for native chaining with its invalidation rules"). It proposes how a soft
x86 block can enter its successor without returning to Rust, and what must
unlink it. Nothing here is measured beyond the figures #3710 records.

## Why

After #3709 (dispatcher-level chaining) and #3710 (the code arena), a retired
soft x86 block costs about 650 host instructions, of which about 75 are
translated guest code (#3710, callgrind on the branchy loop). The rest is:

| Cost | Host instructions per block |
| --- | ---: |
| gateway round trip (leave and re-enter translated code) | about 95 |
| block entry bookkeeping and validation | about 200 |
| the branch resolved in Rust (`resolve_cflow`) | about 85 |
| the chained loop in the dispatcher | about 70 |
| the invalidation safe point | about 40 |
| the `IRR` read | about 35 |

Dispatcher-level chaining removed the cache lookup, not these. Removing them
needs the branch emitted in translated code, and a block exit that jumps to
the successor's code.

## What exists (inventory)

- **Soft AArch64 already chains natively**, without patching code
  (`crates/carrick-softcpu-aarch64-host/src/lib.rs`, `LinkBank`). Emitted code
  hashes the target PC to a slot of a per-runner table of `(pc, entry)`
  records, compares the tag and branches to `entry`. Only the runner writes
  the table. A parallel `owners` slot holds the linked block's `Arc`, which
  pins its code. `LinkBank::unlink(frame)` clears the records of one code
  frame, or all of them.
- **A chain budget** (`carrick_softmmu::block_cache::CHAIN_QUANTUM`) bounds
  how many blocks run between safe points on both ISAs. The x86 timer and
  kick witnesses already assume a boundary may be that many blocks late.
- **Validated links** (`BlockLink`, #3709): a hint that names a cache slot and
  is re-checked against the successor's key.
- **The code arena** (#3710): a block's code is immutable for the life of its
  `ArenaCode`, in a region that is never mapped writable. A slot is reused
  after its owner drops.
- **Per-block validation on entry** (`validated_epoch`, the frame generation
  and executable-TLB probe): what "block entry bookkeeping" above pays for.

## Proposal

Reuse the AArch64 shape; do not patch code. Patched jumps would need the arena
to rewrite live instructions, which today takes a system call per patch and
gives up "a published block never changes".

1. **Emit direct and conditional branches in translated code.** A block that
   ends in `jmp rel`, `jcc rel` or a fall-through computes its successor RIP
   in translated code (a constant per arm) instead of returning a
   `ControlFlow` exit for `resolve_cflow`. Indirect branches, calls and
   returns compute the RIP from guest state the same way; anything that can
   fault (a non-canonical target, a stack access) keeps the Rust exit.
2. **A per-CPU link table**, `(rip, mode key, entry)` records indexed by a
   hash of the RIP, read by the block's exit stub: compare the tag, decrement
   the chain budget held in the context, jump to `entry` on a match with
   budget left, and take the ordinary exit otherwise. The table is data owned
   by the `SoftCpu`; only the dispatcher writes it, between launches.
3. **A parallel owner slot per record** holding the successor's cache link, so
   a record never outlives the block it names (see the rules below).
4. **A second entry point per block** for linked entry, after the cold
   prologue, as AArch64's `linked_entry` does.
5. **The dispatcher fills a record** when a block exits to a RIP whose
   successor is resident and validated: the same moment it records a
   `BlockLink` today.

Opt-out: exactly `CARRICK_SOFT_CHAIN=0`, the switch #3709 added, disables
both levels.

## Invalidation rules

A linked entry skips the per-entry validation, so every event that validation
catches must clear the records it would have refused. Each row is a site that
needs its own witness (delete the site alone, show a witness go red).

| Event | What validation catches today | Rule for the link table |
| --- | --- | --- |
| Guest write to a code frame (self-modifying code, a peer CPU's write) | the frame generation moved | clear every record whose successor has code in that frame, before the writer's store is visible to a launch; a peer CPU's table is cleared at its next safe point, which the write's code epoch forces |
| Unmap or permission change of a code page | the executable-TLB probe misses | clear the records for that frame; a table flush on any TLB flush is the simple bound |
| CR3 or address-space change, `exec`, COW break of a code page | the block key (mode and address space) differs, or the frame generation moved | clear the whole table: the tag holds a RIP, not an address space |
| Mode change (CPL, long-mode bits in the key) | the key differs | the tag carries the mode key, or the table is cleared; never match on RIP alone |
| Eviction of the successor from the block cache | the `BlockLink` key check | clear the record when its owner slot's block leaves the cache: the arena slot is reused, so a stale `entry` would run another block's code (the #3710 witness `a_link_into_an_evicted_block_never_runs_the_slot_s_new_code` is the dispatcher-level form) |
| Pending interrupt, kick, timer | the per-launch poll | the chain budget: a chain runs at most `CHAIN_QUANTUM` blocks, and an injected interrupt or kick zeroes the budget so the next exit stub leaves |
| `TF` single-step, an interrupt shadow, a step observer | per-block handling in `step_block` | such a launch runs with a zero budget: no native link is followed |
| Sensitive instructions, syscalls, faults | they are block exits | unchanged: they are never linked |

Ordering: a record is written only after its successor is resident and
validated in the current epoch, and cleared before the event that invalidates
it can be observed by a launch on that CPU. The table is per CPU, so there is
no cross-thread write; a peer's invalidation reaches it through the existing
code epoch at a safe point, which the chain budget bounds.

## What it does not need

- No writable code and no change to the arena: W^X as in #3710.
- No new residency accounting: a record pins nothing the cache does not
  already hold, because it is cleared on eviction.

## Open questions

- Whether per-entry validation can be dropped for linked entries on every
  path, or only where the invalidation rule is already an eager one. The
  frame-generation check for a peer CPU's write is lazy today.
- The exit stub's cost against the 95-instruction gateway it replaces: it
  needs measuring before the design is committed to.
- Return-address prediction for `call`/`ret` pairs: a hashed table serves
  them, but a small return stack may serve them better.

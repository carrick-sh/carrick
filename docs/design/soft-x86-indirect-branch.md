# Soft x86: returns and indirect branches inside translated code

Status: design, no production code. Part of #3863 (seam C2). It follows
`docs/design/soft-x86-native-chaining.md` (#3710), whose open question
"return-address prediction for `call`/`ret` pairs" this answers, and the
#3935 census (PR #3946). Sources: the Intel SDM (Vol. 2A `CALL`, `RET`,
`JMP`; Vol. 3A §8.1.3 cross-modifying code) and Carrick's own code. No
emulator, JIT or kernel source was read.

## Why

On a soft x86 CPython compute row the #3935 census counts 259 M blocks, of
which 56 M (22 %) re-enter through the Rust dispatcher and 42 M (16 %) leave
translated code for `resolve_cflow`. The dispatcher path takes about half of
host time; translated code about 29 % ([census comment on #3935][census]).
Since #3865 and #3888, direct `JMP`, `Jcc`, fallthroughs and direct
`CALL rel32` stay in translated code. What still leaves on every execution is
the block that ends in `RET`, `JMP r/m64` or `CALL r/m64`: its exit is
`EXIT_REASON_CFLOW`, so the dispatcher resolves the branch in Rust, looks the
successor up, validates it and re-enters through the gateway.

| row (#3935) | blocks | dispatches | cflow resolutions | cflow share of dispatches |
|---|---:|---:|---:|---:|
| CPython compute (json + re) | 259 M | 56 M | 42 M | 75 % |
| `import abc,json,re,decimal,...` | 428 M | 90 M | 58 M | 64 % |
| `gofmt -l` | 167 M | 41 M | 19 M | 46 % |
| `go version` | 33 M | 11 M | 4.2 M | 38 % |

So returns and indirect branches are most of what still reaches the
dispatcher. The goal is the same as #3863's chaining: such an edge follows
its successor inside translated code, and the dispatcher stays the slow path.

[census]: https://github.com/carrick-sh/carrick/issues/3935#issuecomment-7645542267

## Existing-mechanism inventory

Locations below name mechanisms, not a pinned source snapshot.

### Soft x86 (`crates/carrick-softcpu-x86`)

| Mechanism | Where | What it does today |
|---|---|---|
| Block cache | `src/cpu.rs:73-78` (`X86_RESIDENT_BLOCKS` = 64 Ki blocks), `SoftCpu::blocks: BlockCache<BlockKey, CachedBlock>` (`src/cpu.rs:167`) | Keyed by `(rip, limits)`. The shared `BlockCache` owns residency. |
| Dispatcher | `SoftCpu::step_block_in_run_inner`, `src/cpu.rs:714-1041` | Per launch: seat block entry (the invalidation safe point, `src/cpu.rs:742`), chain generation check (`src/cpu.rs:785-797`), lookup through the predecessor's `BlockLink` or the hash (`src/cpu.rs:813-823`), validation by code epoch, extents and executable TLB (`src/cpu.rs:826-847`), translation on a miss, linking of the exit the last launch left through (`src/cpu.rs:945-957`), the launch, and `conclude_block`. |
| Chain generation | `type ChainGeneration`, `src/cpu.rs:121-127`; computed at `src/cpu.rs:786-793` | (domain code epoch, TLB `flush_generation`, TLB tag bits, block limits). Any change unlinks every link before translated code runs. CR3 counts through the TLB flush: every CR3 write flushes (`src/privileged.rs:333`). The tag bits (`SoftTlb::mode_tag_bits`, `carrick-softmmu/src/tlb.rs:184`) hold CPL3, AC, and the WP, SMEP, SMAP and NXE settings, so **today every CPL change drops every link**: `deliver_syscall` (`src/machine.rs:644`), each interrupt or exception taken from CPL3, each `SYSRET`/`IRETQ` back, and each `STAC`/`CLAC` while SMAP is on. `chain_unlink_count` (`src/cpu.rs:590`) counts the drops. The same branch also drops on `!chainable` (`src/cpu.rs:785`, `:794-797`), which is true for every **stepping launch** (`limits.2`, `src/cpu.rs:768-775`: TF, RF, the `STI` interrupt shadow, an armed DR7, `CR0.EM\|TS`). So **today every fault resumed by `IRETQ` (it loads RF=1) and every `STI` from IF=0 also drop every link**, the CPL0 idle `sti; hlt; cli` among them. See "Context generation". |
| In-JIT chaining of plain exits | `emit_plain_exit`, `src/emit.rs:1155-1198`; `emit_chained_entry`, `src/emit.rs:1128-1141` | A plain exit stores RIP, the exit VA, `EXIT_REASON_CONTINUE` and its link word's address, then a flag-free tail: take one fuel, leave on no fuel, leave on the vCPU's attention word, `jmp [word]`. The chained-entry prologue stores the block start and its instruction table. |
| Link words | `BlockChain` and its `Drop`, `src/cpu.rs:100-118`; `CHAIN_SLOTS = 2 * X86_RESIDENT_BLOCKS`, `src/cpu.rs:120` | A block owns its exits' words and records the words pointed at it (`incoming`); its death releases the first and `unlink_if`s the second. |
| Unlink-all | `SoftCpu::unlink_all_chains`, `src/cpu.rs:614-621`; `invalidate_translated_blocks`, `src/cpu.rs:627-633` | Resets every word linked since the last unlink-all. |
| Fuel and cut | `arm_chain`, `fold_chain_blocks`, `cut_chain`, `cut_chain_on_code_write`, `finish_chain`, `src/context.rs:1239-1285` | The dispatcher grants fuel (≤ `CHAIN_QUANTUM`); a helper write to code zeroes it so the chain leaves at the next edge. |
| Attention word | `ApicNode::attention`, `src/apic.rs:515`, set at `src/apic.rs:621` | Kick and interrupt requests end a chain at the next edge. |
| Branch resolver | `resolve_cflow`, `src/cflow.rs:128-187` | Interprets `RET`/`RET imm16` (`src/cflow.rs:176-185`), indirect `JMP` and `CALL` (`read_indirect_target`, `src/cflow.rs:111-125`), `JRCXZ`/`LOOP*`, non-canonical targets. Reached from `conclude_block` on `EXIT_REASON_CFLOW`, `src/cpu.rs:1184-1197`, counted in `cflow_resolutions`. |
| Gateway | `softcpu_enter_translated`, `src/context.rs:2948`; `prepare_gateway`, `src/context.rs:3196` | Enters and leaves translated code. |
| Parked context | `SoftCpu::context_mut` (`src/cpu.rs:512`), `SoftMachine::context_mut` (`src/machine.rs:126`) | Returns `&mut SoftCpuContext`, so a caller can replace a parked context without moving its owning `SoftCpu`, `BlockChain` or `ChainSlots`. Predictor ownership therefore cannot live in the context. It is also the machine's own accessor on every exit: syscall, exception, software interrupt and sensitive-exit delivery (`src/machine.rs:583-601`) and interrupt acceptance (`:336-342`, `:570-575`). It must stay free. |
| Running context | `RunningCpu::context_mut` → `RunningContext`, `src/cpu.rs:197-293` | Inside a run guard no `&mut SoftCpuContext` exists, pinned by a `compile_fail` doctest: a context cannot be replaced while its CPU runs. |
| Context-private translation state | `SoftCpuContext::{tlb, seat}`, `pub(crate)`, `src/context.rs:497`, `:538` | An external caller can replace a whole context but cannot swap a TLB or a seat between contexts. |
| Operand access | inline split-page RAM probe (`src/context.rs`); `read_guest_bytes` / `write_guest_bytes` in the resolver (`src/mmu.rs`) | The resolver can span RAM and xAPIC MMIO; a device read may poll the timer. A speculative probe must not read the device and then rerun the resolver. |
| Inline stack ops (#3644, #3946) | `InlineStackOp`, `emit_inline_stack_op`, `emit_inline_leave`, `src/emit.rs:286-404` | `PUSH r64`, `POP r64`, 64-bit `LEAVE` through the block's soft-TLB probe, fault-precise (the load or store comes before the RSP update). |

### How #3888 handles direct calls

`native_direct_branch` (`src/emit.rs:243-293`) turns `CALL rel32` with a
canonical target into `NativeBranch::Call`. `emit_block_chained`
(`src/emit.rs:165-178`) emits `emit_inline_call_push` (`src/emit.rs:413-447`):
store the return address at `[RSP-8]` through the soft-TLB probe, then
`LEA RSP,[RSP-8]`. The store comes first, so a fault leaves RSP and RIP at the
call. The block then ends in an ordinary chained plain exit to the callee.
Nothing about the call is remembered for the matching `RET`, which still
exits for `resolve_cflow`. Witness:
`tests/softcpu_apic_timer.rs::a_direct_call_chains_to_its_callee_inside_translated_code`
(`:3247`).

### Shared `carrick-softmmu` pieces

| Piece | Where | Use here |
|---|---|---|
| `CHAIN_QUANTUM`, `chain_quantum_for_owner` | `src/block_cache.rs:41-52` | Bounds every chained launch on both ISAs. Unchanged. |
| `BlockCache`, `BlockLink` | `src/block_cache.rs:64-378` | Residency and lookup. Unchanged. |
| `jit_chain_for_owner` (`CARRICK_SOFT_JIT_CHAIN=0`) | `src/block_cache.rs:385-388` | The existing opt-out also turns this design off. |
| `ChainSlot`, `ChainSlots` | `src/block_cache.rs:390-551` | Untagged per-site link words. Reused for return words (below). |
| `ChainFuel` | `src/block_cache.rs:553-621` | Edge accounting. Every new edge takes fuel exactly like a direct one. |
| Code epoch | `retirement.rs:178-186`, bumped at `walker.rs:559`, `:810`, `:864` | Code writes and clears move it; part of the chain generation. |
| `SoftTlb::flush_generation` | `tlb.rs:408-416` | Moves on flush and eviction of an executable translation (unmap, `mprotect`, CR3). |
| `SoftVcpuSeat::block_entry_unguarded` | `retirement.rs:412-437` | The retirement safe point, reached at the next dispatcher entry. |
| `SlowPathCensus` and work counters | `slow_path.rs:71`, `:249`; x86 counters written at `crates/carrick-vmm-soft/src/backend.rs:122-124` | The measurement this plan gates on. |

### What soft A64 already does

Soft A64 already runs `BR`, `BLR` and `RET` inside translated code, through a
**tagged, hashed per-runner target table**:

- `Emitter::indirect`, `crates/carrick-softcpu-aarch64/src/translate.rs:975-991`:
  the register target goes to X0; `BLR` writes LR after reading it.
- `Emitter::chain_tail`, `translate.rs:1009-1070`: store the target in
  `frame::CHAIN_TARGET`, hash it (`frame::chain_slot`, `translate.rs:472-474`,
  64 records), compare the record's tag, branch on an empty entry, check the
  budget and the pending byte, then branch to the linked entry. Every chained
  exit, direct or indirect, goes through this one table.
- `LinkBank`, `crates/carrick-softcpu-aarch64-host/src/lib.rs:105-160`:
  records `(pc, entry)` plus a parallel `owners` array that pins each linked
  block's code (`Arc<ResidentBlock<HostCode>>`). `unlink(frame)` clears the
  records of one code frame, or all of them. One bank per SIMD mode
  (`lib.rs:184-186`), the same split x86 makes with `uses_native_simd`.
- The parallel owner at `CHAIN_LAST` identifies the **last executed block**,
  not just the lifetime of the linked entry. `HostBlockRunner::run_controlled`
  clones that owner and `dispatch.rs` interprets the exit against it. The
  no-edge sentinel must continue to select the launch block. The shared
  table move preserves record and owner indices, both SIMD banks, linked
  entry addresses and this exit-owner lookup.
- `HostBlockRunner::new` uses `CARRICK_SOFT_AARCH64_CHAIN`; the x86
  `CARRICK_SOFT_JIT_CHAIN` setting does not control A64.
- Unlinks in `run_controlled`, `crates/carrick-softcpu-aarch64/src/dispatch.rs`:
  regime change (`:1043-1050`), stale cached block (`:1066-1068`), guest code
  writes (`:1214-1220`), `IC` (`:1236-1241`), `IC` by frame (`:1242`), `TLBI`
  (`:1243-1247`), run end (`:1277-1279`).
- Witnesses: `crates/carrick-softcpu-aarch64-host/tests/boot_probe.rs::indirect_call_and_direct_back_edge_share_a_resident_chain`
  (`:562`), `::guest_store_unlinks_a_chained_to_code_frame` (`:602`).

There is no return-address stack on A64: `RET` is an ordinary indirect
branch through the 64-record table.

## Mechanism

Two structures, both per vCPU and written only by the vCPU's own thread:

1. a **target table** (tagged, hashed records `(tag, entry)`), the A64
   `LinkBank` moved into `carrick-softmmu` and shared by both soft ISAs;
2. a **return-address stack** (RAS) on x86, whose entries name *return words*:
   `ChainSlots` words owned by the call site's block.

Neither is authority. Every hit is checked against the target the guest
instruction actually computed, and every miss is today's exit.

On x86 both live in a **predictor set** that the dispatcher selects per
launch by the CPU's mode, and all link state is valid under one **context
generation** that the dispatcher compares once per launch. "Context
generation" below defines both. No exit path, and no `context_mut`, clears
anything.

### 1. The shared target table

Move the existing A64 `LinkBank` implementation to
`carrick-softmmu::block_cache::TargetTable`; delete `LinkBank` and
`NativeLink` in the same slice. This is one mechanism with carrier-owned
operations, not two implementations with matching layouts. The A64 migration
preserves the two SIMD banks, 64-record index, linked-entry address, owner
pin, `CHAIN_LAST` lookup including its no-edge sentinel, per-frame unlink,
and every existing A64 test. A multi-block A64 differential uses different
exit indices and colliding tags to prove exit ownership after the move.

- `TargetRecord { tag: u64, entry: u64 }`, `#[repr(C)]`, size 16,
  alignment 8, offsets 0 and 8. Pin literals on both image ABIs. Empty is
  `{0, 0}`; a hit requires both full-width tag equality and nonzero entry.
- `owners: [Option<O>; 1 << BITS]` pins A64 resident code. X86 uses
  `O = ()`; its block records each table record naming it and clears it on
  death. An occupied record's owner and entry are published together before
  the emitted branch may read it; the single runner writes it.
- Carrier-private owner capabilities, separate from payload `O`, guard
  construction, mutation, owner lookup and indexing. A64 and x86 each hold
  an unforgeable private seal supplied to the shared table API. The seal is
  not blanket-implemented, inferred from `O`, or returned by a public
  getter. An external crate, with and without `test-support`, cannot create
  a table with a foreign owner, mutate a record, call a mutator, or derive a
  capability from a getter. Pin the error codes in `compile_fail` doctests.
  The A64 `AliasRowBrand` pattern illustrates an associated private seal;
  its permissive foreign brands alone do not provide this authority.
- Index calculation stays ISA mechanics, checked against the emitted hash:
  A64 retains `frame::chain_slot` (6 bits); x86 uses `RIP[15:0]` (16 bits)
  with flag-free `MOVZX`. No new open `TargetIndex` trait is needed.
- X86 needs an allocation fallback: emission may request a word before
  cache insertion evicts its predecessor, so `ChainSlots::allocate` can
  return `None` even though the steady-state bound is two words per block.
  Emit a resolver-only exit for that site on exhaustion. Never evict a live
  word, enlarge the capacity to hide this case, or make compilation fail.
  An at-capacity production-entry witness must execute the fallback.

Unlink-all walks an **occupied list** (the records linked since the last
unlink-all, as `SoftCpu::chain_linked` does for words), never the whole
table: its cost is bounded by the links made since the last one.

**Invariant T.** Under one context generation, an occupied record `(R, E)`
points to the resident block keyed for `R` and the current limits in its
SIMD bank, validated by the dispatcher. On x86 the record sits in the
predictor set of a mode `M`, and the block is keyed for and was validated
in `M`. Generation changes unlink all records; block death and per-frame
unlink revoke them before code reuse. A64's owner pin and
`CHAIN_LAST` identify the last executed block, including after a collision.

### 2. The x86 return-address stack

A 256-entry ring `{ rva: u64, word: u64 }` per predictor set belongs to
**`SoftCpu`**, the owner of `BlockChain` and `ChainSlots`. The JIT borrows a
pointer to the launch's ring only during a guarded launch; the pointer is
installed after the CPU and context are bound and cleared before the guard
ends. No pointer or word address travels with a context.

`SoftCpu::context_mut` and `SoftMachine::context_mut` **clear nothing and
unlink nothing**. They stay what they are on main: a plain borrow. The
machine calls them on every syscall, exception, interrupt and sensitive
exit, and a flush there would be a flush per exit. A whole-context
replacement is caught instead by the context identity in the generation
(below): the next dispatcher entry sees another identity, drops every link
and clears every ring before any translated code runs, even when every
numeric counter happens to match.

On the release of a block that owns a return word, the CPU clears one ring
synchronously before releasing or reusing the word: the ring of the set
**currently bound to the block's mode key `M`**, found by scanning the (at
most four) bound keys at release time. The block stores its mode key (it is
part of its `BlockKey`), never a set index: sets are evicted and rebound, so
an index cached at emission could name another mode's ring. If no set is
bound to `M`, there is nothing to clear, because the eviction that unbound
`M` cleared its ring. Only that ring can name the word: a block keyed for
mode `M` runs, and so pushes, only in launches of mode `M` (Invariant M),
and those launches are lent the set bound to `M` at that time. A block with
no return word (every stepping block, below) clears nothing when it dies. A
replaced-context plus eviction witness exercises the ordering; a
rebound-set witness exercises the lookup.

A return word is allocated to each translated call site and owned by the
call block. The ordinary exit and return word consume the existing two-word
per-block budget; allocation failure takes the resolver-only fallback above.
It starts at the exit trampoline. Its first matching return commits the
architectural return, takes the ordinary tail, and exits through that
trampoline; the dispatcher links it only to the newly validated block at
`return_va`. A later return can take the linked entry after all per-use
checks. An exit through an unlinked return word's trampoline is the
**refused after decrement** state below, exactly as an unlinked direct-exit
word is today: `finish_chain` subtracts that one edge. A table miss instead asks the dispatcher to link the block selected
by the authoritative resolver, through the separate pending request below.
A call pushes `{return_va, word}` only after its return-address store and RSP
update have committed, and only if `return_va` is canonical. This applies to
both emitted and dispatcher-side call pushes. Otherwise it leaves no RAS
entry. The ring may contain stale logical frames; target equality alone is
not a lifetime or mode proof.

A linked return word is **tagged by the SIMD state class of its target**.
Keep the class in slot-owner metadata parallel to the word, indexed by the
word's slot, and clear it before release. It is not packed into the host
entry address or inferred from the source block. The dispatcher publishes
the class before publishing the entry in the same single-runner phase;
translated code reads both under the launch guard. An unlinked trampoline
has no target class and remains valid as a miss exit.
The current launch also carries its gateway-loaded SIMD class. Before every
word use, including a warm word after another return block has relinked it,
the emitted path checks the actual loaded return address against `rva` and,
for a linked entry, its class against the launch class. A mismatch exits to
the resolver without dereferencing the linked word. An unlinked trampoline
may be taken after address and ownership checks, then resolved and linked
by the dispatcher. The dispatcher may link a word only after
validating the successor under the same class. A generation change unlinks
the word and resets its class metadata to "unlinked" in the same step, so an
emitted check that reads the class first never sees a stale one; relinking
publishes the new class and entry together. A mode change does neither: it
selects another predictor set, and the word belongs to a block of the old
mode, which no launch of the new mode runs. This keeps
an XMM-using continuation from being reached by a launch whose gateway did
not load XMM. A warmed call site alternating scalar and SIMD return blocks
must observe both classes and the continuation's XMM result.

`RET` / `RET imm16` first loads `T = [RSP]` via the existing checked path.
A load fault or noncanonical `T` leaves RSP and RIP unchanged. It then pops
one RAS entry. A matching live word and compatible class commit
`RSP += 8 + imm16`, set `RIP = T`, and run the existing fuel/attention tail.
Otherwise a table hit in the compatible bank does the same. A miss takes a
**resolver miss** exit before any architectural commit or fuel decrement.
The resolver performs its own authoritative load; the speculative load was
RAM-only and had no device effects. Its resolved target, which may differ
from the speculative T, is the sole target eligible for linking. The
resolver owns the commit and any exception. Thus the RAS may be trained by
one return block and reused by another only with a fresh address and class
check.

**Invariant R.** A non-empty RAS entry in the set of mode `M` names a live
word of a call block keyed for mode `M` and `rva`. Every use compares
`rva == loaded T` and the class of a linked word. The CPU's
release-before-reuse ordering guarantees live ownership; its generation
guard guarantees current translation validity; set selection guarantees the
mode. Death clears the set's ring before word reuse. Generation changes
unlink words and tables before the next launch, and a context-identity
change also clears every ring. Address equality alone never implies a hit.

### Context generation

This is the state machine for link validity. It replaces the earlier
"clear on `context_mut`" rule, and it changes one thing about the landed
#3863 mechanism: the mode moves out of the generation and into the block
key.

**Why the mode cannot stay in the generation.** Today the TLB tag bits are a
generation component, so each CPL change unlinks everything (inventory,
"Chain generation"). A syscall is two CPL changes; an interrupt or an
exception taken in user code is two more. Left as it is, every syscall,
timer tick and user fault would unlink every word, every occupied table
record and every return word, and each hot edge would then go back through
the dispatcher once to relink. A warmed return could not survive a syscall.
That is the same per-exit flush as the `context_mut` rule, reached by
another path. This is read from the code, not yet measured; slice 1's
`link_drops` counter measures it on main.

**Mode is a key.** The mode key is `SoftCpuContext::tlb_tag_bits`, the value
the dispatcher's validation already probes the TLB with.

- `BlockKey` becomes `(rip, limits, mode key)`. A block, its direct-exit
  words and its return words belong to one mode. The dispatcher looks up,
  validates and links only blocks keyed for the launch's mode. The launch's
  mode key is **captured once at dispatcher entry** (after
  `sync_tlb_tag_bits`, `src/cpu.rs:745`) and every key the launch builds
  uses that capture, as they use the captured `limits` today. That includes
  the lookup of the last block a chained launch ran (`last_key`,
  `src/cpu.rs:997`): a `POPFQ` that flips AC resyncs
  `ctx.tlb_tag_bits` inside the launch (`src/context.rs:1994`), before that
  lookup, so reading the live field there would look the exit's owner up
  under the next launch's mode and miss it.
- A **predictor set** is `{ mode key, two SIMD target-table banks, one RAS
  ring }`. `SoftCpu` owns at most four, allocated on first link or push. The
  dispatcher selects the set for the launch's mode key before the launch and
  lends its bank and ring pointers with the guard. Selection is a scan of at
  most four keys per launch, not per edge. When a fifth mode appears, the
  least recently launched set is evicted: its occupied records are unlinked
  and its ring cleared *before* it is rebound to the new key. Blocks and
  their words are untouched by that; they carry their own key. A block's
  later death still uses `unlink_if`, which clears a record only while it
  holds that block's entry, so a rebound record is never cleared by a
  stranger.
- A pending link request (a `chain_site` or a table-link request) records
  the mode key it was taken under and is honoured only by a launch of that
  key. An interrupt delivered to a handler at the very RIP the predecessor
  flowed to must not link a user block's word to the kernel-keyed block.
- Translated code gains **no** compare for the mode: the bank and ring it
  was lent are the launch mode's, and the tag stays the full RIP. A64 is
  unaffected: its table has no mode sets and `O`, layout and index are as in
  section 1.

**Invariant M.** The mode key is constant from a launch's entry until its
last instruction, which may change it; no block runs after that instruction
in the same launch. Every instruction or event that can change
`tlb_tag_bits` returns to the dispatcher before another block runs: CPL changes only in machine delivery
(`SYSCALL`, interrupt, exception) and in `SYSRET`/`IRETQ`, which are
sensitive exits; `STAC` and `CLAC` are sensitive exits
(`src/decode.rs:314-315`, `src/privileged.rs:1055-1068`); a block ending in
`POPF` returns to the dispatcher (`src/emit.rs:142-147`); CR0, CR4 and EFER
writes are sensitive exits. The dispatcher recomputes the key at every entry
(`sync_tlb_tag_bits`, `src/cpu.rs:745`).

**A stepping launch is launch-local, never a drop.** Five pieces of CPU
state make the next launch run exactly one instruction with chaining off.
The dispatcher already folds them into one bit, `limits.2`
(`src/cpu.rs:768-775`), which is part of `BlockKey`; the planner reads the
same five (`src/block.rs:238-246`). Call a launch with the bit set a
*stepping launch*.

| Input | Set by | Cleared by | Lifetime |
|---|---|---|---|
| `RFLAGS.RF` | `IRETQ` loading a frame that has it (`src/privileged.rs:956-967`). Every fault frame has it (`fault_rf`, `src/machine.rs:727-742`, `:865`). | the end of the next launch that completes without faulting (`src/cpu.rs:1020-1025`); `POPF` (`src/context.rs:1993`); `SYSRET` (`src/privileged.rs:788`); any delivery (`src/machine.rs:915`) | **the next instruction only** |
| interrupt shadow | `STI` while IF was 0 (`src/privileged.rs:1036-1039`) | the end of the next launch (`src/cpu.rs:1017-1019`); `HLT`, `CLI`, `IRETQ`, any delivery | **the next instruction only** |
| `RFLAGS.TF` | `POPF`, `IRETQ`, `SYSRET` | the same, or a delivery | until the guest clears it; a `#DB` after each instruction |
| `DR7[7:0]` | `MOV DR7` | `MOV DR7` | while a breakpoint is armed |
| `CR0.EM\|TS` | `MOV CR0`, `LMSW` | `MOV CR0`, `CLTS` | while set |

The first two are block-local in the strict sense: they describe the one
instruction after an `IRETQ` or an `STI` and are gone when it retires. The
other three persist, but each launch under them is still a single
instruction. In all five cases the state says how *this launch* must run.
It says nothing about whether a link between two ordinary blocks is still
true: the bytes, the mappings, the mode and the context are what they were.
So the bit stays where it is, in the block key, and **leaves the drop
condition**. This is the "unchained next block" flag the review asked for;
it needs no new field, because `limits.2` is recomputed at every dispatcher
entry and already selects a separate block.

A stepping launch:

1. compares the generation like any launch, and drops only if it moved;
2. looks up and, on a miss, translates the block keyed
   `(rip, limits with the step bit, mode key)`: one instruction, **no
   chained exit, no link word, no return word, no table probe, no RAS push
   or pop**, and no chained entry, so it can never be a link target
   (today: `chain_emit` is `None`, `src/cpu.rs:875`; a link needs
   `block.chain`, `src/cpu.rs:946`);
3. discards the pending link request it found (today: `chain_site.take()`
   then the `chainable` filter, `src/cpu.rs:722`, `:801-802`). The
   predecessor's exit is not linked to anything; it links the next time it
   is taken into an ordinary launch;
4. runs with fuel 1 (`src/cpu.rs:971-975`) and is lent no predictor set;
5. leaves no pending link request, and the dispatcher pushes no RAS entry
   for a `CALL` it resolved, because the block has no return word to name.

Existing links, records and ring entries are neither read nor written by a
stepping launch, so they are exactly as valid after it as before: the five
sufficiency conditions below do not mention the step bit. A `CALL` or `RET`
executed while stepping leaves the RAS unbalanced, which is the hint case
already covered ("Stack switches").

**Invariant S.** The step bit is false from the entry of an ordinary launch
until its last instruction. Each input changes only at an instruction that
ends the launch or outside one: `STI`, `CLI`, `IRETQ`, `SYSRET`, `MOV DR`,
`MOV CR0`, `CLTS` and `LMSW` are sensitive exits (`src/decode.rs:27-57`,
`:281-312`); a block ends at `POPF` (`src/emit.rs:142-147`); deliveries and
`context_mut` happen between launches. So a chain of ordinary blocks never
runs an instruction that should have been stepped. Main relies on this
already (a chained launch reads the bit once, at entry); this design names
it and gives it a witness row.

**The generation.** `ChainGeneration` becomes
`(context identity, domain code epoch, TLB flush generation, block limits)`,
where "block limits" are `max_block_insns` and `max_block_span` only. The
step bit is not in it (it is not in main's tuple either; main reaches the
drop through `|| !chainable`). It is a property of the context that sits in
the CPU, read at dispatcher entry, where it is read today
(`src/cpu.rs:786-797`).

The drop condition at `src/cpu.rs:794` splits in three:

| Today's term | What it becomes |
|---|---|
| `!same_generation` | the `Bound(g) → Bound(g')` drop, unchanged |
| `!self.jit_chaining`, or `domain_code_epoch == 0` (the code epoch has saturated, `carrick-softmmu/src/retirement.rs:182-193`, and can no longer prove "no write since") | `→ Unbound`: links are off for this CPU. Dropped once on the transition; nothing is linked while it holds, so later entries find nothing to drop. |
| `limits.2` (stepping) | **not a transition.** The launch runs unchained as above; nothing is dropped. |

*Context identity* is new: a nonzero `u64` taken from a process-wide counter
in `SoftCpuContext::new`, held in a private field with no setter, never
reused. `SoftCpuContext` is not `Clone`. Replacing or swapping a context
moves the identity with it, together with the TLB and seat it vouches for,
which are `pub(crate)` and cannot be exchanged separately.

| State | Meaning |
|---|---|
| `Unbound` | No link exists: a new CPU, after `invalidate_translated_blocks`, or while chaining is off (`jit_chaining` false, or a saturated code epoch). |
| `Bound(g)` | Every linked word and occupied record was validated under generation `g`. |

| Transition | Where | Owner | Action |
|---|---|---|---|
| `Unbound → Bound(g)` | dispatcher entry with chaining on | `SoftCpu` | record `g`; nothing to drop |
| `Bound(g) → Bound(g)` | dispatcher entry, observed `g' == g` | `SoftCpu` | none: one tuple compare, no write |
| `Bound(g) → Bound(g')` | dispatcher entry, observed `g' != g` | `SoftCpu` | **drop**: unlink every linked word (`chain_linked`), unlink the occupied records of every set, count `link_drops` by the component that moved; if the identity moved, also clear every ring. All before lookup, so before any translated code runs. |
| `Bound(g) → Unbound` | `invalidate_translated_blocks`, CPU drop | `SoftCpu` | existing: unlink all, clear the cache; plus clear every set |
| `Bound(g) → Unbound` | dispatcher entry with chaining off: `jit_chaining` false or code epoch 0 | `SoftCpu` | the same drop as a generation move (words, records), counted as `link_drops{off}`; blocks stay resident |
| `Bound(g) → Bound(g)` | dispatcher entry of a **stepping launch**, `g' == g` | `SoftCpu` | none. The pending link request is discarded; no link, record or ring is touched. |
| block death | `BlockChain::drop` | the block | existing: release its words, `unlink_if` the records naming it; plus, if it owns a return word, first clear the ring of the set currently bound to its mode key |

A stepping launch that observes `g' != g` drops like any other launch: the
step bit never suppresses a drop, it only stops being a reason for one.

There is no other transition. In particular **park, unpark, HLT, a kick,
`context_mut`, the delivery of a syscall, exception or interrupt, an
`IRETQ` that resumes with RF=1, an `STI` and its interrupt shadow, and
single-stepping under TF, DR7 or `CR0.EM|TS` are not transitions.** The
compare runs once per launch in the dispatcher.
Translated code carries no generation compare, because nothing can move the
generation inside a launch without ending it: this CPU's code write cuts the
chain's fuel (`cut_chain_on_code_write`); a peer's write or shootdown is
served at this CPU's next block-entry safe point, at most `CHAIN_QUANTUM`
blocks later (see "Invalidation"); a context cannot be replaced inside a run
guard (`RunningContext`). The per-edge checks stay the two the design already
has: the full-width tag or `rva` compare, and the SIMD class of a linked
return word.

**Which events move the generation, and why each is necessary.**

| Component | Moves when | Why links must go |
|---|---|---|
| context identity | Another `SoftCpuContext` object sits in this CPU: a parked context was replaced or swapped, or a context migrated here from another CPU. | The links were validated through the previous context's TLB and seat. The newcomer's counters can equal the old ones numerically (two fresh contexts of one domain both read flush generation 0 and the same code epoch) while its CR3 maps other code at the same RIP. |
| code epoch | A guest write to, or clear of, a code frame anywhere in the invalidation domain; `exec` or COW replacing code frames. | A linked entry's host code translates bytes that are no longer there. |
| TLB flush generation | `flush_all`: any CR3 write, a paging-relevant CR0, CR4 or EFER write, a retirement or shootdown served at this seat (one owed while it was parked is served at its next block entry, before the generation is read), the carrier's `refresh_memory`. `evict_va` / `evict_range`: `INVLPG`, unmap, `mprotect`. | The VA's frame or its execute permission may have changed. This is the event after which the TLB itself may no longer be trusted. |
| block limits | The embedder changes `max_block_insns` / `max_block_span`. | Existing: a link names a block built under other limits. |

**Why these are sufficient.** A link to successor `S`, made in mode `M` under
`g = (i, e, f, l)`, is sound while five things hold. Each has exactly one
guard.

1. *`S`'s code bytes are unchanged.* Any change moves `e`.
2. *`S`'s pages still map to the same frames and are executable in mode `M`.*
   The guest's page tables decide this for a fixed mode. A change that
   tightens a mapping takes effect only once the guest invalidates it, as on
   hardware, and every invalidation moves `f`; a root change always flushes.
   A link is therefore exactly as fresh as the TLB entry that validated it.
   An embedder that edits `cr3` or a paging bit through `context_mut`
   without the flush its setter performs has already made the TLB stale;
   links add no new exposure.
3. *The mode is `M`.* The block key and the set selection, with Invariant M.
   This covers the fields `context_mut` edits on a delivery: CPL and flags
   select another key; RIP, RSP and the registers are not link inputs (a
   pending link is honoured only when the next launch's RIP and mode key
   equal the ones it recorded).
4. *The TLB and seat that vouched are the ones in the CPU.* `i`. With the
   same identity they are the same objects, so equal `e` and `f` mean no
   write and no flush since the link was made. A context that left for
   another CPU and came back unchanged in `(i, e, f)` saw neither, so its
   old CPU's links still hold.
5. *`S`'s host code and words are live.* Not a generation matter: block
   death revokes synchronously, before reuse (unchanged).

A sixth condition is about the launch, not the link: *`S` may run as an
ordinary multi-instruction block now.* That is Invariant S, and it is why
the step bit needs no guard on the link: a link is only ever followed
inside an ordinary launch, and the bit cannot turn on inside one.

**Park, migrate, retire.** Parking a seat changes nothing a link depends on.
What parking *permits* is a retirement the seat serves when it next enters,
which moves `e` or `f`, and an external `&mut SoftCpuContext`, through which
a context can be replaced, which moves `i`. Both are seen by the compare at
the next entry. Dropping links at the park edge itself would be unnecessary
(an unchanged tuple proves nothing happened) and costly: `HLT` parks the
seat on every guest idle (`src/machine.rs:563`), and `SoftCpu::step_block`
parks after every block. A migration is the identity row, on both CPUs: the
predictor stays with each `SoftCpu` and each sees a new identity. A guest
task that moves between vCPUs is the guest kernel loading CR3 on the
destination, a flush there. Retiring translations is `Unbound`; retiring a
block is block death.

**P0-1 and P0-2 still hold.** SIMD: the per-use class check on a linked
return word and the per-SIMD-class bank are untouched; a set holds both
banks, and mode selection is orthogonal to class. Parked-context ownership:
the predictor still lives on `SoftCpu`, is lent only for a guarded launch
and never travels with a context; a replaced context is still cleared before
the next launch, now by the identity compare instead of by `context_mut`.

**Cost of a stepping launch.** One dispatcher entry and one single-instruction
block, plus one translation the first time an instruction is stepped (the
stepping block is cached under its own key). It does not scale with the
number of links. The CPL0 kernel's paths show how often it happens: every
return to user mode is an `IRETQ` (`carrick-x86-carrier/src/entry.rs:117`,
`:149`, `:222`, `native_irq.rs:80`), so a fault resumed in place steps the
re-executed instruction once; a signal taken on a fault steps the handler's
first instruction (delivery keeps RF in the handler's flags,
`carrick-el1-linux/src/x86_signal.rs:166`) and the instruction
`rt_sigreturn` resumes at (`signal_return_flags` keeps bit 16,
`carrick-sched-core/src/x86_context.rs:94`); an idle pass steps the `nop`
of `sti; nop; cli` and the `hlt` of `sti; hlt; cli`
(`carrick-x86-cpl0/src/native_execution.rs:396`, `:478`): measured on main,
6 `STI`s and 2 `HLT`s per pipe round trip, and 2 RF steps per handled fault
("No flush per exit"). A new
`stepping_launches` counter reports it per row. Whether RF with no
breakpoint armed needs to step at all is a separate, deferred question
("Reversible choices").

**Cost of the remaining drops.** A drop costs the links made since the last
drop, and each hot edge then relinks through the dispatcher once. After this
change drops happen on CR3 writes (guest context switches), `INVLPG`/unmap/
`mprotect`, code writes, and context replacement. `evict_va` moves the flush
generation for any VA, including a data page (`carrick-softmmu/src/tlb.rs:365`),
so an `INVLPG`-per-fault row still drops per fault. That is a real
page-table invalidation and stays correct; whether it is frequent enough to
filter by executable page is decided by the `link_drops` cause split on the
demand-fault row below (follow-up #4036, not part of this design's claim).
CR3 writes are the larger remaining cost: 6 per pipe round trip and 2 per
`nanosleep` measured on main (follow-up #4038, likewise not part of this
design's claim).

### Exit and fuel state machine

The CPU owns the transition from an emitted edge to a dispatcher decision.
There are three distinct states: **miss before tail** (no decrement, no
chained site; resolver executes the instruction), **refused after decrement**
(the edge was not taken; `finish_chain` subtracts that one refused edge), and
**taken edge** (successor prologue records its owner; the edge retires once).
A separate pending table-link request carries the resolved target and bank;
it is never encoded as a nonzero `chain_site`. The request is fulfilled only
after the resolver has completed and the dispatcher validates the block at
its *actual* target. `finish_chain` receives an explicit refused-edge state,
not `site != 0`. A cold miss after a successful direct edge therefore keeps
the direct predecessor in the retired total and selects its exit owner. A
refused table or RAS hit subtracts exactly its own decrement. A successful
hit counts once. The existing first-block versus chained-owner selection
uses this exact count; a three-case witness uses distinct final instructions
and exact retired counts.

### 3. Indirect `JMP` and `CALL`

The fast path may speculate **only a RAM operand**. A register operand has
no read side effect. For memory, the probe must establish that *every byte*
of the eight-byte span is ordinary RAM before reading it; this includes both
pages of a split operand. If either part may be MMIO, the emitted path exits
before touching the device and lets the existing `read_guest_bytes` resolver
perform the one authoritative read, fault and timer/device effect. A
single-page xAPIC load must likewise never call `lapic_mmio_read` once and
then reread on a miss. A RAM-only miss may reread in the resolver: if another
actor changes the operand, the resolver's value is authoritative and only
that value may populate a table record. The test compares memory-indirect
CALL and JMP against the opt-out for split RAM, split RAM/MMIO and xAPIC
operands, including device read counts and fault order.

A hit with a validated canonical target commits the indirect JMP. For CALL,
its return-address store must complete before RSP, RIP or a RAS push changes;
a faulting store leaves all three unchanged. The tail then handles fuel and
attention exactly once. A miss or noncanonical target exits before any
commit and lets `resolve_cflow` decide. Dispatcher-side RAS admission after
a resolved CALL checks canonical `return_va` and successful push. A resolver
miss never assumes the speculative memory value remains current.

A per-site inline cache (one tagged record per site, probed first) is the
rejected alternative for now: CPython's evaluation loop dispatches through a
few megamorphic sites, which would thrash a per-site record, and per-site
records would double link-word pressure. It is a measured follow-up if the
census shows monomorphic sites missing the table.

### Not covered (stay on `resolve_cflow`)

`JRCXZ`, `LOOP*`, far `JMP`/`CALL`/`RET`, 16-bit operand-size forms, every
instruction run by a stepping launch (TF, RF, interrupt shadow, DR7
breakpoints, `CR0.EM|TS`; "Context generation"), blocks with deferred AVX
preparation, and a launch whose SIMD state differs from the target's bank.
While chaining is off for the CPU (`jit_chaining` false or a saturated code
epoch) everything stays on the resolver.

### Invalidation

Every row but the context-identity, mode and stepping rows reuses an
existing trigger; the new state is cleared where words already are. "Unlink-all"
walks occupied lists.

| Event | Trigger today | Target table | RAS |
|---|---|---|---|
| Guest write to a code frame by this CPU | helper `cut_chain_on_code_write` zeroes fuel; code epoch moves | chain leaves at the next edge (every new edge takes fuel); next dispatcher entry unlinks all | words unlinked with the rest |
| Peer CPU's code write | code epoch, seen at this CPU's next dispatcher entry | unlink-all there | same |
| Unmap, `mprotect` dropping exec, CR3/`exec`/COW of code | TLB `flush_generation` / code epoch move; retirement served at block entry | unlink-all | same |
| Context replaced or migrated | context identity in the generation (new) | unlink-all in every set | words unlinked, **every ring cleared** |
| CPL, AC, or a WP/SMEP/SMAP/NXE change | the mode key selects the block key and the predictor set (was: tag bits in the generation, an unlink-all) | **nothing dropped**; another set is selected at the next launch | same; another ring |
| Fifth distinct mode key | least recently launched set evicted | that set's occupied records unlinked before rebinding | that set's ring cleared before rebinding |
| Syscall, exception, interrupt delivery; any `context_mut`; park, unpark, HLT | none | nothing | nothing |
| Stepping launch: RF after a fault's `IRETQ`, the `STI` interrupt shadow (the idle `sti; hlt; cli`), TF, armed DR7, `CR0.EM\|TS` | the step bit selects a single-instruction block key (was: `!chainable`, an unlink-all) | **nothing dropped**, nothing probed | nothing pushed, popped or cleared |
| Chaining off: `set_jit_chaining(false)`, or the code epoch saturates to 0 | dispatcher entry sees it (existing) | unlink-all, once | words unlinked, once |
| Block eviction, replacement, `clear` | `BlockChain::drop` | `unlink_if` on the records naming it | words released, **RAS cleared** |
| Kick, interrupt, timer | attention word, fuel ≤ `CHAIN_QUANTUM` | every new edge runs the same tail | same |
| `CARRICK_SOFT_JIT_CHAIN=0` | no chained exits emitted | no probes emitted | no pushes emitted |
| `CARRICK_SOFT_JIT_INDIRECT=0` | exact new opt-out; ON otherwise | direct chaining remains, indirect table probes disabled | return prediction disabled |

The new setting is enabled by default; only the exact value `0` disables
it. The older `CARRICK_SOFT_JIT_CHAIN=0` disables all x86 chaining,
including the new paths. A64 retains its existing
`CARRICK_SOFT_AARCH64_CHAIN=0` control during the table move.

A peer's write reaches this CPU after at most `CHAIN_QUANTUM` blocks. That is
what direct chaining already allows and what the architecture allows: the
SDM (Vol. 3A §8.1.3) requires the executing processor to run a serializing
instruction before it is guaranteed to see cross-modified code, and every
serializing instruction (`CPUID`, `IRETQ`, `MOV CR*`, `WRMSR`) is a sensitive
exit to the dispatcher.

### Stack switches, signals, `longjmp`, exceptions

The RAS is a hint. An unbalanced stack may hit or miss. Safety follows from
the loaded address, live word ownership, compatible launch class and current
translation validity:

- **`longjmp`, C++ and Python unwinding, Go `gogo`:** the target is reached
  by `JMP r64` (table) after RSP is reloaded. Later returns pop entries for
  frames that no longer exist; `rva != T` usually falls to the table. An
  equal address is safe only under Invariant R. No resynchronisation is
  attempted; the census counts mismatches.
- **Stack switched under the predictor** (guest thread switch in the
  Carrick kernel, `swapcontext`, goroutine switch, a return address
  rewritten on the stack): the comparison is against the value actually
  loaded from the current `[RSP]`, so a different address misses. An equal
  address still obeys Invariant R.
- **Signals:** delivery and `rt_sigreturn` run in Carrick's guest kernel and
  leave through `IRETQ`, a sensitive exit. The handler's `RET` to
  `sa_restorer` may match a stale prediction by address, but still obeys
  Invariant R. A signal/restorer plus `rt_sigreturn` differential checks
  restored RSP, RIP and XMM state.
- **Deep recursion beyond 256 frames:** the ring wraps and overwrites the
  oldest entries; the deep returns may miss and take the table. An equal
  surviving entry still obeys Invariant R.
- **CET shadow stacks:** the soft x86 CPU profile does not advertise CET;
  slice 4 adds an assertion that `CPUID.(7,0):ECX[7]` is clear, so a future
  profile that sets it must revisit `RET`.

### Why guest-visible semantics cannot change

- A hit commits exactly what `resolve_cflow` commits for that instruction:
  `RSP` (`+8+imm16` for `RET`, `-8` and the stored return address for
  `CALL`), `RIP = T`, no flags, no other register. `RET` and indirect
  `JMP`/`CALL` write no flags (SDM Vol. 2A), and the tail uses only `MOV`,
  `LEA`, `NOT`, `MOVZX`, `XCHG` and `JRCXZ`.
- The successor reached is the block keyed at `T` under the current
  generation (Invariants T and R), which is the block the dispatcher would
  have found and validated.
- Operand and call-push faults happen before their architectural commit, using
  the existing checked paths. A target instruction-fetch fault occurs after
  `RET` has committed the pop (including `imm16`) and RIP, as in the resolver.
  A non-canonical `T` never hits.
- A RAM-only speculative miss exits with nothing committed and no device
  effects. MMIO or uncertain spans exit before any read. The unchanged
  resolver supplies the authoritative target and fault order.
- Retired-block accounting, timer polling and interrupt latency are those of
  direct chaining: one fuel per edge, the attention check per edge, the
  chained-entry prologue's block start for the exit's owner.

## Measurement plan

**Classes.** #3946's x86 work counters (`blocks`, `dispatches`,
`cflow_resolutions`, `translations`) plus new ones, written by
`SoftCpuBackend`'s drop like the existing ones: `cflow_returns`,
`cflow_indirect_jumps`, `cflow_indirect_calls` (resolver exits by kind),
`ras_hits`, `ras_misses`, `table_hits`, `table_misses`, `links_written`,
`link_drops` (drops that removed at least one link, counted where
`chain_unlink_count` is today, and also split by cause: identity, code,
tlb, limits, off; on main the mode and the step bit are two more causes. A
drop is attributed to a cause only when that component is the one that
moved; a drop with no cause is in the total alone), `stepping_launches` and
`predictor_set_evictions`. `links_written` is new: it counts each time the
dispatcher writes a link into translated code's reach, that is each
`ChainSlots::link` that newly links a direct-exit or return word and each
target-table record it fills. It is a relink count. It is **not** the
existing `SoftCpu::linked_entries` / `linked_entry_count()`
(`src/cpu.rs:176`, `:538`, `:853`), which counts dispatcher entries that
found their block through the predecessor's `BlockLink` hint and so grows
with every resolver exit; that counter keeps its name and meaning. On A64:
`table_hits`/`table_misses` from the shared table.

**Rows.** CPython compute (json + re loop),
`python3 -c "import abc,json,re,decimal,collections,asyncio"`,
`cpython-fnmatch`, **`cpython-getpass`**, `gofmt -l` over
fmt/strings/bytes, and `go version`. Run the matching native Docker rows on
the same host, sequentially rather than concurrently with Carrick. Publish
wall times, pass populations and Carrick/Docker ratios; the original
#3863 rows were 123x and 225x, so dispatch share alone is not acceptance.

**A/B.** Pair and interleave base/head for five pairs per row on one host;
record raw timings and head SHA. The x86 mechanism control is the new exact
`CARRICK_SOFT_JIT_INDIRECT=0`, with chaining still enabled. Existing
`CARRICK_SOFT_JIT_CHAIN=0` turns off all x86 chaining. For A64, use its
actual existing `CARRICK_SOFT_AARCH64_CHAIN=0` for an all-chain control; the
x86 setting does not affect it. The table move itself is a before/after A64
differential, with the same chain setting on both sides. A separate x86
**table-only** control disables RAS while retaining table probes, to measure
the RAS contribution in slice 6. Instrumented census runs are separate from
wall-time pairs. Correctness under load uses `CARRICK_ALLOW_LOAD=1`; any
performance result without paired same-host Docker denominators only
*suggests* improvement.

**Expected.** On CPython compute, `cflow_resolutions` from 16 % of blocks to
under 2 % and dispatches from 22 % to under 8 %; dispatcher host share from
about 50 % to about 20 %. That suggests 1.5-2x wall time, not the 10x of
#3863's target: the gateway, `with_extents` revalidation (#3863 lead 3) and
translated-code quality remain. Go rows: dispatches from 25-33 % to about
15 %. If `ras_hits` adds nothing over `table_hits` on these rows, the RAS
is deleted (AGENTS.md: delete what measures worse).

## Red-first witnesses and mutants

All through the production entries: `SoftCpu::step_block` /
`SoftMachine` (`tests/softcpu_apic_timer.rs` style, the same fixtures that
witness direct chaining) and `carrick run --vcpu soft` for the CLI rows
(`crates/carrick-cli/tests/x86_soft_run.rs`). Each correctness witness also
runs with `CARRICK_SOFT_JIT_INDIRECT=0` and asserts identical architectural
state and retired-block counts.

| Claim | Production-entry witness (red first) | Mutant that must turn it red |
|---|---|---|
| rewritten return slot selects the loaded target | warm a call-site word for L1; rewrite `[RSP]` to distinct L2 and RET; assert L2 and RAS-miss count | omit `rva == T` |
| switched stack remains safe | switch RSP to a stack with distinct L3; run returns; compare exact state with opt-out | use predicted address without loading stack |
| collision checks full tag | train two distinct targets with the same x86 table index, then `longjmp` across frames and branch to each; assert both distinct results | omit the full-width tag compare |
| scalar/SIMD reuse is safe | warm one call-site return word via a SIMD return, then execute a scalar return to the same PC and back; assert the continuation's XMM value and exact launch class, reverse the order too | omit the per-use class check |
| parked context cannot carry predictor authority | park CPU A, exchange its context with CPU B, evict A's call block and reuse its word, resume both; assert no foreign-word hit and exact result | put RAS in exchangeable context or omit clear-before-reuse |
| a replaced context drops every link, even with equal counters | warm a direct word, a table record and a RAS word on CPU A; park; `mem::swap` in a fresh context of the same domain whose CR3 maps other code at the same VAs; **assert the code epoch, flush generation and limits are numerically equal** to the old ones; resume: the new code runs, `link_drops{identity} == 1` | drop the identity from the generation; separately, skip the ring clear on an identity move |
| an unchanged context keeps its links (refusal has a negative) | same warm-up; park, take `context_mut`, edit RIP/RSP/GPRs as a delivery does, swap the context out and back in unchanged, resume: exact result, `link_drops == 0`, hits continue | drop on `context_mut`, or drop on park |
| warmed hits survive a syscall, a timer interrupt and an exception | through `SoftMachine`: warm a call/return pair and an indirect jump at CPL3; then per iteration take a `SYSCALL`/`SYSRET` round trip, an accepted APIC timer interrupt with `IRETQ`, and a `#UD` whose CPL0 handler advances the saved RIP and resumes with `IRETQ` (the frame carries RF=1, asserted), in separate runs; assert `ras_hits` and `table_hits` advance every iteration, and `chain_unlink_count`, `link_drops` and `links_written` do not move after warm-up | clear in `context_mut`; put the tag bits back in the generation; drop on park; drop on a stepping launch (`\|\| !chainable` back at the drop site), one at a time |
| a stepping launch drops nothing, links nothing and follows nothing | through `SoftMachine`, one run per input, each inside a warmed loop of direct, table and return links: (a) a fault resumed by `IRETQ` with RF=1 onto an instruction in the middle of a warmed block; (b) `STI` from IF=0 followed by `NOP`, and by `HLT` woken by the APIC timer (the CPL0 idle shape); (c) TF set by `POPF` for three instructions; (d) DR7 armed on an address the loop does not reach; (e) `CR0.TS` set. Assert per stepped instruction: exactly one instruction retires in its launch (`stepping_launches` +1, the `#DB` after each TF step, the interrupt taken only after the instruction following `STI`); `link_drops`, `chain_unlink_count` and `links_written` do not move; `chain_link_count()` is the warmed number before and after; after the state clears, hits resume without a relink. Architectural state and retired counts equal the opt-out. | drop on the step bit; take the step bit out of the block key (the stepped instruction then runs a multi-instruction block: retired count and `#DB`/interrupt position go red); give a stepping block a chained exit; honour a pending link in a stepping launch; let a stepping launch push the RAS; one at a time |
| a generation move seen by a stepping launch still drops (the step bit never suppresses a drop) | warm a link `P → S`; write new code at `S`; arrange that the next dispatcher entry is a stepping launch (RF=1 resume, and separately the instruction after `STI`); then run `P`: the new code runs, `link_drops{code} == 1` | skip the generation compare on a stepping launch |
| the step bit cannot turn on inside a launch (Invariant S) | blocks ending in `STI` (IF was 0), `POPF` setting TF, `MOV DR7` arming a breakpoint on the next instruction, `MOV CR0` setting TS, and `LMSW` setting TS, each inside a warmed chain with fuel left: the next instruction runs in a new, stepping launch (launch count, `stepping_launches`, and the `#DB`, `#NM` or deferred interrupt at the exact instruction) | let each of the five chain to its successor, one at a time |
| chaining off drops once and stays off | warm links; `set_jit_chaining(false)` between launches: next entry drops (`link_drops{off} == 1`), later entries drop nothing and write no link, the result is exact; turn it back on: links are rewritten. Separately saturate the code epoch: the only test-only step is a domain whose epoch **starts** two below `u64::MAX` (a sealed `test-support` constructor); two real guest code writes through `commit_guest_write` then carry it to 0, and the production dispatcher sees it: same assertions. | keep following links while off (omit the drop); count a drop on every entry while off |
| a link made in one mode is not followed in another | SMEP off; `P` on a user page, `S` on a supervisor page; at CPL0 warm `P → S` three ways (direct word, table record, and a return word whose call is the last instruction of `P`'s page so the return address is on `S`'s); then run `P` at CPL3: each takes a fetch `#PF` at `S` with exact RIP, CR2 and error code, identical to the opt-out | key blocks without the mode; select the set without the mode; one site at a time |
| a pending link is bound to its mode | a CPL3 block exits plainly toward VA `X`; an interrupt is delivered whose handler is at `X`; later run the CPL3 block again: it reaches the CPL3-keyed block at `X`, and its word was not linked by the CPL0 launch | omit the mode key on the pending request |
| the mode key cannot change inside a launch | blocks ending in `STAC`, `CLAC`, `POPF` (AC flipped) and a CR4.SMAP write, each inside a warmed chain: the next block is a new launch under the new key (launch count and selected set asserted) | let each of the four chain, one at a time |
| an evicted predictor set is empty when rebound | warm the CPL0 set as in the mode row; cycle four further mode keys so it is evicted and its storage rebound to CPL3; the CPL3 indirect jump and return to `S` fault as above | rebind without unlinking the records; without clearing the ring |
| block death clears the ring of the set bound to its mode now | warm a CPL3 call block `C` (its return word is on the CPL3 ring); cycle four other mode keys so the CPL3 set is evicted, then run CPL3 again so mode CPL3 is rebound to **another slot**, and run `C` so the new ring names its word; evict `C` and let a new block reuse the word; return through the stale address: no hit on the reused word, exact result | clear the ring at a set index cached when `C` was emitted; skip the clear when the block's set was rebound |
| the exit's owner is looked up under the launch's mode | SMAP on, CPL0: a warmed chain `A → B` where `B` ends in `POPFQ` that flips AC; assert the launch concludes with `B`'s exit (exact RIP, retired count 2) and no `chained block is not resident` error; the next launch runs under the new key | build `last_key` from the live `ctx.tlb_tag_bits` |
| limits remain a generation component | warm a link, change `max_block_insns` between launches, assert the link is dropped and the result exact | drop limits from the generation |
| cold miss, refused hit, taken hit account exactly | after a successful direct chained edge, execute a cold indirect miss, a fuel-refused warm hit, then a taken hit in separate runs; distinct exit instructions, exact owner and retired counts | encode pending table link as `chain_site` or subtract on miss |
| resolver value owns a changed operand | change a RAM indirect operand between speculative read and resolver read; assert the resolver's target is linked and subsequent execution reaches it | link speculative T |
| MMIO read happens once | single-page xAPIC operand and split RAM/MMIO operand for JMP/CALL; compare device events, timer state and result with opt-out | allow speculative device read before resolver |
| split RAM and faulting call push preserve ordering | split RAM operand works; separately make CALL return-address store fault; assert RIP, RSP and RAS unchanged | update RSP or push RAS before store |
| same-CPU and peer code writes invalidate | warm table hit, write code at T on same CPU; separately peer writes and first CPU executes CPUID before reentry; new code runs | omit code-epoch unlink at that site |
| table invalidation after mapping changes | warm **table** hit with no RAS entry; same-VA remap to different code, remove execute permission, and root/exec replacement; each observes new code or fetch fault | remove each corresponding table unlink separately |
| return-word invalidation after mapping changes | warm **RAS-word** hit, then repeat same-VA remap, execute removal and root/exec replacement; each observes new code or fetch fault | remove each word unlink separately |
| target fetch fault follows committed RET | warm return target, remove its execute permission; RET and RET imm16 each fault at T with RSP advanced by 8 or 8+imm16 | restore old RSP at target-fetch fault |
| noncanonical target and faulting load do not commit | noncanonical `[RSP]` and unmapped stack load; assert `#GP` or page fault with original RSP/RIP | commit before validation/load |
| target zero is not an empty-table hit | jump to mapped VA 0 with empty table, assert resolver path and result | omit nonzero-entry check |
| canonical dispatcher push only | resolver CALL with noncanonical return VA leaves RAS unchanged; later return cannot hit it | omit dispatcher canonical check |
| word exhaustion degrades to resolver | fill slots before replacement emission; execute call/return through production entry with correct result and no allocation failure | require a word or reuse a live one |
| attention and fuel cut every hot edge | warm return and table loops with known pending kick/interrupt; assert next-edge stop and exact retired bound directly, not just eventual completion | omit the relevant edge's attention check or decrement |
| A64 table move preserves ownership | hosted A64 multi-block run with distinct exit indices, collision, no-edge sentinel, both SIMD banks and per-frame unlink; compare owner, exit and result before/after move | omit `CHAIN_LAST` lookup, tag check or per-frame unlink, one site at a time |
| signal return is architectural | handler/restorer and `rt_sigreturn` with restored RSP/RIP/XMM; compare opt-out | use RAS address without ownership/class check |

Every named site above is mutated separately, including each invalidation
trigger and the RAS/table tails. A green run on main or with the production
site deleted is not evidence; slices add a discriminating production-entry
fixture before claiming that row. The A64 migration ports the existing
`LinkBank` tests into `carrick-softmmu` and keeps only true emitted-code and
host-runner tests in A64. Both ISAs run their production-entry witnesses.

**Cost witness.** A census share gate: `carrick debug soft-census` gains
`--max-work-share <counter>=<pct>` (share of `blocks`), and a unit-sized
fixture (recursive `fib` with an indirect call per level, and a `switch`
through `JMP [table]`) runs under `carrick run --vcpu soft` with
`cflow_resolutions ≤ 1 %` and `dispatches ≤ 5 %` of blocks. It is red on
main (about 50 % and 50 %). Mutant: emit `RET` as a resolver exit → red.
Slice 1 records the fixture and census row **report-only** while no
implementation can satisfy them. The first slice that makes each bound green
changes that bound to enforcing in the same PR, with its own red then green
run; no green row remains report-only. The CPython rows receive enforcing
bounds only after paired measurements establish a defensible ceiling and
headroom.

**No flush per exit.** Four more unit-sized fixtures run under
`carrick run --vcpu soft` beside `fib` and `switch`. Each is a warmed loop
whose body is a direct call, an indirect call and their returns around one
exit, run until it has taken E exits. The census gate gains
`--max-work-count <counter>=<n>` for absolute bounds, and the fixtures'
exit status proves the loop ran: a row whose guest dies on its first exit
fails on the status before any counter is read.

| Fixture | The exit, E times | Enforcing bounds |
|---|---|---|
| `syscall-loop` | `getpid` (CPL3 → CPL0 → CPL3, back through `IRETQ`), E = 100 000 | `link_drops ≤ 100`, `links_written ≤ 4 280`, zero two-point slope (`E = 100 000` vs `E = 1 000`: `Δlinks_written == 0`, `Δlink_drops == 0`), and `cflow_resolutions ≤ 1 %` of `blocks` |
| `fault-loop` | a store to a `PROT_READ` anonymous page: `#PF`, `SIGSEGV` (`SEGV_ACCERR`) to a user handler that checks `si_addr` and the saved RIP, moves the saved RIP past the store and returns through `rt_sigreturn`; no mapping changes. E = 10 000. Exit status 7 only if the handler ran exactly E times and the page is still zero. Covers **RF**: both `IRETQ`s of each fault load RF=1. | `link_drops ≤ 100`, `links_written ≤ 7 389`, zero two-point slope (`E = 10 000` vs `E = 1 000`: `Δlinks_written == 0`, `Δlink_drops == 0`), and `cflow_resolutions ≤ 1 %` of `blocks` |
| `timer-loop` | an `ITIMER_REAL` signal with a counting handler, no exit in the body, E = 10 000 | `link_drops ≤ 100`, `links_written ≤ 5 658`, zero two-point slope (`E = 10 000` vs `E = 1 000`: `Δlinks_written == 0`, `Δlink_drops == 0`) |
| `idle-loop` | a one-byte pipe round trip between the process and its forked child, E = 10 000 round trips. Each side blocks in `read`, so the CPL0 kernel idles through `sti; hlt; cli` and is woken. Covers **the interrupt shadow and the idle `HLT`**. Exit status 7 only after E round trips. | `link_drops − link_drops{tlb} ≤ 100`; `link_drops{tlb}` and `links_written` reported |

*Slice-3 ceiling amendment (2026-12-13, director ruling):* The original
`links_written ≤ 2 000` figure was an estimate made before CPL0 boot was
measured. Measured on slice 3, CPL0 kernel boot plus ELF load alone writes
3 818 one-time links (`fib-switch` = 3 818, `syscall-loop` = 4 076 at both
`E = 1 000` and `E = 100 000`, `timer-loop` = 5 388 at both `E = 1 000` and
`E = 10 000`, `fault-loop` = 7 037 at both `E = 1 000` and `E = 10 000`).
Each row's absolute ceiling is therefore set to its measured boot/warm-up
count plus at most 5 % rounded up (`fib-switch` ≤ 4 009, `syscall-loop`
≤ 4 280, `timer-loop` ≤ 5 658, `fault-loop` ≤ 7 389), paired with a strictly
stronger two-point zero-slope check (`Δlinks_written == 0` and
`Δlink_drops == 0` between `E = 1 000` and full `E`) proving zero per-exit
relinking.

The counts are allowances for start-up and warm-up, far below E: they say
the cost does not scale with the number of exits. After warm-up an exit
drops no link and relinks none. `stepping_launches` is reported on every
row and bounded on none: it is O(E) by construction on `fault-loop` and
`idle-loop`, and its cost is one dispatcher entry each.

`idle-loop` has a different bound because its exits include real root
changes: two tasks with two address spaces take turns, and the kernel
writes CR3. Those drops are the "TLB flush generation" row of the state
machine and stay. The bound says the rest are gone: **no drop without a
flush**. `link_drops{tlb}` counts drops whose only moved component is the
flush generation; a drop taken with no component moved (which is what a
restored step-bit or park drop would be) is counted in the total and in no
cause, so it lands in the bounded difference.

**Why `fault-loop` is a `#PF`.** In the CPL0 carrier only vector 14 has a
handler that can return to user mode. `carrick_x86_user_page_fault`
(`crates/carrick-x86-carrier/src/entry.rs:160-222`) calls the shared fault
dispatcher; a fault the policy declines becomes
`UserFaultSupply::Signal { SIGSEGV, .. }`
(`crates/carrick-x86-cpl0/src/linux_personality.rs:1324-1331`), which
`deliver_page_fault_signal` (`:1685-1746`) turns into a signal frame through
the same `signal_user_return` the syscall path uses, rewriting the fault
frame so the stub's `IRETQ` (`entry.rs:222`) enters the handler. Every
other vector, `#UD` included, uses the doorbell stub
(`crates/carrick-x86/src/fault.rs:510-542`): it reports the fault to the
host and spins, and the host ends the process
(`crates/carrick-runtime/src/vcpu_loop/executor/cpl0.rs:1313-1320`). So a
`ud2` loop dies on its first iteration and cannot be a cost row. Delivering
`SIGILL`, `SIGFPE` and `SIGTRAP` to user handlers on x86 CPL0 is a
guest-visible gap of its own, tracked by #1514, and no row here depends on
it.

**Run on main, not only read.** Each fixture was written without libc and
run on main `2ecb2ccad` through the production
`carrick run --platform linux/amd64 --vcpu soft`, as
`crates/carrick-cli/tests/x86_soft_run.rs` runs its fixtures. Every row
exits 7 at its full E. On `fault-loop` (also run at E = 100 000) that means
every fault reached the user handler with `SEGV_ACCERR`, the right
`si_addr` and saved RIP, and RF set in the saved flags, and resumed. The
same fixture with `ud2` and a `SIGILL` handler exits 132 on its first
iteration. The counts below come from `gdb` breakpoints on the production
sites that read the CPU's own fields and never stop the guest, at E = 1 000
and E = 2 000, given as the slope per exit. At the drop
(`src/cpu.rs:616`) `chain_generation` still holds the generation the links
were made under, so each drop is attributed to what moved. The fixture
source, the breakpoint script, the commands and the raw counts are in the
PR's changelog comment.

| Row on main, per exit | link drops | flush generation moved | mode moved, no flush | step bit only | stepping launches | `IRETQ` | `STI` | `HLT` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `syscall-loop` | 2.0 | 0 | 2.0 | 0 | 0 | 1.0 | 0 | 0 |
| `fault-loop` | 14.0 | 0 | 14.0 | 0 | 2.0 (RF) | 2.0 | 0 | 0 |
| `timer-loop` | 13.0 | 0 | 13.0 | 0 | 0 | 3.0 | 0 | 0 |
| `idle-loop` | 30.0 | 6.0 | 18.0 | 6.0 (shadow) | 6.0 (shadow) | 8.0 | 6.0 | 2.0 |

So each row is red on main for the stated reason: the first three drop
links on every exit although nothing flushes, and `idle-loop` drops 24
times per round trip beyond its 6 flushes. The split shows the two step
inputs behave differently on main:

- **The interrupt shadow drops on its own today.** Each idle pass costs
  drops with no flush and no mode change: 6 per round trip, one per `STI`,
  2 of them the `sti; hlt; cli` halts and 4 the `sti; nop; cli` window.
- **RF is hidden behind the mode key today.** Both stepping launches of a
  fault are the first launch after an `IRETQ` to CPL3, which also changes
  the mode, so on main they fall on a drop the mode already causes (2 of
  the 14 per fault; none is "step bit only"). Once slice 3 moves the mode
  into the key, those two launches would be the only drops left on the row:
  2 E. That is why the step bit leaves the drop condition in the same
  slice, and why the RF-only mutant below is run on its own.
- A timer interrupt and a syscall step nothing: only faults push RF
  (`fault_rf`, `src/machine.rs:727-742`).
- Most mode moves are AC flips at CPL0, not CPL changes: per fault, 10
  drops move only the AC bit (five `STAC`/`CLAC` pairs around the kernel's
  copies of the signal frame) and 4 move only the CPL bit. The whole run
  uses three mode keys (user, kernel, kernel with AC), which is the
  steady-state figure the four-set choice assumes.

Two more things the measurement corrected: a single task sleeping in
`nanosleep` does not reach the guest `HLT` at all (1 `HLT` in the whole
run; it takes the `sti; nop; cli` window once and writes CR3 twice per
sleep), so it cannot be the idle row; and every fixture that does reach
`HLT` also writes CR3, which is why `idle-loop` bounds the drops that have
no flush instead of all drops. The CR3 drops that remain (6 per round
trip) are a cost this design does not remove; they are follow-up #4038.

**Mutants, each turning rows red.** Drop links in `context_mut` (all
four); put the tag bits back in the generation (all four); drop links on
park (all four); drop on the step bit, that is restore `|| !chainable` at
the drop site (`fault-loop` and `idle-loop`). The last mutant is also run
with only RF, and with only the interrupt shadow, restored as a drop
reason: RF-only must turn `fault-loop` red and shadow-only must turn
`idle-loop` red, so each input has a row that fails without it. Whether
the other rows stay green under those mutants is recorded, not claimed: it
depends on the kernel's own `STI` sites on each path.

If the guest kernel itself flushes on one of the first three paths, the row
stays red and the `link_drops` cause split names it; that is then a finding
about the kernel path, not a reason to loosen the bound.
The `link_drops` and `links_written` bounds become enforcing in the slice
that moves the mode into the key and the step bit out of the drop (slice 3
below); the `cflow_resolutions` bound in slices 4-5.

A fifth fixture, `demand-fault-loop` (touch a fresh page per iteration,
`munmap` every 64), is **report-only and makes no claim**: it publishes
`link_drops` split by component so the executable-page filter question
above is decided on numbers. The duplicate-translation cost of mode-keyed
blocks is reported the same way: `translations` on every census row, base
against head, with the paired A/B.

Load: the kick, interrupt and peer-write witnesses run 10 of 10 under
`CARRICK_ALLOW_LOAD=1` before review.

## Landing slices

Each is one PR against `main`, `Seam: C2`, "Part of #3863".

1. **Census classes and the share gate.** New x86 work counters, the
   `--max-work-share` option, the red cost fixture (expected-red until slice
   4; landed with the gate in report-only mode, no new exclusion). Soft x86
   and soft A64 (counters only).
2. **Move `LinkBank` into `carrick-softmmu` as `TargetTable`.** Pure
   consolidation: A64's `LinkBank` and `NativeLink` are deleted, A64 uses the
   shared type, layout pinned by literals, seal and compile-fail doctests;
   the table's unit tests live in `carrick-softmmu`. Reaches soft A64 now and
   is the only table soft x86 will use. Witnessed on hosted arm64.
3. **Context generation: mode in the block key, identity in the
   generation, the step bit out of the drop.** No predictor yet; this is
   the landed direct chaining. The block key gains the mode key, the
   generation loses the tag bits and gains the context identity, pending
   links carry their mode, and the drop at `src/cpu.rs:794` no longer fires
   for a stepping launch (it keeps firing for chaining off).
   `context_mut` is untouched. Rows: replaced context, unchanged context,
   mode (direct word), pending link, Invariant M, Invariant S, stepping
   launch (drops nothing; still drops on a moved generation), chaining
   off, the exit owner's mode key, limits, and "survives a syscall, timer
   and exception" for direct words. The `link_drops` and `links_written`
   bounds of `syscall-loop`, `fault-loop`, `timer-loop` and `idle-loop`
   (for `idle-loop`, drops without a flush) go red → green and become
   enforcing here. Soft x86 only: A64's table has
   no CPL-keyed generation.
4. **x86 `RET` through the RAS and the table.** Direct calls push; returns
   probe. Predictor sets. The correctness rows for returns, the
   dead-call-block row, the kick row, the set-eviction row,
   `CARRICK_SOFT_JIT_INDIRECT=0`. Any return-specific cost bound that turns
   green becomes enforcing here, with red and green evidence.
5. **x86 `JMP r/m64` and `CALL r/m64` through the table.** Indirect calls
   push; the dispatcher pushes on a resolver call. The `longjmp`, SMC, unmap
   and `switch` rows. Each remaining cost bound becomes enforcing here when
   it first turns green, with red and green evidence.
6. **Measure and decide the RAS.** The paired A/B on the rows above. If the
   RAS does not beat the table alone, delete it; if it does and A64's 64
   records collide on the same rows, port the RAS to A64 through the shared
   type (`BL`/`BLR` push, `RET` probes it first).

Backends reached: soft x86 (slices 1, 3, 4, 5), soft AArch64 (slices 1, 2, and
6 if measured). KVM, HVF, bhyve and NVMM run guest code natively and have no
translated branches.

## Reversible choices

- RAS entries name return *words* (data), not host code addresses: a stale
  entry can only reach an exit or a block re-validated for its `return_va`.
  Alternative: entries holding `entry` directly with a per-entry generation;
  rejected for the extra compare and the lifetime proof.
- x86 table index `RIP[15:0]`, 64 Ki records per bank. Alternative: a
  multiplicative hash after saving the guest flags, or BMI2 `RORX`/`SHRX`
  (flag-free, host-feature dependent); revisit if the census shows collisions.
- Clear the RAS on any return-word release rather than tracking which
  entries name the word; eviction is rare (0.4 % of entries translate).
- Misses exit with nothing committed and re-run the resolver, rather than
  committing in translated code and exiting `CONTINUE`; the resolver stays
  the only place a non-canonical target or a fault is decided off the hit
  path.
- The mode is a block-key and predictor-set key, not a generation
  component. Alternatives: keep it in the generation (rejected: a drop per
  CPL change, so per syscall); fold the mode into the record tag as
  `RIP + (mode << 48)` and into `rva` (rejected: a non-canonical `T` can
  then alias a canonical tag of another mode, and a flag-free canonical
  check needs BMI2); key only on the execute-relevant bits (CPL3, SMEP,
  NXE), so `STAC`/`CLAC` regions share blocks (deferred: it changes what
  "validated through the TLB" means; taken up if `translations` shows the
  AC duplicates matter).
- A stepping launch keeps the step bit in the block key and runs a
  separate single-instruction block, as on main; only the drop goes.
  Alternatives: a one-shot "unchained next launch" field on `SoftCpu`
  (rejected: `limits.2` already is that, recomputed per entry, and a second
  flag could disagree with it); run the ordinary multi-instruction block
  with fuel 1 under RF or the shadow (rejected: both mean *one
  instruction*, and an interrupt or `#DB` must be taken right after it);
  do not step for RF at all while no breakpoint is armed, since RF only
  suppresses instruction breakpoints (deferred: it changes when RF is
  cleared relative to the instructions of a longer block, which shows in a
  frame pushed by a later fault in that block; taken up only if
  `stepping_launches` shows the 2-per-fault cost matters).
- Four predictor sets with least-recently-launched eviction. Steady state
  needs three (user, kernel, kernel with AC); boot passes through a few
  more while it enables NXE, WP, SMEP and SMAP.
- The generation is compared once per launch and links are dropped eagerly
  from occupied lists. Alternative: stamp each record and word with an
  epoch and compare per edge, making a drop O(1) (rejected: one more load
  and compare on every edge to catch an event that cannot happen inside a
  launch).

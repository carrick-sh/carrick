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
| Chain generation | `type ChainGeneration`, `src/cpu.rs:121-127`; computed at `src/cpu.rs:786-793` | (domain code epoch, TLB `flush_generation`, TLB tag bits CPL/SMAP/AC, block limits). Any change unlinks every link before translated code runs. CR3 counts through the TLB flush. |
| In-JIT chaining of plain exits | `emit_plain_exit`, `src/emit.rs:1155-1198`; `emit_chained_entry`, `src/emit.rs:1128-1141` | A plain exit stores RIP, the exit VA, `EXIT_REASON_CONTINUE` and its link word's address, then a flag-free tail: take one fuel, leave on no fuel, leave on the vCPU's attention word, `jmp [word]`. The chained-entry prologue stores the block start and its instruction table. |
| Link words | `BlockChain` and its `Drop`, `src/cpu.rs:100-118`; `CHAIN_SLOTS = 2 * X86_RESIDENT_BLOCKS`, `src/cpu.rs:120` | A block owns its exits' words and records the words pointed at it (`incoming`); its death releases the first and `unlink_if`s the second. |
| Unlink-all | `SoftCpu::unlink_all_chains`, `src/cpu.rs:614-621`; `invalidate_translated_blocks`, `src/cpu.rs:627-633` | Resets every word linked since the last unlink-all. |
| Fuel and cut | `arm_chain`, `fold_chain_blocks`, `cut_chain`, `cut_chain_on_code_write`, `finish_chain`, `src/context.rs:1239-1285` | The dispatcher grants fuel (≤ `CHAIN_QUANTUM`); a helper write to code zeroes it so the chain leaves at the next edge. |
| Attention word | `ApicNode::attention`, `src/apic.rs:515`, set at `src/apic.rs:621` | Kick and interrupt requests end a chain at the next edge. |
| Branch resolver | `resolve_cflow`, `src/cflow.rs:128-187` | Interprets `RET`/`RET imm16` (`src/cflow.rs:176-185`), indirect `JMP` and `CALL` (`read_indirect_target`, `src/cflow.rs:111-125`), `JRCXZ`/`LOOP*`, non-canonical targets. Reached from `conclude_block` on `EXIT_REASON_CFLOW`, `src/cpu.rs:1184-1197`, counted in `cflow_resolutions`. |
| Gateway | `softcpu_enter_translated`, `src/context.rs:2948`; `prepare_gateway`, `src/context.rs:3196` | Enters and leaves translated code. |
| Parked context | `SoftCpu::context_mut` (`src/cpu.rs`), `SoftMachine::context_mut` (`src/machine.rs`) | Callers can replace a parked `SoftCpuContext` without moving its owning `SoftCpu`, `BlockChain` or `ChainSlots`. Predictor ownership therefore cannot live in the context. |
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

**Invariant T.** Under one chain generation, an occupied record `(R, E)`
points to the resident block keyed `(R, current limits)` in its SIMD bank,
validated by the dispatcher. Generation changes unlink all records; block
death and per-frame unlink revoke them before code reuse. A64's owner pin and
`CHAIN_LAST` identify the last executed block, including after a collision.

### 2. The x86 return-address stack

A 256-entry ring `{ rva: u64, word: u64 }` belongs to **`SoftCpu`**, the
owner of `BlockChain` and `ChainSlots`. The JIT borrows a pointer to this
ring only during a guarded launch; the pointer is installed after the CPU
and context are bound and cleared before the guard ends. `SoftCpu::context_mut`
may expose or replace `SoftCpuContext` without moving the predictor. Because
the CPU cannot observe what the caller does with that mutable borrow, it
clears the RAS and unlinks its table and words **before returning the borrow**.
`SoftMachine::context_mut` delegates to this edge. A context
replacement is therefore cleared before
the next launch, even if its numeric generation happens to match. The new
launch borrows the owning CPU's ring; no pointer or word address travels
with the parked context. On block release, the CPU clears
its ring synchronously before releasing/reusing any return word. A
parked-context replacement plus eviction witness exercises that ordering.

A return word is allocated to each translated call site and owned by the
call block. The ordinary exit and return word consume the existing two-word
per-block budget; allocation failure takes the resolver-only fallback above.
It starts at the exit trampoline. Its first matching return commits the
architectural return, takes the ordinary tail, and exits through that
trampoline; the dispatcher links it only to the newly validated block at
`return_va`. A later return can take the linked entry after all per-use
checks. A table miss instead asks the dispatcher to link the block selected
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
validating the successor under the same class. A mode change invalidates
its link; relinking publishes the new class and entry together. This keeps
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

**Invariant R.** A non-empty RAS entry names a live call-block word keyed
for `rva`. Every use compares `rva == loaded T` and the class of a linked
word. The CPU's release-before-reuse ordering guarantees live ownership;
its generation guard guarantees current translation validity. Death clears
the owning CPU's ring before word reuse. Generation changes unlink words and
tables before the next launch. Address equality alone never implies a hit.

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

`JRCXZ`, `LOOP*`, far `JMP`/`CALL`/`RET`, 16-bit operand-size forms, and any
block with chaining off for the launch: single-step, `RF`, interrupt shadow,
DR7 breakpoints, `CR0.EM|TS` (`limits.2`, `src/cpu.rs:768-775`), blocks with
deferred AVX preparation, and a launch whose SIMD state differs from the
target's bank.

### Invalidation

Every row reuses an existing trigger; the new state is cleared where words
already are.

| Event | Trigger today | Target table | RAS |
|---|---|---|---|
| Guest write to a code frame by this CPU | helper `cut_chain_on_code_write` zeroes fuel; code epoch moves | chain leaves at the next edge (every new edge takes fuel); next dispatcher entry unlinks all | words unlinked with the rest |
| Peer CPU's code write | code epoch, seen at this CPU's next dispatcher entry | unlink-all there | same |
| Unmap, `mprotect` dropping exec, CR3/`exec`/COW of code | TLB `flush_generation` / code epoch move; retirement served at block entry | unlink-all | same |
| CPL, SMAP, AC change | TLB tag bits in the generation | unlink-all | same |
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
  slice 3 adds an assertion that `CPUID.(7,0):ECX[7]` is clear, so a future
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
`ras_hits`, `ras_misses`, `table_hits`, `table_misses`. On A64:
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
the RAS contribution in slice 5. Instrumented census runs are separate from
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

Load: the kick, interrupt and peer-write witnesses run 10 of 10 under
`CARRICK_ALLOW_LOAD=1` before review.

## Landing slices

Each is one PR against `main`, `Seam: C2`, "Part of #3863".

1. **Census classes and the share gate.** New x86 work counters, the
   `--max-work-share` option, the red cost fixture (expected-red until slice
   3; landed with the gate in report-only mode, no new exclusion). Soft x86
   and soft A64 (counters only).
2. **Move `LinkBank` into `carrick-softmmu` as `TargetTable`.** Pure
   consolidation: A64's `LinkBank` and `NativeLink` are deleted, A64 uses the
   shared type, layout pinned by literals, seal and compile-fail doctests;
   the table's unit tests live in `carrick-softmmu`. Reaches soft A64 now and
   is the only table soft x86 will use. Witnessed on hosted arm64.
3. **x86 `RET` through the RAS and the table.** Direct calls push; returns
   probe. The correctness rows for returns, the dead-call-block row, the
   kick row, `CARRICK_SOFT_JIT_INDIRECT=0`. Any return-specific cost bound
   that turns green becomes enforcing here, with red and green evidence.
4. **x86 `JMP r/m64` and `CALL r/m64` through the table.** Indirect calls
   push; the dispatcher pushes on a resolver call. The `longjmp`, SMC, unmap
   and `switch` rows. Each remaining cost bound becomes enforcing here when
   it first turns green, with red and green evidence.
5. **Measure and decide the RAS.** The paired A/B on the rows above. If the
   RAS does not beat the table alone, delete it; if it does and A64's 64
   records collide on the same rows, port the RAS to A64 through the shared
   type (`BL`/`BLR` push, `RET` probes it first).

Backends reached: soft x86 (slices 1, 3, 4), soft AArch64 (slices 1, 2, and
5 if measured). KVM, HVF, bhyve and NVMM run guest code natively and have no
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

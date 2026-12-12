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

Line numbers are at `f3870e0c2`.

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

`carrick-softmmu::block_cache::TargetTable<O, const BITS: u32>` replaces
`LinkBank`:

- `TargetRecord { tag: u64, entry: u64 }`, `#[repr(C)]`, size 16, `tag` at
  0, `entry` at 8. Both emitters address it, so the layout is pinned with
  literal size, alignment and offsets (not `size_of::<Self>()`), on both
  image ABIs. An empty record is `{0, 0}`; a hit needs the tag to match *and*
  the entry to be non-zero, so a target of 0 never hits an empty record (the
  A64 tail already checks both: `mismatch` and `empty`, `translate.rs:1029-1033`, `:1061-1067`).
- `owners: [Option<O>; 1 << BITS]`: A64 keeps `O = Arc<ResidentBlock<HostCode>>`
  (the pin). x86 blocks are not reference counted, so x86 uses the
  `BlockChain` rule instead: a block records the records linked to it and
  clears them with `unlink_if(index, entry)` when it dies (`O = ()`).
- `link(index, tag, entry, owner)`, `unlink_where(|owner| ..)` (A64's
  per-frame unlink), `unlink_if(index, entry)`, `unlink_all()`. Like
  `ChainSlots`, unlink-all walks a list of the indices linked since the last
  unlink-all, not the whole table.
- The index function is ISA mechanics and stays with each ISA, behind a
  sealed `TargetIndex` trait implemented by the ISA crate, so the Rust side
  and the emitted hash cannot drift: A64 keeps `frame::chain_slot`
  (`BITS = 6`); x86 uses `RIP[15:0]` (`BITS = 16`), because the x86 tail must
  leave the guest flags alone and `MOVZX r32, r16` is the cheapest flag-free
  extraction. 64 Ki records are 1 MiB of reserved, lazily touched memory per
  SIMD bank per vCPU.
- Constructors and mutators are crate-private to the owner through the
  `alias_registry` seal pattern (`O::Seal` carrier-private), so a foreign key
  or owner type cannot instantiate a table (#3503 rule; compile-fail doctests
  with pinned codes).

**Invariant T.** Under one chain generation, a non-empty record `(R, E)`
means `E` is the chained entry of the resident block keyed
`(R, current limits)`, validated by the dispatcher under that generation,
and of the record's SIMD bank. The dispatcher is the only writer and links
a record only to the block it just validated (as `src/cpu.rs:945-957` does
for words). Unlink-all on any generation change and `unlink_if` on block
death keep it.

### 2. The x86 return-address stack

A ring of 256 entries `{ rva: u64, word: u64 }` in `SoftCpuContext`, with a
byte-wide top index (`LEA` then `MOVZX r32, r8` wraps it without touching the
flags). 4 KiB per vCPU.

- **Return words.** Each translated call site (direct `CALL rel32`, and
  `CALL r/m64` once slice 4 lands) allocates one `ChainSlots` word, its
  *return word*, owned by the call's `BlockChain` like its exit words. A call
  block has one chained exit, so `CHAIN_SLOTS = 2 * X86_RESIDENT_BLOCKS`
  already covers it; no capacity changes.
- **Push.** After the inline return-address store and `LEA RSP,[RSP-8]`
  commit, the call pushes `{rva = return_va, word}`. The emitter pushes only
  when `return_va` is canonical.
- **Return.** A `RET` / `RET imm16` with 64-bit operand size:
  1. Load `T = [RSP]` through the block's soft-TLB probe into the context's
     chain-target word (the inline `POP` load; a fault or AC check takes the
     cold path with RSP and RIP unchanged).
  2. Pop the RAS top `{rva, word}`. If `word != 0` and `rva == T`: commit
     `RSP += 8 + imm16` (`LEA`), store `RIP = T` and the chain site `word`,
     and run the existing chain tail (fuel, attention, `jmp [word]`).
  3. Otherwise probe the target table at `index(T)`. On a hit: commit, store
     `RIP = T`, run the fuel/attention tail, jump to `entry`.
  4. Otherwise exit `EXIT_REASON_CFLOW` **with nothing committed**: the
     dispatcher runs `resolve_cflow` exactly as today (its re-read of `[RSP]`
     is the instruction executing then; nothing retired).
- Equality tests are flag-free: `NOT T; LEA rcx,[T' + rva + 1]` is
  `rva - T`, then `JRCXZ`.
- **Linking.** A return word starts unlinked, so the first hit jumps to the
  exit trampoline with `RIP = T` committed and the chain site set: a plain
  exit, which the dispatcher links on its next entry to the block at `T`
  (the existing `chain_site` path). A step-3 or step-4 exit tells the
  dispatcher, through a new `ChainSite::Table(bank)` value, to link
  `index(T)` to the block it validates next.

**Invariant R.** A non-empty RAS entry names a word owned by a live block,
and that word, when linked, names the block at that call site's `return_va`
(it is only ever linked to a block keyed there). Its owner's death would
release the word for reuse by a site with another `return_va`, so **every
release of a return word clears the RAS** before the next launch (a
dispatcher-side flag set in `BlockChain::drop`; blocks die only in the
dispatcher, on insert, eviction or `clear`). A generation change does not
need to clear it: unlink-all resets the words, and a word relinked under the
new generation names `block(return_va)` again.

### 3. Indirect `JMP` and `CALL`

`JMP r/m64` and `CALL r/m64` with 64-bit operand size:

1. Compute `T` (a register read, or a load through the soft-TLB probe for a
   memory operand; a fault takes the cold path with nothing committed).
2. Probe the target table. On a miss, exit `EXIT_REASON_CFLOW` with nothing
   committed (today's path).
3. On a hit, `CALL` first does the inline return-address store (fault-precise
   as in #3888) and the RAS push. Then store `RIP = T` and run the
   fuel/attention tail to `entry`.

A tag match implies `T` is a canonical block start, so the hit path needs no
canonical check: a non-canonical `T` always misses and `resolve_cflow`
raises `#GP` with RSP unchanged, as today. When the dispatcher resolves an
indirect `CALL` on a miss, it pushes the RAS entry itself, so the matching
return can still hit.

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

A peer's write reaches this CPU after at most `CHAIN_QUANTUM` blocks. That is
what direct chaining already allows and what the architecture allows: the
SDM (Vol. 3A §8.1.3) requires the executing processor to run a serializing
instruction before it is guaranteed to see cross-modified code, and every
serializing instruction (`CPUID`, `IRETQ`, `MOV CR*`, `WRMSR`) is a sensitive
exit to the dispatcher.

### Stack switches, signals, `longjmp`, exceptions

The RAS is a hint keyed by the loaded target, so an unbalanced stack costs
misses, never a wrong branch:

- **`longjmp`, C++ and Python unwinding, Go `gogo`:** the target is reached
  by `JMP r64` (table) after RSP is reloaded. Later returns pop entries for
  frames that no longer exist; `rva != T`, so they fall to the table. No
  resynchronisation is attempted; the census counts mismatches.
- **Stack switched under the predictor** (guest thread switch in the
  Carrick kernel, `swapcontext`, goroutine switch, a return address
  rewritten on the stack): the comparison is against the value actually
  loaded from the current `[RSP]`, so a rewritten or switched stack misses.
- **Signals:** delivery and `rt_sigreturn` run in Carrick's guest kernel and
  leave through `IRETQ`, a sensitive exit. The handler's `RET` to
  `sa_restorer` misses the RAS (no matching call) and resolves through the
  table or the resolver.
- **Deep recursion beyond 256 frames:** the ring wraps and overwrites the
  oldest entries; the deep returns miss and take the table.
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
- Faults happen before any commit and from the same probes and cold paths as
  inline `POP`/`CALL`. A non-canonical `T` never hits.
- A miss exits with nothing committed, to the unchanged resolver.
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

**Rows.** CPython compute (json + re loop), `python3 -c "import abc,json,re,decimal,collections,asyncio"`,
`cpython-fnmatch`, `gofmt -l` over fmt/strings/bytes, `go version`; the
#3935 commands with `CARRICK_SOFT_CENSUS=<file>`.

**A/B.** Paired and interleaved on one host: base, head, base, head, 5
pairs per row, the same binary for both halves with `CARRICK_SOFT_JIT_CHAIN=0`
as the A64 control and a new exact `CARRICK_SOFT_JIT_INDIRECT=0` for the x86
change alone (base = head binary with the opt-out, so only the mechanism
differs; a separate main-binary pair confirms the opt-out matches main).
Under `CARRICK_ALLOW_LOAD=1` for the correctness rows; the timed pairs on an
otherwise idle worker VM, stated as "suggests" if not interleaved.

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

| Claim | Witness (red first) | Mutant that must turn it red |
|---|---|---|
| a return to a rewritten address goes to the new address | call `f`; `f` stores `L2` over its own return slot and returns; assert RIP reaches `L2`, the RAS hit counter did not move for that return | trust the RAS (skip `rva == T`) → runs `L1` |
| a stack switched under the predictor is followed | call `f`; `f` loads RSP from a second stack whose top holds `L3` and returns; then 1,000 returns on the original stack | take the RAS `rva` as the target without loading `[RSP]` → returns to the first stack's caller |
| `longjmp` across frames then returns | 3 nested calls, `JMP r64` to a saved context two frames up, then returns; state equals opt-out run | skip the table's tag compare → wrong block |
| self-modifying code at a cached target | indirect `JMP rax` to `T` until linked in the table (`table_hits > 0`); rewrite `T` from the same CPU; jump again; the new code runs. Second form: a peer vCPU writes `T`, the first runs `CPUID` then jumps | drop the target table from `unlink_all_chains` → old code runs |
| unmap / `mprotect` of a linked target | link a `RET` target; `munmap` (CLI) or `INVLPG`+PTE clear (SoftMachine) its page; return faults at `T` with RSP unchanged | drop the table unlink on a `flush_generation` move → runs the stale block |
| a dead call block cannot misdirect a return | resident-block budget at its minimum: call, evict the call block, refill its words with another call site, return | do not clear the RAS on return-word release → runs the other site's continuation |
| non-canonical `RET`/`JMP r64` target raises `#GP` with RSP unchanged (negative) | `[RSP] = 0x8000_0000_0000_0000`, `RET`; `JMP` to the same | commit RSP before the probe → RSP moved |
| a faulting `RET` load leaves RSP and RIP | RSP on an unmapped page | commit before load → RSP moved |
| a target of 0 never hits an empty record (negative) | `JMP` to a mapped block at VA 0 at CPL0 with an empty table: dispatcher path, correct block | drop the empty-entry check → jumps to address 0 of the host |
| kick and interrupt end a hot return loop | a recursion loop at chain fuel `u64::MAX`; kick and inject from a second thread (as `:3394`) | skip the attention check on the RAS/table tail → hangs to the test bound |
| accounting equal on and off | recursion and `JMP r64` loop: retired blocks, `IA32_TSC`-visible counters and output equal with the opt-out | count a table edge twice → unequal |
| SIMD bank split | integer `RET` into a vector block and back | one bank for both → vector state lost |
| A64 behaviour unchanged by the move | `boot_probe.rs::indirect_call_and_direct_back_edge_share_a_resident_chain`, `::guest_store_unlinks_a_chained_to_code_frame` on hosted arm64 | per-frame unlink a no-op → red |

**Cost witness.** A census share gate: `carrick debug soft-census` gains
`--max-work-share <counter>=<pct>` (share of `blocks`), and a unit-sized
fixture (recursive `fib` with an indirect call per level, and a `switch`
through `JMP [table]`) runs under `carrick run --vcpu soft` with
`cflow_resolutions ≤ 1 %` and `dispatches ≤ 5 %` of blocks. It is red on
main (about 50 % and 50 %). Mutant: emit `RET` as a resolver exit → red.
The suite workflow patch from #3946 gains the CPython-compute gate once the
A/B shows the expected shares.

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
   kick row, `CARRICK_SOFT_JIT_INDIRECT=0`. The cost fixture's return half
   goes green.
4. **x86 `JMP r/m64` and `CALL r/m64` through the table.** Indirect calls
   push; the dispatcher pushes on a resolver call. The `longjmp`, SMC, unmap
   and `switch` rows. The cost gate goes fully green and becomes enforcing.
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

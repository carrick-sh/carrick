# Reuse: what comes over from the old carrick, and what it costs

Part of #4395. Everything here was read at `main@0dca8939e7` (2026-12-22). Paths are under `crates/` unless they start with another folder. Nothing was built or run. Where I conclude something the code doesn't state, I write **Inferred**.

## The short answer

- **About 35,000 lines come over, out of 805,000 (4%), before cutting.** Nearly all of it is the two soft CPU engines and the soft memory layer they share. The rest is small: CPUID and segment tables, two page-table walkers, the HVF interrupt-controller setup, image pull, and a model checker.
- **The x86-64 soft CPU is a real, separable leaf.** It runs several CPUs in parallel today.
- **The arm64 soft CPU is separable, but it can't run two CPUs at once.** The charter wants several CPUs on every backend from the first day, so this is the largest gap in the reuse plan.
- **Both soft CPUs only run a guest of the host's own instruction set.** The arm64 one runs only on Linux arm64. Neither runs on a Mac.
- **Both are slow.** The old stack on soft x86-64 runs CPython about 15 times slower than the same stack on KVM.
- **Write the KVM and HVF bindings new.** The clean part of each is a few hundred lines, buried in the old executor, and the KVM file has a clean-room problem.
- **Don't import the ABI crate whole.** Its record of where the numbers came from is mixed. Take constants as a slice needs them, and check each against an independent source.
- **The test programs are the best value.** But only 20 of 564 have a result recorded on native amd64 with its origin.

---

## 1. The map

**How it was measured.** Lines are non-blank, non-comment Rust, without tests, counted by a script that blanks comments and removes `#[cfg(test)]` items and test files. Expect a few percent of error where test helpers sit behind a feature flag. "Tests" counts `#[test]`. "`unsafe`" counts uses in non-test code.

**Verdicts.** *As is*; *Trim* (import part of it, after cutting); *Reference* (read it, copy nothing unless the note says so); *Leave*. One crate comes as is, 11 are trimmed, 9 are reference and 46 stay behind.

| Crate | Verdict | Lines | Tests | `unsafe` | `no_std` | carrick deps | Why, and what is baked in |
|---|---|---:|---:|---:|---|---:|---|
| `host-jit` | As is | 536 | 10 | 31 | no | 0 | See 2.1. No carrick dependencies. |
| `abi` | Trim | 5,740 | 29 | 0 | yes | 1 | See 2.4. Also holds `HostUid` beside `NsUid` (`lib.rs:2397,2457`) and policy types; those stay behind. |
| `image` | Trim | 1,454 | 45 | 0 | no | 1 | See 2.5. |
| `mmu-core` | Trim | 11,863 | 345 | 90 | yes | 1 | See 2.3. About 1,290 of the lines: the two hardware walkers. |
| `model` | Trim | 2,048 | 143 | 0 | yes | 0 | See 2.6. The explorer (about 1,800) has no dependencies. The protocol models stay behind. Needs an owner yes. |
| `softcpu-aarch64` | Trim | 9,169 | 251 | 0 | yes | 4 | See 2.1. The arm64 engine. `forbid(unsafe_code)`. |
| `softcpu-aarch64-host` | Trim | 14,216 | 291 | 173 | no | 17 | See 2.1. Only `src/lib.rs` (438), the native launcher. The other 13,800 lines are the old carrier. |
| `softcpu-x86` | Trim | 11,648 | 329 | 60 | no | 3 | See 2.1. The x86-64 engine. |
| `softmmu` | Trim | 6,223 | 110 | 30 | yes | 4 | See 2.1. Soft TLB, block cache, RAM placement, cross-CPU invalidation. |
| `spec` | Trim | 776 | 27 | 0 | no | 2 | Image reference, config and error types only (about 250). The rest is the old run spec. |
| `syscall-abi` | Trim | 2,627 | 22 | 0 | yes | 1 | With `carrick-abi`. Leave the `CARRICK_PRIVATE_X86_*` numbers and the x86-to-arm64 remap. |
| `x86` | Trim | 6,186 | 79 | 37 | no | 12 | Only `cpuid.rs` (614) and `segments.rs` (280). The rest is the old engine. |
| `conformance` | Reference | 10,210 | 272 | 4 | no | 3 | See 2.7. Read `engine.rs` stall classes and `verdict.rs`; write a small runner. |
| `el1` | Reference | 11,051 | 184 | 162 | guest build only | 9 | Vector, entry and user-copy fixup code for both ISAs. Read it for what the hardware needs; it is tied to the old zone. |
| `el1-image` | Reference | 606 | 46 | 0 | no | 1 | `frame_budget.rs` checks kernel stack use from the built image. Good idea, worth rebuilding on day one. |
| `embed` | Reference | 6,256 | 360 | 14 | no | 14 | Public API shape for the embedding design. No code. |
| `vfs` | Reference | 20,427 | 378 | 466 | no | 8 | Read `rootfs.rs` for layer and whiteout rules and its tests. 466 `unsafe` uses, tied to the old file backends. |
| `vmm-hvf` | Reference | 55,563 | 758 | 530 | no | 21 | See 2.2. Take `gic.rs` (481) after trimming and `tests/hvf_adapter_facts.rs` (572). Nothing else. |
| `vmm-kvm` | Reference | 7,044 | 613 | 97 | no | 21 | See 2.2. Write the binding new. See also the provenance flag in section 3. |
| `vmm-soft` | Reference | 2,226 | 72 | 10 | no | 10 | Shows how `SoftMachine` is driven with several CPUs. Carrier code is old. |
| `x86-carrier` | Reference | 2,082 | 18 | 63 | guest build only | 8 | Long-mode entry and IDT stubs, to read beside the Intel manual. |
| `aarch64` | Leave | 27,134 | 336 | 213 | no | 14 | Host-owned executor for arm64: alias registry, custody, fork crossing. 84 fatal call sites. |
| `capture` | Leave | 205 | 8 | 0 | no | 0 | Root-run bpftrace front for old worker VMs. |
| `cli` | Leave | 22,727 | 739 | 64 | n/a | 25 | Old embedder. The arm64 instruction census (`debug_a64_census.rs`, 746 lines) is worth reading when the new image exists. |
| `conformance-contract` | Leave | 3,795 | 115 | 0 | no | 2 | Contract registry and personality-boundary scanner for the old tree. |
| `conformance-next` | Leave | 149 | 137 | 0 | no | 4 | Boots old carriers through `carrick-embed`. The programs it runs come over, the harness does not. |
| `coordinator` | Leave | 261 | 3 | 3 | no | 0 | Host-wide campaign lock for the old test lanes. |
| `core` | Leave | 21,246 | 356 | 130 | yes | 4 | Old memory, lifecycle and wait owners. One file comes over with the soft MMU: `mm/retirement/invalidation.rs` (512). |
| `core-abi` | Leave | 15,683 | 179 | 60 | yes | 3 | Host/guest shared records. One file comes over with it: `mm/served.rs` (313). |
| `cpl0-build-inputs` | Leave | 166 | 4 | 0 | no | 0 | Rebuild list for the old ring image. |
| `el1-abi` | Leave | 19,517 | 281 | 171 | yes | 12 | The shared host/guest memory layout. This is the two-owner boundary itself. |
| `el1-control-abi` | Leave | 3 | 0 | 0 | yes | 0 | Three test syscall numbers. |
| `el1-linux` | Leave | 49,528 | 1,613 | 200 | guest build only | 15 | Old Linux personality plus process owner. 1,613 tests describe behaviour; use them as a list of cases. |
| `engine` | Leave | 508 | 34 | 0 | no | 6 | Lowers a run request into the old `RunSpec`. |
| `fatal` | Leave | 220 | 8 | 12 | no | 0 | The fatal macro. See section 4. |
| `fd-core` | Leave | 5,788 | 95 | 0 | yes | 2 | Descriptor tables decide process behaviour: written new. |
| `guest-arch` | Leave | 1,591 | 9 | 7 | yes | 0 | Take the idea of typed addresses, not the crate: it also holds `CanonicalNr` (Linux numbers, `lib.rs:68`), slots and lifecycle types. |
| `guest-mem` | Leave | 2,412 | 61 | 7 | no | 3 | Host view of guest process memory. |
| `hal` | Leave | 18,332 | 426 | 74 | no | 15 | Traits for the old executor (`fork_stock.rs` alone is 5,077 lines). Read `posix_signal_kick.rs` (168) for the KVM kick race. |
| `host` | Leave | 3,674 | 88 | 117 | no | 3 | Darwin and BSD process helpers for a design where guests were host processes. |
| `host-bsd` | Leave | 844 | 21 | 7 | no | 5 | kqueue glue for the old event traits. |
| `host-linux` | Leave | 421 | 5 | 28 | no | 2 | epoll glue for the old event traits. |
| `inotify-core` | Leave | 372 | 10 | 0 | yes | 0 | Guest object, written new when needed. |
| `investigation` | Leave | 1,423 | 13 | 0 | no | 2 | Old workflow tooling. |
| `kernel` | Leave | 199,922 | 3,803 | 794 | no | 29 | The old host-side kernel. Its tests and issues are evidence. See section 3 before anyone reads it for the new personality. |
| `kernel-arena` | Leave | 1,110 | 32 | 9 | no | 0 | Shared memory between host processes; the new design has none. |
| `kernel-example` | Leave | 7,165 | 360 | 21 | no | 9 | Example backend for the old kernel. |
| `mem` | Leave | 8,501 | 229 | 4 | no | 7 | Old guest layout (`LINUX_*` addresses). `elf.rs` (503) is `std` and uses `goblin`; a `no_std` loader is quicker to write. |
| `observability` | Leave | 8,666 | 93 | 15 | no | 3 | 6,167 lines of probes named after old mechanisms. |
| `personality-api` | Leave | 29 | 0 | 0 | yes | 3 | 29 lines over the old core. |
| `personality-linux` | Leave | 14,760 | 299 | 0 | yes | 10 | Decides Linux behaviour over old records. |
| `pipe-core` | Leave | 718 | 30 | 0 | yes | 0 | Tidy, dependency-free, but pipes are core behaviour: written new. |
| `portable` | Leave | 1,141 | 29 | 95 | no | 0 | libc differences for old call sites. |
| `runtime` | Leave | 55,603 | 1,228 | 122 | no | 36 | The old executor. |
| `sched-core` | Leave | 21,102 | 452 | 38 | yes | 1 | Old zone tables and run queues. |
| `signal-core` | Leave | 1,144 | 14 | 1 | yes | 1 | Signal state and policy: written new. |
| `signal-linux` | Leave | 1,110 | 67 | 18 | no | 3 | Host-side pending-signal store. |
| `test-support` | Leave | 816 | 19 | 26 | no | 3 | Helpers for old carriers. |
| `thread` | Leave | 2,769 | 92 | 11 | no | 5 | Host thread registry and futex parking. |
| `time-core` | Leave | 249 | 0 | 0 | yes | 1 | Clock discipline, needed late. |
| `timer-core` | Leave | 885 | 44 | 0 | yes | 0 | Timer slots: written new. |
| `vmm-bhyve` | Leave | 4,092 | 52 | 79 | no | 11 | Not a charter backend. |
| `vmm-nvmm` | Leave | 1,881 | 11 | 59 | no | 10 | Not a charter backend. |
| `x86-cpl0` | Leave | 8,618 | 42 | 114 | guest build only | 13 | Old ring image. |
| `x86-cpl0-host` | Leave | 18,822 | 198 | 207 | no | 15 | Host half of the old x86 carrier. |
| `xtask` | Leave | 63,376 | 1,513 | 158 | no | 5 | Gates, censuses and CI for the old tree. |
| `zeroed-pages` | Leave | 142 | 4 | 16 | no | 0 | 142 lines of test backing. |

### Outside `crates/`

| Part | Verdict | What it is |
|---|---|---|
| `fixtures/stop-continue-matrix` | As is | 66 small static C programs for stop, continue and signals during blocking waits. 3,941 lines. Native arm64 results, three identical runs per row, with the origin recorded. The amd64 results are from Docker and marked provisional. The best fixture set in the repo. |
| `conformance-probes` | Trim | 564 static programs, 74,400 lines, `libc` only. Take them one at a time (2.7). |
| `crates/carrick-cli/tests/probe-oracle` | Reference | Recorded outputs: 483 arm64 musl, 275 amd64 musl, 20 native amd64. Re-record them (2.7). |
| `scripts/conformance/oracle-cache.jsonl` | Leave | 11,484 parsed Docker results for LTP, CPython, Go and Node. No kernel version in any row. Useful much later. |
| `fixtures/embed-*`, `mn-probes`, `pt-barrier`, `linux-aarch64-hello` | Leave | Written for old mechanisms. `embed-icache-reuse` also has a provenance flag (section 3). |
| `crates/carrick-vmm-kvm/tests/fixtures` | Reference | 136 programs in assembly and C, many of them race tests, named after old mechanisms. The lessons part should choose from these. |
| `conformance-contracts`, `scripts/mutants`, `scripts/dtrace` (267 scripts), other `scripts/` | Leave | All name old functions or old lanes. |
| `scripts/build-signed.sh`, `scripts/entitlements.plist` | Reference | The macOS signing recipe. Rewrite as a few lines. |
| `docs/design/hvf-adapter-facts-l7a.md` | As is | What HVF really does, measured (2.2). Bring it with its tests. |

---

## 2. The real seam of each import

### 2.1 The soft CPUs

**Answers to the direct questions.**

| Question | x86-64 (`softcpu-x86`) | arm64 (`softcpu-aarch64` + launcher) |
|---|---|---|
| Separable from the zone, seat and lifecycle code? | **Yes.** `SoftMachine<M: SoftMmuMemory>` (`softcpu-x86/src/machine.rs:61`) needs guest RAM, a CPUID view and a clock. Nothing else. | **Yes for the engine:** it names no kernel type. Its memory provider isn't separable: `softcpu-aarch64-host/src/facade.rs` (6,862 lines) imports the old kernel, HAL and custody types (`facade.rs:25-79`). |
| More than one CPU? | **Yes, in parallel.** `vmm-soft/tests/soft_siblings.rs:581` runs two threads on two CPUs. There are 64 seats (`core-abi/src/mm/served.rs:18`). | **No.** `per_vm_vcpu_max` returns 1 (`facade.rs:97-106`, #3649). Extra seats take turns holding one lock on all guest RAM (`softmmu/src/arbiter.rs:29-46`, `facade.rs:4135`). |
| Host needed | x86-64 Linux. The code also allows FreeBSD. macOS has no code arena (`host-jit/src/arena.rs:481`). | arm64 Linux only (`softcpu-aarch64-host/src/lib.rs:8`). macOS is refused (`host-jit/src/publish.rs:5-8`). |
| How it works | Copies guest instructions into host code and checks memory through an inline soft TLB. There is no interpreter. | The same. The guest runs in the host's own registers. |
| Coverage | x86-64-v3: SSE to SSE4.2, AVX2, BMI, FMA, AES, x87 (`decode.rs:484`, `avx.rs:139`). Allow-listed: anything unknown raises #UD in the guest. | Baseline A64, FP, NEON and CRC32. User code gets **no LSE atomics, AES or SHA** (`cpu_profile.rs:12-19`). Kernel code may use LSE. Unknown words are undefined. |
| Tests | 329: 153 instruction, 91 APIC and timer, 23 exception delivery | 251, with `forbid(unsafe_code)` in the engine |
| Age | First commit 2026-10-17; 70 of 165 commits are fixes | First commit 2026-11-16; 54 of 212 are fixes, including atomics fixes on 12-16 and 12-17 |

**How fast?** These are ratios for the whole old stack against Docker, on hosted runners (run 51024801259, posted on #3948). They aren't the engine alone. Comparing soft with KVM on the same stack is the fairest reading.

| Median time against Docker | KVM x86-64 | Soft x86-64 | Soft arm64 |
|---|---:|---:|---:|
| Go suite (194 rows) | 43x | 79x | 12x |
| CPython suite (438 rows) | 7.0x | 105x | 58x |
| CPython rows passing | 366 | 360 | 317 |

- **x86-64:** a CPython compute loop took 16.9 s, against 0.79 s on KVM (#3935, single runs, so this only suggests a ratio). Returns and indirect branches leave translated code every time. The dispatcher that handles them takes about half the time. The fix is designed (`docs/design/soft-x86-indirect-branch.md`) but not built. AVX instructions run one at a time through a Rust helper.
- **arm64:** 2.0 to 2.4 ns per guest instruction on Go's crypto tests, 30 to 41 times slower than native (#4171). Each trip through the dispatcher costs about 0.9 µs, by a fit over seven rows.
- **Correctness is close to KVM; speed isn't.** That is the honest price of these engines.

**What comes over**

| Piece | Lines | Cut |
|---|---:|---|
| `softmmu` | 6,223 | `arbiter.rs`; `OwnerGeneration` and extent custody in `walker.rs` and `domains.rs`; env switches; the per-site census (`slow_path.rs`), which does a map lookup on every memory exit when it is on |
| Cross-CPU invalidation: `core/src/mm/retirement/invalidation.rs` and `core-abi/src/mm/served.rs` | 825 | The process-wide counter it draws ids from (`invalidation.rs:58`). Its loom models come too. |
| `host-jit` | 536 | Nothing. Code pages are never writable and executable at once. |
| `softcpu-x86` | 11,648 | About 25 public counters. The API becomes `new`, `run`, `kicker`. |
| `x86/src/cpuid.rs`, `segments.rs` | 894 | Nothing in the first. It pins one guest CPU model for KVM and soft alike, which the machine layer needs. |
| `softcpu-aarch64` | 9,169 | Hand-off tenure (`dispatch.rs:160-300`); the Linux HWCAP dependency; `#[doc(hidden)]` trait methods |
| `softcpu-aarch64-host/src/lib.rs` | 438 | Four env switches (`lib.rs:192-199`) |

`OwnerGeneration` is dead weight: the old x86 soft carrier uses one constant for every slot (`vmm-soft/src/memory.rs:34-35`).

**The surface I'd import behind.** One RAM type serves both engines, and it replaces the old carrier memory on both sides.

```rust
#![no_std]                       // soft-mem, from carrick-softmmu
extern crate alloc;

/// All guest RAM, in one host reservation: host address = base + gpa.
/// It never moves, and spans are fixed for the life of the machine.
pub struct GuestRam { /* base, spans, code pages, one served-table row per CPU */ }

impl GuestRam {
    /// # Safety
    /// `base..base + len` stays mapped, shared and read/write until drop,
    /// and nothing else in the process holds a reference into it.
    pub unsafe fn new(base: NonNull<u8>, spans: &[Span]) -> Result<Self, BadSpan>;

    /// The only way the host changes guest bytes once a CPU exists. It drops
    /// translated code and exclusive reservations that cover them.
    pub fn write(&self, at: Gpa, bytes: &[u8]) -> Result<(), OutsideRam>;
    pub fn read(&self, at: Gpa, out: &mut [u8]) -> Result<(), OutsideRam>;

    /// One seat per CPU. A second claim is refused; dropping the seat frees it.
    pub fn seat(self: &Arc<Self>, cpu: CpuIndex) -> Result<Seat, SeatTaken>;
}

/// One CPU's right to cache translations. Not `Send`, not `Clone`.
pub struct Seat { ram: Arc<GuestRam>, cpu: CpuIndex, _one_thread: PhantomData<*mut ()> }
```

```rust
pub struct SoftX86 { /* engine + Seat, so it is not `Send` */ }

impl SoftX86 {
    pub fn new(seat: Seat, bus: Arc<ApicBus>, model: CpuModel) -> Result<Self, SoftError>;
    pub fn run(&mut self) -> SoftExit;
    pub fn kicker(&self) -> Kicker;          // `Clone + Send + Sync`; can only kick
}

pub enum SoftExit {
    Doorbell { port: u16, value: u32 },
    Idle { wake_at: Option<CounterTick> },   // HLT or WFI with nothing pending
    Kicked,
    /// The engine can't go on. Never reported to the guest as a fault.
    Broken(SoftBroken),
}
```

What the types rule out: a CPU used from two threads, a host write that leaves stale translated code, two CPUs sharing a seat, and an engine failure delivered to the guest as a page fault. The last one happened: the soft MMU refused a frame and told the guest its page wasn't present (#4247).

**A seat's states** (this is existing, tested behaviour in `softmmu/src/retirement.rs`):

| State | Leaves on | Owner | Who wakes it |
|---|---|---|---|
| Parked: holds no translations it may use | `run` enters, and settles any debt first | the CPU's thread | the caller of `run` |
| Running, no debt | a peer unmaps or revokes a page, or `run` returns | the CPU's thread | a kick |
| Running, in debt | its next return to the dispatcher, at most 256 chained blocks away: flush, then record it as served | the CPU's thread | not needed; it can't enter another chain without paying |
| Terminal: ids ran out | never | nobody | every CPU returns `Broken` |

A retirement completes when every running seat has paid. A parked seat is never waited on.

**One thing in this path breaks the new rules.** `mark_code_page_for` spins until peers have paid (`walker.rs:1214-1234`). It is bounded by one chain of blocks (256), but it is a spin. Return a pending value instead, and let the dispatcher finish it at its own next boundary.

**Making arm64 run on several CPUs: new work, about 1,000 to 1,500 lines.**

1. **RAM shared by reference.** `GuestMemory` takes `&mut self`, so give each CPU a small handle over `Arc<GuestRam>`. All guest accesses become atomic or raw copies.
2. **Broadcast TLB invalidation.** Today `TLBI ...IS` only advances a counter that other CPUs read at the start of a run (`dispatch.rs:1003-1008`, `2121`), and `DSB` is copied through without waiting (`translate.rs:103`). On real hardware the `DSB` waits for the other CPUs. The served table above already does this for x86-64, so use it.
3. **Exclusives.** The inline store path checks only the storing CPU's own monitor (`dispatch.rs:1725`). **Inferred:** with two CPUs running at once, a plain store on one would not cancel the other's `LDXR` reservation, so its `STXR` could wrongly succeed. The single lock hides this today. This is the riskiest item in the whole plan.

**Known open defects that would come with the engines**

- #3724: a two-CPU copy-on-write test spins under load, 6 of 12 runs on main. It isn't known whether the fault is in the engine or the old carrier.
- #4244: a second two-CPU case with chained blocks, rare and unattributed. #3622: the invalidation test itself races.
- #3893: the shared TSC clock misses deadlines with several CPUs. #4191: arm64 timers are only seen at the outer run boundary, up to 250,000 blocks later.
- #3949: 16-bit `LEAVE` pops the wrong size. #3906: translated code can reach 256 MiB per CPU.
- Five test ELFs in `softcpu-x86/tests/fixtures` have no source in the tree. Rebuild them from new source or drop them.

### 2.2 KVM and HVF

**Verdict: write both new. Bring the measured facts and one file.**

**KVM.** `vmm-kvm` has 7,044 lines, but by my estimate `KVM_RUN` and register access are about 600 of them, in `kvm.rs` and `kvm/run_map.rs`. The rest is the old executor:

- vCPUs are tied to guest threads, and recycled through a pool when a thread exits (`kvm.rs:749-770`).
- `KvmVcpu` carries fault slots, restore snapshots and 19 process-wide counters (`kvm.rs:119-137`).
- The arm64 lane has no interrupt controller at all, and passes syscalls out by storing to a magic address (`kvm_aarch64_engine.rs:20-24`). It can't run a guest kernel with timers and cross-CPU interrupts, so there is nothing to import for KVM on arm64.
- `kvm.rs` quotes and names Linux kernel internals (section 3).

Read these for the lesson, then write from the KVM API document and `kvm-ioctls`:

- A kick from another thread writes `immediate_exit` while `kvm-ioctls` holds a `&mut` over the same page. That is undefined behaviour, and `run_map.rs:1-21` explains the way round it.
- KVM reports exits nobody asked for, such as a debugger attaching. Re-enter; don't call it a kick.
- After an I/O exit, KVM finishes the instruction on the next run. Read the program counter only after that.
- x86-64 needs an in-kernel LAPIC before the first vCPU, and secondary CPUs must be set runnable by hand.

**HVF.** `vmm-hvf` is 55,563 lines with 242 fatal call sites. The hypervisor calls themselves already live in a third-party crate, `applevisor-sys`. Take two things:

- **`gic.rs`** (481 lines): creates Apple's interrupt controller and sets it up per CPU. It has four small ties to the old tree: `Mpidr`, `TrapError`, the address constants and the interrupt numbers. Cut the env switch, the non-GIC mode and the vtimer probe. About 250 lines remain.
- **`tests/hvf_adapter_facts.rs`** (8 tests, 572 lines) with its write-up. These drive bare HVF and prove, on an M4, what the machine layer needs:
  - a kick sent while the CPU is outside a run is owed to the next run, and several merge into one;
  - run and destroy work only on the creating thread, but register reads and writes from another thread silently succeed;
  - destroying a CPU frees its slot at once; the limit is 64;
  - `WFI` parks inside HVF without using host CPU when the GIC exists, and exits to the host when it doesn't.

### 2.3 Page tables

**Verdict: import the two hardware walkers. Write the editing code new.**

The import is 1,291 of 11,863 lines: `aarch64/stage1_walk.rs` (472), the hardware half of `x86/descriptor_txn.rs` (403, lines 1545 to 2040), `stage1.rs`, `live_descriptor_words.rs` and `descriptor_refusal.rs`. Both walkers are `no_std`, take the root, controls and access as plain input, and return the architecture's own fault. The arm64 one refuses any setup it doesn't model instead of guessing (`stage1_walk.rs:18-25`). They have 81 tests between them, some of which cover the parts left behind.

What stays behind is most of the crate:

- **`aarch64.rs` (5,300 lines)** is a page-table manager for a host that edits a guest's live tables.
- **`descriptor_txn.rs` (both ISAs)** is a protocol for two owners: the host submits a change, the guest applies it and returns a receipt. Its own header says so (`aarch64/descriptor_txn.rs:3-18`). With one owner there is no transaction to have.
- **The spare descriptor bits** hold old ownership states: `PREPARED`, `PRIVATE`, `RETIRED`, `RELINK_STAGED` (`x86/descriptor_txn.rs:21-42`). The new kernel should choose its own, and should need far fewer.

### 2.4 ABI constants

**Verdict: use as a checklist, one slice at a time.** `carrick-abi` and `carrick-syscall-abi` hold more than 1,300 constants and about 150 structs in 8,367 lines. They have good habits worth keeping: the byte count Linux writes is part of the type, and layouts are asserted at compile time (`abi/src/lib.rs:24-60`).

**Where the numbers came from is recorded unevenly.** The x86-64 syscall table names public references and denies using kernel source (`syscall-abi/src/syscall_x86_64.rs:1-17`). The arm64 table, clocks, scheduler, socket and signal-frame values cite kernel header paths (section 3). Neither crate has a test that checks a value against an independent source such as `libc`.

**Traps:**

- arm64 numbering is called "canonical" and x86-64 is translated into it, with 14 private numbers, mostly for calls arm64 lacks (`syscall-abi/src/lib.rs:709-805`). The charter says the two are equals. Give each ISA its own table from number to a typed call.
- `HostUid` sits beside `NsUid` (`abi/src/lib.rs:2397,2457`), and policy such as `VmaForkPolicy` and `PtraceAccessMode` sits among the constants.
- `abi/src/lib.rs` is one file of 6,426 lines.

**How to import:** when a slice needs a constant or struct, copy that item only, and add a test that compares it with the `libc` crate (MIT or Apache) on a Linux host of each ISA. For values `libc` lacks, a small program prints what the native system does. That gives every number an origin we can defend.

### 2.5 Images

**Verdict: import pull and store. Write unpacking new.**

`carrick-image` (1,454 lines, no `unsafe`, 45 tests) resolves a reference, logs in, pulls, and stores layers by digest. It hands back an ordered list of layer files plus the image's run settings. It knows nothing about guests. About 250 lines of `carrick-spec` come with it.

Fix on the way in:

- **Blobs are written straight to their final name** (`image/src/lib.rs:478`), so a crash leaves a bad file under a good digest. Write to a temporary name, then rename.
- **A whole image is held in memory** during the pull (`lib.rs:452-464`). Stream it.
- **Only plain and gzip layers** are accepted; there is no zstd.
- `rmi foo:bar` removes every tag of `foo/bar` (#4368), an ambiguous id removes several images (#4369), and `prune` can delete layers a pull has just written (#4367).

It pulls in `oci-client` and 215 other crates. Keep it in its own crate, used by the CLI, so an embedder never compiles it.

**Done in #4693,** as `carrick-oci`. All of the above is mended, and each has a planted mistake. Three things differ from this plan:

- `oci-client` and its async runtime stay behind. A pull needs four kinds of HTTP request, and a small blocking client does them. That is 42 crates from outside on Linux and 46 on a Mac.
- The folders are new, so it doesn't read a store of the old carrick, and leaves its blobs alone.
- There is no login yet. #4693 says how one would come.

**Unpacking** lives in `carrick-vfs/src/rootfs.rs`: 1,736 lines tied to the old file backends, and it loses file times (#2143). Take its rules and test cases for whiteouts, and write it new against the host file interface.

### 2.6 Debugging tools

**Verdict: almost nothing comes over, with one exception.**

- **Tracing, crash reports, the lldb plugin and the zone dump** all decode old structures. Start again with about ten probes and one record of the last fatal error in guest memory.
- **The model checker comes over.** `carrick-model`'s explorer, wait ledger and mutant runner (about 1,800 lines, no dependencies) check exactly what the new design cares about: every "not now" has an owner and a waker, and no wake is lost. It gives a shortest counterexample that can be replayed. Leave its 14 protocol models behind.
- **The arm64 instruction census** is a good idea to rebuild once there is a kernel image: it proves that the soft CPU can decode every instruction in it.

### 2.7 Harness, fixtures and native results

**Verdict: take the programs, write the harness new, record the results again.**

- **The harness** (`carrick-conformance`, 10,210 lines) is built around lanes, Docker, LTP output and old carrier arguments. A new runner needs perhaps 500 lines: run the same static file natively and under carrick, compare both output streams and the exit status, and report a timeout as a hang.
- **Prefer live comparison.** On a Linux host the same file can run natively right beside carrick, so nothing needs recording. Only Macs need recorded results.
- **Recorded results are weaker than they look.** Of 564 programs, 483 have arm64 results and 275 have amd64, but those folders don't say which kernel made them. Only the native amd64 folder does, and it has 20. Record them again on native Linux for both ISAs, with kernel version and file hash. `stop-continue-matrix` shows the format.
- **One recorded result is empty**, so a crashed run matches it (`exitgroupmainthreads`, #1462). The new runner must refuse an empty expectation.
- **About 230 programs cover processes, threads, signals, futexes, pipes and terminals.** 117 have both arm64 and amd64 Docker results. The lessons part should pick 40 to 60 for the first proof.
- **About 27 programs contain arm64-only code** (text search). Equal ISAs means each needs an x86-64 twin or a reason.

---

## 3. Licences and provenance

**Third-party crates are clean.** Checked against the manifests on this host:

| Needed by | Crates | Licence |
|---|---|---|
| x86-64 engine | `iced-x86` (decoder and encoder), `lazy_static` | MIT; MIT or Apache |
| All leaves | `libc`, `bitflags`, `zerocopy` | MIT or Apache (zerocopy also BSD-2) |
| KVM | `kvm-ioctls`, `kvm-bindings`, `vmm-sys-util` | Apache or MIT; Apache; BSD-3 |
| HVF | `applevisor`, `applevisor-sys` | MIT or Apache |
| Images | `oci-client` and 215 others | All permissive. `r-efi` offers LGPL as one of three choices; we take MIT. |
| Tests only | `loom`, `goblin` | MIT |

`hashbrown` isn't needed by the walkers. The old `deny.toml` allows MPL-2.0, which is file-level copyleft. None of the crates I checked uses it, so leave it off the new list.

**The soft CPUs have a good record.** The arm64 design says no emulator, decoder or JIT source was read (`docs/design/soft-aarch64-translator.md:5`). The x86-64 branch design says the same. I found no emulator names in the code of the engines, the soft MMU or the JIT. QEMU was used as a tool to run arm64 tests on x86-64 hosts, which is fine.

**Files whose text suggests a copyleft source.** I can't tell whether anyone opened that source. The wording is enough to keep them out.

| File | What it says | What to do |
|---|---|---|
| `vmm-kvm/src/kvm.rs:455, 488, 1261-1262, 1359, 1441` | Names private kernel functions, and quotes a condition from one of them. Added 2026-06-10 and 06-11. | Don't import. Another reason to write the binding new. |
| `abi/src/lib.rs:84-87, 5254, 5364`; `abi/src/syscall.rs:367`; `syscall-abi/src/lib.rs:408, 583`; `syscall-abi/src/signal.rs:397` | Cites Linux `include/uapi` header paths as the source of values | Take single values and check each independently (2.4). |
| `mmu-core/src/aarch64.rs:2552`; `fixtures/embed-icache-reuse/src/main.rs:6` | Names kernel functions | Neither is imported. |
| `conformance-probes/src/bin/ltpcheckpoint.rs:6`, `mmapmunmap.rs:19-20, 42`, `ptracesignalstop.rs:3` | Describes steps inside LTP or Linux source | Rewrite from the man page if needed. |
| `kernel/src/dispatch/signal.rs:1939` (quotes a line), `proc.rs:3547`, `sysv.rs:2232`, `mem/mmap.rs:433`, `fs/open.rs:526` | Names or quotes kernel functions | Not imported. **People writing the new Linux personality shouldn't read the old `kernel/src/dispatch`.** Work from tests, issues and man pages. |

LTP is named in 148 of the 564 programs, usually as the test that failed. A rough text search puts 28 of them close enough to LTP's own steps to need a second look before import. I haven't read all 148.

---

## 4. The traps

| Trap | Where it hides in a leaf | Rule for the import |
|---|---|---|
| Host and guest identity mixed | `HostUid` beside `NsUid` in the ABI crate; `HostSharedAbiTable` in the arm64 launcher, for memory that both the host and the guest change atomically | No host id in any imported type. No memory that both sides treat as an atomic, except device rings the host interface defines. |
| "Forward" as an answer | Hardly present in the leaves; everywhere in the old personality | An exit is a doorbell, idle, kick or broken. None means "you do it instead". |
| Fatal macros | 242 sites in `vmm-hvf`, 84 in `aarch64`. The engines have none. | A leaf returns `Broken`. Only the embedder may end the process. |
| Refusal shown as a guest fault | `softmmu` walk errors (#4247) | Host failures and guest faults are different types, as the walkers already do with `WalkError`. |
| Global statics | 80 in `vmm-hvf`, 23 in `vmm-kvm`; id counters in `invalidation.rs` and `handler.rs:304`; the x86 gateway cell (`context.rs:3361`) | State belongs to the machine value. Two machines in one process must work: test it. |
| Environment switches | 10 in the soft crates, 28 in `vmm-hvf` | None in a library. Options are arguments. |
| `cfg` forks | `softcpu-aarch64-host/src/lib.rs` puts nearly every item under a Linux arm64 `cfg`, many with a stub twin | One `cfg` at the crate root. An unsupported host doesn't get the crate. |
| One lock over all RAM | `SeatArbiter` | Cut. A test runs two CPUs at once and fails if they take turns. |
| Host numbers in guest layout | `EL1_REGION_BASE` in `mmu-core`, `LINUX_*` addresses in `mem`, the fixed APIC page | The machine layer passes layout in. |
| Custody words | `OwnerGeneration`, receipts, grants, tickets, tenure | If a type exists to pass ownership between host and guest, it doesn't come. |
| Slot changes that take effect late | The old soft carrier noted a new memory slot and showed it to CPUs later; KVM shows it at once (#4247) | Adding RAM is visible to every CPU before the call returns, on every backend. |

---

## 5. How a leaf is brought in

One PR per leaf, with two commits:

1. **Copy.** The files exactly as they are on `main`, tests included, placed outside the workspace so nothing builds them. The commit ends with `Imported-From: main@<sha> <paths>`. A reviewer checks it with one `git diff`.
2. **Trim.** Move them into place, cut, rename, and make them build. The diff shows every change made to imported code.

The PR lands when all of these hold:

- **Rules, checked by CI, not by reading.** The crate depends only on an allowed list. Lints refuse `env::var`, `process::abort`, `panic!` and new mutable statics. A word check refuses `Linux` outside personality crates. Unsafe blocks have a reason.
- **Tests came along and pass** on every host the leaf supports. A test that was cut is named in the PR with why.
- **Known defects are listed,** and each one either has a failing test or is marked not applicable.
- **Someone other than the author read every comment and constant** for clean-room problems, helped by a word search for kernel and emulator names.
- **Something uses it.** A leaf with no caller in the current slice waits.

The origin lives in the commit trailer and one line at the top of the crate. No manifest of hashes, no inventory file. After import, `main` and `next` don't share fixes: a fix found on `main` is written again on `next` with its own test.

---

## 6. The order

**Before anything:** the two CPU prototypes in section 9. They decide whether these engines are worth importing as they stand.

**Slice 1: a static program prints and exits, on two backends.**

- *The literal minimum* is KVM on x86-64 plus HVF on arm64: about 1,150 imported lines after cutting (CPUID, segments, the trimmed `gic.rs`) under two new bindings. But it needs a signed Mac for every run, and hosted CI can't run it.
- *What I recommend starting with* is **KVM and soft on x86-64**, about 21,000 imported lines. Both run on one Linux machine with the same kernel image, so any difference between them is a bug in one of them. Hosted CI can run the soft half.
- arm64 follows **inside the same slice**: HVF, then the soft engine on one CPU (10,000 more lines). The slice isn't done until all four run it.
- New: both hypervisor bindings (roughly 700 to 1,000 lines each), an ELF loader (about 250), and around 15 ABI values.

**Then:**

| Slice | Comes over | Written new beside it |
|---|---|---|
| 2. Threads and futexes on several CPUs | Model checker; about 20 thread and futex programs | **Parallel arm64 soft CPU** (2.1). This slice can't finish without it. |
| 3. Fork, exec, wait, signals, pipes | Stop/continue matrix; about 40 programs; ABI for signal frames | The small runner; native results for both ISAs |
| 4. Shell and pipelines from a real image | `carrick-image`; ABI for files, directories, terminals | Layer unpacking |
| 5. Package install, and the stress test under load | A few programs from the old race set | In-code returns for the x86-64 engine; fast exclusives for arm64 |

---

## 7. What I need from the neighbours

**Machine layer**

1. Guest RAM is one host reservation with a few fixed spans, and `host = base + gpa`. If RAM must grow, reserve the most up front.
2. Every host write to guest RAM goes through one call. The soft CPUs need it to drop stale code. This includes writes by the host file and network code.
3. A CPU is made, run and dropped on one thread. The only handle that crosses threads can do nothing but kick.
4. A kick is owed to the next run if the CPU isn't running, and kicks merge. HVF does this itself; KVM and soft must match.
5. All backends use the pinned CPU model in `cpuid.rs`. On arm64 the soft CPU gave user code no LSE. **Decided with #4711:** it gets LSE, and every arm64 host shows one list, `carrick_wire::arm64::SHOWN` (`DESIGN.md` 4.3).

**Kernel core**

6. 4 KiB pages and four levels on both ISAs. On arm64 the kernel sets the access flag itself, because the soft walker doesn't.
7. The arm64 kernel uses only the system registers the soft CPU knows (`softcpu-aarch64/src/state.rs:556-600`), or adds them there with a test. On x86-64 the local APIC is the memory-mapped one; x2APIC registers aren't modelled.
8. x86-64 invalidates other CPUs' TLBs by interrupt, arm64 by broadcast `TLBI` and `DSB`.
9. The kernel picks its own spare page-table bits. Mine don't interpret any.

**Host interface**

10. An image arrives as an ordered list of layer files and a settings struct. Unpacking uses the host file interface like any other caller.

**Lessons**

11. That part owns which programs prove the first slice. I supply the state and price of each.

---

## 8. Choices, and what would change my mind

| Choice | Rejected | Why | I'd switch if |
|---|---|---|---|
| Import both soft engines | Write a simple interpreter for each ISA | The hard part is instruction coverage, and these come with 580 tests. An interpreter would be slower still. | Prototype 1 or 2 fails inside the engine itself |
| | Use another project's engine | The good ones are copyleft, or can't run a guest kernel with several CPUs | A permissive engine with a soft MMU turns up |
| Write KVM and HVF new | Trim the old ones | The clean part is small, the coupling is high, and the KVM file fails the provenance check | Not likely |
| Import walkers only | Import the descriptor transactions, with three months of fixes in them | They exist to pass changes between two owners | The kernel core design needs the guest to journal its own edits. Even then, start from the idea. |
| ABI values one at a time | Whole crate, then audit | An audit of 1,300 values nobody uses yet is wasted, and the crate brings the arm64-first shape | The `libc` check turns out to run cleanly over the whole crate in one go |
| New harness | Trim the old one | 500 lines against 10,210 | Running LTP becomes part of the first proof |

---

## 9. The three riskiest guesses

**1. The arm64 soft CPU can run several CPUs with correct atomics.**
*Smallest test:* two host threads, two engine instances, one shared `GuestRam`, no kernel. One loop increments with `LDXR`/`STXR` while the other uses plain stores in the same 64 bytes; a second loop unmaps a page with `TLBI` and `DSB` while the other CPU reads it. Compare with the same program run natively. **About 800 lines, on an arm64 Linux host.** If exclusives can't be made right at a fair cost, translate the whole `LDXR`...`STXR` window into native exclusives, which the same-ISA design makes possible.

**2. The x86-64 engine's two-CPU failures live in the old carrier, not the engine.**
#3724 fails half its runs under load, and nobody has placed the fault. *Smallest test:* two `SoftMachine`s and a bare guest. One CPU keeps rewriting and remapping a page of code and interrupts the other to flush, while the other runs it. Ten thousand rounds under load. **About 400 lines, on `main` today, before any import.** A failure here is an engine bug we would have inherited.

**3. These engines are fast enough for a shell and a package install.**
A 105x median on CPython suggests a package install could take many minutes. *Smallest test:* keep returns and indirect branches in translated code, following the written design, and time a call-heavy loop and Python start-up before and after. **About 500 to 800 lines, on `main`.** If a call-heavy loop stays above roughly 10x native, the soft lane can prove correctness but not the stress test under load, and the owner should know that before slice 5.

### Interleavings the imported tests must cover by name

| Name | What must hold |
|---|---|
| Unmap against a running peer | The unmap doesn't complete until the peer has returned to its dispatcher and flushed |
| Unmap against a CPU just entering | It either pays before its first block or is waited for |
| Kick just before entry | The next run returns before any guest instruction |
| Store against a peer's open reservation | The peer's `STXR` fails |
| Code rewritten while a peer runs it | The peer runs old or new instructions, never a stale block after its own barrier |
| Exclusive reservation across a recycled page | It fails (#4200, open today) |

---

## 10. Where I'd question the charter

I've designed within it, but the owner should settle these.

1. **Decision 8 calls these leaf parts "proven".** The soft engines are two months and five weeks old, and arm64 atomics were being fixed last week. They're promising and well tested, not proven.
2. **Three things I recommend aren't on decision 8's list:** image pull and store, the model checker, and the cross-CPU invalidation protocol inside the soft MMU. None decides guest process, signal or scheduling behaviour. The third is close to "memory", so please confirm it.
3. **"A soft CPU where the host doesn't offer virtualization"** is true only on Linux, and only for the host's own instruction set. A Mac has no soft backend, and an arm64 guest can't run on an x86-64 host (#3856). The first proof still works, but it needs three kinds of machine: x86-64 Linux with KVM, a Mac, and arm64 Linux.

---

## 11. The price list

Effort: **small** is one PR of up to about 500 changed lines; **medium** is two to four PRs, up to about 2,500; **large** is more than that, or has an open question that could grow it. Lines are what comes over, before cutting.

| Part | Verdict | Lines | Effort | Confidence | Biggest risk |
|---|---|---:|---|---|---|
| `host-jit` | As is | 536 | Small | High | No macOS support |
| Soft MMU and invalidation | Trim | 7,048 | Medium | Medium | Two-CPU failures nobody has placed (#3724) |
| x86-64 soft engine | Trim | 11,648 | Medium | High that it works, low on speed | Too slow for the stress proof |
| CPUID and segments | Trim | 894 | Small | High | Common CPU model across backends |
| arm64 soft engine and launcher, one CPU | Trim | 9,607 | Medium | High | Runs only on arm64 Linux |
| arm64 soft engine, several CPUs | **Write new** | 0 (about 1,000 to 1,500 new) | Large | Low | Exclusives and broadcast invalidation |
| Page-table walkers | Trim | 1,291 | Small | High | Little; well tested |
| Page-table editing | **Write new** | 0 | Kernel core's | High | Someone copies the transaction protocol back |
| KVM binding | **Write new** | 0 | Medium | High | arm64 KVM needs an interrupt controller the old code never had |
| HVF binding | **Write new**, keep `gic.rs` | 481 | Medium | Medium | Needs a signed Mac for every test |
| HVF fact tests | As is | 572 | Small | High | None |
| ABI constants | Trim, per slice | about 8,400 to pick from | Small per slice | Medium | Provenance; arm64-first numbering |
| Image pull and store | Trim | about 1,700 | Small | High | 216 crates; three deletion bugs |
| Layer unpacking | **Write new** | 0 | Small to medium | High | Whiteouts, hard links, file times |
| Model checker | Trim | 1,806 | Small | High | Needs an owner yes |
| Stop/continue matrix | As is | 3,941 (C) | Small | High | amd64 results still provisional |
| Test programs | Trim, one at a time | 74,400 to pick from | Medium | Medium | 28 need a clean-room look |
| Native results | **Record again** | n/a | Small | High | None, if done before the programs are relied on |
| Harness | **Write new** | 0 | Small | High | Growing back into the old one |
| Tracing, dumps, lldb | **Write new** | 0 | Small to start | Medium | Leaving it until the first hang |

**Rewriting is quicker than cleaning for:** both hypervisor bindings, page-table editing, the arm64 soft memory provider, layer unpacking, the ELF loader, the harness, and all the tracing. **Cleaning is quicker for:** the two instruction engines, the soft TLB and block cache, the walkers, the CPUID model, and image pull.

**What I didn't check:** I ran no tests, so "passes" always means a recorded run. I read the engines' interfaces and the paths cited here, not every instruction handler. I didn't open every one of the 564 programs, and I didn't look at licences for crates outside the closures listed in section 3.

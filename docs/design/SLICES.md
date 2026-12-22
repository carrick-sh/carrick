# Building slices 0 and 1

For builders. You don't need the debates behind this. **D4.3** means section 4.3 of `DESIGN.md`, which has the signatures I don't repeat. `machine.md`, `core.md` and `host.md` have more detail; where they differ from `DESIGN.md`, it wins.

**What we're building.** A library that runs a small VM. Inside it, carrick's own kernel runs Linux programs. Slice 0 is the bare machine: both CPU types boot, take interrupts, switch, fault and flush, with no kernel. Slice 1 runs a static `hello` beside a toy program of another kind.

## Rules for every piece

- **A pull request starts from `next`, and never from another pull request.** If you need something that hasn't landed, wait or take another piece. One pull request for each numbered piece, or smaller. Someone other than your own agent reviews it.
- **Clean room:** never read Linux, glibc, QEMU or other copyleft source.
- **Each test is seen to fail first.** Break the code once on purpose and say so in the pull request.
- **Traits have no default answers,** and a test double fails on a call it didn't expect.
- **Guest crates are `no_std` with no writable statics,** except the CPU leaves and the kernel binary. Neutral crates have no `cfg` for a CPU or a host.
- **Releasing takes the token.** Nothing that holds a place in a gate or a lock is released by `Drop` (D3, RANK).
- **To bring code from `main` or a spike:** first commit copies the files as they are, second commit changes them. Name the source commit.
- **There is no line count to hit or to stay under.** What counts is whether the piece keeps to the rules of D3.
- **The interface has one keeper, builder C.** If a signature is wrong, open a pull request that changes both sides. Don't work round it.
- **Run `scripts/lint.sh` before you push.** It's what CI runs. If a lint is wrong about a line, write `#[expect(.., reason = "..")]`. If it's often wrong, say so, and it goes.

**What slice 0 taught us**

1. **A test counts its own rounds, on each CPU,** and the runner compares them with what it asked for. A guest that halted at once with 0 used to pass every test.
2. **Any later failure is the result.** The first CPU said "done", the second had crashed, and the test was green.
3. **There is one runner.** A second copy misses the fixes to the first.
4. **A green check names the tests that ran.** "13 tests passed" were 13 others.
5. **A result from an emulator says how many CPUs really started.** Ours said 4 and meant 1.
6. **A race needs real parallelism.** One mistake was never caught on a single host thread, and another needed four CPUs. Say how many you had.
7. **A control breaks the thing on purpose and must fail.** Say where that works: a nested hypervisor flushes by itself, and hides the mistake.
8. **Take each fix out again and watch its test fail.** A reviewer did, and three fixes had no test.
9. **A claim about a manual names the page.** A claim about a measurement names the run. Several comments about Apple's hypervisor were guesses.
10. **What safe code can do counts,** `mem::forget` included. A leaked CPU could end the embedder's process.
11. **A duty of the caller is written where the caller looks:** in the trait, or better in a type. A merge dropped the sentence "never two at a time", and two CPUs lost a kernel stack.
12. **Look at what every call returns.** A signal can be refused when a queue is full, and then the kick is gone.
13. **Every wait in a runner ends,** and names who didn't come back.
14. **Measure what you do to others.** Our real-time threads were punctual, and made another program's sleep 3.7 ms late.
15. **Read the workflow file after a merge.** One merge dropped the arm64 checks.
16. **Tests that pin CPUs or share the process take one lock.**

**Prototype code**

| Branch | Path | Holds |
|---|---|---|
| `spike/4400-bare` | `spikes/bare/` | A bare guest for both CPUs, KVM and HVF hosts, and the measuring rows |
| `spike/4403-wait` | `spikes/wait/` | The wait primitive, 25 loom scenarios, 24 planted mistakes. Finished; the report is on #4403 |
| `spike/4397-x86` | `spikes/next-x86-two-cpu/`, `crates/carrick-softcpu-x86`, `crates/carrick-softmmu` | The x86 soft engine's fixes and harness |
| `spike/4398-arm` | `crates/carrick-softcpu-aarch64`, `crates/carrick-softcpu-aarch64-host/tests/spike_smp*` | The same for arm64 |

---

# Slice 0: three builders

| Builder | Owns these crates | Machine |
|---|---|---|
| **A** | `carrick-machine`, `carrick-kvm`, `carrick-cpu-x86` | x86-64 Linux with KVM |
| **B** | `carrick-hvf`, `carrick-cpu-arm64` | the m4 |
| **C** | the interface (0.1), `carrick-sync`, `carrick-bare` | any; loom needs a big one |

**Measurements left, all on the Mac (B),** on `spike/4400-bare` as it stands: run code from a file mapped with `hv_vm_map` and check that a write is refused; unmap and map again while other CPUs run; the full million wakes and kicks. Builder A's two are done: a kick needs no signal handler, and KVM flushes a parked CPU when asked.

## 0.1 The first pull request: the interface (C)

The smallest thing that everything depends on, almost all of it signatures. **It has landed,** and so have 0.2, 0.3, 0.5 and the guest's half of 0.7. In review: 0.4 (#4422), 0.6 (#4419), the host's half of 0.7 (#4420) and 0.8 (#4418). Where the code differs from this text, the code wins.

**Files**

```
Cargo.toml  rust-toolchain.toml  clippy.toml  .github/workflows/checks.yml
crates/carrick-wire/src/     lib racy boot slot end record command
crates/carrick-sync/src/     lib level platform gate word lock
crates/carrick-arch/src/     lib
crates/carrick-mem/src/      lib ref_ frames stacks tables space transfer collections
crates/carrick-kernel/src/   lib thread sched process idle audit trace host stream control drain role
crates/carrick-machine/src/  lib ram roster loader
crates/carrick-ladder/src/   lib fake_cpu toy        tests/ layers.rs interface.rs fits.rs
```

- Rust 1.96.0, edition 2024, targets `x86_64-unknown-none` and `aarch64-unknown-none-softfloat`.
- **Every module is declared now,** so nobody edits a `lib.rs` later.
- Bodies are `todo!()`. The lint `clippy::todo` warns, and each crate turns it into an error when its piece lands.
- `clippy.toml` disallows `alloc`'s `Vec`, `Box`, `String` and maps. `carrick-files`, `-net` and `-guest-linux` will turn that lint on.

**What it settles**

1. *One type parameter.* `carrick-sync` is generic over `Platform` (atomics, cells, the lock, and how a thread leaves its CPU), as in `spikes/wait/src/lib.rs`. Above it, everything takes one parameter:

   ```rust
   // carrick-mem
   pub trait Sys: Platform { type A: Arch; fn memory() -> &'static Memory<Self>; }
   ```

   `carrick-kernel` implements it for the real machine, and `carrick-ladder` for the fake one.
2. *Lock levels.* `Top` 0, `PositionL` 8, `NameL` 10, `SizeL` 12, `LayoutL` 20, `Drain` 25, `FamilyL` 30, `SignalsL` 40, `MembersL` 50, `ObjectL` 60, `FrontL` 70, `PagesL` 75, `TablesL` 80, `TimerL` 85, `CpuL` 90, `HeapL` 95. The first four are `MayWaitForever`. They and `LayoutL` are `MaySleep`. Those after `Drain` are `Spin`, and only they can be a spinlock's. `carrick-sync` keeps one more for itself, `NodeL` 100, for a waiting object's own result.
3. *Releases.* `fn release<H: Level>(self, at: &mut At<H>)` on `OldSpace` and `Loan`, and `fn release<H: MaySleep>(self, at: &mut At<H>)` on `Shootdown`. Locks are closures.
4. *Trait objects.* Stable Rust won't turn our `Ref<T>` into `Ref<dyn Trait>`, so a small macro does it.
5. *Records.* `record.rs` holds `Event`, `Entry`, `TraceRing` and `CrashRecord` (D4.1). `Event` is `repr(u32)` and starts at 1.
6. *Stacks.* `Arch::STACKS`, `Arch::map_stack`, and `Stacks` in `carrick-mem` (D4.3, D4.5). `KernelStack::PAGES` is 4. Its field is private and its `new` is `unsafe`, because `prepare_stack` is safe and a forged stack would corrupt memory.
7. *The idle check.* `Gate::check` for a node, `Word::check`, `Waits`, `DrainList::is_empty` and `DrainList::enrolled` (D4.4).
8. *The thread's space.* `Cx` has a field `space: ActiveSpace<S>`, which derefs to `Space<S>`. `commit_space` takes `mine: &mut ActiveSpace<S>`. `Cx::process` returns `&'a Ref<Process<S>>`.
9. *`Shootdown::release`* needs `H: MaySleep`. `OldSpace` and `Loan` stay at `H: Level`, because the last thread out releases them at a drain point.
10. *Memory is passed, never global.* Whatever allocates names `S`, and gets its memory from `S::memory()`. A `Pool` is `&'static`. `Kinds::add` keeps a personality for ever, and can run out of memory.
11. *The last reference.* What a pool holds implements `Pooled`. Its `last` gets the token that `Drop` can't.
12. *No way round the gates.* `switch_away`, `queue`, `drain_list`, `RawLock::hold` and `SpinLock::hold_with` are `unsafe fn`. So are a `KernelStack`'s `new` and `CpuHead::set_kernel`. `Arch` is an `unsafe trait`.
13. *Which space is active.* `Space::activate` notes it in `CpuHead::space`, and a `Transfer` looks there before it uses the CPU's own copy.
14. *Commands.* `command.rs` holds `Command`, `Verb`, `News`, `JobId` and `Offer`, which 1.3 and 1.4 share. Layout only.
15. The rest of D4.1 to D4.8 as written, and the boot record:

   ```rust
   #[repr(C)] pub struct BootRecord {
       pub protocol: u32, pub bytes: u32, pub cpus: u32, pub _pad: u32,
       pub ram_base: u64, pub ram_len: u64, pub free_base: u64,
       pub images_base: u64, pub images_len: u64,   // guest addresses kept for mapped images
       pub counter_hz: u64, pub slots: u64, pub trace: u64, pub crash: u64,  // the last two: one record per CPU
       pub platform: [u64; 4], pub seed: [u8; 32],
   }
   ```

**Its real users, in the same pull request**

- `fake_cpu.rs`: an `Arch` on host threads, for hosted tests.
- `toy.rs`: a personality with three calls (write a line, exit, start a program). It implements all three traits of D4.7.
- `interface.rs`: trace 1 of D5 written out as code. A system call takes a `Transfer`, waits on a stream's gate, commits, and an object that has `enrol`led is granted. Also `exec`'s commit, a read that a signal ends, a pipe's last writer, the alarm, the idle check, and the host finding the slots. It only has to compile.
- A and B review it by writing `impl Backend for Kvm`, `impl Backend for Hvf` and both `impl Arch`, with `todo!()` bodies. If one won't fit, the interface changes.

**It's done when**

- `cargo check` passes on Linux and on the m4, and the guest crates check for both bare targets.
- `layers` passes: `cargo metadata` against the table in D2, with the outside crates that each row may use.
- These fail to compile, each as a `compile_fail` doc test (a wrong lock order only fails in a full build, not in `cargo check`): `lock_out_of_order`, `sleep_under_a_spinlock`, `allocate_under_a_spinlock`, `release_without_the_token`, `cpu_moved_to_another_thread`, `ended_into_an_error_code`, `two_locks_of_one_level`, `a_token_lent_as_an_earlier_level`, `a_token_that_claims_a_spinlock`, `wait_for_ever_under_the_layout_lock`, `sleep_at_a_drain_point`, `this_cpu_kept_across_a_wait`, `a_spinlock_at_a_level_that_may_sleep`, `a_way_round_the_gates`, `a_kernel_stack_from_nowhere`, `this_cpus_record_replaced`, `a_ref_outlives_its_pool`, `a_flush_under_a_spinlock`, `a_lock_inside_a_call`.

## 0.2 `carrick-machine` (A)

*Depends on:* `carrick-wire`. *Start from:* `spikes/bare/src/main.rs` (`Bench::run_cpu`, the `created` barrier), and `machine.md` 1, 5 and 6. **Land `ram` and `roster` first,** because B needs them.

```rust
pub struct VmConfig { pub cpus: CpuCount, pub ram: u64 }
impl GuestRam { pub fn new(base: Gpa, len: u64) -> Result<GuestRam, CreateError>; }   // plus D4.2's bytes and wrote
impl Roster {
    pub fn new(n: CpuCount) -> (Arc<Roster>, Vec<Seat>);
    pub fn all_bound(&self) -> Result<Sealed, StartAborted>;   // waits; an error if any bind failed
    pub fn abort(&self, id: CpuId, why: CpuError);
    pub fn all_left(&self, s: Sealed);
}
impl KernelFile {
    pub fn parse(elf: &[u8], machine: u32) -> Result<KernelFile, BadKernel>;  // reads the note: protocol, machine, personalities, first registers
    pub fn load(&self, ram: &GuestRam, record: BootRecord) -> Result<EntryState, BadKernel>;
}
pub fn run_cpu<B: Backend>(vm: Arc<B>, roster: Arc<Roster>, seat: Seat, entry: &EntryState, on_stop: &dyn Fn(CpuId, Stop) -> Next);
```

RAM is one mapping, aligned to 2 MiB, that a forked child doesn't inherit. It starts at 4 GiB. The image area follows it. The loader places the kernel and the boot record. The slot table, the trace rings and the crash records come with 1.3a.

*Tests:* `run_needs_every_cpu_bound`, `one_failed_bind_stops_all`, `ram_refuses_a_range_past_its_end`, `a_forked_child_has_no_guest_ram`, `another_protocol_is_refused_with_both_numbers`.

## 0.3 `carrick-kvm` (A)

*Interface:* `Backend` and `Cpu` (D4.2). *Depends on:* `carrick-machine`, `kvm-ioctls`, `kvm-bindings`. *Start from:* `spikes/bare/src/kvm.rs`: `Vm::new`, `attach`, `raise` (the `signal_msi` way), `Cpu::run`.

- **The kick needs no signal handler.** Block the signal on the CPU's thread, unblock it only inside `KVM_RUN` with `KVM_SET_SIGNAL_MASK`, and keep a flag beside it (`machine.md` 1 has the loop). **Take the signal off the queue first, then read the flag.** The other way round lost 41 kicks of 104. The spike has this as a second way to kick; leave its `SIGUSR1` handler behind. A kick already pending must return before any guest instruction.
- **Ring by exiting,** not with an `ioeventfd`. They are level in speed, and exiting works the same on the Mac. Expect 5 to 8 µs there and back for requests close together, and 16 to 18 µs when they are 1 ms apart.
- `map_image` adds a read-only memory slot. **A guest write to it arrives as a device write,** and KVM would carry on past the instruction. Return `Stop::Broken`.
- Take the x86 CPUID table from `main`: `crates/carrick-x86/src/cpuid.rs` becomes `carrick-cpu-model`. Turn on x2APIC, the TSC deadline timer, and KVM's own leaves for steal time and flushing, which the x86 leaf looks for.
- **Don't read** `crates/carrick-vmm-kvm/src/kvm.rs`. It names private Linux functions.

*Tests:* the wake, kick and memory rows of 0.7, `no_signal_handler_is_installed`, and `a_write_to_an_image_stops_the_machine`.

## 0.4 `carrick-cpu-x86` (A), and 0.5 `carrick-cpu-arm64` (B)

*Interface:* `Arch` (D4.3), and this, which the leaf calls on every CPU at once, with paging and interrupts on:

```rust
unsafe extern "Rust" { fn kernel_main(record: &'static BootRecord, cpu: CpuId) -> !; }
```

*Depends on:* `carrick-arch`, `carrick-wire`. *Start from:* `spikes/bare/guest/x86.rs` and `arm.rs`: the stubs and `on_trap`, `init`, `idle_while`, `interrupt`, `set_alarm`, `flush_*`, `parked`, `switch_space`, `publish_code`.

**What's new, compared with the spike**

- `enter_user` saves and loads every user register, and *returns* the reason as a `Trap`. The spike's returns only when user code asks to leave.
- `switch` and `prepare_stack` for kernel threads (`machine.md` 3).
- `copy_user` and `user_u32`. A fault inside them jumps to the recovery point in a static table. A kernel fault anywhere else is fatal.
- The kernel file brings its own first page tables, with all RAM and the image area visible at one fixed offset. The spike's host builds them.
- **Turn interrupts on in the fault path before any lock.** The spike deadlocked without this.
- `map_stack` (D4.3): the stack's pages in an area of their own, with nothing mapped below. Everything above its last table level exists at boot, so that every space's root shares it.
- x86-64: one interrupt to the whole set of CPUs. Don't wait for idle ones, or for ones the host has parked: mark those in the steal-time record, as `parked` does, and KVM flushes them. If the CPU doesn't offer the record, wait.
- A fault in the kernel fills this CPU's crash record, then halts.
- arm64: read the id width and cache type at boot, as `init` and `explain` do. If the instruction cache isn't physically indexed, `publish_code` clears all of it.
- The doorbell stays as the spike has it, port `0x10` on x86-64 and `HVC` on arm64. Only a leaf and its adapters know it.

*Faked:* one address-space id with a full local flush. Rollover comes in slice 2.

*Tests:* `user_registers_survive_a_trap`, `kernel_switch_keeps_registers`, `copy_stops_at_a_hole`, `a_forged_frame_cannot_raise_privilege`, `stack_overflow_is_caught` (it names the thread in the crash record), and the rows of 0.7.

## 0.6 `carrick-hvf` (B)

*Interface:* `Backend` and `Cpu`. *Depends on:* `carrick-machine`, `applevisor-sys`. *Start from:* `spikes/bare/src/hvf.rs`: `Vm::new` (the `hv_gic_*` calls), `attach`, `raise` (`hv_gic_set_spi`). CPU threads stay on macOS's default scheduling policy (ruling on #4419, #4400 run `697140df47`: always-on time-constraint threads made another program's 1 ms sleep end 3.66–3.70 ms late on a busy M4). A CPU is made, run and dropped on one thread. Sign with `hv.entitlements`, as `run.sh` does. B also writes the one script that builds, signs and runs a test on the m4.

*Tests:* the rows of 0.7; `a_second_machine_is_refused_by_name`; `a_mapped_image_runs_code`; `a_write_to_an_image_stops_the_machine`.

## 0.7 `carrick-bare` (C)

The acceptance test for any backend: a guest that uses only `Arch`, and rows that use only `Backend`. *Start from:* `spikes/bare/guest/main.rs` and `src/rows.rs`. One file for each row, so that A and B can add theirs.

| Test | From the spike's | Passes if |
|---|---|---|
| `wake_none_lost`, `kick_none_lost` | `poke`, `wake` | a million each at random moments around idle, none lost |
| `kick_before_entry_runs_nothing` | new | no guest instruction runs |
| `flush_never_late` | `flush` | no use of a page after its flush, 2 to 16 CPUs |
| `a_parked_cpu_is_flushed` | `flush-parked`. Start from `520802385a` or later | x86-64: 0 late when KVM is asked. The control, which asks nobody, is late. On nested KVM a pass is not proof (the hypervisor may flush the guest TLB on reschedule), so `control_parked_cpu_not_flushed` stays ignored in hosted CI; the director runs both rows on bare-metal x86-64 KVM for every head that touches `carrick-kvm`, `carrick-cpu-x86`, or the flush |
| `the_fault_path_answers_a_flush` | the deadlock in `on_fault` | no hang in 100,000 rounds |
| `ids_are_reused_safely` | `spaces` | nothing stale |
| `rewritten_code_runs_new` | `code` | nothing stale, on the same CPU and on another |
| `first_touch_makes_no_exit` | `memory` | no exits, and new memory is written before it's read |
| `copies` (a measurement) | new | reports 1 byte and 64 KiB for 1, 4 and 8 CPUs, first-try against held |

Every row has a `control_` twin that breaks it on purpose and must fail.

## 0.8 `carrick-sync` (C)

*Interface:* D4.4. *Depends on:* nothing. *Start from:* `spikes/wait/`, nearly whole: `gate.rs`, `word.rs`, `lock.rs`, `list.rs`, `tests/model.rs`.

**What's missing there**

- **Objects that wait:** `Observer`, `enrol`, `withdraw`, and the drain list (D4.4's table). This is the piece slice 1 most depends on. `withdraw` can meet a node on another CPU's drain list, and can't touch that list. It takes the result and leaves the entry linked. The entry keeps its own count until it runs, and a new grant before then must not link it twice.
- **The idle check:** `Gate::check`, `Word::check` and the count of enrolled objects.
- **A gate that goes away.** The review of 0.1 found two ways to use freed memory: a gate dropped after the grant but before `granted`, and a gate moved with a node in it. One lock in the node decides between `granted` and `withdraw`, and nothing follows a node back to its gate.
- **Queueing after the lock opens.** Hand the result over inside the lock, and queue the threads once the *outermost* spinlock has opened. `with` knows from `H` whether it is the outermost.
- **Trying before queueing,** in `Mutex` and `RwMutex`: a few microseconds, only while nothing else is ready on this CPU, and only taking a lock that nobody is queued for. Spinning after joining the queue was worse.
- **One clock for each CPU.** The prototype's `Current` held one clock for the thread's whole life, but a thread moves. A wait asks the `Platform` for this CPU's clock (done in 0.1).
- **One lock underneath.** Taking a spinlock when `H` is already a spinlock level locks nothing. Keep the many-lock version under test.
- `post` wakes the CPU itself. The spike returns `Posted::Awake`, which a caller can ignore.
- The FIFO mutex and read-write mutex, as closures.

Take the planted mistakes out of the code that ships, and keep them for the tests. Keep the three orderings that #4403 found necessary: parking releases, claiming and posting acquire.

*Tests:* the spike's 25 scenarios and 24 planted mistakes, and new ones: `object_granted_once`, `object_withdrawn_while_granted`, `object_withdrawn_from_another_cpus_list`, `threads_queue_after_the_outer_lock`, `object_enrols_again_from_granted`, `object_kept_alive_while_enrolled`, `gate_dropped_after_the_grant`, `gate_moved_with_a_node_in_it`, with planted mistakes `settle_skips_an_object`, `object_runs_twice`, `object_linked_twice`, `object_nobody_checks`, `an_errand_follows_its_gate` and `a_check_follows_its_gate`.

## Order, and the end of slice 0

```
0.1 ──► 0.2 (ram, roster) ──► 0.3
   ├──► 0.4                      ├──► every row of 0.7 green on both machines
   ├──► 0.5 ──► 0.6 ─────────────┘
   └──► 0.8     0.7
```

After 0.1 lands, 0.4, 0.5, 0.7 and 0.8 share no files. **Slice 0 ends** when every row passes on KVM and on the m4, the loom scenarios hold with objects in them, and the copy numbers are posted. **Stop and call the architect** if objects need a second way to wake, or a release can't be written without `Drop`.

---

# Slice 1: hello

`hello` prints and exits, beside a toy program of another kind, on KVM and on the m4. **At most four builders work at a time.**

**Faked in this slice:** the program arrives as bytes in the launch. Every page is mapped up front, and a page fault ends the program. There are no time slices. Nobody reads standard input: no program has one.

## The order

**A pull request starts from `next`, and never from another pull request.** So a piece starts only when everything in its "needs" column has landed.

| Piece | What | Needs landed first |
|---|---|---|
| **1.0** | No findings, and the signatures that several pieces share | slice 0's last pull request |
| **1.1a** | The fake CPU | #4418 |
| **1.1b** | `carrick-mem` | 1.0, 1.1a |
| **1.2** | Threads, processes, the idle check, panics | 1.1b, 1.3a, 1.6a |
| **1.3a** | The wire's protocol and its model, and where the loader puts things | 1.0 |
| **1.3b** | Requests and streams | 1.1b, 1.3a |
| **1.3c** | The control thread and jobs | 1.2, 1.3b |
| **1.4** | `carrick`, the host library | 1.3a |
| **1.5a** | Linux's numbers, typed | nothing |
| **1.5b** | The Linux personality and the kernel files | 1.2, 1.3b, 1.5a |
| **1.6a** | Test programs, and what real Linux says | nothing |
| **1.6b** | The ladder on carrick, and the speed runs | 1.3c, 1.4, 1.5b, 1.6a |
| **1.7** | The x86-64 soft engine | nothing |

**On day one:** 1.5a, 1.6a and 1.7 can start now, because they only add files. 1.1a starts when #4418 lands. 1.0 starts when slice 0 closes, because it touches every crate. Everything else waits for 1.0.

| Builder | First | Then | Then | Last |
|---|---|---|---|---|
| **A**, the host side | 1.6a | 1.4 | 1.6b | |
| **B**, memory and streams | 1.1a | 1.1b | 1.3b | 1.3c |
| **C**, keeper of the interface | 1.0 | 1.3a | 1.2 | 1.5b |
| **D** | 1.5a | 1.7 | 1.7 goes on | |

The longest chain is 1.0 → 1.1b → 1.2 → 1.5b → 1.6b, so 1.0 and 1.1b get reviewed first. If C or B has to wait, they review. If somebody drops out, 1.7 pauses, because a soft CPU never holds up a slice.

**Files nobody shares.** Two pieces that can be in progress together never edit the same file. The exceptions are a line each in the root `Cargo.toml`, `Cargo.lock`, `layers.rs` and `scripts/lint.sh`. Where 1.0 and a day-one piece need each other's line, whoever lands second adds it.

## What several pieces rely on

- **Kernel tests live in `carrick-ladder/tests/`,** one file for each piece. The fake CPU is there. A unit test inside `carrick-kernel` can't use it, because the compiler would see two copies of the crate.
- **Two machines for hosted tests.** `Fake` has a real lock for each gate, so a missing lock shows. `Real<FakeCpu>` runs the kernel's own scheduler. Memory and streams use the first, threads and everything above use the second.
- **A body that a later slice writes** stays `todo!("slice 3")`, under `#[expect(clippy::todo, reason = "slice 3: exec")]`. Then the crate denies `todo` when its piece lands, and the exceptions have names.
- **A piece lands** with its tests named here, each seen to fail first, `scripts/lint.sh` clean, and `checks` and `mac-m4` green.

## 1.0 No findings, and the shared signatures (C)

Two small pull requests, one after the other. The first brings the tree to zero findings. The second changes signatures, with bodies only where a line will do.

**First: the lints.** This is the whole of the new part of `Cargo.toml`:

```toml
[workspace.lints.rust]
unreachable_pub = "warn"

# DESIGN.md 3.1 says what each is for. CI turns every warning into an error.
[workspace.lints.clippy]
# A crate denies this once its piece has landed.
todo = "warn"
# `clippy.toml` lists the types. `scripts/lint.sh` turns it on for the crates that may not use them.
disallowed_types = "allow"
# Numbers.
cast_possible_truncation = "warn"
cast_possible_wrap = "warn"
cast_sign_loss = "warn"
# Stops, cases and results.
unwrap_used = "warn"
wildcard_enum_match_arm = "warn"
let_underscore_must_use = "warn"
unused_result_ok = "warn"
# Unsafe code, and values that must be spent.
undocumented_unsafe_blocks = "warn"
mem_forget = "warn"
# Bools that change places.
fn_params_excessive_bools = "warn"
# Hiding a finding.
allow_attributes = "warn"
allow_attributes_without_reason = "warn"
ignore_without_reason = "warn"

# A number that wraps stops the program, in the product too.
[profile.release]
overflow-checks = true
```

`clippy.toml` keeps its nine types, and gets this:

```toml
# Guest code only. The lint counts before the optimizer runs, so it says more than the program uses.
stack-size-threshold = 2048
# Two bools side by side can change places unnoticed. An enum can't.
max-fn-params-bools = 0
# Nobody outside this workspace uses these crates yet.
avoid-breaking-exported-api = false

disallowed-methods = [
    { path = "std::thread::sleep", reason = "a pause isn't an order of events: wait for the event itself" },
    { path = "std::env::set_current_dir", reason = "it belongs to the embedder's whole process" },
    { path = "std::env::set_var", reason = "it belongs to the embedder's whole process" },
    { path = "std::env::remove_var", reason = "it belongs to the embedder's whole process" },
]

# At the end of `disallowed-types`: shared state goes behind a lock or a gate.
    { path = "core::sync::atomic::AtomicBool", reason = "use a lock or a gate, or name the partner" },
    { path = "core::sync::atomic::AtomicU8", reason = "use a lock or a gate, or name the partner" },
    { path = "core::sync::atomic::AtomicU16", reason = "use a lock or a gate, or name the partner" },
    { path = "core::sync::atomic::AtomicU32", reason = "use a lock or a gate, or name the partner" },
    { path = "core::sync::atomic::AtomicU64", reason = "use a lock or a gate, or name the partner" },
    { path = "core::sync::atomic::AtomicUsize", reason = "use a lock or a gate, or name the partner" },
    { path = "core::sync::atomic::AtomicI32", reason = "use a lock or a gate, or name the partner" },
    { path = "core::sync::atomic::AtomicI64", reason = "use a lock or a gate, or name the partner" },
    { path = "core::sync::atomic::AtomicIsize", reason = "use a lock or a gate, or name the partner" },
    { path = "core::sync::atomic::AtomicPtr", reason = "use a lock or a gate, or name the partner" },
```

And `scripts/lint.sh`, which CI runs in place of its clippy lines:

```sh
#!/bin/sh
# Every lint that a pull request must pass. CI runs this file too. DESIGN.md 3.1 has the reasons.
set -eu
cd "$(dirname "$0")/.."
all="-D warnings -A clippy::todo"
# Tests may stop, cast and throw away as they like. The other rules hold for them too.
tests="$all -A unreachable_pub -A clippy::unwrap_used -A clippy::let_underscore_must_use -A clippy::mem_forget
    -A clippy::cast_possible_truncation -A clippy::cast_possible_wrap -A clippy::cast_sign_loss
    -A clippy::fn_params_excessive_bools"
# In guest code, `carrick_wire::stop` is the only way to stop.
guest="$all -W clippy::panic -W clippy::expect_used -W clippy::unreachable -W clippy::unimplemented
    -W clippy::large_stack_frames"
# Here every number may have come from a program or from the guest.
door="-W clippy::arithmetic_side_effects -W clippy::indexing_slicing"

cargo clippy --locked --workspace --all-targets -- $tests
cargo clippy --locked --workspace --lib --bins --exclude carrick-ladder --exclude carrick-bare --exclude carrick-model -- $all
# The Mac's adapter is empty anywhere else.
cargo clippy --locked --no-deps --target aarch64-apple-darwin -p carrick-hvf -p carrick-machine -- $all
for cpu in "x86_64-unknown-none carrick-cpu-x86" "aarch64-unknown-none-softfloat carrick-cpu-arm64"; do
    set -- $cpu
    cargo clippy --locked --target "$1" -p carrick-bare -- $tests
    cargo clippy --locked --no-deps --target "$1" -p carrick-wire -p carrick-sync -p carrick-arch -p "$2" -- $guest
    cargo clippy --locked --no-deps --target "$1" -p carrick-mem -p carrick-kernel -- $guest -W clippy::disallowed_types
    # 1.5 adds:  -p carrick-linux-abi -p carrick-guest-linux -- $guest $door -W clippy::disallowed_types
done
# 1.4 adds:  -p carrick -- $all $door -W clippy::expect_used -W clippy::panic -W clippy::exit
#            -W clippy::print_stdout -W clippy::print_stderr
```

**Exempt, and why:**

| Who | From what | Why |
|---|---|---|
| Tests, `carrick-ladder`, `carrick-bare`, `carrick-model` | what `tests` lists | A test that stops has said what it had to say |
| `carrick-machine`, `-kvm`, `-hvf` | the guest's list | `expect` on a lock that a panic has poisoned is right there |
| `carrick-wire`, `-sync`, `-arch`, the CPU leaves | `disallowed_types` | Their job is atomics |
| `carrick-soft*` | the three casts, with one `#![expect]` for each crate | An instruction's arithmetic wraps and truncates by definition |

- **Clippy sees only what it compiles.** The CPU leaves, the Mac's adapter and the guests are empty on the host, so each is linted for its real target.
- **CI's file:** only the director can push a change to `.github/workflows/`. Send the text with the pull request. From then on the lists change in `scripts/lint.sh`, which anybody can.

**Second: the signatures.**

```rust
// carrick-wire/src/stop.rs. The one place where guest code stops on purpose. The only `panic!` is in `stop`
#[track_caller] pub fn stop(law: &'static str) -> !;
#[track_caller] pub fn check(ok: bool, law: &'static str);
#[track_caller] pub fn must<T>(there: Option<T>, law: &'static str) -> T;
// carrick-wire/src/num.rs
pub struct Ticks(pub u64);                    // from carrick-arch. `carrick-sync`'s `Instant` goes
pub const fn index(n: u64) -> usize;          // an assertion says that `usize` has 64 bits
// carrick-wire/src/boot.rs
pub const REACH: u64 = 512 << 30;             // the first guest address that no kernel sees
// carrick-wire/src/record.rs. The padding of a `TraceRing` becomes `counts`
pub enum Count { Call, UnknownCall, Fault, Switch, Wake, Request, Doorbell, Reply, Flush,
                 FrameOut, FrameBack, ObjectMade, ObjectEnded, StackOut, StackBack }
// carrick-arch
pub struct Pages(pub usize);                  // in `VaRange` and `NewMapping`, and for offsets in an object
fn stack_use() -> StackUse;                   // in `Arch`: { deepest, len } of this CPU's own stacks, the fullest one
// carrick-mem, in `Sys`
fn count(what: Count);
```

`carrick-sync` may depend on `carrick-wire` from now on, for `Ticks` and `check`. Its own `check` goes. The leaves fill their start and trap stacks with the pattern at boot, and `stack_use` reads how far it is gone. x86-64's trap stack has 8 KiB and must keep 2 of them. Its leaf also checks at boot that RAM and images end below `REACH`, as arm64's does.

*Tests:* `every_habit_is_caught`: one file with an example of each habit, linted with the same flags, gives exactly the findings it should. A lint whose name is misspelled finds nothing and looks the same as a clean tree. `a_broken_law_stops_with_its_name`, `a_leafs_own_stacks_are_measured` (a new row of `carrick-bare`, on both CPUs).

## 1.1 Memory (B)

### 1.1a The fake CPU

*Files:* `crates/carrick-ladder/src/fake_cpu/{mod,memory,run}.rs`, in place of `fake_cpu.rs`, whose bodies are all `todo!()`. *Interface:* `Arch` for `FakeCpu`, and `Platform` and `Sys` for `Fake`. No signature changes.

- **Its RAM is one block of host memory,** and it walks real four-level tables in there.
- **It has a cache of translations for each CPU,** which only a flush empties. Without that, a missing flush would never show in a hosted test.
- **A kernel stack is a host thread.** `switch` wakes the other one and parks this one. A "CPU" is what the running thread holds.
- **A user program is a list of calls** in user memory, three numbers each. `enter_user` reads the next one through the tables, so the toy's own loading path is under test too.
- **`Fake::switch_away` is a drain point,** as the trait says. While its CPU has nothing to run it answers interrupts: it calls a function that a test sets, and 1.3a supplies that function for the kernel.
- **Each test has a machine of its own.** `Fake::machine(cpus, ram, |m| ..)` makes one, and its threads find it. Two tests in one process must not see each other's counts.

*Tests:* `a_stale_translation_is_used_until_the_flush`, `a_copy_stops_at_a_hole`, `two_cpus_switch_threads`, `idle_returns_for_a_wake_that_came_first`, `two_machines_dont_share_a_count`.

### 1.1b `carrick-mem`

*Files:* all of `crates/carrick-mem/src`: `ref_`, `frames`, `stacks`, `collections`, then `tables`, `space`, `transfer`. Two pull requests, in that order. *Detail:* `core.md` 2.3, 2.4 and 6. **These signatures change,** and the rest stay as they are in the code:

```rust
impl<S: Sys> Memory<S> {
    pub unsafe fn new(free: Range<Gpa>) -> Memory<S>;   // not the boot record: the kernel takes a place for itself first
    /// For what is too big for a stack, such as the command buffer. It starts as zeros, and is never freed.
    pub fn keep_zeroed<T: Atomics, H: MaySleep>(&'static self, at: &mut At<'_, H>, n: usize) -> Result<&'static [T], NoMemory>;
    /// Every CPU is idle. Used plus spare equals made, for each pool. Every frame is accounted for. No stack is past 12 KiB.
    pub fn check(&self, at: &mut At<'_, Drain>) -> Result<(), &'static str>;
}
```

- **Runs of frames.** `Array`, `Bytes` and `keep_zeroed` need neighbouring frames once they pass a page. The allocator hands out 1, 2, 4 and so on up to 512, or says `NoMemory`. Single frames come out densely, and each is zeroed first, because it may hold somebody else's data.
- **`Stacks::take` paints a new stack once** (STACK). `take` can run on two CPUs at once, and `map_stack` copes with that.
- **`resolve` returns `Fault`.** Every page is mapped up front.
- A page map keeps 8 bytes for each page, and an assertion says so, because every fork copies them.
- A `Shootdown` that is dropped in a product build is finished at a drain point, by a private path.
- **It counts** frames, objects, stacks and flushes through `Sys::count`.

*Tests:* `a_space_gives_back_every_frame`, `a_transfer_stops_at_a_hole`, `unmap_beside_a_copy`, `a_dropped_shootdown_is_caught`, `freed_frames_are_never_read` (poisoned), `memory_runs_out_at_each_allocation`, `stacks_are_reused`, `a_deep_stack_is_named`, `neighbouring_frames_or_no_memory`, `the_last_ref_ends_at_a_drain_point`, `a_map_keeps_its_order`, `as_many_frames_after_2n_rounds`.

*Later:* `duplicate`, repairing a fault, and a `Transfer`'s spare frame: slice 2. `Mapped::Private(Some(..))`, `Mapped::Shared` and `MemObject`: slice 3.

## 1.2 Threads and processes (C)

*Files in `carrick-kernel`:* `thread`, `sched`, `process`, `idle`, `audit`, `trace`, and a new `panic`. Also `carrick-ladder/src/toy.rs`, and the test kernel, `carrick-ladder/kernel/{main,rows}.rs`. *Detail:* `core.md` 3.8, 7.1, 7.2 and 9.

```rust
pub fn run<A: Arch>(record: &'static BootRecord, cpu: CpuId, kinds: Add<A>) -> !;            // it was generic over `S`, but only `Real` can find its kernel
type Add<A> = fn(&mut Kinds<Real<A>>, &mut At<'_, Top>) -> Result<(), NoMemory>;
/// `first` takes the control thread's place. For tests, and for 1.5b before 1.3c has landed.
#[doc(hidden)] pub fn run_with<A: Arch>(record: &'static BootRecord, cpu: CpuId, kinds: Add<A>, first: First<A>) -> !;
type First<A> = fn(&mut At<'_, Top>, &Current<'_, Real<A>>, &'static Kernel<Real<A>>) -> !;
pub fn panicked<A: Arch>(record: &'static BootRecord, info: &PanicInfo<'_>) -> !;            // panic.rs. For the kernel file's panic handler
pub struct Thread<S: Sys> { id: ThreadId, word: Word<S>, stack: Option<KernelStack>, program: Option<Program<S>> }   // the control thread has no program
struct Program<S: Sys> { process: Ref<Process<S>>, role: Ref<dyn ThreadRole<S>> }            // a `Cx` borrows one, so only programs have a `Cx`
enum Want { Loaded, Sole(ThreadId), Closed }                                                 // `Loaded` is new: how the load went
```

- **Where the kernel lives.** At `free_base`, on every CPU: a word that is 0, then the `Kernel`, then one `ThisCpu` for each CPU. CPU 0 fills them in and sets the word, and the others idle until it wakes them. `Memory` starts behind that. No writable static, and nothing to pass from CPU to CPU.
- **`panicked`** finds this CPU's crash record through `Arch::window`, writes the text and then its length, and halts with `FATAL`. It works before the kernel exists, because it needs only the boot record. The leaf's own `crash.rs` stays private: it is for faults.
- **The scheduler writes the thread's number into the crash record at every switch.**
- **The phase table** of `core.md` 7.1, without its `Narrowing` rows.
- **The idle check** runs `Word::check` on every thread, `Gate::check` on the nodes of every channel and job, each process's `audit`, and `Memory::check`. It compares `stack_use` on every CPU. It adds up `enrolled` over all CPUs. If that isn't the number of nodes it checked, it says so.
- **Nobody leaves idle while the check runs.** A CPU that leaves takes itself off the count, then looks whether a check has begun. The checker says that it has begun, then looks at the count. Each step is followed by the full fence, as in the ring. It is written over the ring's small trait and gets a loom model with `carrick-model`, because two such steps in the wrong order are the oldest mistake there is.
- **The toy gets a fourth call, `PASS`:** wait for a token, then hand it on.
- **The kernel runs on real CPUs here already.** `kernel-test` is a kernel file with the toy. Its `first` launches the programs of one row, waits for them and halts. It needs no requests, so `carrick-bare`'s runner starts it, on KVM and on the m4.
- **A thread must be whole on the next CPU.** Parking releases what `switch` saved, and claiming acquires it. The storm of 0.8 can't see that release go missing, because the host's own park and unpark hide it, and x86-64 hides it too. So one row runs on the m4: a thread keeps numbers of this round on its kernel stack and in its saved registers, sleeps, and checks them on the other CPU. **Its control is a second kernel file,** built with `--cfg carrick_planted="ParkRelaxed"`, which `mistake.rs` learns to read. The control must fail on the m4. If it never does, the row proves nothing: say so, and call the architect.

*Tests, on both real machines:* `a_token_aimed_at_the_idle_gap` (a million times, two CPUs), `a_thread_is_whole_on_the_next_cpu` and `control_park_without_release` (the control on the m4). *Hosted:* the same token, `nobody_leaves_idle_during_the_check` (loom; planted: `ChecksThenSays`, `LeavesThenLooks` without the fence), `the_idle_check_names_a_lost_wake` (one is planted), `the_idle_check_counts_every_object`, `a_thread_never_runs_before_it_is_saved`, `nothing_left_after_exit`, `the_first_to_end_a_process_wins`, `a_load_that_fails_ends_the_process`, `a_panic_before_the_kernel_exists_is_recorded`, `a_deep_kernel_stack_is_a_finding`, `a_pool_whose_counts_dont_add_up_is_a_finding`.

*Later:* `narrow`, `commit_space`, `reopen` and `OldSpace`: slice 3, with exec. Alarms that end a slice, `Loan` and `Exiting::put`: slice 4. `breathe`: slice 2.

## 1.3 The wire, streams and jobs

### 1.3a The protocol, its model, and the loader's places (C)

*Files:* `carrick-wire/src/{slot,ring,command}.rs` and `src/model.rs`; `carrick-machine/src/{loader,ram,wreck}.rs`; `carrick-bare/src/host.rs`; the new crate `carrick-model`; `carrick-kernel/src/{host,drain,sched}.rs`, only the lines below; and `build/kernel-file.rs`, which is `carrick-bare/build.rs` moved. *Needs no kernel and no memory.* **This piece owns every wire body.**

| Body | Side | Owner | First used by |
|---|---|---|---|
| `Slot::ask`, `answered`; `Ring::push` on an outbox, `pop` on a reply ring | guest | 1.3a | 1.3b |
| `Slot::asked`, `answer`; `Ring::pop` on an outbox, `push` on a reply ring | host | 1.3a | 1.4 |

`Request` becomes the one enum of D4.8, with `Accept` and `Option` gone until slice 8. `asked` copies the slot once and refuses everything that D4.8's table calls malformed and that one slot can show. What needs memory of earlier requests, such as a stream id in use, is 1.4's.

```rust
// carrick-machine/src/loader.rs. `record` is as the guest will read it, with every place filled in
pub struct Loaded { pub entry: EntryState, pub record: BootRecord }
impl KernelFile { pub fn load(&self, ram: &GuestRam, record: BootRecord) -> Result<Loaded, BadKernel>; }   // `TooBig` if the tables don't fit
// carrick-machine/src/wreck.rs. From carrick-bare/src/host.rs, which then uses it
pub struct Crash { pub cpu: CpuId, pub thread: u64, pub why: String, pub site: [u64; 5] }
pub fn crashes(ram: &GuestRam, record: &BootRecord) -> Vec<Crash>;
pub fn counts(ram: &GuestRam, record: &BootRecord) -> [u64; 15];     // `Count`'s order, summed over the CPUs
pub struct RegisterFile(pub Vec<(&'static str, u64)>);               // the adapter knows the names. It is `Display`
// carrick-kernel, so that 1.2 and 1.3b need nothing from each other
impl<S: Sys> ThisCpu<S> { pub unsafe fn install(place: NonNull<ThisCpu<S>>, cpu: CpuId, host: HostPort<S>); }   // and the body of `here`
impl<S: Sys> HostPort<S> { pub fn new(requests: &'static Requests<S>, cpu: CpuId) -> HostPort<S>; }
impl<S: Sys> Requests<S> { pub(crate) fn audit(&self, at: &mut At<'_, Drain>) -> Result<isize, Finding>; }   // how many nodes it checked: 0 until 1.3b
pub fn drain_here<S: Sys>(at: &mut At<'_, Drain>);                   // the whole of drain.rs. Whoever implements `Platform` calls it
```

- **One build script for every kernel file.** Each package says `build = "../../build/kernel-file.rs"`, which Cargo allows. If a kernel outgrows its 4 MiB of code, the link stops and names the two constants to raise.
- **The order in RAM** is D4.1's: kernel, boot record, crash records, slot table, trace rings, `free_base`. `carrick-bare` stops carving a place at the top of RAM. Its own page moves to just below `free_base`, so that a whole kernel can run under the same runner.
- **`most_ram` and `Images::after` stop at `REACH`.** Today KVM promises up to 256 TiB, and the kernel sees 512 GiB.
- **`drain_here`** runs this CPU's list through `S::drain_list` and then the replies, until both are empty, and rings once. `HostPort::drain` pops. Handing a reply to its owner is 1.3b's.

**The model.** Nothing uses the ring before this has landed. The push and pop are written once, over a small trait for one shared number and one fence. The shipped ring and the model both call them, the model with two or four places instead of 16,384. `carrick-model` is the harness that 0.8 built for `carrick-sync`, moved out so that both use the same one: scenarios, planted mistakes, and a child process for each run.

| Scenario | What must hold |
|---|---|
| `a_push_beside_the_last_look` | The receiver finds the slot, or `push` said true |
| `two_pushes_beside_the_last_look` | At least one `push` that the receiver missed said true |
| `a_request_is_whole` | Whoever pops a slot reads all of the request |
| `a_reply_is_whole` | The same the other way, and it is this round's reply |
| `a_slot_goes_round_twice` | Asked, answered, asked again: nobody reads the old one |
| `two_host_threads_answer_one_cpu` | Under the sender's lock, each reply arrives once |
| `the_counters_wrap` | Three pushes across 2³², with two places |
| `a_cpu_goes_to_sleep_as_a_reply_comes` | The whole path: push, interrupt, `pending`, sleep. A lost wake is a deadlock |
| `a_cpu_clears_its_interrupt_as_a_reply_comes` | The same, with a program running |
| `a_tail_too_far_ahead_is_refused` | `BadSlot`, and no more than a table's worth of work first |

| Planted mistake | Caught by |
|---|---|
| `PushDecidesFirst`: reads the head before it publishes the tail | `a_push_beside_the_last_look` |
| `PushWithoutFence`, `PopWithoutFence` | the same |
| `PopNeverLooksAgain`: says `None` without the second look | the same |
| `TailBeforePlace`: publishes the number before the slot is in its place | `two_pushes_beside_the_last_look` |
| `TailRelaxed`, `LookRelaxed` | `a_request_is_whole` |
| `AnswerAfterPush` | `a_reply_is_whole` |
| `TwoSendersNoLock` | `two_host_threads_answer_one_cpu` |
| `CountersStopAtTheTable` | `the_counters_wrap` |
| `TrueIsIgnored`: nobody interrupts | `a_cpu_goes_to_sleep_as_a_reply_comes` |
| `LooksThenClears`: drains, then clears `HOST` | `a_cpu_clears_its_interrupt_as_a_reply_comes` |

Loom handles the full fence exactly, and treats `SeqCst` loads and stores as acquire and release. It doesn't try load buffering. Say so in the result.

*More tests:* `every_malformed_slot_is_refused` (each operation, each spare word), `the_loader_keeps_its_places_apart`, `ram_too_small_for_the_tables_is_refused`, `a_crash_is_read_after_the_halt`, `more_than_the_window_is_refused`.

### 1.3b Requests and streams (B)

*Files in `carrick-kernel`:* `host`, `stream`. *Detail:* `host.md` 2.3 to 2.5. D4.8 has the rules.

```rust
pub struct Stream<S: Sys> { channel: Ref<Channel<S>> }        // `write` and `read` keep their signatures. `Pooled::last` hangs up
pub(crate) struct Channel<S: Sys> { /* today's fields of `Stream`, and its control slot */ }
impl<S: Sys> Stream<S> {
    pub(crate) fn open(at: &mut At<'_, Top>, offer: Offer) -> Result<Ref<Stream<S>>, NoMemory>;
    pub(crate) fn channel(&self) -> &Ref<Channel<S>>;         // for a job, which mustn't keep the stream open
}
enum OutWant { Room, ToSend, Taken(u64) }                     // `Taken`: the host has the first n bytes, or never will
pub enum InFlight<S: Sys> { Channel { channel: Ref<Channel<S>>, half: Half }, Command, Report }   // `Held` goes
pub(crate) struct Requests<S: Sys> { /* the slot table, who owns each slot, and the free stream ids */ }
```

- **Why two types.** An object that waits at its own gate keeps itself alive. So a `Stream` that did would never end, and stdout would never close. Programs hold the `Stream`. When its last `Ref` goes, it tells the `Channel`, which sends what is queued, takes back its nodes and closes.
- **Nothing else goes out for a stream until its `Open` is answered.** Bytes may be written meanwhile.
- **When the host closes its end,** the queued bytes are dropped, and the next `write` gets the error. Nobody waits for room that won't come.
- **A stream asks for input only after somebody's first `read`.** So standard output never asks.

*Faked:* the host is a thread in the test that uses `carrick-wire`'s host side.

*Tests:* `one_doorbell_for_a_batch`, `a_reply_before_the_sleep_is_kept`, `an_object_runs_before_its_cpu_idles`, `a_full_stream_makes_the_writer_wait`, `two_writers_keep_their_lines_whole`, `writes_share_a_send`, `the_last_end_closes_after_the_bytes`, `a_closed_host_end_is_an_error_and_no_hang`, `a_reply_that_claims_too_much_stops_the_kernel`, `ids_and_slots_come_back`, `no_stream_left_is_no_memory`.

*Later:* `Stream::read` and `Incoming`: slice 3, the first program that reads standard input. `Accept`, options, half-close: slice 8.

### 1.3c The control thread and jobs (B)

*Files in `carrick-kernel`:* `control`, and a new `job`.

```rust
pub(crate) fn control<S: Sys>(at: &mut At<'_, Top>, me: &Current<'_, S>, kernel: &'static Kernel<S>) -> !;   // no `Cx`: it has no program
struct Job<S: Sys> { id: JobId, process: Ref<Process<S>>, streams: [Option<Ref<Channel<S>>>; 3], /* its nodes */ }
```

The control thread takes commands, and never waits for a file or a program. Its buffer has 64 KiB and is kept for ever. It copies the payload out and asks for the next command before it acts on this one. A program loads itself on its own first thread.

A job is an object, not a thread. Every step is a grant:

| State | What it waits for | What it sends |
|---|---|---|
| Loading | `Loaded` at the process's gate | `Report Loaded`, or `NotStarted` and the reason |
| Running | `Closed` at the same gate | |
| Emptying | `Taken` on each of its streams: every byte written before the end | |
| Reporting | the one report slot, first come, first served | `Report Ended` |

- **A child may keep the stream open.** The job doesn't wait for that. It waits only for bytes written before the program ended.
- **`Stop`** ends every program, waits for every report, and halts with `DONE`.
- **A command that makes no sense stops the kernel,** because only a broken host sends one. A `Kill` for a job that has ended is no mistake.

*Tests:* `the_exit_report_follows_the_output`, `a_stuck_load_can_be_killed`, `the_same_offer_twice_is_one_stream`, `two_programs_that_end_at_once_are_both_reported`, `a_kill_for_a_finished_job_is_no_mistake`, `no_memory_for_a_launch_is_reported`, `stop_ends_everything_and_halts`, `a_child_that_keeps_stdout_doesnt_hold_the_report`.

## 1.4 `carrick`, the host library (A)

*Files:* `crates/carrick/src/{lib,api,backend,link,jobs,reactor,stdio}.rs`, and `carrick-bare/guest/peer.rs`. *Depends on:* `carrick-machine`, `carrick-wire`, the backends, and from outside only `libc`. *Detail:* `host.md` 1.4 and 2.4.

```rust
pub struct System;                          impl System { pub fn from_kernel_file(bytes: Vec<u8>) -> System; }
pub struct Machine;                         // `Clone`. The last one to go stops the machine
impl Machine {
    pub fn new(system: System) -> Result<Machine, Error>;          pub fn builder(system: System) -> Builder;
    pub fn run(&self, what: impl Into<LaunchSpec>) -> Result<Running, Error>;
    pub fn shutdown(self, grace: Duration) -> Result<(), ShutdownError>;
    #[doc(hidden)] pub fn counts(&self) -> [u64; 15];
}
impl Builder {                              // two CPUs and 1 GiB, unless told otherwise
    pub fn cpus(self, n: u32) -> Builder;   pub fn memory(self, bytes: u64) -> Builder;
    pub fn kick_signal(self, signal: i32) -> Builder;              pub fn seed(self, seed: [u8; 32]) -> Builder;
    pub fn start(self) -> Result<Machine, Error>;
}
pub struct LaunchSpec { pub personality: PersonalityName, pub payload: Vec<u8>, pub stdout: Stdio, pub stderr: Stdio }
impl Stdio { pub fn null() -> Stdio;  pub fn captured() -> Stdio;  pub fn piped() -> Stdio;  pub fn inherit() -> Stdio; }
impl Running {
    pub fn loaded(&self) -> Result<(), Error>;                     pub fn kill(&self) -> Result<(), Error>;
    pub fn wait(&self) -> Result<End, Error>;                      pub fn wait_with_output(self) -> Result<Output, Error>;
    pub fn take_stdout(&mut self) -> Option<PipeReader>;           pub fn take_stderr(&mut self) -> Option<PipeReader>;
}
pub enum Error { NoHypervisor, NoPermission, OneMachinePerProcess, SignalInUse(i32), TooMuchMemory { most: u64 }, TooBig { most: usize },
                 NotStarted(StartError), Kernel(Wreck), BadRequest(String), Stopped, Host(io::Error) }

// inside: link.rs
pub(crate) struct Link;                     impl Bell for Link { fn ring(&self, cpu: CpuId); }
pub(crate) struct ReplyTo;                  impl ReplyTo { pub(crate) fn send(self, reply: Reply); }   // dropped, it answers `Unanswered`
pub(crate) struct GuestBuf;                 // a request's bytes. It checks once, moves them, and calls `wrote`
```

- **On the CPU's thread:** pop the outbox until it is empty, copy each slot, check it, queue it. Never I/O. A bad slot is noted, and every CPU is kicked (D4.8). `Link` holds the machine weakly, or neither ever goes away.
- **The host keeps its own list of slots that are out,** and of streams and offers. It never trusts what the slot table says about that.
- **The reactor is one thread with `poll`,** which both hosts have and which changes no flag. It owns the descriptors we made. Slice 8 brings something faster for thousands of sockets. **Lent descriptors** get a thread each.
- **`std::io::pipe`** makes our pipes, closed on exec. Only our own end becomes non-blocking.
- **Every carrick thread blocks all signals.** The kick signal is D4.2's. `Kick::new` in `carrick-kvm` gets the new refusals. *First show that a kick is lost when its signal is ignored.* If it never is, tell the architect, and that refusal goes.
- **The seed** is 32 bytes from `getentropy`, which both hosts have.
- **`backend.rs` picks the hypervisor,** and is the only file here that names one. `Hvf` takes `()`, `Kvm` takes the signal.
- **`Machine::new` returns** when the first `NextCommand` arrives. If the kernel dies first, the error carries its last words.

*Faked:* the kernel. `peer` is a second program in `carrick-bare`: a guest that treats its launch's payload as a list of raw slots to write, rings, and halts when it's told. So a test can send any malformed slot as data. It is also the first time that the host's interrupt, the doorbell and the real CPU layers run together, on the m4 above all.

*Tests:* `each_slot_is_answered_once`, `a_dropped_reply_is_an_error`, `a_malformed_slot_stops_the_machine` (one case for each row of D4.8's table), `stdout_and_stderr_keep_their_order`, `wait_returns_after_the_output`, `kill_then_wait_with_unread_output`, `a_slow_lent_descriptor_stops_nothing_else`, `a_kernel_that_panics_says_why`, `shutdown_joins_every_thread`, `one_machine_after_another`, `a_second_machine_is_refused_by_name` (Mac), `an_ignored_kick_signal_is_refused`, `a_handler_installed_later_never_runs_for_a_kick`, `the_library_changes_nothing`: handlers, masks, limits, umask, descriptors and their flags, threads, that all of ours close on exec, and 1,000 child processes started while the machine runs and holds a mapped image.

## 1.5 Linux

### 1.5a Its numbers (D)

*Files:* `crates/carrick-linux-abi/src/{lib,errno,fd,call,elf,payload,status}.rs`. *Depends on:* wire, arch and the CPU leaves. It adds `carrick-wire` to its row in `layers.rs`. **NUMBER starts here.**

```rust
pub struct Errno;       // constants only: `EBADF`, `EFAULT`, `ENOSYS`, .. There is no way to make one from a number
pub struct Fd;          impl Fd { pub const fn new(raw: u64) -> Option<Fd>; }     // the call looks at the low 32 bits
pub struct ExitCode;    pub struct Signal;                                        // 0 to 255, and 1 to 64
pub struct Answer;      // From<usize> and From<Errno>. The only minus sign is in `Answer::register`
pub enum Call { Write, ExitGroup, Unknown(u32) }
pub mod x86_64 { pub const fn call(number: u64) -> Call; }   pub mod aarch64 { pub const fn call(number: u64) -> Call; }
pub fn parse(file: &[u8], machine: u32) -> Result<Program<'_>, BadProgram>;       // elf.rs: static files only
pub struct Payload<'a> { pub args: Strings<'a>, pub env: Strings<'a>, pub program: &'a [u8] }   // one definition for both sides: `read` and `write`
pub enum Status { Exited(ExitCode), Signalled(Signal) }      // from an `End`
```

- **Each constant is checked against the `libc` crate,** in a test that runs on real Linux for each CPU: x86-64 in `checks`, arm64 in the new job below. A Mac's `libc` has other numbers, so nothing is checked there.
- **`parse` reads a stranger's file.** A segment may begin in the middle of a page, as both of our `hello`s do.

*Tests:* `every_number_is_linuxs` (in `tests/every_number.rs`), `a_damaged_program_is_refused_and_never_panics`, `a_payload_comes_out_as_it_went_in`, `an_end_becomes_the_right_status`.

### 1.5b The personality and the kernel files (C)

*Files:* `crates/carrick-guest-linux/src/{lib,door,regs,write,load}.rs`; `crates/carrick-kernel-linux/src/main.rs`; `crates/carrick-ladder/kernel/main.rs`, which gets Linux beside the toy; `crates/carrick-linux/src/lib.rs`.

```rust
pub struct Linux<S: Sys>;                   // a `Personality<S>`, where the CPU's registers are `LinuxRegs`
pub trait LinuxRegs: UserRegs { fn call(&self) -> (Call, [Arg; 6]);  fn answer(&mut self, a: Answer); }
pub struct Arg(u64);                        // no method returns the number. Only door.rs can turn it into something
impl Arg { fn fd(self) -> Result<Fd, Errno>;  fn buffer(self, len: Arg) -> Result<UserRange, Errno>;  fn exit_code(self) -> ExitCode; }
// carrick-linux
pub struct Program { pub file: Vec<u8>, pub args: Vec<CString>, pub env: Vec<CString> }   // Into<LaunchSpec>
```

- **Two calls,** `write` and `exit_group`. Anything else answers ENOSYS and is counted.
- **What a call does with a mistake is Linux's order:** first the descriptor, then the address, then the bytes. `edges` in 1.6a shows it.
- **A kernel file** is a dozen lines: `kernel_main`, which keeps the boot record in a static and calls `run`; the panic handler, which calls `panicked`; and the leaf's note. `carrick-kernel-linux` has Linux alone. The ladder's `kernel-test` now has both.
- **Tests find the kernel file** under `target/`, as the bare guest's do. Building it into `carrick-linux` waits for slice 3, when somebody other than a test runs it.

*Tests, on `Real<FakeCpu>` through `run_with`:* `an_unknown_call_is_counted`, `a_write_stops_at_a_hole`, `a_segment_that_starts_inside_a_page`, `a_program_too_big_for_memory_is_not_started`, `a_fault_ends_the_program`.

*Later:* EPIPE's signal: slice 5.

## 1.6 `carrick-ladder`, the runner (A)

### 1.6a The programs, and what real Linux says

*Files:* `crates/carrick-ladder/programs/*.rs` and what they build to, `native/aarch64/*`, `src/{native,programs}.rs`, `tests/native.rs`.

**A test program is one Rust file with no library,** compiled by the pinned `rustc` alone. No C, no assembler, no linker script, and it runs on real Linux as it is. I tried it for both CPUs: two builds in two folders gave the same bytes. The built files are committed, 1 to 2 KB each, so every machine runs exactly the same program. A test on Linux builds them again and compares.

| Program | What it does |
|---|---|
| `hello` | writes to stdout and stderr, and ends with 7 |
| `edges` | `write` with every odd descriptor, address and length, and a call that doesn't exist. Prints each answer |
| `fault` | reads address 0 |
| `calls`, `lines` | the timed ones (D7) |
| `toy_hello`, `toy_token` | for the toy, as flat code of at most 256 bytes |

Don't take `x86_hello.S` from `main`: it ends with `exit`, which this slice doesn't have. On arm64 Linux gives programs 48 bits of address and we give 47, a recorded limit, so `edges` tests past 48 there.

**Where arm64's results come from:** GitHub's `ubuntu-24.04-arm` runner, which is real Linux on real arm64. A new job in `checks` runs every program there three times and compares it with the committed record: both outputs, the status, the kernel's version, and the program's SHA-256. So the record can't go stale unnoticed. The Mac reads the record and refuses one for another program. x86-64 needs none, because the KVM host runs the program itself.

```yaml
  native-arm64:
    runs-on: ubuntu-24.04-arm
    timeout-minutes: 10
    steps:   # check out and install Rust as `checks` does
      - run: cargo test --locked -p carrick-linux-abi -p carrick-ladder --test every_number --test native
```

*Tests:* `the_programs_are_built_from_their_source`, `native_linux_agrees_with_the_record`, `a_record_for_another_program_is_refused`.

### 1.6b The rows on carrick

*Files:* `src/{run,compare}.rs`, `tests/ladder.rs`, `src/bin/against-docker.rs`. It runs a program on real Linux where the host allows, else reads the record, then runs it on carrick, and compares both outputs and the status. It prints the counts.

**Every machine gets a process of its own, on both hosts.** The runner starts itself again for each run, as the models do. A Mac allows no other way, a crash takes nobody else with it, and a signed program stays signed.

| Test | What it shows |
|---|---|
| `hello`, `edges`, `fault` | the same as real Linux |
| `the_toy_beside_hello` | two kinds in one kernel |
| `a_token_between_two_cpus` | `toy_token` again, now with the host library and Linux beside it |
| `hello_makes_exactly_these_requests` | 10: two `NextCommand`, two `Open`, two `Send`, two `Close`, `Loaded` and `Ended`. At most that many doorbells, and no other exit |
| `a_call_that_does_nothing_costs_nothing` | no request, switch or flush in a million |
| `nothing_is_left_after_two_thousand_programs` | CLEAN: 1,000 `hello`s, then 1,000 more |
| `nothing_a_program_passes_stops_the_kernel` | `edges`, with random numbers from a printed seed |
| `two_machines_at_once` (KVM) | two in one process |
| `a_program_that_must_fail_fails` | one record is wrong on purpose |
| `every_listed_program_ran` | the list, the count and the CPUs |

**`against-docker`** runs `calls` and `lines` as D7 says. The director runs it on a bare-metal KVM host and on the m4 when the slice closes.

## 1.7 The x86-64 soft engine (D)

*Crates:* `carrick-soft` and `carrick-soft-x86`. It needs only `carrick-machine`. No kernel runs on it in this slice.

- *Copy from `main`:* `crates/carrick-softcpu-x86`, `carrick-softmmu`, `carrick-host-jit`, `crates/carrick-core/src/mm/retirement/invalidation.rs` and `crates/carrick-core-abi/src/mm/served.rs`.
- *Then change it:* `spike/4397-x86` holds the seven fixes behind switches in `carrick-softcpu-x86/src/{block,context,cpu,emit,machine,mmu}.rs` and `carrick-softmmu/src/{retirement,walker}.rs`. Bring in all seven with no switches, three of them as types (D7, the soft engines). Use `GuestRam` for memory. Delete `arbiter.rs`, the environment switches, and the public items nobody uses.
- *Harness:* `spikes/next-x86-two-cpu/src/{main,soft}.rs` and `guest.s` become its tests, one for each row: `smc_ipi`, `smc_nobar`, `first_run`, `code_remap`, `split_vs_lock`, `split_vs_store`, `xchg_split`, `turns_stos`, `turns_pop`, and the rest.
- *Lints:* the copy commit can't pass them, so the two commits land together. Overflow checks stay on until a measurement says what they cost here.

*Done when* every row passes in parallel, idle and loaded, and every sabotage still fails its row. *Then* it learns the x2APIC, and runs `carrick-bare`'s rows.

## The builders' gap list, item by item

| Gap | Where it went |
|---|---|
| Slot and ring bodies, and no model | 1.3a |
| `slots`, `trace`, `crash` are 0; the crash place carved by hand | 1.3a. The order is in D4.1 |
| No entropy | 1.4: `getentropy` into `seed` |
| No wall clock page | **Slice 4,** with clocks. Nothing here asks the time, and a new field costs only a higher `PROTOCOL` |
| Unknown or repeated `Offer` | The machine stops (D4.8). 1.4 checks it |
| No log, entropy or fatal request | **None will come.** The crash record and the seed cover the last two. A log is slice 5's to ask for |
| `Racy` with two sizes (#4421) | **Slice 8.** D4.8 says why it can wait |
| No `GuestBuf`, and `wrote` after every write | 1.4 |
| No outside crates for `carrick` | `libc` alone. 1.4 changes its row |
| Which kick signal | `SIGSTKFLT`, or the caller's (D4.2). **One correction, which 1.4's test has to prove:** a kick shouldn't run an embedder's handler, because the CPU's thread blocks the signal outside `KVM_RUN`. The danger is the other way round: our thread can take a signal that was sent to the whole process (sigtimedwait(2): pending means the thread's *and* the process's) |
| `Bell::ring` can't return an error | It needn't: note it, and kick (D4.8). 1.4 |
| No harness for "the library changes nothing" | 1.4 |
| 512 GiB seen, 256 TiB promised | 1.3a: `REACH`, on the host. The x86-64 leaf checks the record at boot, as arm64's does: 1.0 |
| 4 MiB of code | Enough for now, and the link stops if it isn't. 1.3a |
| No check of frame sizes; 16 KiB start and 8 KiB trap stacks | STACK. 1.0 for the lint and the leaves, 1.1b for the threads |
| The Linux crates, the build script, the panic handler, the thread in the crash record | 1.5a and 1.5b; the script is 1.3a's; `panicked` and the thread are 1.2's |
| No names for registers | 1.3a: the adapter supplies them |
| CPUID leaves for topology and frequency | **Slice 4,** when a program can ask how many CPUs there are |
| UMIP missing from the CPU table | **Slice 2,** with the first C programs. No secret is behind it, only an address |
| Rows of 0.7 still missing on x86-64 | **Slice 0.** They don't hold up 1.0. `the_fault_path_answers_a_flush` must pass before 1.2 lands, and `copies` before 1.1b does, because it decides whether a copy tries the CPU first |
| No Mac in CI | **Done:** the status `mac-m4` on every head |
| The Mac's host interrupt has never met the arm64 CPU layer | 1.4, with `peer` |
| No arm64 Linux for the ladder; constants; no assembler on a Mac | 1.6a, 1.5a: GitHub's arm64 runner, committed programs, plain Rust |
| One machine for each process on a Mac; no `two_machines_at_once` on KVM | A process for each run, everywhere, and that test on KVM alone. 1.6b |
| `carrick` picks a backend and its options | 1.4, `backend.rs` |
| The fork check with a mapped image | 1.4, in `the_library_changes_nothing` |
| Late alarms on a Mac | **Slice 4.** Nothing here has a deadline |
| Nothing shows that a thread's saved registers reach the next CPU | 1.2: `a_thread_is_whole_on_the_next_cpu`, with a control that must fail on the m4 |
| No M1, no macOS 15 | The owner's to decide. D11 says so |
| `stacks_2` read relaxed, `affinity` without a barrier | #4414, which has landed. 1.0 looks at both again when it fills the leaves' stacks |

**Found while writing this, and on neither list:** the fake CPU had no owner and no bodies (1.1a). Nor had `collections` (1.1b). A `Stream` could never end (1.3b). Nothing turned a program's end into a report (1.3c). The control thread needed a `Cx` that it can't have, and there was no place for the kernel itself (1.2). `carrick-sync` and `carrick-arch` each had a type for the same clock (1.0).

## The end of slice 1

Every test above passes on KVM x86-64 and on the m4, with at least two CPUs. The idle check runs with every program and finds nothing. The counts are exact, and `calls` and `lines` take at most twice Docker's time on both. **Stop and call the architect** if the requests of a system call can't be made constant, something needs to wait that is neither a thread nor an object, or a piece needs a file that another one owns.

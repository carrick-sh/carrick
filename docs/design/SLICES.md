# Building slices 0 and 1

For builders. You don't need the debates behind this. **D4.3** means section 4.3 of `DESIGN.md`, which has the signatures I don't repeat. `machine.md`, `core.md` and `host.md` have more detail; where they differ from `DESIGN.md`, it wins.

The pieces of slice 2 are in `SLICE2.md`, and those of slice 3 in `SLICE3.md`. The rules below hold for them too.

**What we're building.** A library that runs a small VM. Inside it, carrick's own kernel runs Linux programs. Slice 0 is the bare machine: both CPU types boot, take interrupts, switch, fault and flush, with no kernel. Slice 1 runs a static `hello` beside a toy program of another kind.

## Rules for every piece

- **A pull request starts from `main`, and never from another pull request.** If you need something that hasn't landed, wait or take another piece. A draft may open before that, if it builds on `main` alone. One pull request for each numbered piece, or smaller. Someone other than your own agent reviews it.
- **Clean room:** never read Linux, glibc, QEMU or other copyleft source.
- **Planted mistakes ship with the piece.** Write down how your code could be wrong, and which test notices. Each such mistake stays in the tree, and CI plants it in every pull request of its lane and at every landing (`DESIGN.md` 8). That's for a changed test as much as for changed code. #4431 made a test 500 times faster, and it no longer noticed that SYSCALL left interrupts on. Nothing else did either. What no hook can reach, such as an instruction in assembly, you break by hand once, and the pull request says so.
- **A test holds on a busy machine too,** when it passes and when it notices its planted mistake. Try both 100 times beside a load. Then give the whole test a single one of the host's cores, on Linux with `taskset -c 1`. There its CPUs run in turns, so a test that only gives them some fixed time fails each time, and not now and then. `nobody_leaves_idle_during_the_check` gave two CPUs 0.2 ms to go to sleep. On one core they met once in 500 rounds.
- **Code that holds an invariant checks it itself in test builds:** whenever it lets go of its lock, with `check`, under `cfg(debug_assertions)`. Then a test only has to cause trouble. It needn't know what trouble looks like. The gate is first (1.0f).
- **A checker is checked with cases whose answer we know, before anything rests on it.** That goes for a model checker, a lint, a test runner and a script that counts. loom left orders out without a word, and we had written "in every order" (#4444).
- **No speed-up without a count or a measurement that asks for it.** The plain version lands first, and the pull request names the number before and after. #4418 saved a walk through the waiters, and that overlooked one of them.
- **A reviewer's suggested fix gets the same doubt as any other code:** a test, a planted mistake, and a look by somebody else. #4418's second serious mistake was the reviewer's own fix.
- **Review starts at the first draft** for a piece that others wait for: 1.0e, 1.0g and T1 to T6. The draft opens as soon as its signatures and its first test are there, and the reviewer begins with the design.
- **Traits have no default answers,** and a test double fails on a call it didn't expect.
- **Guest crates are `no_std` with no writable statics,** except the CPU leaves and the kernel binary. Neutral crates have no `cfg` for a CPU or a host.
- **Releasing takes the token.** Nothing that holds a place in a gate or a lock is released by `Drop` (D3, RANK).
- **To bring code from `old` or a spike:** first commit copies the files as they are, second commit changes them. Name the source commit.
- **There is no line count to hit or to stay under.** What counts is whether the piece keeps to the rules of D3.
- **The interface has one keeper, builder C.** If a signature is wrong, open a pull request that changes both sides. Don't work round it.
- **GitHub runs `scripts/lint.sh` when code is pushed to a pull request against `main`.** Look at what it says before you push again. On a stack's upper layers, run it yourself (AGENTS.md). To see one finding again, run it yourself. If a lint is wrong about a line, write `#[expect(.., reason = "..")]`. If it's often wrong, say so, and it goes.
- **Run `scripts/ready.sh` before you ask for a review,** and put its text into the mail. It names what a review would find first: an old base, a missing record, a new test that no planted mistake can show to be useful, a red lint. It also says what nobody has checked, so the reviewer knows where to look. Its head stands in it with all its digits, so it says nothing about a later one (#4994).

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
17. **Compile an interface before you hand it out,** with stubs, for every target. Seven signatures of slice 1 read well and couldn't be built.
18. **A test in which two CPUs meet arranges the meeting and counts it.** It never waits for luck. `the_fault_path_answers_a_flush` met 100,000 times in seconds on nested KVM. On a quiet M4, 128 million rounds gave 12,619 meetings, and the test ran out of time. Three tests before it had the same fault. `carrick_bare::Meeting` does both, and a test in which nobody met fails with the meeting's name. It orders no memory, so it hides no missing barrier.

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

The smallest thing that everything depends on, almost all of it signatures. **It has landed,** and so has everything else in this slice but 0.8 (#4418). Where the code differs from this text, the code wins.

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

- Rust 1.96.0, edition 2024, targets `x86_64-unknown-none` and `aarch64-unknown-none-softfloat`. The second one is built with `+lse`, so that an atomic operation is one instruction. `.cargo/config.toml` says so, and `carrick-cpu-arm64` doesn't build without it.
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
2. *Lock levels.* `Top` 0, `PositionL` 8, `NameL` 10, `SizeL` 12, `ChangeL` 15, `LayoutL` 20, `Drain` 25, `FamilyL` 30, `SignalsL` 40, `MembersL` 50, `ObjectL` 60, `PagesL` 75, `TimerL` 85, `CpuL` 90, `HeapL` 95. The first five are `MayWaitForever`, and so `MayAllocate`. They and `LayoutL` are `MaySleep`. Those after `Drain` are `Spin`, and only they can be a spinlock's. `carrick-sync` keeps one more for itself, `NodeL` 100, for a waiting object's own result.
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
       pub platform: [u64; 4], pub seed: u64,       // where the seed is. The kernel takes it from there once, and leaves zeros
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
- These fail to compile, each as a `compile_fail` doc test (a wrong lock order only fails in a full build, not in `cargo check`): `lock_out_of_order`, `sleep_under_a_spinlock`, `allocate_under_a_spinlock`, `allocate_under_the_layout_lock`, `release_without_the_token`, `cpu_moved_to_another_thread`, `ended_into_an_error_code`, `two_locks_of_one_level`, `a_token_lent_as_an_earlier_level`, `a_token_that_claims_a_spinlock`, `wait_for_ever_under_the_layout_lock`, `sleep_at_a_drain_point`, `this_cpu_kept_across_a_wait`, `a_spinlock_at_a_level_that_may_sleep`, `a_way_round_the_gates`, `a_kernel_stack_from_nowhere`, `this_cpus_record_replaced`, `a_ref_outlives_its_pool`, `a_flush_under_a_spinlock`, `a_lock_inside_a_call`.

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
- Take the x86 CPUID table from `old`: `crates/carrick-x86/src/cpuid.rs` becomes `carrick-cpu-model`. Turn on x2APIC, the TSC deadline timer, and KVM's own leaves for steal time and flushing, which the x86 leaf looks for.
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
- `read_user`, `write_user` and `user_u32`. A fault inside them jumps to the recovery point in a static table. A kernel fault anywhere else is fatal.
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
| `the_fault_path_answers_a_flush` | the deadlock in `on_fault` | no hang in 1,000 rounds. In each, all CPUs have faulted before the first flush, and an interrupt has reached each of them there. KVM hides the deadlock itself once it takes a waiting CPU off its core. So the row also wants an answer to the flush, and says so if ten in a row get none |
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

`hello` prints and exits, beside a toy program of another kind, on KVM and on the m4. **At most four builders work at a time.** A, B and C are Claude Opus.

**A thin version comes first.** One tiny program prints one line through the real kernel, on KVM and on the m4, as early as possible. Then we widen it. A seam that is wrong shows up now, and not in the last piece.

**Faked in this slice:** the program arrives as bytes in the launch. Every page is mapped up front, and a page fault ends the program. There are no time slices. Nobody reads standard input: no program has one.

## The order

**A pull request starts from `main`, and never from another pull request.** A piece *lands* only when everything in its "needs" column has. Its draft may open earlier. Once 1.0b has landed the signatures are on `main`, so it builds, and only its tests are red.

**First, up to the line:**

| Piece | What | Builder | Needs landed first |
|---|---|---|---|
| **1.0a** | Typed bytes, and one ELF reader (#4430) | D | nothing |
| **1.0b** | The signatures that several pieces share, in both CPU layers too (#4433) | C | #4418 |
| **1.0c** | The lints (#4434) | B | nothing |
| **1.0e** | Planted mistakes: the one mechanism | C | 1.0a, 1.0b |
| **1.0g** | A corrected loom, checked with known answers (#4444) | D | nothing |
| **1.0f** | The gate checks itself, and `carrick-sync`'s mistakes move over | C | 1.0e, 1.0g |
| **1.6a** | Test programs, and what real Linux says (#4428) | A | nothing |
| **T1** | The loader's places, and one runner for every kernel file | A | 1.0a, 1.0b |
| **T2** | The wire's slots, ring and commands | D | 1.0a |
| **T3a** | Memory, first cut: the ground, and an empty space | B | 1.0e, T1 |
| **T3b** | Memory, first cut: mappings and copies | B | T3a |
| **T4a** | The kernel, first cut: boot, threads, processes | C | T3a |
| **T4b** | The kernel, first cut: user mode, and the toy | C | 1.6a, T3b, T4a |
| **T5** | The host library, first cut | A | 1.0e, T1, T2 |
| **1.3a** | The ring's model | D | 1.0f, T2 |
| **T6** | Output and commands, first cut: **the line** | B | 1.3a, T4b, T5 |

**Then wider:**

| Piece | What | Needs landed first |
|---|---|---|
| **1.0d** | Each CPU's own stacks measured, and `XSave` | 1.0a, 1.0b, 1.0c |
| **1.1a** | The fake CPU: the machine, and `Fake` | T3a |
| **1.1b** | `carrick-mem`: its check, and every way to run out | 1.1a, T3a |
| **1.1c** | The fake CPU: page tables and user programs | 1.1a |
| **1.1d** | The fake CPU: kernel threads | 1.1a |
| **1.1e** | `carrick-mem`: unmapping, and mappings that split | 1.1c, T3b |
| **1.2a** | The idle check, and the scheduler's hosted tests | 1.0d, 1.0f, 1.1b, 1.1d, 1.3a, T4b |
| **1.2b** | Kills and other alerts | 1.0f, T4b |
| **1.3b** | Streams that are full, shared or closed | 1.1c, T6 |
| **1.3c** | Jobs: many at once, and killed ones | 1.2b, T6 |
| **1.3e** | What a machine can refuse, and registers in a wreck | 1.0c, T5 |
| **1.4** | The whole host library | 1.3e, T5 |
| **1.5a** | Linux's numbers, typed (#4427) | nothing |
| **1.5b** | The Linux personality and the kernel files: **Linux's `hello`** | 1.5d, T6 |
| **1.5c** | The launch's payload, and which programs Linux runs | 1.0a, 1.5a |
| **1.5d** | Linux's door, its registers, and loading a program | 1.5c, T3b |
| **1.6b** | The ladder on carrick, and the speed runs | 1.2a, 1.3b, 1.3c, 1.4, 1.5b, 1.6a |
| **1.7a** | The x86-64 soft engine: the import, with its seven fixes | 1.0d, 1.0e |
| **1.7b** | The same, as a machine like the others | 1.3e, 1.7a |
| **1.7c** | The same, clean | 1.7b |

There is no 1.3d any more. T4a has all of it.

| Step | **A**, the host side | **B**, memory and output | **C**, keeper of the interface, the kernel | **D** |
|---|---|---|---|---|
| **now** | 1.6a | 1.0c | 1.0b | 1.0a, 1.0g, 1.5a |
| **1** | T1 | T3a | 1.0e, then 1.0f | T2 |
| **2** | T5 | T3b | T4a | 1.3a |
| **3** | 1.5c, then 1.5d | T6, as a draft | T4b | 1.1a |
| **4** | 1.3e | **T6: the line** | 1.0d | 1.1c, then 1.1d |
| **5** | 1.4 | 1.1b | **1.5b: Linux's `hello`** | 1.7a |
| **6** | 1.4 goes on | 1.1e | 1.2a | 1.7a goes on |
| **7** | reviews | 1.3b | 1.2b | 1.7b |
| **8** | reviews | 1.3c | reviews | 1.7c |
| **9** | 1.6b | – | – | – |

1.0g comes before T2 in D's hands. T2 proves nothing with loom, so if 1.0g takes long, T2 may go first.

A step is only an order. Whoever is done takes the next piece whose needs have landed, and **whoever waits, reviews**, T3a and T4a before anything else.

**The longest chain to the line** is 1.0b, 1.0e, T3a, T4a, T4b, T6: six landings, one after the other. That's one more than with T3 and T4 whole, and still sooner, because T3b is written and reviewed beside T4a and no longer in front of it. 1.0e and T4b are small, and T3a is written while 1.0e and T1 land. Real memory runs on both machines in the third landing, threads on two CPUs in the fourth, a program in the fifth, the line in the sixth and `hello` in the seventh. 1.0g holds up 1.0f and 1.3a, and through them T6. That chain has five landings, so there is room for one more round there. The end of the slice stays eight landings away. If somebody drops out, 1.7 pauses, because a soft CPU never holds up a slice.

**Files nobody shares.** Two pieces that can be in progress together never edit the same file. The exceptions are a line each in the root `Cargo.toml`, `Cargo.lock`, `carrick-wire/src/lib.rs`, `layers.rs` and a crate's list of mistakes. 1.0e and T1 also meet in `loader.rs` and in the function with which a test finds its guest. Whoever lands second merges them. **A mistake in a crate that another builder owns** gets a pull request of its own, from that builder.

## The thin version

**The path.** The host loads `kernel-test` and starts two CPUs. The kernel boots, and its control thread asks for a command. `Machine::run` answers with the toy and its few bytes of code. The kernel makes a process, a space and a thread, copies the code in and makes it runnable. Some CPU enters it. It asks to write a line. The kernel copies the line out of the program, puts it in a stream, sends a slot and rings. The host takes the bytes, answers and interrupts. The program ends, its report goes out, the host says stop, and both CPUs halt.

**Every step is the real crate,** and nothing here is thrown away. What a first cut leaves out is one of two things:

- a case that isn't in the type yet, so code that asks for it doesn't build, or
- `todo!("1.1e: a hole in a mapping")`, under an `#[expect]` that names the piece. It stops the kernel with those words. **Never an answer that is quietly wrong.**

### Why the toy prints first, and Linux's `hello` right after it

- **The toy crosses every seam between two crates, and between the guest and the host:** loader, boot, memory, a flush and a cache of instructions, user mode on a real CPU, a call, a copy out of a program, the ring in both directions, an end, a report. Linux's `hello` adds an ELF file, arguments and a second stream. All three are inside Linux's own crates or a second time round the same path.
- **It's there already.** `toy.rs` compiles for both real CPUs, and #4428 has `toy_hello`. Linux needs three more pieces, which would lengthen the chain by one.
- **There is less to suspect.** If the toy doesn't print, it isn't the ELF loader.
- **It isn't thrown away.** Row 1 wants it beside `hello`, and the kernel's rows use it for good.

1.5c and 1.5d are written meanwhile, so `hello` is one landing behind the line.

### The fake CPU comes beside it

Nothing on the way to the line waits for the fake CPU. Memory and the kernel meet the real page tables, flushes and interrupts first, on KVM in CI and on the m4. #4420's runner is there for that.

It still comes, right after the line and before we widen. Only there can a test run out of memory at each single allocation, see a stale translation every time and not now and then, or run under Miri. **What that costs:** until then a race in T3a to T4b shows only by chance. Planted mistakes, the gate's own check and the ring's model stand in for it, and we should expect 1.1b and 1.2a to find something in them.

**Its test platform isn't written twice.** T3a writes `carrick-ladder/src/one_each.rs`: a machine where each CPU has one thread for ever. On a real CPU that's a kernel file. With 1.1a's CPU made of host threads it is `Fake`. I compiled it for all three.

### T1 The loader's places, and one runner (A)

*Files:* `carrick-machine/src/{lib,loader,roster,wreck}.rs`, `carrick-bare/src/{lib,host}.rs` and its tests, `build/kernel-file.rs`. *The signatures are in 1.3 below.*

*It has* `Start` and `Loaded` with the places in D4.1's order; `Crash`, `Wreck`, `crashes` and `counts`; the new `on_stop` of `run_cpu`; the one build script. The runner takes its list of tests as an argument. Today it knows only `carrick-bare`'s, and T3a and T4a have their own.

*Later, in 1.3e:* `REACH`, `CreateError`'s new cases, and the names of the registers.

**It also switches on `door` for the crates that an embedder builds** (NUMBER, D3.1): `carrick-machine`, `-kvm`, `-hvf`, `-elf` and `-cpu-model`. With #4430 merged that's 16 findings, half of them in `carrick-machine`, which T1 rewrites in part anyway. The lint doesn't see a shift by a variable, one `sum` and one `next_multiple_of` there, so look at those by hand. T5 starts with the lint on.

*Tests:* `the_loader_keeps_its_places_apart`, `ram_too_small_for_the_tables_is_refused`, `a_crash_is_read_after_the_halt`. And one row of 0.7 that nobody has written yet, `the_fault_path_answers_a_flush`: T4b needs to know that. *Planted:* `RingsForOneCpu`, caught by the first. If 1.0e isn't there yet, whoever lands second adds it. The same goes for T2.

### T2 The wire's slots, ring and commands (D)

*Files:* `carrick-wire/src/{slot,ring,command}.rs`. **Every body of 1.3a's table, whole.** Nothing is thin here, because a wrong slot would look like everybody else's mistake. *Tests:* `every_malformed_slot_is_refused`, `a_ring_that_makes_no_sense_is_refused`, `a_reply_says_how_much_and_why`. *Planted:* `SpareWordPasses`, `TailTooFarPasses`, `NoSuchSlotPasses`, `UnknownErrorPasses`. It adds `carrick-wire` to T1's line for `door`: 12 findings, 7 of them in the copy loops of `racy.rs`, which expects the lint once, at its top.

The model (1.3a) follows at once, and T6 waits for it. T5 may use the ring before that, because its guest only plays a script.

### T3a The ground (B)

*Files:* `carrick-mem/src/{ref_,heap,frames,stacks,collections}.rs`, and of `space` and `tables` only what an empty space needs; `carrick-ladder/src/one_each.rs`, `kernel/memory.rs`, `tests/memory.rs`; the ladder's `Cargo.toml`. *Detail:* 1.1b below.

*It has* `Memory::{new, keep, keep_zeroed}`, the heap, the frame table, runs, stacks, `Ref`, `Pool`, `Bytes`, `Array`, `Map`, and **`Space::{new, activate, deactivate}` with its end.** T4a needs that last part: every process has a space from its first moment, though it may be empty. *Later, in 1.1b:* `Memory::check`, how deep a stack went, running out at each allocation.

- **Only the frame table says what is free.** What is written in a frame may be a program's, and a program can write anything. So a neighbour is asked for in the table, and never in its own bytes. A frame's word says one of three things: free, a free run of 2ⁿ frames starts here, or out and shared by so many.
- **The ladder builds for the bare targets from here on.** `carrick-machine`, `serde`, `serde_json` and `sha2` move to `[target.'cfg(not(target_os = "none"))'.dependencies]`. And `scripts/lint.sh` gets a line for it beside `carrick-bare`'s, and it says `guest-tests` (1.0c), or nobody lints its kernel files.

*Tests, on both real machines:* `freed_frames_are_never_read`, `stacks_are_reused`, `neighbouring_frames_or_no_memory`, `the_last_ref_ends_at_a_drain_point`, `an_empty_space_gives_back_its_root`, and `a_frame_that_claims_to_be_free` (its bytes look like a free run, and it isn't joined). *Planted:* `FrameNotZeroed`, `RunNotAligned`, `RootStaysOut`. *It checks itself:* a frame that comes back was out, and a free piece still has its poison.

### T3b Mappings and copies (B)

*Files:* `carrick-mem/src/{tables,space,transfer}.rs`, `carrick-wire/src/racy.rs` for one function, and more rows in the two files of T3a. *Detail:* 1.1e below.

*It has* `Space::map`, the final list of mappings, `protect` for a whole mapping with its flush, `Transfer`, and a `resolve` that always answers `Fault`, because every page is there from the start. *Later, in 1.1e:* `unmap`, `protect` in the middle of a mapping, a new mapping over an old one, a `Shootdown` that gives pages back.

```rust
impl Racy<'_> { pub const fn as_ptr(&self) -> NonNull<u8>; }                         // for the CPU's own copy. Whoever uses it says why there's no reference
struct Spare<S: Sys>(Array<Counted<S>, S>);                                          // frames for page tables, taken before the lock
fn publish_entries();                                                                 // in `Arch`. arm64: `dsb ishst; isb`. x86-64 and the fake CPU: nothing
impl<S: Sys> Spare<S> { fn for_all<H: MaySleep>(at: &mut At<'_, H>, range: VaRange) -> Result<Spare<S>, NoMemory>; }
impl<S: Sys> Tables<S> {
    fn fill(&mut self, va: UserVa, page: &PageSlot<S>, to: Rights, spare: &mut Spare<S>);
    fn change(&mut self, r: VaRange, to: Option<Rights>, out: &mut Shootdown<'_, S>);   // it was `restrict`
}
struct Private<S: Sys> { blocks: Array<PageSlot<S>, S> }                              // a mapping's private pages, in two levels
```

- **`protect` can't wait:** the toy writes its code into a page and then makes it runnable. It calls `publish_code` first if the pages become executable, writes each entry once with its new rights, and flushes once if any entry that was there has changed.
- **A right that is only added needs that flush, too.** A CPU may still have the weaker entry, and would refuse what the tables allow. Both makers say so: Intel's manual (SDM Vol. 3, 5.10.4.3, "a spurious page-fault exception"), and Arm's guide to memory management (101811, section 8), which names "from read-only to read-write" among the changes that need an invalidate. Only an entry that was absent needs none. In this slice such a fault would end an innocent program.
- **A new entry has to be published.** On arm64 the CPU may not see its own new entry before a barrier. `enter_user` has one, but a copy has none, and the toy's `load` maps a page and writes to it at once. A refused copy would end an innocent program. So `Space::new` and `map` call `publish_entries` before they let go of their lock. `Tables` remembers in test builds that something was written, and stops if the lock opens first. Then `enter_user` no longer needs its own barrier, once `carrick-bare` publishes too, in its own `map` and in `replace` in `guest/faults.rs`. Without that, `the_fault_path_answers_a_flush` could see a second fault on arm64 after the repair.
- **Nothing is allocated under a spinlock.** `map` counts the tables that it can need at most, and takes them first. What is left over goes back.
- **Private pages in two levels:** a frame of 512 slots for each 2 MiB, and an array that names those frames. In one long array, 64 MiB would need 32 free frames side by side.
- **A `Transfer` is the CPU's own copy, and nothing else.** Every page is there already, and `protect` has flushed. So what the CPU refuses is the program's mistake. Copying into a space that isn't active on this CPU, and trying again after a repair, stay `todo!("slice 2")`.

*Tests, on both real machines:* `a_right_goes_everywhere` (one CPU has just written there, another takes the right away), `a_change_costs_one_flush` (exactly one `Flush` for a change, and none for a new page), `a_right_that_is_added_works_at_once` (a CPU has just read there, and may write as soon as `protect` has returned), `a_space_gives_back_every_frame`, `a_transfer_stops_at_a_hole`, `a_copy_carries_on_where_it_stopped`, `control_copy_into_another_space`, `what_a_space_refuses`, `code_runs_once_it_may`, `code_runs_whichever_way_it_comes`. *Planted:* `ProtectDoesntFlush`, `AddedRightDoesntFlush` (AMD looks at the table again before it refuses, so there only the number of flushes shows it), `EntriesNotPublished` (its own check catches it, on any CPU), `TablesStayOut`, `FlushesOnePage`, `CopiesIntoAnySpace`, `CopyStartsAgain`, `CodeNotPublished` and `ShownCodeNotPublished` (arm64). The first two need several CPUs and many rounds. The pull request says how many rounds it took to catch them.

### T4a Threads and processes (C)

*Files:* `carrick-kernel/src/{sched,drain,host,thread,process,panic,trace}.rs`, where `host` has only what 1.3 below calls the ground; `carrick-ladder/kernel/rows.rs`, `tests/kernel.rs`. *Detail:* 1.2a and 1.3 below.

**It needs only T3a.** Its programs are a test personality's that never leaves `load`: there it has a thread, a process, a `Cx` and an empty space, waits, and hands on a token. I compiled that for both real CPUs.

*It has* `Home` and the boot in its order, the ground, `panicked`, `count` and `trace`; the scheduler with its run queue, `switch_away`, `queue` and idle; `launch`, `loaded`, `closed` and the phases. *Later, in 1.2a:* the idle check and all it asks, who may leave idle meanwhile, and the hosted tests. *Later, in 1.2b:* `nudge`.

- **Each CPU has a stack of its own, with one loop on it.** A thread that leaves switches to that stack, whether it goes to sleep or ends. The loop parks it or gives back its stack, drains, looks at the clock, and takes the next thread. So nobody runs on the stack of a thread that has gone, and a new thread owes nobody anything.
- **The scheduler's seat owns the thread's stack,** from the moment the thread is started until it has left it. So a launch that fails can't lose one.
- **`run_with` takes a second function, `Quiet`.** It is called once, when every CPU sleeps, no thread is queued and nobody waits for a time. Nothing is half done then, so every count is exact, and a thread that nobody woke shows at once. When it returns, every CPU halts with `DONE`. T6 adds what else may still wake somebody: a reply from the host.
- **An alarm counts only while somebody waits for it.** Another CPU may take back what waited, and doesn't wake the sleeper for that: it would cost an interrupt for each wait that ends early. So the last CPU that goes to sleep looks at every clock. It holds the one lock under all spinlocks, and every CPU needs that before it goes on. So what it sees stays true.
- **x86-64's `wake` needs #4455 first.** Every wake of an idle CPU rests on it.

*Tests, on both real machines, with two CPUs, through `run_with`:*

| Row | Planted |
|---|---|
| `two_threads_pass_a_token`, a million times. Half of them against a thread that never sleeps. It aims at the moment when the other goes to sleep, and the row counts on which side it came. Between two that sleep, one CPU does nearly all of it | `QueueDoesntWake`, `ParksOnItsOwnStack` |
| `each_cpu_ran_a_thread`. Two threads each stay on their CPU until they have seen the other. Every row starts with that | – |
| `a_load_that_fails_ends_the_process` | `FailedLoadStaysOpen` |
| `a_launch_without_memory`, at each of the 12 places where one can fail. It takes all memory, and gives back so many frames, and so many pieces of the heap of one size | `LaunchLosesItsStack` |
| `a_process_ends_in_order`: the thread's role, what that has dropped, the process's role, what that has dropped, and only then can anybody see it closed. No frame of its space is out by then, if the program never left the CPU where it ends (since T4b). Another CPU where it once slept may keep the space until it is idle or takes another thread | `ThreadsErrandsWait`, `ProcessKeepsItsSpace`, `CpuKeepsADeadSpace`, `ClosedBeforeItsRoleEnds`, `ClosedBesideErrands` |
| `a_panic_is_recorded` | `PanicHasNoThread` |
| `nothing_is_left_after_a_program`: frames, pieces of the heap and stacks, by their counts. Every row ends with that | `StackNotGivenBack`, `APieceIsForgotten` |
| `an_idle_cpu_keeps_no_space`, on the fake CPU, because there it can be placed. A program sleeps on a CPU, and goes on elsewhere, while the first CPU sleeps on. On a real CPU that was luck, and a thread of the kernel's own on that CPU now lets go of the space too (#4964) | `IdleKeepsItsSpace` |
| `a_wait_ends_in_time_on_an_idle_cpu`, a thread's and an object's | `IdleForgetsTheAlarm`, `IdleSleepsOnErrands` |
| `a_time_that_is_taken_back_keeps_nobody`. The other CPU sleeps, and its alarm is set for 30 s later. This one takes back what waited for that, and the machine is over long before. `a_machine_stops_before_an_old_alarm`, in `jobs.rs`, is the same with a host that stops the machine: four CPUs, and a clock that stands still | `AnOldAlarmCounts` |
| `an_alarm_counts_while_somebody_waits_for_it`, a unit test of the queue, and `a_cpu_wakes_just_as_the_last_one_goes_to_sleep` on the fake CPU, a whole kernel | `OnlyItsOwnClockCounts` |
| `an_earlier_time_moves_the_alarm`. The CPU has slept with its alarm set for later. After a round that came too late the next one has more time, because the host may hold a CPU up. But the quickest of all the short waits must come in time, or an alarm that is always late would pass | `KeepsTheLaterAlarm` |
| `a_busy_lock_is_left_to_whoever_waits`, on real CPUs, and the same with three others who want it. Each has two halves: the lock is held for a moment, and for 5 µs, because a CPU may be shut out in only one of them. Every CPU counts how often others have the lock again while it waits, and begins again when the host has stopped it, because no rule helps against that (#4521) | `carrick-sync`'s own `NobodyHoldsBack`, `NobodySaysANumber`, `AnybodyInLineGoesFirst`, `InLineOnlyIfItIsHeld`, `SaysItOnlyOnce`, `TakesBackAnothersNumber`, `NobodyTakesANumberBack`, `AHigherNumberStays`, `WhoeverIsNextHoldsBack`, `ANewNumberAtEachLook`, `LooksFromBeforeCount` and `TouchesAnOpenLock` are noticed in `tests/spin.rs`, where nothing is left to chance |

*Hosted:* the run queue by itself. *Planted:* `SleepsBesideAThread`. *It checks itself:* a thread parks only once its CPU is off its stack. It is on the run queue once, and has been saved.

### T4b User mode, and the toy (C)

*Files:* `carrick-kernel/src/{thread,sched}.rs`, `carrick-ladder/src/toy.rs`, four more programs in `carrick-ladder/programs/`, and more rows in the two files of T4a. *Detail:* 1.2b below. *It has* the loop around `enter_user`, calls and faults, the vector state, a clock that is heard while a program runs, and the toy with `PASS`. *Later, in 1.2b:* kills and other attentions.

- **One function sees to all that others want of a CPU:** `ThisCpu::catch_up` drains, looks at the clock and sets the alarm. An idle CPU calls it, and so does a thread when its program stops with `Trap::Pending`. **Whoever sets an earlier time says so:** a clock calls `Platform::time_was_set`, and the kernel notes that in this CPU's own `pending`. So a call that has set one doesn't get back to its program before the alarm is set, and any other call pays nothing for it. The alarm is set even if there is a thread to run. Whoever wakes goes into the run queue, where an idle CPU finds it. Taking a CPU away from a program is slice 4.
- **Vector registers and thread pointers wait on the thread's own stack while it sleeps.** `switch_away` puts them there, for a thread that has a space. A thread that never sleeps pays nothing. A new program starts with `Extra::default()`.
- **The toy runs on the real CPUs too,** so it is `no_std`. Whoever makes one says what to do each time the token is passed, because the runner wants to see that a test gets on.

*Tests, the same way:*

| Row | Planted |
|---|---|
| `two_programs_pass_a_token`: `toy_token`, a million times | `SpaceNotSwitched` |
| `a_fault_ends_only_its_program`: an address where nothing is, and an instruction that isn't one, beside two programs that go on | `FaultEndsNobody` |
| `a_program_keeps_its_registers`: `toy_keeps` has a number in a vector register, the thread pointer, an ordinary register and its stack, and looks for it when it has the token again. It also looks whether it began with zeros | `ExtraStaysBehind`, `NewProgramSeesOldVectors` |
| `a_deadline_passes_while_a_program_runs`. A thread sleeps, and a program that never sleeps has its CPU. The alarm rings too early at first | `ProgramHidesTheClock`, `RungAlarmStaysSet` |
| `a_call_sets_a_time`. A program's call has an object wait for a time: soon, now, or long ago. The program then computes for a tenth of a second | `EarlierTimeForgotten`, `ProgramHidesTheClock`, `CallsErrandsWait` |
| `a_time_on_another_cpus_clock` stops the kernel, because no CPU can set another's alarm. That goes for a time that isn't the first one there, too (1.2b) | `LaterTimeOnAnyClock` |
| T4a's `nothing_is_left_after_a_program`, every second time with the toy | – |

*It checks itself:* a CPU that enters a program has that program's space.

### T5 The host library (A)

*Files:* `crates/carrick/src/{lib,api,backend,link,jobs}.rs`; `carrick-bare/guest/peer.rs`, and `src/peer.rs` for what a script may say. *Detail:* 1.4 below.

| In the first cut | Later, in 1.4 |
|---|---|
| `System`, `Machine::{new, builder, run}`, `Builder::{cpus, memory, seed, start}`, `LaunchSpec`. The caller says how long `start` may take | `Builder::kick_signal`, and what the library mustn't change |
| `Stdio::{Null, Captured { most }}` | `Piped`, `Inherit`, the reactor, lent descriptors |
| `Running::{loaded, wait, wait_with_output}` | `kill`, `take_stdout`, `take_stderr` |
| `shutdown` and `shutdown_counted`: programs may go on for `grace`, then the kernel gets `Stop` | `give_up`, for a kernel that goes quiet: `run` waits for it, however long that takes. `shutdown` did too, until #5573 gave it a limit |
| `Link`, `ReplyTo`, `GuestBuf`, the host's own list of slots, and an `Error` that carries the wreck | the errors of 1.3e |

**Interrupts and kicks get their promise here** (D4.3), before the first reply rests on it. Each adapter puts a full fence before the hypervisor's call, unless its maker's documentation promises as much. Apple's text for `hv_gic_set_spi` says nothing about it. `Kick::send` becomes a `swap`: by Rust's rules, a second kicker's plain `store` cuts off what the first one did.

**Not every way out goes through `on_stop`.** T1's review listed them. So T5 looks in three places, and an `Error` can come from each: `on_stop`; `Roster::failure`, for a CPU that couldn't be made; and how each CPU's thread ended, for a panic in `run`, in the bell or in `on_stop` itself. A crash's text comes from a kernel that may be broken, so `Crash` prints it with `escape_debug`, all but the quotes.

**The machine has the link as its bell, so the link lets go of the machine** when the last CPU has left. Otherwise neither would ever go. After that it still has guest memory, for the last words and the counts.

**An embedder can read how often the host refused to run the guest:** `Machine::entry_refusals` passes on what the adapter counts (D4.2, #4436).

**`Captured` needs no thread.** Copying bytes into a `Vec` is no I/O, so the CPU's own thread does it and answers. That stays when the reactor comes. The copy holds only that stream's lock, so nobody else waits for it but a `Close` of the same stream: that one is answered after all that the host has taken for it.

**`Captured { most }` has a limit, and the caller names it.** Without one, a program that prints for ever fills up the host's memory: in T5's review, a machine of 64 MiB got its process killed with a single doorbell. The host keeps the first `most` bytes. Then it closes its end, as whoever reads a pipe may, and answers `Closed`. The kernel gives its program whatever a closed pipe gives, and the machine goes on. `Output` says that something is missing (`Kept::cut`). And one request carries at most 1 MiB, so the host is soon done with it. Between two requests it looks whether the machine is still wanted.

**`peer` is here from the start.** It is the first guest that uses the host's interrupt and the doorbell through our own CPU layers. On the m4 those two have never met. Better here than in T6.

*Tests, on both:* `each_slot_is_answered_once`, `a_malformed_slot_stops_the_machine` (22 cases, each from two CPUs), `a_dropped_reply_is_an_error`, `a_ring_that_is_full`, `a_kernel_that_never_stops_sending`, `captured_bytes_come_out_in_order`, `a_program_that_prints_for_ever`, `a_flood_ends_with_the_machine`, `a_long_copy_holds_up_nobody`, `a_close_waits_for_the_bytes`, `an_error_of_a_program_is_only_its_own`, `a_program_that_nobody_waits_for`, `a_program_that_is_over_is_forgotten`, `a_kernel_that_panics_says_why`, `a_kernel_that_just_halts_is_an_error`, `a_panic_in_the_bell_is_an_error`, `a_cpu_that_cant_be_made_is_an_error`, `a_cpu_without_a_thread_is_an_error` (Linux), `a_machine_has_until_then_to_start`, `a_machine_that_has_started_too_much`, `what_no_machine_can_be`, `what_a_machine_starts_with`, `a_program_may_go_on_for_a_while`, `shutdown_joins_every_thread`, `shutdown_waits_for_every_thread`. *Without a machine:* `a_kernel_that_is_late_may_have_a_reason`, `a_report_is_heard_at_once`, `nothing_starts_once_it_stops`, `the_first_fault_counts`. *Planted:* `ReplyDoesntInterrupt`, `SlotNotChecked`, `SlotTakenTwice`, `RingNeverEnds`, `DroppedReplyIsGood`, `FailureNotLookedAt`, `KeepsEverything`, `CutInSilence`, `FloodGoesOn`, `CopiesUnderTheLock`, `CloseOvertakesSend`, `StartHasNoEnd`, and `AnyLengthPasses` in `carrick-wire`. *It checks itself:* only a slot that is out gets an answer.

### T6 Output and commands: the line (B)

*Files:* `carrick-kernel/src/{host,stream,control,job}.rs`; `carrick-ladder/kernel/main.rs`, which is `kernel-test`, and `tests/line.rs`. *Detail:* 1.3b and 1.3c below.

| In the first cut | Later |
|---|---|
| `Requests`, `HostPort`, `Stream::write` and its end, `Channel`. Also a stream that is full, and a host that closes its end | 1.3b: two writers on one stream, writes that share a request, a host that breaks the rules |
| The control thread with `NextCommand`, `Launch` and `Stop`; a job's four states; a launch that fails; many jobs at once | 1.3c: `Kill`, `Stop` while programs run, a test for a launch without memory |

*Done when* `the_first_line` passes on KVM and on the m4, a hundred machines one after another, each with two CPUs: `stdout` is `hello from toy` and a newline, the program ended with 0, both CPUs halted with `DONE`, no crash record, and exactly seven requests (two `NextCommand`, `Open`, `Send`, `Close`, `Loaded`, `Ended`). And `a_second_program_leaves_no_more_than_the_first`. *It checks itself:* the kernel halts only when every slot is back.

| Test, in `line.rs` unless it says otherwise | Planted |
|---|---|
| `the_first_line`. It also counts the doorbells: no more than requests | `ReportBeforeTheBytes`, `CloseForgotten`, `ControlSlotLost`, `IdleForgetsTheHost`, `RingsForNothing`, `NobodyRings` |
| `the_trips_of_one_line`: exactly 5 doorbells for the 7 requests, on one CPU, where nothing depends on who is faster | `EachRequestRings` |
| `a_second_program_leaves_no_more_than_the_first` | – |
| `a_program_that_never_runs_is_reported`: nobody's personality, and code that is no program | – |
| `many_programs_that_never_run`, 3,200 of them, side by side. The host must hear of a stream before it hears of the failure. Which CPU is faster is luck, so `a_launch_that_fails_beside_a_slow_host` notices the mistake | – |
| `standard_error_is_a_stream_of_its_own`: a program has both outputs, and writes to one | – |
| In `streams.rs`: `a_full_stream_makes_the_writer_wait`. One call writes twice what a stream holds. The host looks only when the kernel sleeps, and finds the stream full each time, though it takes only a part | `SendsFromTheStart`, `StreamSendsOnce` |
| `a_pipe_brings_everything`. Nobody reads before the pipe is full, so on a real CPU too the program waits and goes on | – |
| `a_closed_host_end_is_an_error_and_no_hang` | `HostErrorForgotten` |
| `a_program_that_prints_for_ever`. The host keeps so much and closes its end, and the machine goes on | – |
| `many_programs_side_by_side`, 800 of them | `LooksThenClears` |
| In the host library's `link.rs`: `each_answer_comes_once_and_whole`. Eight threads answer every slot of one CPU | `AnswerAfterPush`, `TwoSendersNoLock` |
| In the kernel's own `host.rs`, without a machine: `every_stream_has_slots_of_its_own` | `StreamsShareASlot` |

- **A CPU that is owed a reply doesn't count as asleep for ever.** A reply comes to the CPU that asked. So each CPU knows how many are still to come, and says so when it goes to sleep.
- **The control thread always has a request out, until it is told to stop.** So `run`'s `Quiet` is only reached after that. It looks whether every slot is back, and returns. Then each CPU halts for itself, because the host library wants to hear it from every one.
- **The queue and the control slot belong to one gate.** A stream sends when its slot is here and its `Open` has been answered. It closes when no program has it any more and nothing is queued. An `Open` that the host refused gets no `Close`: the host never knew that stream.
- **`ReportBeforeTheBytes` also holds the bytes back,** and gives the embedder time to look. Today's host takes bytes before the program runs on, so it can't show that mistake by itself. The plain mistake is 1.3b's, `TakenDoesntCount`.
- **The ring's users have their mistakes where they would make them.** The model (1.3a) had four hooks in code of its own, because nobody used the ring yet. T6 has moved them into the kernel and the host library.
- **An error for a `Report` or a `Close` stops the kernel.** Nobody would ever hear how the program ended.

### What widening will change

**No signature that the thin version uses has to change.** It uses the full ones from the start, and all of them have been compiled together. Two kinds of change are left:

| What | When | How much |
|---|---|---|
| `Arch` gets `own_stack_use` | 1.0d | One new function in both CPU layers |
| `Stdio`, `Builder`, `Running`, `CreateError` and `Error` | 1.3e, 1.4 | New cases and methods. A `match` on `Error` in our own tests has to follow |
| How a CPU leaves idle | 1.2a | That function is written again, for the idle check |
| `shutdown` | 1.4 | Most of its body is written again, for programs that still run |
| `protect` | 1.1e | It learns to split. The list of mappings is the final one from T3b on |
| Bodies in T3a to T4b | 1.1b, 1.2a | Whatever the fake CPU finds |

**What could go wrong with this order.** T3a is on everybody's path, so it is reviewed first. A corrected loom may find something in `carrick-sync`, and that stops everything until it's fixed. A race can hide until the fake CPU is there. And a program that prints looks finished: **the slice isn't closed while one `todo!` names a piece of it.**

## What several pieces rely on

- **Kernel tests live in `carrick-ladder/tests/`,** in files that belong to one lane each (`SLICE2.md` L1). Rows on a real CPU start a kernel file from `carrick-ladder/kernel/` through `carrick-bare`'s runner, on KVM and on the m4. The fake CPU is there too. A unit test inside `carrick-kernel` can't use it, because the compiler would see two copies of the crate.
- **Two machines for hosted tests,** from 1.1a on. `Fake` has a real lock for each gate, so a missing lock shows. `Real<FakeCpu>` runs the kernel's own scheduler. Memory and streams use the first, threads and everything above use the second. Each test runs through `alone`, in a process of its own.
- **The signatures below have been compiled** against stubs: hosted, and for both bare targets, where a kernel file links with each real CPU layer. If one still won't fit, it goes to builder C, and not round it.
- **A checked build** has debug assertions, so the code checks itself: hosted tests, and the ladder's kernel files, built with `--profile checked`. Timed runs use `--release`. A checked kernel stops at a broken rule, and the one that ships goes on, maybe to a wrong result. So the program `ships` in the ladder runs the tests on real CPUs once more with the kernel that ships (`CARRICK_KERNEL=ships`). `NEEDS_CHECKS` in `src/ships.rs` names those that can't pass there, each with its reason, and `ships` looks that each still holds (#5110).
- **A body that comes later** stays `todo!("slice 3")` or `todo!("1.1e")`, under `#[expect(clippy::todo, reason = "slice 3: exec")]`. Then the crate denies `todo` from its first cut on, and the exceptions have names. When the slice closes, none of them names a piece of it.
- **A piece lands** with its tests named here, its planted mistakes caught, `scripts/lint.sh` clean, and `checks` and `mac-m4` green.

## 1.0 What the others stand on

### 1.0a Typed bytes, and one ELF reader (D)

*Files:* `carrick-wire/src/{bytes,num,racy,boot,command}.rs`; the new crate `carrick-elf`; `carrick-machine/src/loader.rs`; the tests that build an ELF file by hand, in `carrick-machine/tests/loader.rs`, `carrick-bare/src/host.rs` and `carrick-bare/tests/host.rs`. *Rule:* BYTES (D3), which also says why it isn't the `zerocopy` crate.

```rust
// carrick-wire/src/bytes.rs
pub unsafe trait Record: Copy + 'static {}                   // u8 to u64, arrays of records, and what `record!` makes
macro_rules! record { .. }                                   // `record! { pub struct Offset(pub u64); }` or `record! { pub struct Header { pub kind: u16, .. } }`
pub fn bytes_of<T: Record>(record: &T) -> &[u8];
pub struct Cursor<'a> { all: &'a [u8], at: usize }           // `Copy`: a copy is a second look from the same place
impl<'a> Cursor<'a> {
    pub const fn new(all: &'a [u8]) -> Cursor<'a>;               pub fn starting(all: &'a [u8], at: usize) -> Option<Cursor<'a>>;
    pub fn take<T: Record>(&mut self) -> Option<T>;              pub fn bytes(&mut self, n: usize) -> Option<&'a [u8]>;
    pub fn text(&mut self) -> Option<&'a CStr>;                  pub fn align(&mut self, n: usize) -> Option<()>;
    pub fn is_empty(&self) -> bool;                              pub fn rest(self) -> &'a [u8];
}
pub struct Writer<'a> { into: &'a mut [u8], at: usize }
impl<'a> Writer<'a> {
    pub fn new(into: &'a mut [u8]) -> Writer<'a>;                pub fn put<T: Record>(&mut self, record: &T) -> Option<()>;
    pub fn bytes(&mut self, piece: &[u8]) -> Option<()>;         pub fn text(&mut self, text: &CStr) -> Option<()>;
    pub fn len(&self) -> usize;                                  pub fn is_empty(&self) -> bool;
}
// racy.rs, beside what is there. A record is copied out before anybody looks at it
impl<'a> Racy<'a> {
    pub fn read<T: Record>(&self, at: usize) -> Option<T>;       pub fn write<T: Record>(&self, at: usize, record: &T) -> Option<()>;
    pub fn part(&self, at: usize, len: usize) -> Option<Racy<'a>>;
}
// num.rs. An assertion says that `usize` has 64 bits
pub const fn index(n: u64) -> usize;   pub const fn low_half(n: u64) -> u32;   pub const fn low_byte(n: u64) -> u8;

// carrick-elf. It depends on carrick-wire alone, and belongs to no personality
record! { pub struct FileOffset(pub u64);  pub struct Address(pub u64);  pub struct Machine(pub u16);  /* FileKind, SegmentKind, SegmentFlags */ }
record! { pub struct FileHeader { .. }  pub struct Segment { .. } }       // 64 and 56 bytes, every field with its type
pub enum BadElf { TooShort, NotElf64, AnotherMachine(Machine), BadSegments }
impl<'a> Elf<'a> {
    pub fn parse(file: &'a [u8], ours: Machine) -> Result<Elf<'a>, BadElf>;   pub fn header(&self) -> &FileHeader;
    pub fn segments(&self) -> impl Iterator<Item = Segment> + use<'a>;        pub fn contents(&self, of: &Segment) -> Option<&'a [u8]>;
    pub fn notes(&self, of: &Segment) -> Option<Notes<'a>>;                   // yields Note { owner, kind, contents }
}
```

- **`carrick-elf` says what is in a file, and not whether that's any good.** The loader wants a note and physical addresses. Linux wants a fixed, static program whose parts don't overlap. Each keeps its own rules.
- **`Backend::ELF_MACHINE: u32` becomes `const MACHINE: carrick_elf::Machine`.**
- `BootRecord`, `KernelNote`, `RegisterValue`, `Command` and `NoteHeader` are made with `record!`. `PersonalityName`, `JobId` and `Offer` are records too.
- A test that needs a damaged file writes typed headers with `Writer`, and damages one field.

*Tests:* `a_record_with_a_gap_doesnt_build` and `a_bool_is_no_record` (doc tests), `a_cursor_never_passes_the_end`, `what_doesnt_fit_doesnt_move_it`, `a_record_goes_out_and_comes_back`, `a_header_that_changes_while_we_read_it` (two threads on one `Racy`: what was checked is what is used), `a_file_damaged_anywhere_never_panics` (every byte of the headers, on both of our programs and a real one), `notes_are_padded_to_four`.

### 1.0b The shared signatures (C)

*Files:* `carrick-wire/src/{stop,ticks,record}.rs`, `carrick-sync`, `carrick-arch/src/lib.rs`, both CPU leaves, `carrick-mem/src/{lib,frames,space}.rs`, `carrick-kernel/src/sched.rs` for `count`, `carrick-ladder` and `carrick-bare/guest` where they name what changes, and `layers.rs`. Bodies only where a line will do.

```rust
// carrick-wire/src/stop.rs. The one place where guest code stops on purpose. The only `panic!` is in `stop`
#[track_caller] pub fn stop(law: &'static str) -> !;
#[track_caller] pub fn check(holds: bool, law: &'static str);
#[track_caller] pub fn must<T>(there: Option<T>, law: &'static str) -> T;
// ticks.rs
pub struct Ticks(pub u64);                    // from carrick-arch, which re-exports it. `carrick-sync`'s `Instant` goes
// record.rs. The padding of a `TraceRing` becomes `counts: [AtomicU64; Count::ALL]`. The order is part of the layout
pub enum Count { Call, UnknownCall, Fault, Switch, Wake, Request, Doorbell, Reply, Flush, PageCopied /* slice 2 */,
                 FrameOut, FrameBack, PieceOut, PieceBack, StackOut, StackBack }
// carrick-mem
pub trait Sys: Platform { type A: Arch; fn memory() -> &'static Memory<Self>; fn count(what: Count); }
impl<S: Sys> Memory<S> { pub unsafe fn new(free: Range<Gpa>) -> Memory<S>; }   // it was the whole boot record
// carrick-arch, now that both CPU layers have landed
pub struct Pages(pub usize);                  // in `VaRange` and `NewMapping`
impl KernelStack { pub const UNUSED: u64; }   // what a stack is filled with before its first use
fn stack_at(place: usize) -> NonNull<u8>;     // in `Arch`: where `map_stack` puts that place. Only a sum, so it's good for a stack in use
```

`carrick-sync` may depend on `carrick-wire` from now on. Its own `check` goes. `layers_catches_each_mistake` uses that very pair as its example, so it needs another one: `carrick-wire` using `carrick-sync`.

`FrameOut` counts what a `Counted` or an `Array` holds. The heap's own pages, and what is kept for ever, aren't counted.

*Tests:* `a_broken_law_stops_with_its_name`.

### 1.0c No findings (B)

*In progress as #4434.* It works on what is on `next` now, so that the lints are there before more code is.

**A lint that forbids something lands with what replaces it.** So the text below is how it stands when three pull requests have landed:

| With | Comes |
|---|---|
| **1.0a** (#4430) | The three lints for endian bytes, the six functions of `core` in `disallowed-methods`, and `-p carrick-elf` |
| **1.0b** (#4433) | `panic`, `expect_used`, `unreachable` and `unimplemented` in `guest`. `stop` and `check` each expect one lint |
| **1.0c** | All the rest |

Each of them fixes what its own lines find. A pull request that was open when 1.0c landed fixes its findings when it merges `main`.

This is the whole of the new part of `Cargo.toml`:

```toml
# `wrong!` and `order!` look at it (1.0e). Without this line, a misspelled `cfg` would go unnoticed, and this one would be reported.
[workspace.lints.rust]
unexpected_cfgs = { level = "warn", check-cfg = ["cfg(carrick_planted)"] }

# DESIGN.md 3.1 says what each is for. CI turns every warning into an error.
[workspace.lints.clippy]
# A crate denies this once its piece has landed.
todo = "warn"
# `clippy.toml` lists the types. `scripts/lint.sh` turns it on for the crates that may not use them.
disallowed_types = "allow"
# Bytes. `clippy.toml` has the functions that go with these.
little_endian_bytes = "warn"
host_endian_bytes = "warn"
big_endian_bytes = "warn"
indexing_slicing = "warn"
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

# A number that wraps stops what we build: the kernel file. An embedder's build has his own profile, so see `door` in lint.sh.
[profile.release]
overflow-checks = true

# The ladder's own kernel: as fast as the product, and it stops when something that must be spent is dropped.
[profile.checked]
inherits = "release"
debug-assertions = true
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
    { path = "core::slice::from_raw_parts", reason = "bytes become numbers, or numbers bytes, only in carrick_wire::bytes" },
    { path = "core::slice::from_raw_parts_mut", reason = "bytes become numbers, or numbers bytes, only in carrick_wire::bytes" },
    { path = "core::mem::transmute", reason = "bytes become numbers, or numbers bytes, only in carrick_wire::bytes" },
    { path = "core::mem::transmute_copy", reason = "bytes become numbers, or numbers bytes, only in carrick_wire::bytes" },
    { path = "core::ptr::read_unaligned", reason = "bytes become numbers, or numbers bytes, only in carrick_wire::bytes" },
    { path = "core::ptr::write_unaligned", reason = "bytes become numbers, or numbers bytes, only in carrick_wire::bytes" },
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
# Tests may stop, cast, index and throw away as they like. The other rules hold for them too, BYTES above all.
tests="$all -A clippy::unwrap_used -A clippy::let_underscore_must_use -A clippy::mem_forget
    -A clippy::indexing_slicing -A clippy::cast_possible_truncation -A clippy::cast_possible_wrap
    -A clippy::cast_sign_loss -A clippy::fn_params_excessive_bools"
# In guest code, `carrick_wire::stop` is the only way to stop.
guest="$all -W clippy::panic -W clippy::expect_used -W clippy::unreachable -W clippy::unimplemented
    -W clippy::large_stack_frames"
# Here every number may have come from a program or from the guest, or the embedder's profile lets a sum wrap.
door="-W clippy::arithmetic_side_effects"

cargo clippy --locked --workspace --all-targets -- $tests
cargo clippy --locked --workspace --lib --bins --exclude carrick-ladder --exclude carrick-bare \
    --exclude carrick-cpu-x86 --exclude carrick-cpu-arm64 -- $all
# The Mac's adapter is empty anywhere else.
cargo clippy --locked --no-deps --target aarch64-apple-darwin -p carrick-hvf -p carrick-machine -- $all
for cpu in "x86_64-unknown-none carrick-cpu-x86" "aarch64-unknown-none-softfloat carrick-cpu-arm64"; do
    set -- $cpu
    cargo clippy --locked --target "$1" -p carrick-bare -- $tests
    cargo clippy --locked --no-deps --target "$1" -p carrick-wire -p carrick-elf -p carrick-sync -p carrick-arch -- $guest
    # A CPU's own tables are indexed by what the CPU says.
    cargo clippy --locked --no-deps --target "$1" -p "$2" -- $guest -A clippy::indexing_slicing
    # T3a adds:  -p carrick-mem -- $guest -W clippy::disallowed_types     and T4a adds carrick-kernel to it.
    # T3a also adds  -p carrick-ladder  beside carrick-bare, above.
    cargo clippy --locked --no-deps --target "$1" -p carrick-linux-abi -- $guest $door -W clippy::disallowed_types
    # 1.5b adds carrick-guest-linux to that line.
done
# T1 adds $door to the Mac's line, and this one:
#   cargo clippy --locked --no-deps -p carrick-machine -p carrick-kvm -p carrick-elf -p carrick-cpu-model -- $all $door
# T2 adds -p carrick-wire to it.
# T5 adds:  -p carrick -- $all $door -W clippy::expect_used -W clippy::panic -W clippy::exit
#           -W clippy::print_stdout -W clippy::print_stderr
# 1.3a adds:  --exclude carrick-model     to the second line, because it is a test's harness.
```

**Exempt, and why:**

| Who | From what | Why |
|---|---|---|
| Tests, `carrick-ladder`, `carrick-bare`, `carrick-model` | what `tests` lists | A test that stops has said what it had to say |
| `carrick-machine`, `-kvm`, `-hvf` | the guest's list | `expect` on a lock that a panic has poisoned is right there |
| `carrick-wire`, `-sync`, `-arch`, the CPU leaves | `disallowed_types` | Their job is atomics |
| `ref_`, `frames` and `tables` in `carrick-mem`, `sched` and `host` in `carrick-kernel` | the same, with one `#![expect]` at the top of each file | A count, the word that says the kernel is there, and who owns a slot. The reason names the partner |
| `bytes` and `racy` in `carrick-wire` | the four lints for bytes, the same way | They are the mechanism |
| The CPU leaves | `indexing_slicing` | Page tables and vectors are the CPU's own. Their machine code as bytes is an `#[expect]` at each place |
| `carrick-soft*` | the three casts and `indexing_slicing`, with one `#![expect]` for each crate. Until 1.7c also the rest of 1.7a's list | An instruction's arithmetic wraps and truncates by definition. The rest is what came from `old` |

- **Clippy sees only what it compiles.** The CPU leaves, the Mac's adapter and the guests are empty on the host, so each is linted for its real target.
- **CI's file:** only the director can push a change to `.github/workflows/`. Send the text with the pull request. From then on the lists change in `scripts/lint.sh`, which anybody can.
- **What 1.0a has to fix,** besides the files it rewrites: `name` in `carrick-cpu-model` and `carrick-kvm` (a `[u32; 3]` from a `Cursor`), the halt code in `carrick-kvm/src/cpu.rs`, and `affinity` in the arm64 leaf, which is a number and wants shifts.
- **`carrick-mem` and `carrick-kernel`** have no findings today. T3a and T4a start them. T3a adds a line for the word `kernel` to `lint.sh`, and each lets its crate say that in place of `guest`.
- **Each crate says as whom it's linted,** in its own `Cargo.toml`: `linted = ["host", "guest"]` under `[package.metadata.carrick]`. So a new crate changes no list that others change too. The script above still has the names; the real one looks them up. `habits.rs` has the words, and fails for a crate that says none, or isn't linted as it says.

*Test:* `every_habit_is_caught`: one file with an example of each habit, linted with the same flags, gives exactly the findings it should. A lint whose name is misspelled finds nothing and looks the same as a clean tree. Whoever adds a lint adds its habit.

### 1.0d Each CPU's own stacks, and `XSave` (C)

```rust
// carrick-arch
pub struct StackUse { pub deepest: usize, pub len: usize }
fn own_stack_use(cpu: CpuId) -> StackUse;     // in `Arch`: the fuller one of that CPU's own two stacks
```

The leaves fill their start and trap stacks with `UNUSED` at boot. A trap stack has 8 KiB and must keep 2 of them. A CPU stands on its start stack while it fills it, so the loop reads `sp` itself and stops there. Any CPU may ask about any other, so the last one that is awake can ask about them all (1.2a). In `carrick-bare` the first CPU does that after every row, so each row is a test of it.

A crash goes deepest on the trap stack, and that CPU halts, so nobody in the guest can look afterwards. `stack_overflow_is_caught` says where that stack is in RAM, and the runner measures it there.

**`XSave` moves to `carrick-wire/src/x86.rs`,** as a `record!`. #4422 typed it, in the x86-64 leaf. The soft engine needs the same one, and a guest's crate isn't the place for it. The layout stays as it is: `an_xsave_area_is_as_the_cpu_writes_it`.

*Tests:* `a_leafs_own_stacks_are_measured`, and `control_a_stack_too_full`, whose last CPU uses 13 of 16 KiB and must not get away with it (new rows of `carrick-bare`, on both CPUs). *Planted:* `StackNotFilled`.

### 1.0e Planted mistakes (C)

*Files:* `carrick-wire/src/{mistake,mistakes,boot}.rs`; a line each in `carrick-machine/src/loader.rs` and in both CPU layers, where they start; `src/mistakes.rs` in both CPU layers; `carrick-ladder/src/bin/mistakes.rs`; how `carrick-bare`'s tests find their guest. The director adds the job to `checks.yml`.

**A mistake is a hook in the code, and a line in the crate's list:**

```rust
// where it would be made: carrick-cpu-x86/src/cpu/segments.rs
let interrupts = if wrong!(SyscallLeavesInterruptsOn) { 0 } else { super::INTERRUPTS };
// an ordering has a hook of its own, as in carrick-sync today
self.tail.store(next, order!(Release, TailRelaxed));

// carrick-cpu-x86/src/mistakes.rs
carrick_wire::mistakes! {
    /// A system call doesn't switch interrupts off on its way in (#4431).
    SyscallLeavesInterruptsOn => ["carrick-bare user_registers_survive_a_trap"] only_on "x86_64";
}

// carrick-wire/src/mistake.rs
pub struct Planted { pub name: &'static str, pub tests: &'static [&'static str], pub only_on: Option<&'static str> }   // `MISTAKES` in each crate
pub fn planted() -> u32;                      // which one is on. 0 is none, and always 0 in an ordinary build
pub fn plant(id: u32) -> bool;                // for the CPU layers' first lines, from `BootRecord::planted`, which takes the place of `_pad`. False if this build has none
```

- **In an ordinary build there is nothing:** `wrong!` is the word `false`, and the list isn't compiled. With `--cfg carrick_planted` every hook is in the code, and at most one is on. So one build for each target covers any number of mistakes, hosted or bare.
- **Which one is on** comes from outside. A host process reads `CARRICK_PLANTED` once, and a model's child process inherits it. A guest finds it in its boot record, because the loader puts it there. A kernel that was built without mistakes stops if its boot record wants one (`a_kernel_without_mistakes_says_so`). Otherwise the test would pass, and look as if it didn't notice. `NudgeWakesNobody` seemed to be missed that way. This variable exists only in that build, which nobody ships. D8's rule against environment switches stands for every other build.
- **It holds on to the code and not to a line,** so it moves along with it. In the planted build, a hook whose name isn't in the list doesn't compile.
- **`carrick-ladder`'s `mistakes`** goes through every list. First it runs each named test with nothing planted, and it must pass. If one doesn't, the run ends there and says why: nobody waits for the mistakes to hear of a broken test (#4994). Then it runs them with the mistake: exactly one test must run, and it must fail. So these are all errors: a mistake that nobody catches, a test that was renamed, a listed mistake with no hook, and a test that is broken anyway.
- **It builds all test programs in one go and starts them itself,** each in a process of its own that writes into a pipe of its own. A mistake is planted in one run and no other. The runs share the CPUs like this (#4551):
  1. **Tests without a machine run side by side,** one for each core.
  2. **Tests with a machine run alone,** one after the other, because each wants its CPUs to itself. A Mac runs three at a time: there that takes half as long, and no test with a machine went wrong in three runs. `Machines` in `carrick-ladder/src/plant.rs` has the number and the measurement. Nobody has measured KVM. A few tests run alone on a Mac too: those that need CPUs which run at the same moment, and those whose own short limit says the same words as their mistake. `UNDISTURBED` in the same file names each with its reason, and a name that no mistake has any more is an error. What a program has shows in its symbols (`nm`): one that has KVM's or HVF's in it has a machine. No name decides that. A program without symbols is an error.
  3. **Mistakes that only wait for a limit wait together,** at the end. `only_waits` says so beside each of them in its list, with the cores that it keeps busy meanwhile, and one core stays free. Their tests have run side by side with nothing planted, and passed. So a test that is too slow in company is an error, and can't pass for one that has noticed. A test without a machine has nobody to wait beside, so it's an error there, and `mistakes.sh list` finds it too.
  4. **Mistakes that only build do that beside those that wait.** `only_builds` says so, with the cores that the build keeps busy, and Cargo hears that number. Only one of them builds at a time, because most share a folder that Cargo locks. Their tests are in `tests/only_builds.rs` and have no machine. If the program of such a test could start one, the test runs alone, on a Mac too, and the run is red, so nobody's counts are disturbed without a word. `mistakes.sh list` finds that too.
- **A mistake runs beside as many others as its test had when it passed.** They needn't be the same ones. So a test that two kinds of mistakes name runs healthy twice. The runner names each mistake in a test with a machine that took more than 10 s and doesn't say `only_waits`, because it may only wait, and each one that says `only_waits` and ended sooner. Neither is an error: how long something takes depends on the host.
- **If the runner itself breaks, it ends.** A program that can't be started, for example, ends it as soon as those beside it are done. A mistake whose test never ran is an error.
- **`mistakes.sh 1/8`, `2/8` and so on** share a whole run between machines, and any number of parts will do (#4994). The tests that take longest are dealt out first, each to the part that has the least so far, and `SLOW` in `carrick-ladder/src/plant.rs` lists them. A run ends with how long each of them takes now. `checks.yml` says how many parts CI starts, and one that is missing there is an error. A Mac runs all of it in one go.
- **`mistakes.sh miri`** tries what shows only under Miri, through `cargo miri test`, one after the other. For each it starts only the program that has the test. The ordinary run leaves those out and says so.
- **`scripts/miri.list` says which tests Miri looks at,** in which part, and with which flags. `scripts/miri.sh PART` runs a part, and `scripts/miri.sh TEST` a single one. CI asks the script for the parts, so a new test and a new part need no change of the workflow. `our_own_list_is_right_and_ci_starts_it` is red if a test in the list has gone, or if one that only Miri runs isn't there.
- **`mistakes.sh aarch64-linux`** tries what shows only on arm64 Linux, which is the soft arm64 CPU (#4682). A Mac has no such CPU and leaves them out.
- **`mistakes.sh list`** tries none. It prints a line for each test that has to notice a mistake, with the words and the kind of CPU. The lines are sorted, so whoever moves the lists or their tests can compare two trees.
- **`mistakes.sh LANE`** tries what a change in that lane can lose: the mistakes in its lists, and those that the tests in its crates have to notice. `carrick-ladder/src/lanes.rs` says which lane has which list, and a list in no lane or in two is an error. The last line says that it wasn't a whole run.
- **`mistakes.sh --since COMMIT`** leaves out what your change can't reach (#5011). **A file that nobody knows tries whatever it could reach,** and only a file that we know tries less. For each file that has changed, a mistake is tried if one of these holds:
  - Its hook is in this file, or a test that must notice it. Or its own entry in a list has changed.
  - The file is a part of the program of such a test, as the modules in `tests/` are. Or it's a binary that such a test names.
  - The file is a program that we run, a fact or a record, and such a test may run programs.
  - The file ships and has something in it for tests, and such a test is in the same crate.
  - The file is anything else in a crate, such as a helper, a guest kernel or a manifest, and such a test can run through that crate. Cargo says who uses whom. A crate that is only named, because somebody builds it when a test runs, counts too.
  - The file is in no crate, as a script, a workflow or the lock file. Or it's a document, because nobody knows for sure who reads one. Or it's part of the runner, or of `carrick-wire`. Then all are tried.

  The rule is in `carrick-ladder/src/reach.rs`, and `list --since COMMIT` says why each one is tried. **It has a gap that we know of:** a change of what ships can make a test of another file notice less. So a full run of a pull request tries only these, a quick one only those that the change is about, and a batch, the night and a Mac try them all. `scripts/tier.sh` says which run is which. If a batch then finds one that a pull request had left out, or may have, the run says so, and that goes into #5011.
- **A new program stumbles at all of its places,** in the pull request that brings it. So does one whose facts have changed. `memory_may_run_out_anywhere` and `every_wait_may_take_a_while` try only some places of each case, by chance. So #5055 was green alone, and red in its batch. With `--since` they run once more for each case of such a program, alone, and then at all its places. A batch has too many of them for that.
- **Every test has somebody who runs it.** The runner runs only what a mistake names, and `checks` has no mistakes in its build. So a test that only a planted build runs, and that no mistake and no step of `checks.yml` names, is an error. So is a mistake that a Mac tries with a test that only Linux has. `carrick-ladder/src/sources.rs` reads the sources for both, and any machine says it for all of them, `mistakes.sh list` too. It doesn't see a test that a macro makes.
- **Real Linux checks the facts of a program that carrick can't run yet.** They say how it may end once a call had no memory or a child has gone, and no test asked before its slice came: #5055 was red in its batch for that. `early::a_case_ends_as_its_facts_say` takes one thing after another away from the case in `CARRICK_CASE`, on real Linux, in about a minute. It can't show memory that is missing for good, or a child that ends while it computes: `carrick-ladder/src/loses.rs` (#4994).
- **A crate with many mistakes has a list for each source file,** `src/mistakes/sched.rs` for the hooks in `src/sched.rs`. `mistakes/mod.rs` puts them together. `wrong!` takes the name alone, whichever list it's in.
- **A test that hangs has caught nothing.** It must end by its own limit, and say what it waited for.
- **Which of them run, and when,** is in `DESIGN.md` 8. They have a job of their own beside `checks`. The m4 does the same with the tests that it has. What a CPU can't show, such as a missing barrier on x86-64, says `only_on`, and the runner lists what it left out.
- **The planted guests** are built with `--profile checked` into `target/planted`. A test looks for its guest beside its own `CARGO_TARGET_TMPDIR`, so it never takes the wrong one.
- **Mistakes in assembly** have no hook. Undo in Rust what the instruction did, or show it once by hand.

**Why not the others.** Patch files stop applying when lines move, and need a build for each. `cargo-mutants` (MIT) invents its own mistakes: it empties functions and swaps operators, also for a diff only. But it doesn't weaken an ordering, its mistakes don't name a test, and each needs a build. A reviewer may use it to look for gaps. It's no gate.

*Its first mistakes* are two that reviews found: `SyscallLeavesInterruptsOn`, and `StackAtIsShifted` in both layers (#4433). *Tests:* `a_mistake_that_nobody_catches_is_reported`, `a_test_that_isnt_there_is_reported`, `no_two_mistakes_share_a_number`, `a_test_that_nobody_runs_is_named`, `a_test_that_a_mac_lacks_is_named`. For the way in which it runs them: `run_built_reports_every_failure_mode` in each of the three, `a_program_that_cant_be_started_ends_the_runner`, `a_test_that_is_too_slow_in_company_is_reported`, `a_test_that_nobody_ran_has_noticed_nothing`, `this_binary_links_a_hypervisor`.

### 1.0g A checker that we have checked (D)

**loom 0.7.3 leaves orders out, and doesn't say so (#4444).** It keeps one last access for each atomic. If a thread loads and then stores, its own load hides that another thread has read there, and the other order is never tried. The director reproduced it: a read that can see 0 or 1 is said to see only 0. `carrick-sync` loads and then writes the same word in nearly every step. No bug is known because of it, but **until 1.0g has landed, no result of loom counts as "in every order".** What stands without it: Miri with many seeds, 1.4 billion waits on the m4, the storms, and the third review's 168 million sequences of operations.

- **A copy of loom in our tree,** with its MIT licence and a list of what we changed. It remembers the last access of *each thread*. Look for the same mistake in its other objects.
- **Known answers, in CI:** small programs with the exact set of outcomes, none missing and none too many. #4444's table, the usual litmus tests as far as loom promises them, and three threads. One of them must fail with loom as it was.
- **A model's platform gives what the contract says, and nothing for free.** `nudge`, and `queue` with it, get their line from D4.3, and the model gives no more than that.
- **Every model runs again,** with today's planted mistakes. The orders before and after, and the time, go into the pull request. Anything it finds in `carrick-sync` is reported at once, before it's fixed.
- **No scenario gets smaller so that it finishes.** If it has too many orders, it gets a limit on forced switches, which stands beside it and is printed with its result.

### 1.0f The gate checks itself (C)

*Files:* `carrick-sync/src/`: `gate.rs`, `mistake.rs`, `model/`.

- **Whenever a gate's lock opens,** a test build looks at every waiter in the queue. If one could go, the kernel stops: "a line: somebody waits for what is there". In a first-come gate that's only the first one. A clock's queue must be sorted. `Gate::check`, which the idle check uses, has the same rule, so write it once.
- **This is the check from #4418's third review.** With it in place, ten of eleven bugs stopped the kernel within four operations. The eleventh can't do harm.
- **The 59 planted mistakes of `carrick-sync` move over** to 1.0e's list. Its own macros go, and with them the module `planted` in `model/mod.rs`. The runner now plants them and runs the scenario as CI runs it. Where a scenario then no longer sees its mistake, it was too shallow: raise its limit.
- **After 1.0g the scenarios try more orders, and take longer.** Three things keep that in bounds. The check above touches no atomic, so it adds no orders. A planted mistake stops at the first order that shows it. And the runner runs each test only once with nothing planted, however many mistakes name it (twice, if one of them waits in company and another runs alone). A scenario with a limit must catch its mistakes within that limit. If the models still don't fit into a pull request's ten minutes, split their job in several that run side by side. The nightly run uses wider limits.
- From here on, a kernel file can have these mistakes too. 1.2a needs one.

*Planted, and now caught at the gate itself:* `LeaveWithoutLaw`, `JoinWithoutLaw`, `TryNowWithoutLaw`, `TimerMiddleToBack`.

## 1.1 Memory (B, with D)

### 1.1a, 1.1c and 1.1d The fake CPU

It takes the place of `crates/carrick-ladder/src/fake_cpu.rs`, whose bodies are all `todo!()`. **Three pieces.** 1.1a writes the whole `impl Arch for FakeCpu`. Where a body isn't its own, that is one line which calls a function in another file, and the function is `todo!()`. So 1.1c and 1.1d each have files of their own.

| Piece | Files | Brings | Tests |
|---|---|---|---|
| **1.1a** (D) | `alone.rs`, `fake_cpu/mod.rs` | The process for each test, the machine and its RAM, `Fake`, which is T3a's `OneEach` on this CPU, `cpu`, `window`, `now`, `idle`, `wake`, `alarm`, `map_stack`, `stack_at` | `the_drain_list_follows_the_cpu`, `idle_returns_for_a_wake_that_came_first`, `a_seat_may_go_before_queue_returns` (under Miri too), `a_stop_fails_its_own_test_only`, `an_alarm_that_rings_takes_the_next_one_along`, `one_table_is_for_64_stacks`, `a_frame_is_in_one_stack` |
| **1.1c** (D) | `fake_cpu/{memory,programs}.rs` | Page tables, translations, flushes, user copies, `Step` and `enter_user` | `a_stale_translation_is_used_until_the_flush`, `a_flush_is_for_what_changed_before_it`, `a_cpu_may_look_before_a_page_is_used`, `nobody_is_left_in_an_old_page`, `a_copy_stops_at_a_hole`, `a_copy_may_have_parts_of_two_pages`, `a_write_needs_the_right_to_write`, `a_page_that_may_not_run_faults` |
| **1.1d** (D) | `fake_cpu/threads.rs` | `switch`, `prepare_stack`, `FakeCpu::boot`, `halt`, and the register that `Extra` is | `two_cpus_switch_threads`, `a_stack_lives_twice`, `a_crash_after_a_halt_counts`, `whatever_isnt_done_is_the_result`, `a_register_stays_until_the_kernel_loads_another` |

```rust
// alone.rs. A process for each test. 1.6b uses it too
pub fn alone(name: &str, test: impl FnOnce());                        // runs `test` in a child of this process, and passes if the child does
pub fn stops(name: &str, why: &str, test: impl FnOnce());             // passes only if the child stops, with `why` in its last words
// one_each.rs, from T3a. `Cpu` is the real CPU layer in a guest, and `FakeCpu` in a hosted test
pub struct OneEach;                                                   // a `Sys` and a `Platform`: one thread for each CPU, for ever
impl OneEach { pub unsafe fn enter<'x>(cpu: CpuId, free: Range<Gpa>, drain: Errands) -> At<'x, Top>;  pub fn counts() -> [u64; Count::ALL]; }
pub type Errands = fn(&mut At<'_, Drain>);                            // what a CPU does at a drain point. With a kernel: `carrick_kernel::drain_here::<OneEach>`
pub fn own_errands(at: &mut At<'_, Drain>);                           // and without one
// fake_cpu
pub use crate::one_each::OneEach as Fake;
pub struct Setup { pub cpus: u32, pub ram: u64, pub drain: Errands }
impl Fake { pub fn run(setup: Setup, cpu: impl Fn(CpuId, &mut At<'_, Top>, &Current<'_, Fake>) + Sync) -> &'static Machine; }
impl Machine { pub fn ram(&self) -> &GuestRam; }
impl FakeCpu { pub fn boot(setup: Setup, main: fn(&'static BootRecord, CpuId) -> !) -> (HaltCode, &'static BootRecord); }   // as a CPU leaf does
pub enum Step { Call([u64; 3]), Load(u64), Store(u64, u64), Repeat { back: u64, times: u64 }, Until { back: u64, n: u64 }, Keep(u64), Kept }
impl Step { pub const fn words(self) -> [u64; 3];  pub const fn read(words: [u64; 3]) -> Option<Step>; }
pub struct FakeRegs { pub pc: u64, pub sp: u64, pub call: [u64; 3], pub turns: u64 }
pub struct FakeExtra(pub u64);                                        // each CPU has one such register, and only `load_extra` and `Step::Keep` change it
```

**One machine for each process.** The kernel hands out `&'static` references into its memory. So the machine is never freed, its host threads never end, and a kernel that stops ends the process. In a process of its own, none of that can hurt another test, and two tests can't see each other's counts. This is what the models do already, and the ladder will. *Miri can't start processes:* there `alone` runs the test itself, and we ask for one test at a time.

**What belongs to a CPU is in the machine's record of that CPU:** its `CpuHead`, drain list, clock, counts and translations. A host thread knows only which CPU it has now. So everything follows the CPU, whoever runs on it.

| | `Fake`, for memory and streams | `Real<FakeCpu>`, for the kernel |
|---|---|---|
| Started by | `Fake::run` | `FakeCpu::boot` |
| Threads | One for each CPU, for ever. When it sleeps, its CPU is idle | The kernel's own, on kernel stacks |
| Locks | A real one for each gate, so a missing one shows | The kernel's one lock |
| `switch_away` | Calls `drain`, parks, and until `queued` is set it idles, clears `pending` and calls `drain` again | The kernel's |
| `queue` | Reads the seat's CPU *first*, then sets `queued`, then wakes that CPU. After that it doesn't touch the seat | The kernel's |

- **RAM is a `GuestRam`,** 2 MiB blocks from 4 GiB on. So a test's host side uses the same code as the real one. `window` is a sum. Page tables are real four-level ones in there: bit 0 says that there is something, bit 1 a table, bit 2 may write, bit 3 may run, and the frame's number starts at bit 12.
- **A CPU finds the oldest entry that it may still have.** A real one may look at any entry at any time, and keep it. So there is a copy of the tables beside RAM, with what CPUs find. A new entry gets there when somebody publishes it. One that has changed gets there after a flush, as it was *when the flush began*. So a flush that is missing, that begins before the entries change, or that nobody waits for, always shows. Before a new entry is published, every second one that a CPU meets is there already.
- **A kernel stack is a host thread that never ends.** `switch` gives the CPU to the other one and parks this one. When `prepare_stack` gets a stack for the second time, its host thread is still parked in its last `switch`, and starts the new life from there. So its host stack grows a little with each life. Give it 64 MiB of address space, and stop with a clear word before it runs out.
- **`boot` returns once every CPU has come to rest:** at least one has halted, and each of the others has too, or sleeps and has nothing left to do. A CPU that stops until then stops the test. Whatever a CPU said that isn't `DONE` is the result, in whatever order they said it.
- **A switch leaves `Extra` as it is,** and so does a trap. The next program finds what the last one left there, until the kernel loads something else.
- **A second has 24 million ticks,** so that nobody takes a tick for a nanosecond.
- **`map_stack`** gives 16 KiB from an area beside RAM. The host thread doesn't run on it, so nothing wears the pattern off but the test that wants to, and `prepare_stack`, which leaves 96 bytes at the end as arm64 does.
- **A user program is a list of `Step`s** of three words each. A first word below 2⁶³ is a system call, and the numbers above are the CPU's own. Every third time, `enter_user` comes back with `Pending` for nothing, as x86-64 does after a flush interrupt. Otherwise it looks at `pending` first. Then it reads the next step through the tables, from a page that must be executable, else it's a `PageFault` or `OutOfReach`. `Load` and `Store` fault as an instruction would. A step that isn't one is `Undefined`.
- **`write_user` and `user_u32`** need `Rights::write` to write, and stop at the first byte that is refused.

### 1.1b and 1.1e `carrick-mem`

T3a and T3b say what the first cut has. **1.1b** finishes `ref_`, `heap`, `frames`, `stacks`, `collections` and `Memory`, and **1.1e** `tables`, `transfer` and `space`. The tests about spaces, transfers, shootdowns and unmapping are 1.1e's, and the others 1.1b's. What they have tested on real CPUs runs here again on `Fake`, where each case can be forced. *Detail:* D4.5, which has every signature, and `core.md` 2.3, 2.4 and 6. Where they differ, D4.5 wins.

- **The heap** is seven lists of pieces, 64 to 4,096 bytes, each under `HeapL`. `Pool` keeps two function pointers to it and a counter. No list is lock-free, so there's no ABA problem. An object larger than a page doesn't build.
- **The frame table** is one `AtomicU32` for each frame of `free`, at its start. It says whether the frame is free, begins a free run, or is out, and then how many share it. Free runs are linked through their own bytes, but whether something *is* free, only the table says.
- **Dead things** put `{ errand, first frame, size }` into their own first bytes and go on the drain list. An object has its errand in front of it.
- **Runs of frames.** `Array`, `Bytes` and `keep_zeroed` use `take_run` once they pass a page: 2ⁿ neighbours, aligned to their own size, at most 512, else `NoMemory`. A `Buffer`, which a stream has, takes the longest run up to the length it asks for, and says how long that is. Single frames come out densely. All are zeroed first, outside the lock.
- **A page map** is made of `PageSlot`s, 8 bytes each. An assertion says so, because every fork copies them. `Tables::fill` takes one while its map is locked, and its page tables from a `Spare`.
- **`Shootdown`** as D4.5 has it: 64 pages inside, borrowed space, released at any level that may sleep. `change` notes the range, and whoever takes a page out of the map puts it in with `add`, which gives it back when there's no room.
- **`Memory::check`:** each of the heap's lists adds up, every frame is free or out, every stack is spare or out, and none was used past 12 KiB. What still waits at a drain point counts as lost, so every drain list has to be empty. Of the heap's pieces it only knows how many are out, and not whether somebody still has them. The counts say that, once everybody should have given everything back (`APieceIsForgotten`). It asks `Arch::stack_at` for every place below the next unused one, in use or not. A spare stack is linked through its *last* bytes, which every use writes anyway, so the link never hides the mark.
- **`resolve` says what the list of mappings says:** `Ok` if the mapping allows the access, else `Fault`. There's nothing to make present, because every page is mapped up front. Addresses that are only reserved allow nothing.
- **A gap is found on one way down the map** (1.1e). T3b went past every mapping: beside 32,000 of them, one more took 5,400 times as long as with its place given. Go, Java and Node make thousands.
- **A right that comes back needs no memory** (1.1e). After `protect(.., None)` every page and table is still there, so `show` takes no tables.
- **It counts** frames, pieces of the heap, stacks and flushes through `Sys::count`.

*Tests:* `a_space_gives_back_every_frame`, `a_transfer_stops_at_a_hole`, `ids_are_reused_safely` (0.7's row), `unmap_beside_a_copy` (planted: `PagesGoBeforeTheFlush`), `a_mapping_takes_anothers_place`, `an_unmapped_page_is_gone_everywhere` (a `Shootdown` that somebody drops stops it in a checked build: planted `ShootdownIsDropped`), `a_dropped_shootdown_still_flushes` (the same mistake in the product, so `checks.yml` has a step of its own for it), `a_page_table_goes_empty` (the product looks at that too, so this one needs the same step), `a_mapping_is_cut_anywhere`, `every_cpu_cuts_one_space`, `a_cut_mappings_code_is_published`, `a_reserved_page_is_nobodys`, `freed_frames_are_never_read` (poisoned), `memory_runs_out_at_each_allocation`, `no_place_for_a_stack_is_no_memory`, `stacks_are_reused`, `a_deep_stack_is_named`, `a_stack_in_use_is_measured_too`, `neighbouring_frames_or_no_memory`, `more_than_64_pages_go_in_turns`, `the_last_ref_ends_at_a_drain_point`, `a_ref_dropped_under_a_lock`, `a_heap_that_doesnt_add_up_is_named`, `a_map_keeps_its_order`, `as_many_frames_after_2n_rounds`.

*Later:* `duplicate` and repairing a fault: slice 2, F2. `Mapped::Private(Some(..))`, `Mapped::Shared` and `MemObject`: slice 3.

## 1.2a and 1.2b Threads and processes (C)

T4a and T4b have the kernel that runs programs. **1.2a** adds the idle check and all that it asks: `idle`, `audit`, and how a CPU leaves idle, in `sched`. It also tests the scheduler, `launch`, `closed` and the phases on the fake CPU. Its programs are a test personality's that never leaves `load`: there it has a `Cx`, waits, and hands on a token. I built such a test against the stubs. **1.2b** adds kills and other attentions, in `process` and `thread`, with `nudge` in `sched`, on the real CPUs. Whatever of it runs on the fake CPU comes with 1.2a.

*Files in `carrick-kernel`:* `thread`, `sched`, `process`, `idle`, `audit`, `trace`, and a new `panic`. Also `carrick-ladder/src/toy.rs`, and the test kernels in `carrick-ladder/kernel/`. *Detail:* `core.md` 3.8, 7.1, 7.2 and 9.

```rust
pub fn run<A: Arch>(record: &'static BootRecord, cpu: CpuId, kinds: Add<A>) -> !;            // it was generic over `S`, but only `Real` can find its kernel
type Add<A> = fn(&mut Kinds<Real<A>>, &mut At<'_, Top>) -> Result<(), NoMemory>;
/// `first` takes the control thread's place, for tests. `run` is this with `control`. `quiet` is T4a's
#[doc(hidden)] pub fn run_with<A: Arch>(record: &'static BootRecord, cpu: CpuId, kinds: Add<A>, first: First<A>, quiet: Quiet<A>) -> !;
type First<A> = fn(&mut At<'_, Top>, &Current<'_, Real<A>>, &'static Kernel<Real<A>>);       // when it returns, the thread ends
type Quiet<A> = fn(&mut AllIdle<'_, Real<A>>);
pub fn panicked<A: Arch>(record: &'static BootRecord, info: &PanicInfo<'_>) -> !;            // panic.rs. For the kernel file's panic handler
pub struct Thread<S: Sys> { id: ThreadId, word: Word<S>, program: Option<Program<S>>, /* and how it begins */ }   // the control thread has no program. The stack is in the word's seat
struct Program<S: Sys> { process: Ref<Process<S>>, role: Ref<dyn ThreadRole<S>> }            // a `Cx` borrows one, so only programs have a `Cx`
enum MembersWant { Loaded, Sole(ThreadId), Closed }                                          // `Loaded` is new: how the load went
impl<S: Sys> Process<S> { pub fn loaded(&self, at: &mut At<'_, Top>, me: &Current<'_, S>, until: Until) -> Result<Result<(), StartError>, Ended>; }
pub struct Kernel<S: Sys> { kinds: Kinds<S>, threads: Pool<Thread<S>>, processes: Pool<Process<S>>, /* and the scheduler's functions that start a thread: who launches a program doesn't know the machine */ }
struct Home<A: Arch> { ready: AtomicU32, /* then, each written once: memory, lock, `Owners`, requests, the run queue, kernel, and for each CPU a `ThisCpu` with what the scheduler keeps beside it */ }
```

- **Where the kernel lives.** `Home` is at `free_base`, and every CPU computes that address. `Memory` starts behind it. No writable static, and nothing to pass from CPU to CPU.
- **The order at boot matters,** because an allocation finds memory and the lock through this CPU's record. CPU 0 makes, without allocating: the memory, the lock, `Requests`, and from those the `Ground`. Then `ThisCpu::install`. *Now* it can allocate: the personalities, the `Kernel`, the first thread. Then it sets `ready` and wakes the others, who install their own records.
- **`S::memory()`, the lock and `count`** find the `Ground` through `CpuHead::kernel`, with no token. It's the same on every CPU, so it doesn't matter if the thread moves meanwhile.
- **`panicked`** finds this CPU's crash record through `Arch::window`, writes the text and then its length, and halts with `FATAL`. It works before the kernel exists, because it needs only the boot record, and `kernel_main` has that. The leaf's own `crash.rs` stays private: it is for faults.
- **The scheduler writes the thread's number into the crash record at every switch.**
- **`nudge` is `Arch::wake` on the thread's CPU, and has to find the right one.** The thread may be changing its CPU at that moment. `carrick-sync` sets the word to `Running` with acquire only, so whoever reads the word may still read the old CPU in the seat. So the scheduler writes the seat's CPU, then a full fence, and only then can the thread look at its alerts. `nudge` starts with a full fence, then reads the CPU. Then either `nudge` finds the new CPU, or the thread finds the alert. **Both halves are one small type in `carrick-sync`, `OnCpu`,** so that the model runs them with the real `Word`. Our own CPU needs no interrupt: no program runs there just now, and whoever goes on to one looks at its word first.
- **There is one way out of `Open`,** for a kill, a program's own exit and a load that failed: `Members::end`, in one hold of the lock. The first one wins, and it kills the thread, also if that is the caller. So the loop around user mode has one question, whether its thread is still alive.
- **A process has a count on its thread, and the thread on its process.** `join` sets the first before anybody can run the thread, and the thread takes it out with its last act, when it says `Closed`.
- **A thread looks at its word right before `enter_user`,** after it has drained. First the kill, then the alerts. Once its role has seen to an alert, it begins again, because that may have slept. From the last look on, nothing sleeps and nothing clears `pending`. So whatever comes later ends the program's turn before it begins.
- **`Cx::thread`** is how a personality gets hold of a thread, to `post` to it later. A role that keeps one drops it in `ThreadRole::ending`, or the two keep each other for ever.
- **The phase table** of `core.md` 7.1, without its `Narrowing` rows.
- **The idle check** runs `Word::check` on every thread, each process's `audit` and each personality's, `Gate::check` on the nodes of every channel and job, and `Memory::check`. It also wants every thread that could run to be in a queue, every thread to know that its process ends, a stream to wait for its next bytes, and as many stacks to be out as threads have one. What it can't see is in `core.md` 3.8. It asks `Arch::own_stack_use` for every CPU, and wants a quarter of each stack unused. The nodes all go through `AllIdle::look`, which counts them. If that isn't the sum of `enrolled` over all CPUs, somebody has forgotten one, or shown one twice, and it says which. **That's why a personality has an `audit` too:** two processes may share a pipe, and if each of them showed it, it would count twice. Each CPU tells the run queue what is new in its count as it goes to sleep, so nobody reads another's.
- **It finds the threads and processes in their pools.** `Pool::listed` keeps the live ones in a list, so nobody can forget to join. 1.3c's `Stop` needs that of the processes too.
- **It runs each time the last CPU goes to sleep, in a checked build.** So every row has it without asking. It costs 1.0 to 1.5 µs for each sleeping program on x86-64 under nested KVM: 0.9 to 1.3 ms with 800 of them.
- **Two mistakes are named where they happen.** Right before a CPU goes to sleep, its alarm must not be later than the first time that somebody waits for there. And only what a job waits for keeps it alive, so one that forgets its next step ends at once, and must have told the host by then how its program ended.
- **If it finds something, the kernel stops, and the crash record names one culprit:** "a thread sleeps that should have gone on: thread 1 waits for .., which is there". There is room for 456 bytes, so it doesn't list everybody else. A program that waits for ever for another one is no finding: that is its own mistake.
- **Nobody leaves idle while the check runs, and one flag is enough for that.** The last CPU sets it in the hold of the run queue's lock in which it goes to sleep. A CPU that wakes looks at it under the same lock, and stays until it is clear. Until then it waits without the lock, with the CPU's pause hint. It has only had an interrupt, which sets a bit in its own `pending`. Everything that the check reads is changed under the kernel's lock alone. So a checked build stops in that lock if a CPU takes it during a check, unless it is the one that checks, or takes it only this once, to ask whether it may go on. **That CPU looks at the flag twice,** and the second look, under the lock, is the one that counts: a check may have begun since the first. **A `nudge` that comes late is the same case:** the thread has heard its alert by itself, its CPU has gone to sleep, and then the interrupt comes, though nobody has taken that CPU off the list of those that sleep. It has nothing to do, and waits like the others.
- **The toy gets a fourth call, `PASS = 4`,** with no arguments. It waits for the token, hands it on, and answers with how often it has been handed on in all, this time included. Whoever handed it on last has to let somebody else go first. 1.6a's `toy_token` calls it until the answer is at least 1,000,000, and then exits with 0. An answer from `u64::MAX - 4` up is a `Refusal`, and it exits with 1.
- **`ToyRegs` for real CPUs:** x86-64 has the call in `rax`, its arguments in `rdi` and `rsi`, and the answer in `rax`. arm64 has `x8`, `x0` and `x1`, and answers in `x0`.
- **T4a's and T4b's rows** are a kernel file of their own, `kernel/rows.rs`, with the toy from T4b on. Its `first` launches the programs of one row and waits for them, and its `quiet` compares the counts. It needs no requests, so `carrick-bare`'s runner starts it. T6's `kernel-test` is an ordinary kernel with a control thread, which `carrick` starts.
- **A thread must be whole on the next CPU.** Parking releases what `switch` saved, and claiming acquires it. **Loom shows it, with the real `Word`:** in `wake_one`, `timeout` and `kill` the saved registers are plain memory, and with `ParkRelaxed` planted somebody reads them too early. **The whole kernel shows it only in a short moment** (#4501). Right after it has parked a thread, a CPU takes the kernel's one lock, and that carries the registers over, unless the CPU that wakes the thread has taken the lock in between. A test that meets that moment only now and then proves nothing when it passes. This was tried: on the fake CPU under Miri, the kernel passes with `ParkRelaxed` planted, while another planted mistake stops it at the first park. So `a_thread_is_whole_on_the_next_cpu`, in 1.2a, is an ordinary test on the fake CPU. *Not decided:* whether it should arrange that moment. Then it could have a planted mistake of this kind.

*1.2a's tests, on both real machines:* `the_idle_check_names_a_lost_wake`, `the_idle_check_counts_every_object`, `the_idle_check_counts_no_object_twice`, `the_idle_check_asks_each_process`, `the_idle_check_looks_at_the_memory`, `a_pool_knows_who_is_live` (planted: `WalkFindsTheDead`), `nobody_leaves_idle_during_the_check`, where both alarms ring during the check, and `a_late_nudge_waits_for_the_check`, where the check itself sends the interrupt (planted for both: `LeavesDuringTheCheck`). *T4a's:* `a_token_aimed_at_the_idle_gap` (T4a's million, now with a delay that sweeps over the moment when a CPU goes idle). *Also on both:* `the_idle_check_measures_each_cpus_own_stack` and `a_panic_before_the_kernel_exists_is_recorded`. *Hosted,* the whole kernel on the fake CPU, for Miri: `a_thread_is_whole_on_the_next_cpu`, which passes a token, `a_cpu_that_wakes_waits_for_the_one_that_looks` (planted: `WorksBeforeItAsks`), `a_cpu_wakes_just_as_the_last_one_goes_to_sleep` (planted: `LooksOnlyWithoutTheLock`), and `a_kill_meets_a_programs_own_end` (planted: `TheSecondEndWins`). Each of them ends as a row does, with nothing left.

*1.2b's tests, on both real machines, with two CPUs:*

| Row | Planted |
|---|---|
| `a_kill_ends_a_program`, wherever it is: it waits for the token, it computes and never calls (in every second round for certain), it waits while it loads, or it hasn't begun | `KillTellsNobody`, `NudgeWakesNobody` |
| `a_kill_finds_a_program_at_its_new_cpu`. It sleeps on our CPU. We wake it and stay awake, so it goes on at the other one, and computes there. Each round is such a meeting: somebody keeps the other CPU until it sleeps. In every second round the kill waits until that CPU has noted `EnterUser`, so the program computes for certain | `OnlyItsFirstCpuIsKnown` |
| `a_call_ends_its_own_program`: a call has an object wait for a time, and that one ends the program, on the way back or while it computes. Its own CPU does that, so nobody sends an interrupt | `LooksBeforeItDrains` |
| `killed_programs_leave_the_token`. Three programs pass a token on two CPUs, and die at a moment that is another one each time. Two more then pass it on. They call all the time, so they need no interrupt | – |
| `the_first_to_end_a_process_wins`: a kill, a second one with another reason, and the program's own exit with 7. The program makes calls at the other CPU by then, or the kill would always be the first | `TheSecondEndWins` |
| `an_alert_reaches_a_program` that never calls. And a kill comes while its role is busy with one | `EntersWithoutLookingAgain` |

*In loom, in `carrick-sync`:* `user_mode_on_another_cpu`. A thread goes on at another CPU, and is killed meanwhile. *Planted:* `MovesWithoutFence`. And `user_mode_on_its_first_turn`, for a thread that has never slept. *Planted:* both that one and `NudgeWithoutFence`. **Only the second scenario needs the fence in `nudge`.** A thread that wakes writes to its own word, so whoever kills it after that sees its new CPU anyway. The model's interrupt carries what `Arch::wake` promises. While it carried nothing, the fence was missed for a reason that no real CPU has.

**After a time has been set, `try_again` tries as long as ever.** The alarm that has to be set again is no reason to go to sleep. `a_call_sets_a_time` asks right after it has set one. *Planted:* `EarlierTimeEndsTheTries`.

*Later:* `narrow`, `commit_space`, `reopen` and `OldSpace`: slice 3, with exec. Alarms that end a slice, `Loan` and `Exiting::put`: slice 4. `breathe`: slice 2.

## 1.3 The wire, streams and jobs

### The protocol, the ground, and the loader's places (T1, T2, T4a, 1.3a, 1.3e)

| Piece | Files | Needs |
|---|---|---|
| **T2** (D) | `carrick-wire/src/{slot,ring,command}.rs`: every body | 1.0a |
| **1.3a** (D) | `carrick-model`, `carrick-wire/src/model.rs`, and in `carrick-sync` only what moves out of it | 1.0f, T2 |
| **T4a** (C) | The ground, in `carrick-kernel/src/{host,drain,sched}.rs`: `Ground`, `ThisCpu::{install, here}`, `Owners`, `Requests::new`, `HostPort::new`, `drain_here` | T3a |
| **T1** (A) | The places: `carrick-machine/src/{lib,loader,roster,wreck}.rs`, `carrick-bare/src/{lib,host}.rs`, `build/kernel-file.rs` | 1.0a, 1.0b |
| **1.3e** (A) | `CreateError`'s cases, `REACH`, and the registers of a dead CPU, in `carrick-machine`, `-kvm`, `-hvf` and `carrick-wire/src/boot.rs` | 1.0c, T5 |

`build/kernel-file.rs` is `carrick-bare/build.rs` moved. **T2 owns every wire body.**

| Body | Side | Owner | First used by |
|---|---|---|---|
| `Slot::ask`, `answered`; `Ring::push` on an outbox, `pop` on a reply ring | guest | T2 | T6 |
| `Slot::asked`, `answer`; `Ring::pop` on an outbox, `push` on a reply ring | host | T2 | T5 |

`Request` becomes the one enum of D4.8, with `Accept` and `Option` gone until slice 8. `asked` copies the slot once and refuses everything that D4.8's table calls malformed and that one slot can show. What needs memory of earlier requests, such as a stream id in use, is the host library's.

```rust
// carrick-wire
pub const REACH: u64 = 512 << 30;                                    // boot.rs. The first guest address that no kernel sees
pub const KERNEL_NEEDS: u64 = 1 << 20;                               // boot.rs. So much is free from `free_base` on, or the kernel can't start
pub trait Shared { fn load(&self, o: Ordering) -> u32;  fn store(&self, v: u32, o: Ordering);  fn fence(); }   // ring.rs. `AtomicU32`, or loom's
pub struct Ends<'a, A> { pub tail: &'a A, pub head: &'a A, pub places: &'a [A] }                              // `push` and `pop`, written once
// carrick-machine/src/loader.rs
pub struct Start<'a> { pub cpus: CpuCount, pub facts: &'a HostFacts, pub seed: [u8; 32], pub own: u64 }        // what the kernel file can't know
pub struct Loaded { pub entry: EntryState, pub record: BootRecord, pub own: Gpa }                              // the record as the kernel will read it
impl KernelFile { pub fn load(&self, ram: &GuestRam, start: &Start<'_>) -> Result<Loaded, LoadError>; }
pub enum LoadError { BadKernel(BadKernel), TooLittleMemory { least: u64 } }                                    // `BadKernel::TooBig` if no RAM would do
// wreck.rs. `Crash` comes from carrick-bare/src/host.rs, which then uses it
pub struct Crash { pub cpu: CpuId, pub thread: u64, pub why: String, pub site: [u64; 5] }
pub struct RegisterFile(pub Vec<(&'static str, u64)>);               // the adapter knows the names
pub struct Wreck { pub why: String, pub crashes: Vec<Crash>, pub registers: Vec<(CpuId, RegisterFile)> }       // it is `Display`
pub fn crashes(ram: &GuestRam, record: &BootRecord) -> Vec<Crash>;
pub fn counts(ram: &GuestRam, record: &BootRecord) -> [u64; Count::ALL];                                       // in `Count`'s order, over all CPUs
// roster.rs. It was `CpuId`, so nobody could ask a dead CPU for its registers
pub fn run_cpu<B: Backend>(.., on_stop: &dyn Fn(&mut B::Cpu, Stop) -> Next);
// lib.rs. `Busy` now means only that the host has no more
pub enum CreateError { Absent, Denied, Busy, OnePerProcess, SignalInUse(i32), TooMuch { most: u64 }, Lacks(&'static str), Host(io::Error) }
// carrick-kernel
pub struct Ground<S: Sys> { pub memory: &'static Memory<S>, pub lock: &'static SpinLock<S>, pub requests: &'static Requests<S>, pub rings: NonNull<TraceRing> }   // `Copy`
impl<S: Sys> ThisCpu<S> { pub unsafe fn install(place: NonNull<ThisCpu<S>>, now: Ticks, ground: Ground<S>); }  // and the body of `here`
pub struct Owners([AtomicU64; SLOTS]);                               // who owns each slot that is out. Zero is nobody, so fresh RAM will do
impl<S: Sys> Requests<S> {
    pub fn new(table: &'static SlotTable, owners: &'static Owners) -> Requests<S>;                            // it can't allocate: there's no memory yet
}
impl<S: Sys> HostPort<S> { pub fn new(requests: &'static Requests<S>, cpu: CpuId) -> HostPort<S>; }
pub fn drain_here<S: Sys>(at: &mut At<'_, Drain>);                   // the whole of drain.rs. Whoever implements `Platform` calls it
```

- **One build script for every kernel file.** Each package says `build = "../../build/kernel-file.rs"`, which Cargo allows. Each CPU leaf says where its linker script is, and Cargo hands that on (`build/cpu-leaf.rs`). So a kernel file may also lie in somebody else's repository, with a copy of our build script. If a kernel outgrows its 4 MiB of code, the link stops and names the two constants to raise.
- **The order in RAM** is D4.1's: kernel, boot record, crash records, slot table, trace rings, `free_base`. `carrick-bare` stops carving a place at the top of RAM. Its own page is `Start::own`, just below `free_base`, so that a whole kernel can run under the same runner.
- **A slot is parsed by writing it again.** `asked` copies the words, reads a `Request` out of them, and refuses it unless that request would be written as exactly these words. That covers every spare word in one line.
- **`hv_vm_create`'s "busy" becomes `OnePerProcess`** in `carrick-hvf`.
- **`Kick::new` in `carrick-kvm` refuses a signal that has a handler,** and `create` says `SignalInUse`. One that is ignored loses no kick (#4537), so it may stay. That has to be settled before `create`: to begin to ignore it later throws away a pending one.
- **`most_ram` and `Images::after` stop at `REACH`.** KVM would promise up to 256 TiB, and the kernel sees 512 GiB. More RAM than that is `TooMuch`, and `most` is a size that starts.
- **Too little RAM isn't the kernel file's fault.** The loader adds up what it needs before it writes anything, and `KERNEL_NEEDS` on top. If the machine has less, `least` is a size that starts. The kernel makes sure when it is built that its own place and its first buffer fit into that number, and each CPU looks at it again before it reads `ready`. The kernel needs about 260 KiB of it to start, and a toy about 60 more. (Measured on x86-64, the same with 1 and with 64 CPUs.)
- **The CPU layers' own laws** are about the boot record, and come before `kernel_main`. The kernel file's panic handler doesn't know yet where its words go. So the layers write that crash record themselves (`crash::holds`), and don't use `check` there.
- **`Ground::rings`** is the first CPU's trace ring. The others' follow it, one for each CPU, as the loader made them. `Real::count` and `trace` add this CPU's number to it. If the thread moves in between, the count goes to the other CPU's ring, and every sum is still right.
- **`drain_here`** runs this CPU's list through `S::drain_list` and then the replies, until both are empty, and rings once.

**The model (1.3a).** No kernel sends anything before this has landed. The push and pop are written once, over `Shared`: one number, and one fence. The shipped ring and the model both call them, the model with two or four places instead of 16,384. `carrick-model` is the harness that 0.8 built for `carrick-sync`, moved out so that both use the same one: scenarios, planted mistakes, and a child process for each run.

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
| `a_line_beside_the_last_look` (#4570, like the next three) | A program writes on while the host takes its bytes. The host finds the new ones, or the kernel asks for them after the answer |
| `room_comes_with_the_answer` | The kernel writes over a byte only once the host has answered for it |
| `a_line_that_has_gone_waits_for_no_reader` | The pipe is full, and nobody reads it. The kernel hears at once of what has gone |
| `a_kill_at_any_point` | The host refuses the rest, and every request still gets its one answer |

| Planted mistake, in `carrick-wire`'s list | Caught by |
|---|---|
| `PushDecidesFirst`: reads the head before it publishes the tail | `a_push_beside_the_last_look`, `a_cpu_clears_its_interrupt_as_a_reply_comes` |
| `PushWithoutFence`, `PopWithoutFence` | `a_push_beside_the_last_look`, `two_host_threads_answer_one_cpu`, `a_cpu_goes_to_sleep_as_a_reply_comes` |
| `PopNeverLooksAgain`: says `None` without the second look | `a_push_beside_the_last_look` |
| `TailBeforePlace`: publishes the number before the slot is in its place | `two_pushes_beside_the_last_look`, `a_slot_goes_round_twice` |
| `TailRelaxed`, `LookRelaxed` | `a_request_is_whole`, `a_reply_is_whole` |
| `CountersStopAtTheTable` | `the_counters_wrap` |
| `WrittenIsRelaxed`, `WaitingIsRelaxed` | `a_line_beside_the_last_look`, `room_comes_with_the_answer` |

Four more were in code of the model's own until somebody used the ring. T6 has them now, where they'd be made: `AnswerAfterPush` and `TwoSendersNoLock` in the host library, `LooksThenClears` in the kernel, and nobody who interrupts or rings as `ReplyDoesntInterrupt` and `NobodyRings`.

It runs on 1.0g's copy of loom, whose known answers cover the shape of this ring: a load, then a store to the same number. The full fence does what the C++ standard says, and `SeqCst` loads and stores count as acquire and release. It doesn't try load buffering, nor what a `yield_now` hides (`third_party/loom/WHAT_WE_CHANGED.md`). Say so in the result.

**The model has numbers of its own,** so it doesn't show that the real ones get the same orders. `what_belongs_to_a_number_comes_with_it` and `what_was_written_comes_with_its_number` in `tests/ring.rs` do, under Miri: an x86-64 CPU keeps those orders anyway.

*More tests:* T2's `every_malformed_slot_is_refused` tries each operation and each spare word. *1.3e's,* on both hosts: `more_than_the_window_is_refused`, and `a_dead_cpu_shows_its_registers`, where every register has a value of its own and the wreck has it under its name; `a_kick_signal_that_is_in_use_is_refused` (KVM); `a_law_that_breaks_before_the_kernel` and `a_kernel_without_room`, with a boot record that can't be true. *And through the library:* `a_machine_has_enough_memory_or_is_refused`, to the page; `a_machine_can_have_so_much_memory_and_no_more`, `a_signal_with_a_handler_is_refused_by_name` (Linux), `a_second_machine_is_refused_by_name` (Mac).

### 1.3b Requests and streams (B)

T6's table says what the first cut has. The signatures are the same for both.

*Files in `carrick-kernel`:* `host`, `stream`. *Detail:* `host.md` 2.3 to 2.5. D4.8 has the rules.

```rust
pub struct Stream<S: Sys> { channel: Ref<Channel<S>> }        // `write` and `read` keep their signatures. `Pooled::last` hangs up
pub(crate) struct Channel<S: Sys> { /* today's fields of `Stream`, and its control slot */ }
impl<S: Sys> Stream<S> {
    pub(crate) fn open(at: &mut At<'_, Top>, requests: &'static Requests<S>, offer: Offer) -> Result<Ref<Stream<S>>, NoMemory>;
    pub(crate) fn channel(&self) -> &Ref<Channel<S>>;         // for a job, which mustn't keep the stream open
}
enum OutWant { Turn { at_once: u64 }, Room { at_once: u64 }, ToSend, Taken(u64) }   // `Taken`: the host has the first n bytes, or never will
pub enum InFlight<S: Sys> { Channel { channel: Ref<Channel<S>>, half: Half }, Command, Report }   // `Held` goes
impl<S: Sys> Channel<S> { pub(crate) fn answered(this: &Ref<Self>, at: &mut At<'_, Drain>, half: Half, slot: OwnedSlot, reply: Reply); }   // from `HostPort::drain`
// `Requests` also gets the free stream ids, and the pools of `Stream` and `Channel`
```

- **Why two types.** An object that waits at its own gate keeps itself alive. So a `Stream` that did would never end, and stdout would never close. Programs hold the `Stream`. When its last `Ref` goes, it tells the `Channel`, which sends what is queued, takes back its nodes and closes.
- **Nothing else goes out for a stream until its `Open` is answered.** Bytes may be written meanwhile.
- **A stream holds 64 KiB, or less if the memory is in pieces** (`DESIGN.md` 4.8). There is one path: the ring is as long as the run of frames that it got.
- **A write of up to 4,096 bytes goes in as one,** whoever else writes, as into a pipe of Linux (`PIPE_BUF` in pipe(7)). A writer first gets its turn. If too little is free, it keeps the turn and waits for room, and all others wait behind it. Without a turn, short lines could go past a write of 4,096 bytes for ever. Where the ring ends, the write goes on at its beginning, in the same turn. If it fails halfway, because the program's buffer ends there or its memory does, none of it goes. A longer write takes what is free, and others may come in between.
- **When the host closes its end,** the queued bytes are dropped, and the next `write` gets the error. Nobody waits for room that won't come: a writer in its turn hears of it, and so does everybody behind it.
- **A stream asks for input only after somebody's first `read`.** So standard output never asks.
- **Where a long write stops at a hole is the personality's business.** A pipe on Linux takes a buffer in pieces of a page, each whole or not at all. So 8 good bytes before a hole are EFAULT, and 5000 are 4096. `carrick-guest-linux/src/write.rs` cuts the buffer into these pieces, and the stream takes each one whole or not at all. If somebody hands the stream more at once, it keeps what was good.

*Faked:* the CPU and the host. `fake_cpu/host.rs` has a host that never answers by itself. A test takes each request, keeps it, and answers what it likes. The fake CPU knows when every CPU sleeps and nothing is on its way to one. So "the kernel doesn't do that yet" is a kernel that sleeps, and needs no time limit. A test can also hold whoever comes to an address of its program. That CPU then counts as one that sleeps. So two CPUs meet in the middle of a copy, each time and not by luck.

The host remembers jobs, offers and streams as `carrick`'s own does (`fake_cpu/book.rs`). So every test ends at once if the kernel uses a stream that isn't open or an offer that nobody made, or reports a job that hasn't loaded, or one with an `Open` still unanswered. It also ends if the kernel breaks one of three rules of its own, which `carrick` doesn't ask for: one `Send` of a stream at a time, no `Close` beside it, and no other `Send` after an error.

*Tests,* in `carrick-ladder/tests/streams.rs`, with the kernel that ships:

| Test | What the host does |
|---|---|
| `the_exit_report_follows_the_output` | it takes bytes only when the kernel sleeps, and then a part. The very last byte comes alone, once on standard output and once on standard error |
| `a_report_waits_for_the_open` | it hasn't opened the stream of a program that writes nothing and is over |
| `a_launch_that_fails_beside_a_slow_host` | the same for a program that never was, with two streams |
| `a_host_that_takes_nothing` | it wants no more, and takes none of what is there. The library answers so when nobody keeps the output |
| `one_doorbell_for_a_batch` | it counts. `==`, on one CPU |
| `writes_share_a_send` | it opens the stream only when the kernel sleeps |
| `what_comes_meanwhile_needs_no_request` | it has a `Send` and looks again before it answers (#4570) |
| `a_stream_holds_as_much_as_a_pipe` | it holds its answer to the `Open` back. The program writes 64 KiB and goes on, so it hasn't slept once, and sleeps at the next byte. No clock decides that. Then all of it goes in one piece |
| `a_stream_in_memory_that_is_all_in_pieces` | the same, in a kernel where no two free frames are neighbours. Programs start, and each has a stream of one page |
| `a_stream_as_long_as_the_longest_run` | the same, in a kernel that has at most four free frames side by side. Each program has a stream of four pages |
| `two_writers_keep_their_lines_whole` | it is slow, and two programs have one stream, of a single page. The second one comes while the first one copies. Every line is whole, though the ring and what the host takes at a time are no multiple of a line |
| `a_line_waits_until_all_of_it_fits` | it takes 50 bytes at a time. A program waits with a line of 100 in its turn, and its child stands behind it. No clock decides who is first. The line comes whole, also over the end of the ring |
| `a_page_beside_a_flood_of_lines` | it takes 100 bytes at a time. A program wants to write a whole page into a stream of one page, and its child writes short lines all the time. The page comes right after the line that has its turn |
| `a_turn_that_ends_without_room` | it takes nothing. A program waits for room in its turn, and its child stands behind it. Once the program is killed, and the child goes on. Once the host wants no more, and both hear of that |
| `the_last_end_closes_after_the_bytes` | it is slow, and the first program is over long before the second one |
| `a_write_that_faults_halfway` | nothing odd. The program writes more than a page, and its buffer ends where nothing is mapped. It hears how much has gone |
| `a_line_that_faults_halfway` | the same with 30 bytes. None of them go |
| `an_open_that_the_host_refuses` | it wants nothing |
| `a_host_that_closes_beside_a_writer` | it wants no more, while a program copies. 100 programs, one after another |
| `a_reply_that_claims_too_much_stops_the_kernel`, `a_reply_of_nothing_stops_the_kernel`, `an_open_that_moves_bytes_stops_the_kernel`, `a_report_that_moves_bytes_stops_the_kernel`, `a_report_that_is_refused_stops_the_kernel`, `a_close_that_is_refused_stops_the_kernel`, `a_question_for_a_command_that_is_dropped_stops_the_kernel` | it breaks the rules |
| `a_host_that_answers_in_any_order` | all of it but the lies, at random: 400 programs, up to 20 side by side, on four CPUs. They write to one output or to both, and some never start. T6's reviewer wrote the first one |
| `a_host_that_answers_in_any_order_with_short_streams` | the same, where each stream has one page. In one of 64 KiB these programs never have to wait for room |
| `no_stream_left_is_no_memory` | it forgets no stream, until all 5,460 are out. Then it forgets them, and they can be used again. The memory is in pieces, or it would be gone before the numbers are |

At the end of each that doesn't stop the kernel, the kernel looks whether every slot and number is back. Two more were planned, and others do their work. `LooksThenClears` loses a reply before the sleep, and `a_host_that_closes_beside_a_writer` notices that too. An object that must run before its CPU idles is in `a_wait_ends_in_time_on_an_idle_cpu`, on real CPUs.

*Planted:* the eight that T6 tried and that no test of its own noticed, and `ClosesBeforeTheBytes`. The review added the plain slips beside them: `OneByteLess`, `StderrIsForgotten`, `ReportBeforeTheOpen`, `ClosedTakesSomething` and `BytesForNothingPass`. They are in `carrick-kernel/src/mistakes/`. The larger stream added `ARingLongerThanItsBuffer` and `OnlyOnePageIsShort`, and `ABufferIsAllOrNothing` in `carrick-mem`. A writer's turn (#4623) added `AByteIsRoomEnough`, `StopsAtTheEndOfTheRing`, `NobodyWaitsBehindTheFirst`, `KilledWriterKeepsItsTurn`, `BrokenKeepsTheTurn` and `HalfALineGoes`.

*Under Miri:* five of these where two CPUs or two programs meet, one of them with two cases, with fewer lines and jobs. An x86 machine keeps most orders of memory by itself, and Miri doesn't. So a reply, or the command that came with it, can be there too early. **What that finds is luck:** with `TailRelaxed` or `LookRelaxed` planted in the ring, `the_last_end_closes_after_the_bytes` failed with one seed of four, and in another run with `TailRelaxed` with one of sixteen. The ring's own model is what holds those two. Miri's borrow rules are off, because they take minutes for the table of 16,384 slots. So nobody knows yet whether the whole kernel keeps them.

*Later:* `Stream::read` and `Incoming`: slice 3, the first program that reads standard input. `Accept`, options, half-close: slice 8.

### 1.3c The control thread and jobs (B)

T6 has `NextCommand`, `Launch`, `Stop` when nothing runs, and all four states of a job. The rest is 1.3c's: `Kill`, `Stop` beside programs, and `Running::kill` in the host library.

*Files in `carrick-kernel`:* `control`, `job`, and what a kill needs of `process`, `sched` and `thread`. In `carrick`: `jobs`, `api`.

```rust
pub(crate) fn control<A: Arch>(at: &mut At<'_, Top>, me: &Current<'_, Real<A>>, kernel: &'static Kernel<Real<A>>);   // a `First<A>`. No `Cx`: it has no program. It returns after `Stop`
struct Job<S: Sys> { id: JobId, now: Locked<Now<S>, ObjectL, S>, /* its nodes */ }   // `Now`: its streams, its process until that is over, and the news
impl<S: Sys> Kernel<S> { pub(crate) fn end_all(&self, at: &mut At<'_, Top>); }       // `Stop`
pub(crate) fn give_way<A: Arch>(at: &mut At<'_, Top>);                               // D4.6
// in `carrick`
impl Running { pub fn kill(&self) -> Result<(), Error>; }                            // returns once the kernel has done it
```

The control thread takes commands, and never waits for a file or a program. Its buffer has 1 MiB, from `keep_zeroed`, as much as a request may name (64 KiB until slice 2). It copies the payload out and asks for the next command before it acts on this one. A program loads itself on its own first thread.

A job is an object, not a thread. Every step is a grant:

| State | What it waits for | What it sends |
|---|---|---|
| Loading | `Loaded` at the process's gate | `Report Loaded`, or `NotStarted` and the reason |
| Running | `Closed` at the same gate | |
| Emptying | `Taken` on each output: every byte written before the end. `LetGo` on its input: the host brings nothing more (SLICE3.md, 3.10) | |
| Reporting | the one report slot, first come, first served | `Report Ended` |

- **A child may keep the stream open.** The job doesn't wait for that. It waits only for bytes written before the program ended.
- **A launch that fails is the job's business too.** The host has to know each stream before it hears of the failure. The job waits for that, and the control thread goes on. Only if there's no memory for the job itself does the control thread send the report.
- **`Kill`** ends the job's own program, and not its children. In slice 2 a container ends with its first process, and then they go too. If the program still loads, the host hears `NotStarted(Killed)`, whatever the personality has made of its broken load.
- **`Stop`** ends every program, waits for every report, and halts with `DONE`. First it closes the counter that gives each new thread its number, so nothing starts any more. Then it walks the list of all processes. The other way round, a program that starts between the last look at the list and the closing would get away. No test can hold the kernel just there, so a type sees to it: the walk wants a `NoMoreStarts`, and only the closing makes one. A process that is there and has no thread yet can't get one: `join` refuses. A program may hear that its child was `Killed` a moment before it is ended itself.
- **A command that makes no sense stops the kernel,** because only a broken host sends one. A `Kill` for a job that has ended is no mistake.
- **A busy machine still takes commands:** D4.6, `give_way`.
- **A kill is done once the kernel asks for its next command,** and `Running::kill` waits for that. From then on the program can't end by itself any more, whatever the host does. 1.4 needs this: after a kill, nobody waits for a reader, and the kernel hears `Closed`. If it heard that before the kill, the program could leave because of it. That happened to 44 of 900.
- **The board remembers a kill, and not whoever called it** (#5573). It hands it out with the kernel's next question, and lets go of the program's pipes at the one after that. So `kill(within)` can come back with `NoAnswer`, and the kill is still done. Nothing else ends because of that.

*Tests,* in `carrick-ladder/tests/jobs.rs`, on the fake CPU with 1.3b's host. At the end the kernel looks itself whether every program, job, slot and stream's number is back, and the host whether every frame, piece of the heap and kernel stack is:

| Test | Planted |
|---|---|
| `a_stuck_load_can_be_killed` | `AsksOnlyAfter`, `LoadHidesTheKill` |
| `a_kill_doesnt_wait_for_the_host`. The program goes at once, and the report waits for its bytes | – |
| `a_killed_writer_leaves_its_room`: killed in the middle of a copy, and its child waits for the same stream | `KilledWriterKeepsTheRoom` |
| `a_command_gets_a_cpu`. One CPU, and programs that only compute. A kill for one that runs, one that is ready and one that sleeps | `ProgramKeepsItsCpu`, `CommandsWaitTheirTurn`, `KilledWaitsItsTurn`, `KilledSleeperWaitsItsTurn` |
| `a_command_comes_in_the_middle_of_a_call` | `CallsTakeTheInterrupt` |
| `a_command_comes_as_a_wait_ends`. Two CPUs. The thread that is about to leave its CPU goes on there after all, and computes | `WhoGoesOnForgetsTheOthers` |
| `a_command_without_an_interrupt`. A call takes the answer before the host looks whether it has to interrupt the CPU | – (the answer sets the mark, and so does the control thread as it is queued. Either is enough) |
| `a_call_wakes_the_kernels_own_thread`, in `fake_kernel.rs`. One CPU, and nothing else sets the mark there | `CallerForgetsTheKernel` |
| `an_answer_without_an_interrupt`. The same for a program that waits to write. It doesn't go to the front, so only the mark for the answer helps it | `OnlyInterruptsCount` |
| `a_program_kills_another_one` from a call, and then computes. One that sleeps, and one that has yet to run | `KillerForgetsWhoSlept`, `KillerForgetsWhoWaits`, `StaysOnItsWay` |
| `a_kill_while_every_cpu_computes`. Two CPUs, and the killed one has yet to run | `KillerForgetsWhoWaits`, `StaysOnItsWay` |
| `a_killer_keeps_its_cpu`, because the other one sleeps, and is woken for the killed one. `==` | `EachWakerGivesWay` |
| `a_kill_needs_no_cpu_while_another_one_comes`, a unit test of the queue. Two CPUs have been woken, and one after the other takes a thread | `EachWakerGivesWay`, `OneArrivalIsAll` |
| `a_time_comes_before_its_alarm`. The test stops the clock and moves it on | `LateAlarmsDontCount` |
| `a_program_that_gives_way_keeps_its_registers`. Two programs on one CPU | `GivesWayWithoutItsRegisters` |
| `an_interrupt_for_nobody_is_no_switch`, and `a_switch_for_three_passes` of the toy's token. `==`, on one CPU | `GivesWayToNobody`, `GivesWayForNothing` |
| `a_kill_is_done_once_the_kernel_asks_again` | `AsksBeforeTheKill` |
| `a_kill_for_a_finished_job_is_no_mistake`, at three moments | `FinishedJobIsAMistake` |
| `a_command_of_another_length_stops_the_kernel`: the host says that a byte more has come | `AnotherLengthPasses` |
| `a_command_that_says_too_much_stops_the_kernel`: a `Stop` that names a job | `SaysTooMuchAndPasses` |
| `two_programs_that_end_at_once_are_both_reported` | `SecondReportIsLost` |
| `the_same_offer_twice_is_one_stream` | `SameOfferOpensTwice` |
| `a_child_that_keeps_stdout_doesnt_hold_the_report` | `WaitsForTheLastEnd` |
| `a_child_that_faults_is_no_success`, for the toy that has started it | – |
| `a_failed_launch_holds_up_nobody` | `WaitsForTheOpens` |
| `no_memory_for_a_launch_is_reported`, at each of its allocations in turn | `IdLeaksOnFailure` |
| `the_streams_of_a_launch_take_theirs_first`: with free frames side by side, a launch with two outputs needs 30 more than with frames that lie apart | – |
| `stop_ends_everything_and_halts`, children too | `StopEndsOneProgram` |
| `a_stop_beside_a_launch`, `a_stop_before_a_child_has_a_thread`, `a_child_comes_while_programs_are_ended` | `StartsBesideTheStop`, `StartsInWhatHasEnded`, `ClosesAfterTheWalk` |
| `kills_at_any_time`: 400 programs on four CPUs, killed at random, and a `Stop` in the middle | – |

**Only the CPU that has asked for a command hears it,** and a CPU that a test holds hears nothing. So a test that holds a program and then sends a kill must know that they are on two CPUs. `apart` in `jobs.rs` arranges it: it also holds the control thread, just after it has asked.

**What the first version got wrong:** a CPU took an interrupt, and then went on with a program that never gave way. The control thread stayed in the queue, and a `Kill` or a `Stop` was lost for good. The review found that with two CPUs, by chance and step by step. The same could happen on one CPU without any interrupt, though far less often. `ThisCpu::came` closes both (D4.6).

*Under Miri,* as in 1.3b: `a_killed_writer_leaves_its_room`, `two_programs_that_end_at_once_are_both_reported`, `stop_ends_everything_and_halts`, `a_stop_beside_a_launch`, `a_command_comes_as_a_wait_ends` and `kills_at_any_time`, that one with 4 programs.

*On real CPUs,* in `line.rs`: `a_kill_ends_any_program` and `a_stop_ends_every_program`, with one that sleeps, one that prints for ever and one on each CPU that computes; `a_kill_for_a_program_that_is_over` (`KillsWhatIsOver`); `a_kill_ends_the_grace` (`NoKillInTheGrace`). *In `carrick`,* without a machine: `a_kill_returns_once_it_is_done` (`KillReturnsTooEarly`).

## 1.4 `carrick`, the host library (A)

T5's table says what the first cut has. *Files, for both:* `crates/carrick/src/{lib,api,backend,link,jobs,question,reactor,stdio,threads}.rs`; `carrick-bare/guest/peer.rs`, with its `[[bin]]` in `Cargo.toml` and its script in `src/lib.rs`; `carrick-kvm/src/{kick,vm}.rs` and its tests, for the signal; `carrick`'s row in `layers.rs` (`libc`); its line in `scripts/lint.sh`. *Depends on:* `carrick-machine`, `carrick-wire`, the backends, and from outside only `libc`. *Detail:* `host.md` 1.4 and 2.4.

```rust
pub struct System;                          impl System { pub fn from_kernel_file(bytes: Vec<u8>) -> System; }
pub struct Machine;                         // `Clone`. The last one to go stops the machine
impl Machine {
    pub fn new(system: System, within: Duration) -> Result<Machine, Error>;   pub fn builder(system: System) -> Builder;
    pub fn run(&self, what: impl Into<LaunchSpec>) -> Result<Running, Error>;
    pub fn shutdown(self, grace: Duration, within: Duration) -> Result<(), ShutdownError>;   pub fn give_up(&self, within: Duration) -> Error;
    pub fn entry_refusals(&self) -> u64;
    #[doc(hidden)] pub fn shutdown_counted(self, grace: Duration, within: Duration) -> Result<Counts, ShutdownError>;   // for exact tests
}
impl Builder {                              // two CPUs and 1 GiB, unless told otherwise
    pub fn cpus(self, n: u32) -> Builder;   pub fn memory(self, bytes: u64) -> Builder;
    pub fn kick_signal(self, signal: i32) -> Builder;              pub fn seed(self, seed: [u8; 32]) -> Builder;
    pub fn start(self, within: Duration) -> Result<Machine, Error>;
}
pub struct LaunchSpec { pub personality: PersonalityName, pub payload: Vec<u8>, pub stdout: Stdio, pub stderr: Stdio }   // `new` leaves both `Null`
pub enum Stdio { Null, Captured { most: usize }, Piped, Inherit }   // `Inherit` lends this process's own
impl Running {
    pub fn loaded(&self) -> Result<(), Error>;                     pub fn kill(&self, within: Duration) -> Result<(), Error>;
    pub fn wait(&self) -> Result<End, Error>;                      pub fn wait_with_output(self) -> Result<Output, Error>;
    pub fn take_stdout(&mut self) -> Option<PipeReader>;           pub fn take_stderr(&mut self) -> Option<PipeReader>;
}
pub struct Output { pub end: End, pub stdout: Kept, pub stderr: Kept }          // empty unless captured
pub struct Kept { pub bytes: Vec<u8>, pub cut: bool }                           // `cut`: the program wrote more than this
pub struct Counts { pub kernel: [u64; Count::ALL], pub doorbells: u64, pub exits: u64 }   // `exits`: how often a CPU came back from the guest
pub enum Error { NoHypervisor, NoPermission, OneMachinePerProcess, TooManyMachines, SignalInUse(i32), TooMuchMemory { most: u64 }, TooLittleMemory { least: u64 },
                 HostLacks(&'static str), BadKernel(BadKernel), TooBig { most: usize }, NotStarted(StartError), Kernel(Arc<Wreck>), Stopped, NoAnswer, Host(io::Error) }
impl From<CreateError> for Error;                                   // one for one, so nothing has to be guessed
pub enum ShutdownError { Stuck(Vec<Lent>), Failed(Error) }          pub enum Lent { Stdin, Stdout, Stderr, WallClock }
pub use carrick_wire::{End, How, NameTooLong, PersonalityName, StartError};      pub use carrick_machine::{Crash, RegisterFile, Wreck};   // the same types, not new ones

// inside: link.rs
pub(crate) struct Link;                     impl Bell for Link { fn ring(&self, cpu: CpuId); }
pub(crate) struct ReplyTo;                  impl ReplyTo { pub(crate) fn send(self, reply: Reply); }   // dropped, it answers `Unanswered`
pub(crate) struct GuestBuf;                 // a request's bytes. It checks once, and writes them with `GuestRam::write`
pub(crate) struct Batch;                    // a `Send` from its first byte to its answer (#4570)
// inside: question.rs
pub(crate) struct Question;                 impl Question { fn kill(self, job: JobId) -> Killing;   fn stop(self) -> Ended; }
pub(crate) struct Killing;                  impl Killing { fn done(&self, asked: u64) -> Option<Ended>; }   // the kernel has asked again
pub(crate) struct Ended;                    // these never run again. Only with this does anybody let go of their pipes
```

- **On the CPU's thread:** pop the outbox until it is empty, copy each slot, check it, queue it. Never I/O. A `Send` to a captured stream is only a copy, so it's done and answered there. A bad slot is noted, and every CPU is kicked (D4.8). `Link` lets go of the machine when the last CPU has left, or neither ever goes away.
- **The host keeps its own list of slots that are out,** and of streams and offers. It never trusts what the slot table says about that.
- **The reactor is one thread with `poll`,** which both hosts have and which changes no flag. It owns the descriptors we made, and starts with the first program that wants a pipe. It empties what woke it, then looks for work, then sleeps: in another order a request could be left lying. Slice 8 brings something faster for thousands of sockets. **Lent descriptors** get a thread each.
- **`Batch` is what a stream has for us, piece by piece, and the right to answer once** (`DESIGN.md` 4.8). Only the reactor gets all of it, and looks for more after each piece. Memory and lent descriptors get the first piece and the right to answer, so they can't look again.
- **A pipe that is full stops one program.** The reactor waits for its reader and serves all others. It waits no longer once the kernel closes that stream, or once somebody has let go of the pipe. Then the pipe takes what fits, the kernel hears `Closed` for the rest, and `Kept::cut` says that something is lost. What came just before the machine broke still goes out, if there is room.
- **A pipe is open, and then let go. There is no way back.** Its reader lets go of it by going away. For whoever ends the program, whether with `kill`, `shutdown`, `give_up` or the last drop, there is one function, `Now::let_go`. It wants an `Ended`, which only the kernel's next question, a `Stop` or the end of the machine gives. So the kernel always ends a program before the pipe is let go. In the other order the program hears that nobody reads any more, and leaves by itself: after a `shutdown`, `wait` said "exited with 1" that way.
- **A program that ends by itself loses nothing,** however slow its reader is, and its report waits for that. If a kill comes meanwhile, the end is still the program's own, because the first one counts. But nobody waits for the reader any more, so something may be missing, and `cut` says so.
- **A kill cuts nothing that goes to a lent descriptor.** Nobody can know whether such a write hangs or is only slow, and nobody could say what is lost. So `wait` goes on waiting for it, and only the end of the machine cuts it short.
- **Nobody in the library waits for a pipe to end,** because we never know who else has its ends. A child that the embedder has forked has both. So may any process that was started at the wrong moment on a Mac. And what a program has started keeps its output open for as long as it likes. What counts is that the program is over, or the machine: by then all that it wrote is in the pipe. Whoever sleeps in `poll` hears of that by a byte (`Wake`): the reactor, and `wait_with_output`. In the other direction, a reader that goes says so (`Known`), or the program would wait for one that nobody has any more.
- **A reader that the embedder has taken** is a plain pipe, and there we can't help: beside a forked child it finds no end. `Machine` says so.
- **A lent descriptor's thread writes from a copy.** So a write that hangs holds nothing of the machine: the kernel gets its answer, and guest memory is free. Two lent files are one place if device and inode say so. On a Mac a TCP socket has neither, so two of those stay two.
- **If standard output and error lead to the same place, they are one offer.** Then the kernel makes one stream of them, which keeps their order.
- **Only whoever ends the machine gives up on it.** `give_up` does so at once, and `shutdown` once the time is up that its caller named (#5573). No program that takes long does, and no `kill`. It asks no kernel. Everybody who waits for something in that machine gets the same error, with what the CPUs were doing, and what everybody waited for at that moment: each program and each output, what the host still owes the kernel, what lies in the rings, and what each CPU had noted last, and how long ago (`Wreck::stood`). On KVM the registers also say whether the CPU slept, and which interrupts waited for it. They are read later, once everybody has been kicked, so such an interrupt may have come only since.
- **`std::io::pipe`** makes our pipes, closed on exec. Only our own end becomes non-blocking.
- **Every carrick thread blocks all signals** from its first moment, but for those that a thread gets for a fault of its own. That goes for the thread that Apple's library starts for a machine too. So an embedder's handlers run on the embedder's threads, and one that writes crash reports still hears of ours. The kick signal is D4.2's, and 1.3e has the refusal.
- **A Mac can't make a pipe that is closed on exec from the start.** Whatever the embedder starts at that very moment keeps it, and a reader finds its end later. Nor does `SIGPIPE` go to the thread that writes there: our own pipes have a flag against it, and for lent ones `Stdio::Inherit` says what happens (DESIGN 4.9).
- **`wait_with_output` reads the pipes** that nobody has taken, both at once, until the program is over. `std::process` waits for the end of the pipes instead, and so for whatever the program has started. If something was refused because a pipe was full when the program was killed or the machine stopped, `cut` says so, also to somebody who has taken the pipe.
- **The seed** is 32 bytes from `getentropy`, which both hosts have.
- **`backend.rs` picks the hypervisor,** and is the only file here that names one. `Hvf` takes `()`, `Kvm` takes the signal. `Builder::kick_signal` is there on both, so an embedder's code builds on both, and on a Mac it changes nothing.
- **`TooBig { most }`** is the length of the buffer in `NextCommand`, less the 40 bytes of the `Command`.
- **A panic on any thread of ours ends the machine at once,** with an error that names the thread and has its words: a CPU's, the one for the pipes, and those for lent descriptors. `threads::spawn` is the only way to start one, and it sees to that. The machine hears of it first, and only then the kernel gets the answers that the thread still owed. What was still to go into a pipe is marked as lost. It holds for the last CPU's last step too, in which it tells everybody that the machine is over.
- **A `Send` may be answered with less than all, and without an error.** That's no cut: a pipe had room for so much, and the kernel sends the rest again. On a Mac that begins at 513 bytes, on Linux at 4,097.
- **`Wreck`** comes from whoever noticed first. A halt with `FATAL` brings the crash records, `Stop::Broken` the backend's words, and a bad request the link's. Each CPU's `on_stop` adds that CPU's registers.
- **`shutdown`:** programs may go on for `grace`. Then each is killed, one after the other, because only after a kill does the kernel say that it's done. `Stop` comes last, for what they have started. Threads of lent streams get the same time again, and the kernel has that time and `within` to halt. If it hasn't, the rest is as with `give_up`. If a lent stream's thread still blocks, the machine has stopped, but `Stuck` says which stream. Another clone of the `Machine` answers `Stopped` from then on.
- **`shutdown_counted`** reads the counts after the kernel has halted. Its last act before that is the idle check, so the numbers are final.
- **`Machine::new` returns** when the first `NextCommand` arrives. If the kernel dies first, or the caller's time is up, the error carries the kernel's last words and each CPU's registers.

*Faked:* the kernel. `peer`, from T5 on, is a second program in `carrick-bare`, a guest that does what the script in its launch's payload says. A script is a list of records: write these 128 bytes into slot *n*, push this number, set the tail to this, ring, wait for so many replies, halt. It writes the bytes as they are, past `Slot::ask` and `Ring::push`. So a test can send anything malformed as data. It is also the first time that the host's interrupt, the doorbell and the real CPU layers run together, on the m4 above all.

*Tests, besides T5's:* **pipes:** `a_full_pipe_stops_one_program`, `a_reader_that_goes_is_an_error_of_that_program`, `whoever_waits_for_the_output_gets_all_of_it`, `whoever_waits_for_the_output_waits_only_for_the_program`, `a_stop_cuts_no_output_in_silence`, `a_stop_waits_for_no_reader`, `a_stop_waits_for_nobody_who_reads_later`, `a_kill_waits_for_no_reader`, `a_reader_hears_that_the_machine_has_gone`. **This process:** `inherited_output_goes_where_ours_goes`, `a_program_keeps_what_it_was_lent`, `two_names_of_one_place_are_one_offer`, `a_slow_lent_descriptor_stops_nothing_else`, `a_line_that_has_gone_waits_for_no_other`, `whoever_waits_for_a_reader_sleeps`, `a_late_reader_gets_all_of_it`, `a_kill_loses_nothing_that_goes_to_our_own_output`, `a_pipe_that_nobody_reads_ends_no_process`, `a_lent_pipe_that_nobody_reads`, `no_signal_comes_to_our_threads`, `a_handler_installed_later_never_runs_for_a_kick`, and `the_library_changes_nothing`: handlers, masks, limits, umask, descriptors and their flags, threads, that all of ours close on exec, and 1,000 child processes started while the machine runs. **Giving up:** `giving_up_ends_every_wait`, `the_second_to_give_up_waits_too`, `a_forked_child_holds_up_nobody`, `two_writes_that_hang_hold_up_nobody`. *Without a machine:* the tests in `jobs.rs`, `reactor.rs`, `stdio.rs` and `threads.rs`. *With a real kernel, in the ladder:* `stdout_and_stderr_keep_their_order`, `a_pipe_brings_everything`, `a_reader_that_goes_ends_a_program_that_prints_for_ever`. *With 1.3c's `kill`:* `kill_then_wait_with_unread_output`, `a_kill_beside_a_reader`, `a_stop_ends_a_program_whose_pipe_is_full`. *Planted:* `LooksBeforeItEmpties`, `LooksOnlyOnce`, `ABatchNeverEnds`, `AnAnswerWaitsForAReader`, `OurOutputIsAPipe`, `NonsenseIsJustNoMore`, `FullPipeStopsEverybody`, `CloseWaitsForAReader`, `NobodyHurries`, `ReadersFindNoEnd`, `NobodyReadsAndNobodyKnows`, `WaitsForThePipesEnd`, `ReadersMissTheProgramsEnd`, `ReadersMissTheMachinesEnd`, `OverAfterTheLastLook`, `OverBeforeTheLastWords`, `WaitsForWhoeverHasGone`, `LostInSilence`, `TheDeadWaitForAReader`, `StopKillsNobody`, `AStopKillsOne`, `AKillLetsGoOfAll`, `OnlyAReaderThatGoesIsALoss`, `TheEndLetsGoOfNobody`, `PanicsInSilence`, `DroppedInSilence`, `AnOrphanedLine`, `NobodyCatchesTheLastStep`, `AKillCutsWhatWasLent`, `PipesNeverSleep`, `LentNeverSleeps`, `TheEndWaitsForAHang`, `AChildHoldsUpTheEnd`, `LastWordsAreLost`, `CutWaitsForTheWrite`, `AHangKeepsTheMemory`, `WritesWhatWasCut`, `NoSecondGrace`, `CutRefusesAClose`, `OnePlaceTwoStreams`, `StuckInSilence`, `OurThreadsTakeSignals`, `GivingUpWaitsForTheKernel`, `SecondDoesntWait`.

**How a test lends a slow descriptor:** it runs in a child process whose own standard output is a pipe that nobody reads, and uses `Stdio::Inherit`. No other API is needed.

*Later:* a word in `HostError` for a full disk, which a Linux program sees as `EIO` until then. Child processes while an image is mapped: slice 3, which brings images to this API. Lending any other descriptor: when somebody needs it.

## 1.5 Linux

### 1.5a Its numbers (D)

*In review as #4427. Files:* `crates/carrick-linux-abi/src/{lib,errno,fd,call,status}.rs`. *Depends on:* wire, arch and the CPU leaves. It adds `carrick-wire` to its row in `layers.rs`. **NUMBER starts here.** On real Linux 6.12, x86-64 reads a call's number from the low 32 bits, so `Unknown(u32)` is right: `1 | 1 << 32` writes, and `1 | 1 << 31` is ENOSYS.

```rust
pub struct Errno;       // constants only: `EBADF`, `EFAULT`, `ENOSYS`, .. There is no way to make one from a number
pub struct Fd;          impl Fd { pub const fn new(raw: u64) -> Option<Fd>; }     // the call looks at the low 32 bits
pub struct ExitCode;    pub struct Signal;                                        // 0 to 255, and 1 to 64
pub struct Answer;      // From<usize> and From<Errno>. The only minus sign is in `Answer::register`
pub enum Call { Write, ExitGroup, Unknown(u32) }
pub mod x86_64 { pub const fn call(number: u64) -> Call; }   pub mod aarch64 { pub const fn call(number: u64) -> Call; }
pub enum Status { Exited(ExitCode), Signalled(Signal) }      // from an `End`
```

- **Each constant is checked against the `libc` crate,** in a test that runs on real Linux for each CPU: x86-64 in `checks`, arm64 in the new job below. A Mac's `libc` has other numbers, so nothing is checked there.

*Tests:* `every_number_is_linuxs` (in `tests/every_number.rs`), `an_end_becomes_the_right_status`.

### 1.5c The payload, and which programs Linux runs (D)

*Files:* `crates/carrick-linux-abi/src/{payload,program}.rs`. *Depends on:* 1.0a. It adds `carrick-elf` to its row.

```rust
record! { struct Head { args: u32, env: u32, features: FeatureWord, files: u64, } }   // then the strings, each with its zero, then the files
record! { struct FileHead { may: May, len: u64, } }                         // then its path with a zero, then its bytes
pub struct File<'a> { pub path: &'a CStr, pub runs: bool, pub bytes: &'a [u8] }
pub struct Payload<'a> { pub features: Features, pub program: File<'a>, /* the strings, the files */ }   // the first file is the program
impl<'a> Payload<'a> {                                                      // one definition for both sides
    pub fn read(from: &'a [u8]) -> Option<Payload<'a>>;                     // `None` if anything is missing or left over
    pub fn args(&self) -> impl Iterator<Item = &'a CStr> + use<'a>;         pub fn env(&self) -> impl Iterator<Item = &'a CStr> + use<'a>;
    pub fn files(&self) -> impl Iterator<Item = File<'a>> + use<'a>;        // since F5: what `execve` finds
    pub fn len(args: &[&CStr], env: &[&CStr], files: &[File]) -> Option<usize>;       // what `write` needs
    pub fn write(features: Features, args: &[&CStr], env: &[&CStr], files: &[File], into: &mut [u8]) -> Option<usize>;
}
pub struct Program<'a> { pub entry: UserVa, elf: Elf<'a> }
pub struct Part<'a> { pub at: UserVa, pub bytes: &'a [u8], pub pages: VaRange, pub rights: Option<Rights> }
impl<'a> Program<'a> {
    pub fn parse(file: &'a [u8], ours: Machine) -> Result<Program<'a>, BadProgram>;   // fixed and static, no part outside the user half
    pub fn parts(&self) -> impl Iterator<Item = Part<'a>> + use<'a>;
}
```

- **A part says which pages it lies in,** and everything there that isn't in `bytes` is zero. It may begin in the middle of a page, as in both of our `hello`s. `rights` is `None` where the file asks for none, as in `Space::protect`.
- **No two parts share a page,** because a page has one set of rights. Linux runs such a file, and so far we don't.
- **At most 73 segments,** a page of them. Each part is compared with all those before it.
- **#4427's cases are here,** in a table with what Linux does with each. On Linux, on both CPUs, the test runs the files. Beside the table there are random files: we may take none that Linux refuses, and may refuse one that it runs only for a reason that is written down.
- **Whether there is room is for 1.5d.** So we do take a program that is too big for any memory, or whose parts leave no room for a stack. Linux kills that one as it starts.

*Tests:* `a_damaged_program_is_refused_and_never_panics`, `a_payload_comes_out_as_it_went_in`, `a_payload_with_something_left_over_is_refused`.

### 1.5b and 1.5d The personality and the kernel files

**1.5d (D), before there are programs:** `door`, `regs` and `load` in `carrick-guest-linux`, and what a program finds on its stack, in `carrick-linux-abi`. Loading takes a space and a `Program` and needs no kernel, so it's tested like T3b's memory, on `OneEach`:

```rust
fn place<S: Sys>(space: &Space<S>, at: &mut At<'_, Top>, me: &Current<'_, S>, what: &Payload<'_>, random: [u8; 16]) -> Result<Start, StartError>;   // maps the parts and the first stack
struct Start { pc: UserVa, sp: UserVa }
// carrick-linux-abi
struct FirstStack<'a>;  impl FirstStack { fn len(&self) -> usize;  fn write<E>(&self, sp: UserVa, to: impl FnMut(&[u8]) -> Result<(), E>) -> Result<(), E>; }
```

- **The first stack is what real Linux gives a static program,** and a test compares the two on both CPUs: the arguments, the environment, and each entry of the auxiliary vector. `stack.rs` names the source of each part. The test names each entry that we leave out, and fails if Linux has another. `AT_HWCAP` came with slice 2 on x86-64, and with #4711 on arm64.
- **`random` is an argument,** because so far nobody in the kernel hands out random bytes. In 1.5b they come from one generator in the kernel: ChaCha20 (RFC 8439), seeded once with the machine's `Seed`. A program never sees the seed itself, and two launches in one machine get different bytes. `getrandom` needs the same in slice 2, so it goes where both can use it.
- **The stack is as high as it can be without meeting the program,** and then a hole. It's 8 MiB long with all that is there at the start, as on Linux *(record: `deepstack`)*. Until the pages came with the first touch, it had 128 KiB. A program may put its own parts at the very top, so the place isn't fixed.
- **It can run only if the file says so** (`PT_GNU_STACK`).
- **Who decides the edges:**

| A launch where | Who decides | What happens |
|---|---|---|
| the program is too big for the machine | `load.rs`, for one part that can be written and is larger than all memory (slice 2, 2.1). A smaller one may start | `NoMemory`, and what was mapped goes with the space |
| the parts leave no room for a stack | `load.rs`, when it looks for a place. Only parts that nobody can write to can be so large | `NoMemory` |
| code is in the last page of the user half | nobody has to: the stack goes below it | it runs, as on Linux |
| there are no arguments | `stack.rs` | the program gets one that is empty, as on Linux |
| a string is longer than the 128 KiB that Linux's `execve` takes | nobody: that is a rule for a program that starts another one, and `execve` has it, with E2BIG. A launch comes from the embedder, and only memory limits it | the program gets all of it |
| two parts share a page | `Program::parse` | `SharedPage`, so that the embedder hears of the first real one |

*Its tests:* `a_segment_that_starts_inside_a_page` (`hello` itself, and then it runs), `a_stack_ends_at_a_hole` (parts with any rights or none, and a stack that may run or not). Both read every byte of every part, and try on each page whether a program can read it, write it and run it. They try that on the stack too, up to the page with `sp`. Then `a_program_too_big_for_memory_is_not_started` (it runs out at each page that is needed), `whoever_asks_for_no_program_goes_on` in `load/tests.rs` since 3.6, `an_argument_has_no_number`, `ranges_meet_where_both_have_a_page`; on Linux, `a_program_finds_what_linux_gives_it`, `a_launch_may_have_a_longer_string_than_execve`, `a_stack_runs_only_if_the_file_says_so` and `the_cpu_has_the_name_that_linux_gives_it`. *Planted:* `EveryPartRuns`, `NoRightsIsForgotten`, `StackAlwaysRuns`, `StackNeverRuns`, `NoHoleBelow`. **1.5b (C)** is the rest.

*Files:* `crates/carrick-guest-linux/src/{linux,door,regs,write,load}.rs`; `crates/carrick-kernel-linux/src/{main,kernel}.rs`; `crates/carrick-ladder/kernel/test_kernel.rs`, which gets Linux beside T6's toy; `crates/carrick-linux/src/lib.rs`; `crates/carrick-kernel/src/random.rs`; `crates/carrick-ladder/programs/asks.rs` and `tests/linux.rs`.

```rust
pub struct Linux<S: Sys>;                   // a `Personality<S>`, where the CPU's registers are `LinuxRegs`
pub trait LinuxRegs: UserRegs { fn call(&self) -> (Call, [Arg; 6]);  fn answer(&mut self, a: Answer); }
pub struct Arg(u64);                        // no method returns the number. Only args.rs can turn it into something
arguments! { struct WriteArgs { fd: Fd | EBADF, data(from, len): ReadOrWriteBuffer } }   // see below (#4604)
// carrick-kernel. Good for any level, and as many bytes as somebody wants
impl<S: Sys> Kernel<S> { pub fn random<H: Level>(&self, at: &mut At<'_, H>, into: &mut [u8]); }
// carrick-linux-abi
pub const LINUX: PersonalityName;           // "linux"
// carrick-linux
pub struct Program { pub file: Vec<u8>, pub args: Vec<CString>, pub env: Vec<CString> }   // Into<LaunchSpec>
```

- **How a call is written (#4604).** Its arguments are declared once, above its function, in the order of the man page. The door has one line for it, `Call::Write => passed.to(|args| write::write(cx, me, args))`, and nobody else sees a number.

  ```rust
  arguments! {
      pub(crate) struct Prlimit64Args {
          who: Option<Tid> | ESRCH,         // the type, and the error for a number that means nothing
          what: Resource | EINVAL,
          new: PlaceOrNull<Rlimit>,         // where a record is
          old: PlaceOrNull<Rlimit>,
      }
  }
  /// prlimit(2). Linux's order: the new limit (EFAULT), who (ESRCH), what (EINVAL), then what is in the new limit (EINVAL).
  /// If the place for the old one is bad, it's EFAULT, and the new one holds all the same.
  fn prlimit64(..) {
      let new = match args.new.read() {
          Some(place) => Some(place.get(cx)?),  // copied once, and checked afterwards. A bad address is EFAULT here
          None => None,
      };
      let who = args.who.read()?;               // the order of these lines is the order of the errors
      let what = args.what.read()?;
      // .. sets the new one ..
      if let Some(place) = args.old.read() {
          place.put(cx, old)?;                  // and only here is a bad address for the old one an error
      }
  ```

  - *Linux's order isn't the man page's.* Every declaration with more than one error has it in its comment, as Linux showed it, and `carrick-guest-linux/tests/order.rs` asks Linux again on both CPUs. Whoever writes the call moves its rows to `carrick-ladder/tests/linux.rs`, where carrick answers them too.
  - *`name: Type | ERROR`* is for a type in `carrick-linux-abi` that not every number is one of (`FromArg`). *`name: Type`* is for one that every number is (`FromAnyArg`: flags that a call takes as they are, an exit code, a `Word`), for a `Place`, and for what has an error of its own, such as `LengthOf`. *`name(one, two): Type`* takes two registers, such as a buffer and its length.
  - *A `Place` is no error until somebody copies.* `read()` just gives it, and `get` and `put` answer EFAULT.
  - *A page of a record that has no memory* ends the program, whatever the call does with the error (`NotCopied`). Whoever copies something longer, such as `writev`'s list, uses a `Transfer` of its own and says `.map_err(|why| not_copied(cx, why))?`. A bare `?` doesn't build. Only `execve`, which fills a space that nobody runs in yet, has another answer. The same goes for a child's first `get`, for which there is no page table yet: `no_memory_for_a_childs_record`.
  - *Nobody goes around the declaration:* `clippy.toml` forbids `LinuxRegs::call`, because each time gives six arguments that nobody has read, and `UserRange::new`. The door and `args.rs` expect it, and so does whoever loads a program.
  - *A record that the call changes,* such as `ppoll`'s time: `let (left, back) = place.get_to_change(cx)?`, and later `back.put(cx, left)`. `back` can only be written.
  - *A place in the child's memory,* `clone`'s `child_tid`, is a `PlaceInTheChild`. The parent can't write to it.
  - *An argument that depends on another one* is an `Arg`, and is read once the other is known. One that nobody has decided about is `Undecided`, and nothing can be done with it. A `Word` never becomes an `Arg` or a `Place`. If a record points at something, `args.rs` says what, as `pieces_of_writev` does.
  - *A call that nobody has written* is an `unwritten struct`. As soon as one argument is read, the compiler wants that word gone, and then it warns of each that nobody reads.
  - *What doesn't build:* two arguments of different types that change places, the place of one record for another's, an argument that is used twice, a record that is fetched twice, an error that is missing or that never comes, flags of `pipe2` or `dup3` without their EINVAL, a bare number, a seventh register.
  - *What nobody sees but the man page and real Linux:* two arguments of the same type that change places, such as `prlimit64`'s two limits, and a declaration that has them in the wrong order itself.
  - *A function that is called often* is `#[inline]`, reads its arguments and hands typed values on, as `write` does.
- **Two calls,** `write` and `exit_group`. Anything else answers ENOSYS and is counted. A 32-bit call, `int 0x80` on x86-64, is a fault. Linux takes it.
- **Nobody checked alignment on x86-64 before slice 5.** A program may set the AC flag, and then Linux ends it with SIGBUS as soon as it reads a number from an odd address. Here it read the number, because `CR0` had no `AM` bit. Since 5.2 it has one.
- **What a call does with a mistake is Linux's order:** first the descriptor, then whether the whole buffer is in the user half, then whether anybody reads, and only then the bytes. `edges` in 1.6a shows it.
- **`write` takes a buffer page by page, and each page whole or not at all,** as Linux does with an empty pipe. If the pipe isn't empty, Linux may begin with the odd bytes, so that 4097 are 1 and 4096. That depends on how far the reader is, and no program can rely on it.
- **An output that nobody wants (`Stdio::Null`, on the wire `Offer::NONE`) is `/dev/null`:** the kernel takes everything, looks at nothing but the buffer's place, and never goes to the host. That goes for every personality, so the toy's `WRITE` does it too. It isn't "there is no output": a program that checks its writes would fail as soon as nobody asks for what it prints. Descriptor 0 can't be written to.
- **A fault ends the program with Linux's signal for it,** as signal(7) says: a program has no handlers before slice 5. An address that isn't canonical is SIGSEGV on x86-64, and SIGBUS if it came from the stack pointer. So the CPU layer tells the two apart (`UserFault::Stack`).
- **The random bytes:** each request takes one block of ChaCha20 under the lock. Half of it is the next key, and the other half is this request's own key, which makes its bytes outside the lock. So what is kept never tells what somebody got before, and a long request holds up nobody.
- **No old key is left in memory,** because with one, whoever reads the kernel's memory can work out what programs got long before. The seed has a place of its own and isn't in the boot record, which everybody may read for as long as the machine runs. CPU 0 swaps it for zeros, straight into the first key. Every key and every block is made in its place and wiped when it's done. `no_old_key_is_left` looks for the seed and the first keys in all of the guest's RAM, on the kernel as it ships too. That is what the compiler does today, and no rule of the language makes it so.
- **`asks` is a program that does what its arguments say:** it makes any call, and any mistake. Each case is in a table with Linux's answer. On Linux the table is checked against Linux itself, on both CPUs, and wherever there is a machine, against carrick.
- **A kernel file** is one line, `carrick_kernel::kernel!(Linux);`, and a `use` for its CPU. The macro makes `kernel_main`, which keeps the boot record in a static and calls `run`; the panic handler, which calls `panicked`, or only halts if there is no boot record yet; and the leaf's note. The names in the note and the personalities come from the one list. A personality only makes itself (`Linked::make`), and `Kinds::link` adds it. `carrick-kernel-linux` has Linux alone. The ladder's `kernel-test` has both.
- **Tests find the kernel file** under `target/`, as the bare guest's do. Building it into `carrick-linux` waits for slice 3, when somebody other than a test runs it.

*Done when* `hello` prints both its lines and ends with 7 on KVM and on the m4, through `carrick`. *Tests, on `kernel-test`:* `hello_prints_both_its_lines` (and on the kernel as it ships), `hello_when_nobody_listens` and, for the toy, `an_output_that_nobody_wants` (both count the trips to the host), `a_shared_page_has_its_own_error` (the embedder reads `NotStarted(SharedPage)`, and not that the program is bad: Linux may run it, so we want to hear of the first real one), `an_unknown_call_is_counted`, `a_write_stops_at_a_hole`, `a_write_across_a_hole`, `a_reader_that_has_gone_comes_before_the_bytes`, `a_call_with_two_mistakes_hears_of_the_first`, `a_write_to_nowhere_looks_at_nothing`, `a_program_gets_its_arguments_and_its_environment`, `a_program_ends_with_the_low_byte`, `a_fault_ends_the_program`, `every_program_gets_random_bytes_of_its_own`, `no_old_key_is_left`, in `carrick-kernel` `a_key_is_gone_when_it_is_done`, and in `carrick` `every_byte_of_a_seed_is_random` with its planted `HalfASeed`, because whatever the seed is, programs get bytes that differ. *Planted:* `AddressBeforeDescriptor`, `UnknownCallNotCounted`, `HalfOfThemAreZero`, in `carrick-kernel` `EverybodyGetsTheSame` and `EveryBlockIsTheFirst`, and in `carrick-wire` `SeedStays`.

*Later:* EPIPE's signal: slice 5.

## 1.6 `carrick-ladder`, the runner (A)

### 1.6a The programs, and what real Linux says

*In review as #4428.*

*Files:* `crates/carrick-ladder/programs/*.rs` and what they build to, `native/aarch64/*`, `src/{native,programs}.rs`, `tests/native.rs`.

**A test program is one Rust file with no library,** compiled by the pinned `rustc` alone. No C, no assembler, no linker script, and it runs on real Linux as it is. I tried it for both CPUs: two builds in two folders gave the same bytes. The built files are committed, 1 to 2 KB each, so every machine runs exactly the same program. A test on Linux builds them again and compares.

| Program | What it does |
|---|---|
| `hello` | writes to stdout and stderr, and ends with 7 |
| `edges` | `write` with every odd descriptor, address and length, and a call that doesn't exist. Prints each answer |
| `fault` | reads address 0 |
| `asks` | does what its arguments say (1.5b), so there is no record of it |
| `calls`, `lines` | the timed ones (D7) |
| `touches` | writes a byte into each page of 100 MiB that nobody has used before, and says how many that were. `touches none` writes into none |
| `times` | runs another one, and says how long that took: Docker's side of `against-docker` (1.6b) |
| `toy_hello`, `toy_token` | for the toy, as flat code of at most 256 bytes. The linker writes it: `-C link-arg=--oformat=binary`. 1.2b says what `toy_token` relies on. T4b adds `toy_keeps`, `toy_lost`, `toy_undefined`, `toy_calls` and `toy_computes`, and 1.2b `toy_spins` and `toy_passes`. `toy_meets` is for `a_token_between_two_cpus` (1.6a) |
| `toy_pages`, `toy_endless` | for the toy too. One writes twice what a stream holds, in one call and 8 times, the other writes until its output is refused (T6) |

Don't take `x86_hello.S` from `old`: it ends with `exit`, which this slice doesn't have. On arm64 Linux gives programs 48 bits of address and we give 47, a recorded limit, so `edges` tests past 48 there.

**Where arm64's results come from:** GitHub's `ubuntu-24.04-arm` runner, which is real Linux on real arm64. A new job in `checks` runs every program there three times and compares it with the committed record: both outputs, the status, the kernel's version, and the program's SHA-256. Another kernel version is only printed, because GitHub has changed it three times since July. A changed *answer* fails. The Mac reads the record and refuses one for another program. Since 2.0 x86-64 has records too. Slice 2's programs have to be process 1, and the test program can't be the parent of one. Only `limits` has none there, because its answers depend on the CPU.

```yaml
  native-arm64:
    runs-on: ubuntu-24.04-arm
    timeout-minutes: 10
    steps:   # check out and install Rust as `checks` does
      - run: cargo test --locked -p carrick-linux-abi -p carrick-ladder --test every_number --test native
```

*Tests:* `the_programs_are_built_from_their_source`, `native_linux_agrees_with_the_record`, `a_record_for_another_program_is_refused`.

### 1.6b The rows on carrick

*Files:* `src/run.rs`, `tests/ladder.rs`, and for the times `src/times.rs`, `src/bin/against-docker.rs` and `programs/times.rs`. It runs a program on carrick and compares both outputs and the status with the record of real Linux. It prints the counts.

T6's `the_first_line` stays as the smallest row. **One machine at a time in a process,** as in the tests of 1.4 and 1.5b, because a Mac allows no other way. Only `two_machines_at_once` has two, on Linux. The kernel is `kernel-test`, a checked build, so 1.2a's idle check looks at every program whenever no CPU has anything to do.

| Test | What it shows |
|---|---|
| `every_listed_program_ran` | `hello`, `edges`, `fault`, `calls` and `touches` do the same as on real Linux, each on a machine of its own with two CPUs. A program of the list either runs, or the test names it and says why not: `limits` makes a pipe of its own, and `lines` is for `against-docker` |
| `a_program_that_must_fail_fails` | the comparison sees another status, another signal, other words, words that are missing, and another program's record |
| `the_toy_beside_hello` | two kinds in one kernel |
| `a_token_between_two_cpus` | `toy_meets`: as `toy_token`, but with the toy's call `MEET = 8`. The toy counts how often one CPU was told to wait for the token while the other was already on its way to hand it on, and both go on until that was 20 times. Only then can a gate that looks and queues in two holds lose the token. Whoever has to wait keeps the lock until the other one stands in line at it, so that one goes first (#4600). Passes and wakes are no measure: a million passes with tens of thousands of wakes had only some 5 such meetings on an M4, and some 17 on KVM |
| `a_token_beside_hello` | the same while 100 `hello`s or more come and go |
| `hello_makes_exactly_these_requests` | 10: two `NextCommand`, two `Open`, two `Send`, two `Close`, `Loaded` and `Ended`. At most that many doorbells, and on one CPU exactly 6. A CPU leaves the guest for each doorbell, and each CPU once more, to halt: nothing else takes it out |
| `a_write_to_an_idle_stream_is_one_trip` | what a line costs with `Stdio::Captured`: one request and one trip, and never more |
| `a_call_that_does_nothing_costs_nothing` | 25 million calls, and every count but that of the calls is as in the same file when its first instructions end the program |
| `nothing_is_left_after_two_thousand_programs` | CLEAN: a machine that ran 1,000 `hello`s and one that ran 2,000 have nothing out when they halt: `FrameOut` less `FrameBack`, and the same for pieces of the heap and stacks. The machine is the smallest that starts, so what a program keeps for ever runs it out of memory |
| `nothing_a_program_passes_stops_the_kernel` | 10,000 calls with random numbers, from a printed seed. `CARRICK_SEED` runs one again |
| `two_machines_at_once` (KVM) | two in one process |
| `first_touch_makes_no_exit` | 0.7's row, before anything is timed. `touches` and `touches none` have the same counts of everything, and a CPU leaves the guest only for the doorbells and its halt |

**What waits for another piece, and belongs here all the same:** **`no_old_key_is_left` (1.5b) must look while a program runs,** as soon as 1.3c can kill one. It looks at the memory once its programs have ended. By then their kernel stack has been used again, so a key that was left there has gone: four ways to forget the wiping passed it (#4533). The program should make no call before the test looks, and none that ends it.

**`against-docker`** runs `calls` and `lines` as D7 says. The director runs it on a bare-metal KVM host and on the m4 when the slice closes: `cargo run --locked --release -p carrick-ladder --bin against-docker`.

- **It times the program alone,** from its start until all it wrote has been read and it has ended. In Docker `times`, a program of our own, does that inside the container. From outside, starting a container took about a second on a busy VM, and `docker run` 18.7 s to carry `lines`' 92 MB out. The image is made of our own files, so nothing is downloaded.
- **Each side has 2 CPUs.** In slice 1 that was `--cpus 2` for Docker, a share of time and not two CPUs, and carrick's own threads came on top. Since #4761 both sides run on the same two (SLICE2.md, 3.3). Docker's own filter looks at every call, as it does for everybody. The output says all of that, and beside the time it says how long CPUs were busy on each side. On a busy machine that is the better number: Docker's containers have a share of the CPUs of their own, and carrick shares one with whatever else runs in its session.
- **Whoever goes first changes with every turn,** because the other one has the warmer CPU. It takes no debug build, and after 10 minutes it ends and says who hangs. After that, or after Ctrl-C, its image is still in Docker: a few KB, and `docker images` shows it.
- **`lines` goes through a real pipe** once 1.4 is there, because that is what a user compares. Until then it is `Captured`, where every line is a trip.

**The first times,** taken by hand and not by turns, on a busy machine (#4570). So they only suggest a ratio:

| | carrick, bare-metal KVM | Linux beside it | carrick, M4 |
|---|---|---|---|
| `calls` | 2.42 to 2.50 s | 2.94 to 3.37 s | 0.66 s |
| `lines`, a pipe | 5.4 to 7.1 s | 2.67 to 3.24 s | 1.03 to 1.09 s |
| `lines`, `Captured` | 40.8 s | | 6.0 s |

**Early times on an M4,** with `against-docker` itself, by turns, at `26f7253364` (#4617, not on `next` then). They don't close the slice. Medians of 10 turns; a second run gave the same ratios:

| | Docker | carrick | carrick / Docker |
|---|---|---|---|
| `calls`, when it still made ten million | 0.885 s | 0.636 s | 0.72 |
| `lines`, a pipe | 1.183 s | 0.526 s | 0.44 |

Docker's Linux ran in Colima's VM, with 2 CPUs and 2 GiB. `calls` took less than a second there, which is no measure, so it makes 25 million now.

**The final times, which close the slice.** `against-docker` ran twice on each machine at `6942201e80` (#4641), with 10 turns for each program and side. Medians in seconds, Docker and carrick (#4570 has the spread):

| | Run 1 | carrick / Docker | Run 2 | carrick / Docker |
|---|---|---|---|---|
| M4, `calls` | 2.21 and 1.58 | **0.72** | 2.21 and 1.58 | **0.72** |
| M4, `lines` | 1.14 and 0.54 | **0.47** | 1.15 and 0.54 | **0.47** |
| x86-64, `calls` | 6.83 and 4.81 | **0.70** | 6.96 and 4.83 | **0.69** |
| x86-64, `lines` | 2.88 and 4.01 | **1.39** | 2.97 and 2.88 | **0.97** |

- **x86-64 was measured in a virtual machine,** and not on bare metal as planned, because Docker doesn't run on the server itself. Carrick had its own machine inside that one, so each of its trips to the host cost more.
- **`lines` on x86-64 isn't steady,** and we don't know why yet. It stays under 2, but it isn't as fast as Docker.

## 1.7 The x86-64 soft engine (D)

*Crates:* `carrick-soft`, for what both engines share, and `carrick-soft-x86`. No kernel runs on them in this slice. Three pull requests, one after the other. Both crates are empty but on x86-64 Linux, like `carrick-kvm`, so the Mac has nothing to build or test here.

### 1.7a The import (needs 1.0d and 1.0e)

**Commit 1 copies, commit 2 makes it build here with the seven fixes.** From `old` at `0dca8939e`, and the fixes from `spike/4397-x86`:

| From `old` | Goes to | What stays behind |
|---|---|---|
| `carrick-softcpu-x86/src` | `carrick-soft-x86` | the example, which needs `goblin` |
| `carrick-softmmu/src` | `carrick-soft` | `arbiter.rs`, and the four switches: `CARRICK_SOFT_CHAIN`, `_JIT_CHAIN`, `_CODE_RESIDENCY` and `_CENSUS`, the census with it. What is the default today stays |
| `carrick-host-jit/src` | `carrick-soft/src/arena.rs` | the `test-hooks` feature and its two statics |
| `carrick-core`'s `invalidation.rs` with its loom models, `carrick-core-abi`'s `served.rs`, and the six lines of `InvalidationProof` | `carrick-soft` | the rest of `retirement.rs`. Each table gets a number from one count for the whole process. A completion can outlive its table, and no later table may take it for its own |
| `carrick-mmu-core`: `stage1.rs`, the trait `LiveDescriptorWords`, and `DescriptorRefusal` | `carrick-soft` | everything else in that crate |
| `carrick-mmu-core/src/x86/descriptor_txn.rs`, only the walk that the hardware does: `HardwareWalker` and what it uses | `carrick-soft-x86/src/tables.rs` | the transactions, and every bit that was the old kernel's own: `COW`, `PRIVATE`, `PREPARED`, `RETIRED`, `MAY_WRITE`, `MAY_EXEC`. A CPU knows nothing of them |
| `carrick-guest-arch` | nothing | `Gpa` and `CpuId` are `carrick-wire`'s. `GuestVa`, `FrameGpa`, `RootGpa` and `HostVa` get their one definition in `carrick-soft/src/domains.rs` |
| `carrick-x86/src/cpuid.rs` | nothing | `carrick-cpu-model` came from it. The engine answers from `CpuModel::leaves`, and `XSave` is the one in `carrick-wire/src/x86.rs` (1.0d moves it there) |

*Rows in `layers.rs`:* `carrick-soft` uses `carrick-machine`, `carrick-wire`, and `libc` from outside. `carrick-soft-x86` uses `carrick-soft`, `carrick-machine`, `carrick-cpu-model`, `carrick-wire`, and from outside `iced-x86` (MIT) and `libc`. No `zerocopy` and no `hashbrown`.

**The three design flaws become types:**

```rust
// One way to store to guest memory. Nothing else in the engine writes there
impl Memory {
    fn store<T: Record>(&self, to: Checked<'_>, value: &T);     fn load<T: Record>(&self, from: Checked<'_>) -> T;
}
// "This code is changing." While one exists, nobody starts to translate these pages, and the old translation is gone already
struct Changing<'c> { code: &'c Code, pages: [Option<Page>; 2] }
// Every other CPU has left its translated code, and stays out while this exists. For a locked access that crosses a page or a line
struct Alone<'m> { everyone: &'m Everyone }                     impl Everyone { fn stop(&self) -> Alone<'_>; }
```

- **`store` writes each byte once.** 1, 2, 4 or 8 bytes go in one piece. Anything longer goes in pieces of 8, from the front. So it covers what the spike left on `memcpy`: vector stores, x87 stores, `XSAVE`, and interrupt frames. `REP MOVS` stores one element at a time.
- **A store touches two pages at most,** because none is longer than a page. That is why `Changing` has two places, and why the spike's "a third code page" can't happen.
- **Waiting for other CPUs** is `Everyone::stop`, and nothing else spins. It looks for a few microseconds, then sleeps on a `Condvar`, and the last CPU to come out wakes it. The spike's four loops only spin, and under load the first run of a new page took up to 3 ms.
- **A kick that is pending at entry runs no guest instruction,** as the director ruled on #4397. Both ways in check it, `run_chain` and `step_with_kick`.

**The tests that come along:** all five `softcpu_*` files, `softmmu_contract.rs` and `retirement_unit.rs`, with these changes.

- Ten tests in `softcpu_apic_timer` count on one block for each launch. They change to the new rule.
- `repeated_code_mark_flushes_only_on_state_change` asserts bug 2. It now asserts that the second CPU to mark a page waits for the first one's flush.
- Budgets that came from `carrick-conformance-contract` become numbers in the test. The one test that uses `carrick-hal` goes. `goblin` becomes `carrick-elf`.

**The harness** is `spikes/next-x86-two-cpu/src/{main,soft}.rs` and `guest.s`, without `kvm.rs`. All 29 rows come: `smc_flag`, `smc_self`, `smc_ipi`, `smc_nobar`, `smc_rep`, `smc_mutual`, `first_run` (three CPUs), `code_remap`, `pte_flip`, `data_remap`, `unmap`, `lock_line`, `lock_neighbour`, `lock_two_words`, `lock_cross_line`, `split_vs_split`, `split_vs_lock`, `split_vs_store`, `xchg_line`, `xchg_split`, `lock_code_page`, `turns_stos`, `turns_pop`, `mp`, `sb_fence`, `sb_plain`, `retire`, `inc_plain` and `kick_before_entry`. **Three are new,** for what bug 6 probably also broke: `turns_avx`, `turns_x87` and `turns_frame`.

**Planted mistakes** replace the sabotages, because two of those were hooks in a trait that goes. They are 1.0e's, like everybody's: `wrong!` where the engine would go wrong, and a line in `carrick-soft-x86`'s list. There is one for each of the seven bugs, and `NoFlush`, `BlindCode`, `NoWait` and `LockPrefixDropped`. Each must fail in the row that #4397 names for it. **A row has a time limit,** and its watchdog kicks every CPU and names the row. The guest needn't poll.

**Lints:** both crates start with one `#![expect(.., reason = "imported from main at 0dca8939e: 1.7c")]` for `indexing_slicing`, the three casts, the three lints for bytes, `disallowed_methods`, `unwrap_used`, `mem_forget`, `let_underscore_must_use`, `wildcard_enum_match_arm`, `fn_params_excessive_bools` and `allow_attributes`. `undocumented_unsafe_blocks` stays on, because nearly every block has its reason. An `expect` complains as soon as nothing needs it, so the list can only get shorter.

*Done when* every row passes in parallel, idle and loaded, and every planted mistake still fails its row.

### 1.7b A machine like the others (needs 1.3e)

*Also touches:* `carrick-machine/src/ram.rs`, for what both soft engines need of it:

```rust
impl GuestRam { pub fn listen(&self, listener: impl Fn(Gpa, u64) + Send + Sync + 'static); }  // once, from `Backend::create`. It must not own the memory
impl GuestRam { pub fn write(&self, at: Gpa, parts: &[&[u8]]) -> Result<u64, OutsideRam>; }   // all or nothing, and then the listener hears of it
impl Images { pub fn bytes(&self, at: Gpa, len: u64) -> Option<&[u8]>; }                      // no hypervisor looks into them for a soft CPU
```

- **`Soft` implements `Backend`,** whose `Options` are `()`, and its CPU implements `Cpu`. `SoftMachine` becomes private. A CPU that says `Broken` ends the machine: one of its instructions is done by half, and nothing in the engine stops the others.
- **`GuestRam` and `Images` take over** from `SoftMmuMemory`, `LinearPlacement` and the extents. RAM never moves and never leaves in this design. So nothing retires a frame of the host's, and the row `retire` goes, with `NoWait`.
- **Each CPU gets its share of one budget for translated code** (#4592): 256 MiB for a CPU and 1 GiB for all of a machine's, unless the embedder says otherwise. `TranslationBudget` has both and the arithmetic, and a CPU keeps within its share already, with everything that it keeps beside the code. `Soft` has to hand the shares out.
- **The x2APIC** replaces the memory-mapped one, `apic.rs` and all. The tests in `softcpu_apic_timer` keep what they say about timers and interrupts, and reach the controller through its registers. The bare guest's own x86-64 layer is the first user.

*Done when* every shared row of `carrick-bare` passes on it, with 1, 2 and 4 CPUs, each on a host thread of its own.

**What our table promises and the engine still lacks.** Such an instruction ends as `#UD`, and `SoftCpu::lacking` names it. `softcpu_level0` has the list, and fails if it isn't exact. 142 of the 2,478 kinds that the test tries are missing:

- **99 kinds of MMX** (#4591).
- **43 others:** string I/O; far calls, jumps and returns; `PUSH`, `POP`, `LFS` and `LGS` for FS and GS; `LSS`; `ENTER` with 16 bits; `PREFETCHW` with a register, which AMD's CPUs refuse too; and four leftovers of the first coprocessors.
- **String instructions with FS or GS, or with addresses of 32 bits** (N14 in #4561). The list doesn't count these, because the same kinds work without that.

### 1.7c Clean (needs 1.7b, and comes before a kernel runs on it in slice 2)

The `#![expect]` goes, but for the casts and `indexing_slicing`: an instruction's arithmetic wraps and truncates by definition. By reading a sample, **four types take nearly all the byte handling:** `XSave`, by field; records for descriptors, gates and interrupt frames; `store` and `load`; and one writer for machine code, `Code::put<T: Record>`, for what `emit.rs` appends today. What's public shrinks to `Soft` and its options, and to what the arm64 engine needs of `carrick-soft`.

**Overflow checks stay on** in our own builds of all three. The spike ran without them, so expect a few stops where the engine means to wrap. Say so there with `wrapping_add`. In an embedder's release build they are off, whatever we choose. So our tests with the checks must find such a place, and wherever a wrap would do harm, such as a guest address or a length, the engine checks it itself. Time it without them, as an embedder would run it.

## The builders' gap list, item by item

| Gap | Where it went |
|---|---|
| Slot and ring bodies, and no model | T2 and 1.3a |
| `slots`, `trace`, `crash` are 0; the crash place carved by hand | T1. The order is in D4.1 |
| No entropy | 1.4: `getentropy` into `seed` |
| No wall clock page | **Slice 4,** with clocks. Nothing here asks the time, and a new field costs only a higher `PROTOCOL` |
| Unknown or repeated `Offer` | The machine stops (D4.8). 1.4 checks it |
| No log, entropy or fatal request | **None will come.** The crash record and the seed cover the last two. A log is slice 5's to ask for |
| `Racy` with two sizes (#4421) | **Slice 8.** D4.8 says why it can wait |
| No `GuestBuf`, and `wrote` after every write | T5 |
| No outside crates for `carrick` | `libc` alone. 1.4 changes its row |
| Which kick signal | `SIGSTKFLT`, or the caller's (D4.2). **One correction, which 1.4's test has to prove:** a kick shouldn't run an embedder's handler, because the CPU's thread blocks the signal outside `KVM_RUN`. The danger is the other way round: our thread can take a signal that was sent to the whole process (sigtimedwait(2): pending means the thread's *and* the process's) |
| `Bell::ring` can't return an error | It needn't: note it, and kick (D4.8). T5 |
| No harness for "the library changes nothing" | 1.4 |
| 512 GiB seen, 256 TiB promised | 1.3e: `REACH`, on the host. The x86-64 leaf checks the record at boot, as arm64's does |
| 4 MiB of code | Enough for now, and the link stops if it isn't. T1 |
| No check of frame sizes; 16 KiB start and 8 KiB trap stacks | STACK. 1.0c for the lint, 1.0d for the leaves, 1.1b for the threads |
| The Linux crates, the build script, the panic handler, the thread in the crash record | 1.5a and 1.5b; the script is T1's; `panicked` and the thread are T4a's |
| No names for registers | 1.3e: the adapter supplies them |
| CPUID leaves for topology and frequency | **Slice 4,** when a program can ask how many CPUs there are |
| UMIP missing from the CPU table | **Slice 2,** 2.9. No secret is behind it, only an address |
| Four rows of 0.7 that I find neither on `next` nor in #4431 | None holds up T3a. **`the_fault_path_answers_a_flush`** comes with T1, which is in `carrick-bare` anyway, and T4b waits for it. **`ids_are_reused_safely`** comes with 1.1e, **`first_touch_makes_no_exit`** with 1.6b, before anything is timed. **`copies`** is measured before slice 2 repairs its first page. Until then the CPU's own copy is all there is |
| No Mac in CI | **Done:** the status `mac-m4` on every head |
| The Mac's host interrupt has never met the arm64 CPU layer | T5, with `peer` |
| No arm64 Linux for the ladder; constants; no assembler on a Mac | 1.6a, 1.5a: GitHub's arm64 runner, committed programs, plain Rust. Both have run there |
| One machine for each process on a Mac; no `two_machines_at_once` on KVM | A process for each run, everywhere, and that test on KVM alone. 1.6b |
| `carrick` picks a backend and its options | T5, `backend.rs` |
| The fork check with a mapped image | **Slice 3,** when this API gets images. 1.4 checks it without one |
| Late alarms on a Mac | **Slice 4.** Nothing here has a deadline |
| No test notices an `open_new` that fills file by file *(found in slice 2)* | **Done** in slice 2: `a_child_gets_both_files_or_none` goes through `open_new`, and another CPU forks as soon as it can |
| No test notices a `pipe2` that calls `open_new` twice, once for each end *(found by the review of #4780)* | **Slice 4,** when `clone` makes threads: `pipe2` beside a fork. One thread calls `pipe2`, and another one forks meanwhile, also on a real CPU. Until then no program has two threads |
| `FUTEX_WAKE` answers 0 without looking for anybody *(#4941)* | **Done** in slice 4, with the first operation that waits (#5146). The program `futex` and `threads::a_wake_finds_whom_it_means` have sleepers and whoever wakes them |
| All threads of a process share one mask, and only the first one wakes for a signal | **Slice 4,** with 4.8. `docs/linux.md` says what a program sees until then |
| If the few threads that an end has told wait for a host that never answers, the others don't hear of it before that | **Slice 6,** which lets a killed thread wait so long for the first time. `Members` in `process.rs` says so too |
| No program gets to the wait in the middle of a long change of rights, so `every_wait_may_take_a_while` never delays it. Only the space's own tests do *(#4946)* | **Slice 4,** when `clone` makes threads: one thread gives over 512 pages their right to write back, and another one writes there meanwhile |
| A sleeping wait for a group hears of a child that ended before, if it's moved into that group only now. On real Linux (7.0 and 6.12) it sleeps on until another one of the group ends *(found by the review of #4775)* | **Stays so,** on purpose (2026-12-27): docs/linux.md |
| A fork that is killed while it copies its open files leaves its unfinished copy in the table *(found by the review of #4783)* | **Done** with the fork that gives way: `breaks_off` takes it out. `each_fork_has_its_own_number` and `a_kill_ends_a_long_fork` |
| Each fork that copies a table makes every change of it longer, and nothing limits how many there are *(found by the review of #4783)* | **Slice 4,** when `clone` makes threads. A table belongs to one process, and that has one thread, so at most one fork copies it at a time. With threads there may be as many as those, because a fork gives way in the middle. `each_copy` has the numbers |
| A fork gives its CPU away while it has its space's `change`, and so does a long change of what is mapped. Whoever else is in that space and needs a page that the fork or a new right is about to change, or wants to change something too, waits until that is over, perhaps with a turn at a pipe that another program waits for *(#4652, #4965)* | **Slice 4,** with time slices. Since `vfork` (3.11) two programs can share a space, if the one between them is killed *(`a_long_fork_in_a_lent_memory_gives_way`)*. Nothing hangs for good, but programs that compute on every CPU hold up all of these, as they do everybody else |
| A program is refused a page, and has a second thread, which stands in line for memory itself. It's behind the first one there, and nobody behind that is refused before the program has ended. So it would wait for its own end *(found with `vfork`)* | **Slice 4,** when `clone` makes threads. `Line` in `frames.rs` says what rests on one thread |
| A process that ends keeps its CPU until it has let go of everything. With 524,200 open files that is about a tenth of a second *(#4652)* | **Slice 4,** with time slices. Its thread is prompt, so it comes before whatever computes. If it gave way without slices, a kill could wait for ever. Until then it pauses after each 128 files, for alarms and for what they leave behind. Its memory still goes in one stretch |
| A fork that fails lets go of its unfinished child's mappings in one stretch, and keeps its CPU meanwhile. There may be 524,288, and if it had no memory, the program lives on *(found by the review of #4652)* | **Slice 4,** with the row above. The end of any space does the same |
| Nothing shows that a thread's saved registers reach the next CPU | Loom does, with the real `Word` (`ParkRelaxed`). The whole kernel would only in a short moment, because its one lock nearly always carries them over: 1.2 has the reasons |
| No M1, no macOS 15 | **Decided:** the promise stays, and D11 says that nobody has tried it |
| `stacks_2` read relaxed, `affinity` without a barrier | **Done:** 1.0d looked at both again, after #4414. `stacks_2` is written with `AcqRel` and read with `Acquire`. `affinity` is `SeqCst`, and there is a `dsb sy; isb` before the interrupt goes out |

**Found while writing this, and on neither list:** the fake CPU had no owner and no bodies (1.1a). Nor had `collections` (1.1b). A `Stream` could never end (1.3b). Nothing turned a program's end into a report (1.3c). The control thread needed a `Cx` that it can't have, and there was no place for the kernel itself (T4a). `carrick-sync` and `carrick-arch` each had a type for the same clock (1.0b).

### What the builders found in this plan

| Point | How it's settled |
|---|---|
| 1.1a needs `Sys::count`, `Ticks` and the new `Memory::new` | 1.0b has them, and comes first |
| `Fake::machine` hands out `&'static` references | They are: a machine is never freed, and each test has a process of its own |
| No hook for `switch_away` | `Setup::drain` |
| The drain list belonged to a host thread | It's in the machine's record of the CPU |
| Host threads that never end | They needn't: the process ends. A stack's second life runs on the same thread |
| `FakeSeat` can't keep the seat's contract | Two atomics. `queue` reads the CPU before it sets `queued` |
| `carrick-mem` can't pass its own lint | `ref_` and `frames` expect it once each, with the partner in the reason. Compiled and linted: nothing else is left |
| `Memory::check` can't see every pool | All pools take from one heap, which it checks |
| Nor every stack | `Arch::stack_at` |
| A dropped `Shootdown` has nowhere for its errand | It needs none: it finishes on the spot |
| `release` wants a level that may sleep | Any level without a spinlock. A flush gives up no CPU |
| Frame counts, runs, 8-byte entries, the pool's free list | The frame table, `take_run`, `PageSlot`, and the heap under `HeapL` |
| `Wreck`, `ShutdownError`, `Output`, and which `End` | 1.3e and 1.4 spell them out. `End` is `carrick-wire`'s, re-exported |
| `Busy` meant two things, and no error for a signal | `CreateError` has `OnePerProcess` and `SignalInUse` |
| No way to lend a descriptor, or to map an image | The first test uses `Stdio::Inherit`. The second moves to slice 3 |
| Files that 1.4 needed and didn't list | Listed |
| Nothing exposed the counts for 1.6b | `shutdown_counted` |
| 1.7: outside crates and four missing sources | 1.7a's table and rows. Only what an engine needs comes along |
| 1.7: `wrote` tells nobody, and no `Backend` | 1.7b: `GuestRam::listen`. 1.7a runs on the harness alone |
| 1.7: the kick, bug 2's test, bug 6 half fixed | Settled in 1.7a. `store` covers vectors, x87 and frames, with three new rows |
| 1.7: sabotages that vanish, the watchdog, the rows | Planted mistakes, a watchdog that kicks, all 29 rows by name |
| 1.7: hundreds of lint findings | One list of `expect`s for each crate, and 1.7c |
| The ground had no way to the trace rings, so `count` couldn't be written (found in #4433's review) | `Ground::rings`. The body compiles for both CPUs |
| The runner knows only `carrick-bare`'s tests | It takes the list as an argument: T1 |
| `fits` and `interface` in the ladder name the old stubs | Whoever changes a stub's name changes them: T3a, T3b and T4a |
| `Transfer` had no way to the CPU's copy, because `Racy` hides its pointer | `Racy::as_ptr`: T3b |
| `Tables::fill` had nowhere to get a page table from | A `Spare`, taken before the lock: T3b |
| `protect` flushed only when a right was taken away | Also when one is added, on both CPUs: T3b |
| A free run was recognised by its own bytes, which a program can write | The frame table says it: T3a |
| A large mapping needed many free frames side by side | Two levels of `PageSlot`s: T3b |
| loom skips orders | 1.0g, and what the documents claimed is corrected |
| `nudge` didn't say what the other CPU then sees, and the model hid it | D4.3 has the promise of every such call. Two needed code as well: `publish_entries` (T3b), and the fences in `nudge` (1.2b, `OnCpu`, with the model that sees them) |

**And what compiling it found,** which nobody had seen: `Requests` had to allocate before there was any memory to find, so there is `Ground` now. `on_stop` couldn't ask a dead CPU for its registers. No lint sees a constant index into a fixed array of bytes, so the x86-64 vector state needs a type. And half of all lint findings were `unreachable_pub`, without one mistake among them.

**The stubs are kept** on the branch `spike/slice-1-stubs`. They have 1.0e's mechanism and `one_each.rs`, with real bodies. `carrick-wire/src/bytes.rs`, `ring.rs`, `slot.rs` and `carrick-elf` there have real bodies, which ran on real files. Start from them if you like. They have had no review.

## The old carrick's Linux test programs

There are 564 of them, and they are our own code. #4438 sorts them by the slice that first has all the calls they make on real Linux. **Slice 1 gains none:** all of them use Rust's standard library, which makes about ten kinds of call before `main`, and slice 1 has two. **From slice 2 on, a slice begins with its list from that table,** before its code is written, with fresh records from real Linux on both CPUs. The list is part of its "done when". A program is in the list and must pass, or it isn't in the list. DESIGN.md 7 has the calls of each slice, and what these programs need from the loader.

## The end of slice 1

**Slice 1 was closed on 23 December 2026.** The final times are in 1.6b. This is what it had to show:

Every test above passes on KVM x86-64 and on the m4, with at least two CPUs. Every planted mistake is caught, on each kind of CPU that can show it. No `todo!` names a piece of this slice. The idle check runs with every program and finds nothing. The counts are exact, and `calls` and `lines` take at most twice Docker's time on both. **Stop and call the architect** if the requests of a system call can't be made constant, something needs to wait that is neither a thread nor an object, or a piece needs a file that another one owns.

## The end of slice 2

**Closed on 2026-12-25.** 19 of 19 are shown, all on `71b45d06e3`. Section 7 of `SLICE2.md` has the list, what shows each, and the final times.

**What works now, on KVM and on a Mac:**

- **Ordinary static programs run,** without a library or with musl. They take memory with `mmap` and `brk` and give it back, and a page costs nothing until somebody touches it. The limits that a program sets on its memory hold.
- **A program can have children.** `fork` copies no page before somebody writes to it. A child can become another program with `execve`. Its parent hears how it ended, and orphans go to process 1.
- **They talk through pipes, and end each other with signals:** one process, a group, or all of them.
- **"Not yet" and "no memory" are answers, and no crash.** The tests try both at every place in turn. A program that finds no free page waits as long as some is on its way back, but for the cases below. Two thousand children that were killed, left an orphan or became another program leave nothing behind.
- **Each of the slice's programs says what it says on real Linux,** as process 1, as a child, and after an `execve`, but for the two cases below. `docs/linux.md` has the differences.

**What stays open:**

| What | Issue | When |
|---|---|---|
| **New memory is slow.** The first touch of 64 MiB or more takes 3.6 to 7.3 times as long as in Docker on x86-64, and 7.1 to 8.4 times on the M4. That's over our limit of twice, and whoever fills much memory notices it | #4821 | step 2, beside slice 3 |
| **When memory is completely full, whoever asks next dies,** and not the program that uses the most, as on Linux. So a parent can die for a child that asks for more than the machine has, and its container ends with it | #4980 | slice 5 chooses who dies |
| A program that was killed and hasn't ended yet isn't waited for. So a second one can die, although memory comes back in a moment | #4983 | slice 5, with #4980 |
| Whoever needs a piece of the kernel's heap, and not a whole page, doesn't stand in line. It can be refused while pieces are on their way back | #4967, its review | not decided |
| **The wait for memory costs a little** (#4967). With one CPU on x86-64, `munmap` of one page takes 8.2 % longer than before, `munmap` of 64 MiB 6.2 %, and a fork whose child writes to 1,024 pages 5.4 % | #4967, its review | not decided |
| The search for a free process number is one long hold of a lock when very many in a row are taken. It takes about four million forks to get there | #4962 | the mend comes right after the slice |
| The test of a fork's file table notices its planted mistake only if two CPUs meet. That's nearly always so by now | #4982 | the mend comes right after the slice |
| A signal to a group or to everybody visits every process in one hold of a lock. That hold is what makes it complete beside a fork | #4763 | when a container can limit its processes, or the lock is split |
| A long change of memory keeps its CPU until it's over. With one CPU, not even a kill comes in between | #4965 | beginning of slice 3 |
| Smaller findings of the second review, such as a SIGCHLD that comes too late | #4968 | most at the beginning of slice 3 |

**One case is unfinished:** `clones` needs flags of `clone` that a fork doesn't use, and they come with slice 4.

**What programs can't do yet:** `fork()` of glibc fails with ENOSYS. Files of an image and standard input come with slice 3, threads with slice 4. Handlers for signals are built beside slice 3 (#4825).

## The end of slices 3 and 4

**Slice 3 was closed on 26 December 2026, and slice 4 on 28 December 2026.** Section 7 of `SLICE3.md` and section 7 of `SLICE4.md` say what showed it, and the second one also what nobody has run. Slice 5 is next.

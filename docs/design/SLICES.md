# Building slices 0 and 1

For builders. You don't need the debates behind this. **D4.3** means section 4.3 of `DESIGN.md`, which has the signatures I don't repeat. `machine.md`, `core.md` and `host.md` have more detail; where they differ from `DESIGN.md`, it wins.

**What we're building.** A library that runs a small VM. Inside it, carrick's own kernel runs Linux programs. Slice 0 is the bare machine: both CPU types boot, take interrupts, switch, fault and flush, with no kernel. Slice 1 runs a static `hello` beside a toy program of another kind.

## Rules for every piece

- Branch from `next`. One pull request for each numbered piece, or smaller. Someone other than your own agent reviews it.
- **Clean room:** never read Linux, glibc, QEMU or other copyleft source.
- **Each test is seen to fail first.** Break the code once on purpose and say so in the pull request.
- **Traits have no default answers,** and a test double fails on a call it didn't expect.
- **Guest crates are `no_std` with no writable statics,** except the CPU leaves and the kernel binary. Neutral crates have no `cfg` for a CPU or a host.
- **Releasing takes the token.** Nothing that holds a place in a gate or a lock is released by `Drop` (D3, RANK).
- **To bring code from `main` or a spike:** first commit copies the files as they are, second commit changes them. Name the source commit.
- **There is no line count to hit or to stay under.** What counts is whether the piece keeps to the ten rules (D3).
- **The interface has one keeper, builder C.** If a signature is wrong, open a pull request that changes both sides. Don't work round it.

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

The smallest thing that everything depends on, almost all of it signatures. **Written, and in review** on `slice0/0.1-interface`. Where it differs from this text, the code wins.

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
    pub fn parse(elf: &[u8]) -> Result<KernelFile, BadKernel>;  // reads the note: protocol, machine, personalities, first registers
    pub fn load(&self, ram: &GuestRam, record: BootRecord) -> Result<EntryState, BadKernel>;
}
pub fn run_cpu<B: Backend>(vm: Arc<B>, roster: Arc<Roster>, seat: Seat, entry: &EntryState, on_stop: &dyn Fn(CpuId, Stop) -> Next);
```

RAM is one mapping, aligned to 2 MiB, that a forked child doesn't inherit. It starts at 4 GiB. The image area follows it. The loader places the kernel, the slot table, the trace rings and the crash records, in that order, and `free_base` comes after them.

*Tests:* `run_needs_every_cpu_bound`, `one_failed_bind_stops_all`, `ram_refuses_a_range_past_its_end`, `a_forked_child_has_no_guest_ram`, `another_protocol_is_refused_with_both_numbers`, `a_crash_record_is_read_after_the_halt`.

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

`hello` prints and exits, beside a toy program, on KVM and on the m4. Seven people. **1.1 to 1.6 share no files.**

**Faked in this slice:** the program arrives as bytes in the launch. Every page is mapped up front, and a page fault ends the program. There are no time slices. Standard input is empty.

## 1.1 `carrick-mem`

*Files:* `ref_`, `frames`, `stacks`, `tables`, `space`, `transfer`. *Depends on:* sync, arch, wire. *Detail:* `core.md` 2.3, 2.4 and 6.

```rust
impl<S: Sys> Frames<S> { pub fn take<H: MaySleep>(&self, at: &mut At<H>) -> Result<Counted<S>, NoMemory>; }  // already zeroed
impl<T: Pooled> Ref<T> { pub fn new<H: MaySleep>(at: &mut At<H>, pool: &'static Pool<T>, v: T) -> Result<Ref<T>, NoMemory>; }
impl<S: Sys> Space<S>  { pub fn new(at: &mut At<Top>) -> Result<Ref<Space<S>>, NoMemory>; }   // plus map, unmap and Transfer (D4.5)
```

`Stacks::take` and `give` are here too, over `Arch::map_stack`. A dead thread's stack comes back at a drain point and is used again.

Hand frames out densely, and zero each one first: it may hold somebody else's data. Table pages are freed only with the space. `resolve` returns a fault. A page map keeps 8 bytes for each page, checked by an assertion, because every fork copies them (D4.5). A `Shootdown` dropped in a product build is finished at a drain point, by a private path.

*Tests:* `a_space_gives_back_every_frame`, `a_transfer_stops_at_a_hole`, `unmap_beside_a_copy`, `a_dropped_shootdown_is_caught`, `freed_frames_are_never_read` (poisoned), `memory_runs_out_at_each_allocation`, `stacks_are_reused`.

## 1.2 The kernel's threads

*Files in `carrick-kernel`:* `thread`, `sched`, `process`, `idle`, `audit`, `trace`. *Detail:* `core.md` 3.8, 7.1, 7.2 and 9.

```rust
pub fn run<S: Sys>(record: &'static BootRecord, cpu: CpuId, kinds: fn(&mut Kinds<S>, &mut At<Top>) -> Result<(), NoMemory>) -> !;
impl<S: Sys> Kernel<S> { pub fn launch(&'static self, at: &mut At<Top>, what: Launch<S>) -> Result<Ref<Process<S>>, StartError>; }
impl<S: Sys> Thread<S> { pub fn post<H: Level>(&self, at: &mut At<H>, bit: Alert); }
```

Build `Members` with its whole phase table, though each process has one thread for now.

- **The idle check** runs `Word::check` on every thread, `Gate::check` on the nodes of every stream and report, and each process's `audit`. It adds up `enrolled` over all CPUs. If that isn't the number of nodes it checked, it says so.
- **`trace`** writes to this CPU's `TraceRing`. Interrupt handlers don't trace. The panic handler fills the crash record's text and halts.

*Tests:* `a_token_aimed_at_the_idle_gap` (a million times, two CPUs), `the_idle_check_names_a_lost_wake` (one is planted), `the_idle_check_counts_every_object`, `a_thread_never_runs_before_it_is_saved`, `nothing_left_after_exit`.

## 1.3 The kernel's requests and streams

*Files in `carrick-kernel`:* `host`, `stream`, `control`, `drain`. *Interface:* D4.8. *Detail:* `host.md` 2.3 to 2.5.

```rust
impl<S: Sys> Stream<S> { pub fn write<H: MayWaitForever>(&self, at: &mut At<H>, me: &Current<S>, from: &mut Transfer<'_, S>, until: Until) -> Result<usize, StreamEnd>; }
pub(crate) fn drain<S: Sys>(cpu: &ThisCpu<S>, at: &mut At<Drain>);   // replies, granted objects, dead objects, doorbell; until all are empty
```

A stream takes `at` and `me`, never the whole `Cx`, because the transfer already borrows `cx.space`.

The control thread takes commands and never waits for a file. A program loads itself on its own first thread. The outbox is a ring in RAM, and only `ring` decides whether to exit.

*Tests:* `one_exit_for_a_batch`, `a_reply_before_the_sleep_is_kept`, `the_exit_report_follows_closed`, `a_stuck_load_can_be_killed`, `an_object_runs_before_its_cpu_idles`.

## 1.4 `carrick`, the host library

*Files:* `api`, `link`, `reactor`, `stdio`. *Depends on:* `carrick-machine`, `carrick-wire`, the backends. *Interface:* D4.9, and `Bell`. *Detail:* `host.md` 1.4 and 2.4. The CPU's thread copies a slot once, parses the copy, and queues it. It never does I/O.

*Tests:* `each_slot_is_answered_once`, `a_dropped_reply_is_an_error`, `a_malformed_slot_stops_the_machine`, `stdout_and_stderr_keep_their_order`, `wait_returns_after_the_output`, `kill_then_wait_with_unread_output`, `the_library_changes_nothing` (handlers, masks, limits, descriptors, threads, and 1,000 child processes started meanwhile).

## 1.5 Linux

*Crates:* `carrick-linux-abi`, `carrick-guest-linux`, `carrick-linux` (host side), and the binary `carrick-kernel-linux`. *Interface:* the role traits (D4.7). Two calls, `write` and `exit_group`. Anything else answers ENOSYS and is counted. A loader for static ELF files. Each constant is checked against the `libc` crate on a Linux host.

*Tests:* ladder row 1. On `main`: `crates/carrick-cli/tests/fixtures/x86_hello.S` and `a64_hello.S`.

## 1.6 `carrick-ladder`, the runner

*Files:* `run`, `native`, `toy`, `tests/ladder.rs`. It runs a program on real Linux where the host allows, then on carrick, and compares both output streams and the status. Standard input is always chosen by the test. It prints the counts of exits, switches and wakes. One machine per process.

*Tests:* `hello`, `the_toy_beside_hello`, `hello_makes_exactly_this_many_exits`, `two_machines_at_once` (KVM), `a_program_that_must_fail_fails`, `every_listed_program_ran`.

## 1.7 The x86-64 soft engine

*Crates:* `carrick-soft` and `carrick-soft-x86`. It needs only `carrick-machine`, so it can start when 0.2 lands. No kernel runs on it in this slice.

- *Copy from `main`:* `crates/carrick-softcpu-x86`, `carrick-softmmu`, `carrick-host-jit`, `crates/carrick-core/src/mm/retirement/invalidation.rs` and `crates/carrick-core-abi/src/mm/served.rs`.
- *Then change it:* `spike/4397-x86` holds the seven fixes behind switches in `carrick-softcpu-x86/src/{block,context,cpu,emit,machine,mmu}.rs` and `carrick-softmmu/src/{retirement,walker}.rs`. Bring in all seven with no switches, three of them as types (D7, the soft engines). Use `GuestRam` for memory. Delete `arbiter.rs`, the environment switches, and the public items nobody uses.
- *Harness:* `spikes/next-x86-two-cpu/src/{main,soft}.rs` and `guest.s` become its tests, one for each row: `smc_ipi`, `smc_nobar`, `first_run`, `code_remap`, `split_vs_lock`, `split_vs_store`, `xchg_split`, `turns_stos`, `turns_pop`, and the rest.

*Done when* every row passes in parallel, idle and loaded, and every sabotage still fails its row.

## The end of slice 1

Every test above passes on KVM x86-64 and on the m4, with at least two CPUs. The idle check runs with every program and finds nothing. **Stop and call the architect** if a system call's exit count can't be made constant, or something needs to wait that is neither a thread nor an object.

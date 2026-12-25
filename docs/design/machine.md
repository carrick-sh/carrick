# The machine layer

Part of #4395. Old code was read at `main@0dca8939e7` (2026-12-22); paths are under `crates/` unless they start with another folder, and I sometimes drop the `carrick-` prefix. Nothing was built or run. A claim about old code or a hypervisor carries a citation. Where I conclude something nobody has measured, I write **Inferred**.

## The short answer

- **The guest kernel owns the whole machine. The monitor lends it threads and memory.** One flat block of RAM, mapped once at start and never remapped. A fixed number of CPUs, each on its own host thread for the life of the machine.
- **Four signals cross the VM boundary, and none carries data.** The guest rings a *doorbell* or *halts*. The host raises an *interrupt* on a CPU, or *kicks* it. Everything else is data in RAM.
- **The backend trait has five methods, and a CPU has one that matters: `run`.** Memory slots, timers, interrupt routing, idle, TLB and cache maintenance aren't among them, because no backend needs the monitor for them after start.
- **Interrupt handlers never run kernel code.** They set a bit in a per-CPU word. The kernel looks at that word at three places. Neutral code can't mask interrupts, because there is no function for it.
- **User mode is a function call.** The kernel calls `enter_user(regs)`, and it returns with the reason the program stopped. A context switch swaps kernel stacks.
- **The soft CPU runs the same kernel image,** one host thread per CPU, truly in parallel. I'd not build a mode where only user code is translated.
- **One conflict is open:** the kernel core design masks interrupts while the kernel runs, and I don't. Section 12 says why and how to settle it.
- **What I'm least sure of:** the soft CPU's speed and parallel arm64 correctness; a host-raised interrupt waking an idle CPU on a Mac; and giving memory back through one flat mapping.

```
 host process                                   VM
 ┌───────────────────────────────────┐   ┌─────────────────────────────┐
 │ cpu thread 0..N:  loop { run() }  │──▶│ CPU 0..N                    │
 │                                   │   │  user programs              │
 │ I/O threads (host interface)      │◀──│  doorbell / halt            │
 │                                   │──▶│  interrupt(cpu)             │
 │ RAM: one mapping, host = base+gpa │═══│ RAM: requests, completions, │
 │ control: pause, debug, crash dump │   │      frames, trace, tables  │
 └───────────────────────────────────┘   └─────────────────────────────┘
```

---

## 1. The backend interface

```rust
// carrick-machine: host side. Names no instruction set, hypervisor or host OS.

/// One virtual machine. Every method may be called from any thread.
pub trait Backend: Sized + Send + Sync + 'static {
    type Cpu: Cpu;          // deliberately not required to be Send
    type Options;           // what only this backend needs, e.g. KVM's kick signal

    /// Reserve RAM, create the interrupt controller, fix the CPU count.
    fn create(cfg: &VmConfig, own: Self::Options, bell: Arc<dyn Bell>)
        -> Result<(Self, HostFacts), CreateError>;

    fn ram(&self) -> &Arc<GuestRam>;

    /// Called once per seat, on the thread that will run that CPU.
    fn bind(self: &Arc<Self>, seat: Seat, entry: &EntryState) -> Result<Self::Cpu, CpuError>;

    /// Host event for one CPU. It wakes the CPU if idle. Several may merge.
    fn interrupt(&self, cpu: CpuId);

    /// The current or next `run` on this CPU returns `Kicked`. Several merge; none is lost.
    fn kick(&self, cpu: CpuId);
}

pub trait Cpu {
    /// Run until only the monitor can help. Doorbells and idle are handled inside.
    fn run(&mut self, all: &Sealed) -> Stop;

    /// For the debugger and crash capture. `&mut self` proves that the CPU is
    /// stopped and that we are on its thread.
    fn registers(&mut self) -> Result<RegisterFile, CpuError>;
    fn set_registers(&mut self, r: &RegisterFile) -> Result<(), CpuError>;
    fn set_debug(&mut self, d: DebugControl) -> Result<(), CpuError>;
}

pub enum Stop {
    Kicked,
    Halted(HaltCode),       // the guest asked to stop: clean exit, or its own fatal error
    Debug(DebugEvent),      // breakpoint or single step, only when a debugger set one
    Broken(Broken),         // triple fault, access outside RAM, an exit we don't model
}

/// Implemented by the host interface. The backend calls it on the thread of the
/// CPU that rang, while that CPU is stopped, then resumes the CPU.
/// It takes the batch from that CPU's outbox in RAM, and never does I/O itself.
pub trait Bell: Send + Sync {
    fn ring(&self, cpu: CpuId);
}

pub enum CreateError {
    Absent,                 // no such facility here. The only case where "auto" picks soft.
    Denied,                 // no entitlement, or no permission on /dev/kvm
    Busy,                   // out of VMs, or this process already has one (HVF)
    Lacks(&'static str),    // present, but missing something we require
}

pub struct HostFacts {
    pub counter_hz: NonZeroU64,
    pub max_ram: u64,           // limited by the guest-physical address size
    pub give_back_unit: u32,    // 4 KiB on KVM, 16 KiB on HVF
}
```

**The start sequence is a type.** Apple's interrupt controller requires every CPU to exist before the first one runs, and none to be destroyed until the end (`carrick-vmm-hvf/src/trap/vcpu_topology.rs:1-17`). KVM can't destroy a vCPU at all (`carrick-vmm-kvm/src/kvm.rs:752-756`). So:

```rust
/// One per CPU. Not Clone. Consumed by `bind`, so a CPU can't be bound twice.
pub struct Seat { id: CpuId }

/// Proof that every CPU is bound. `run` needs it, so no CPU can be added later.
pub struct Sealed { /* private */ }

impl Roster {
    pub fn new(n: CpuCount) -> (Arc<Roster>, Vec<Seat>);
    pub fn all_bound(&self) -> Result<Sealed, StartAborted>;   // blocks; Err if any bind failed
    pub fn all_left(&self, s: Sealed);                         // blocks until every loop has ended
}

fn cpu_main<B: Backend>(vm: Arc<B>, roster: Arc<Roster>, seat: Seat, ctl: Arc<Control>) {
    let id = seat.id();
    let mut cpu = match vm.bind(seat, ctl.entry()) {
        Ok(cpu) => cpu,
        Err(e) => return roster.abort(id, e),
    };
    let Ok(sealed) = roster.all_bound() else { return };
    loop {
        let next = match cpu.run(&sealed) {
            Stop::Kicked => ctl.hold(id, &mut cpu),            // pause, inspect, or leave
            Stop::Debug(ev) => ctl.debugger(id, &mut cpu, ev),
            Stop::Halted(code) => ctl.halted(id, code, &mut cpu),
            Stop::Broken(why) => ctl.broken(id, why, &mut cpu),
        };
        if next == Next::Leave { break }
    }
    roster.all_left(sealed);        // nobody is inside the VM any more
    drop(cpu);                      // destroyed on its own thread
}
```

That loop is the whole monitor run path. There is no dispatch in it. An embedder may supply the threads, but each must belong to one CPU for the life of the machine.

### How each backend does it

| | KVM x86-64 | KVM arm64 | HVF arm64 | Soft, both |
|---|---|---|---|---|
| `create` | VM, in-kernel APIC, one memory slot | VM, in-kernel GICv3, counter offset, one slot | VM at the largest address size, `hv_gic_create`, one `hv_vm_map` | one `mmap`, a table of CPUs |
| `bind` | vCPU, pinned CPUID, XCR0, entry registers, set runnable | vCPU init, entry registers | `hv_vcpu_create`, `MPIDR`, entry registers, thread policy | engine state |
| `run` | `KVM_RUN`; a doorbell calls the bell and re-enters | the same | `hv_vcpu_run`, the same | engine loop, the same |
| Idle | `HLT` sleeps in the host kernel | `WFI`, the same | `WFI` parks inside `hv_vcpu_run` | parks on a host futex until the timer or an event |
| `interrupt` | `KVM_SIGNAL_MSI` | `KVM_IRQ_LINE`, one shared interrupt per CPU | `hv_gic_set_spi`, one shared interrupt per CPU | set a bit, unpark |
| `kick` | flag, then a signal to that thread | the same | `hv_vcpus_exit` | flag, unpark |

**The KVM kick needs no process-wide signal handler.** The CPU thread blocks one signal, and `KVM_SET_SIGNAL_MASK` unblocks it only inside `KVM_RUN`. The API document says an unblocked signal makes `KVM_RUN` return `EINTR`, and that it isn't delivered if the thread's own mask blocks it (KVM API 4.21). That suits a library better than taking over a signal. It also drops the shared `immediate_exit` byte, which was a source of undefined behaviour (`carrick-vmm-kvm/src/kvm/run_map.rs:1-21`). The document says this method scales worse. That doesn't matter here, because kicks only happen for pause, debug and teardown.

```rust
// kick:  pending[cpu].store(true, SeqCst);  tgkill(tid[cpu], SIG);
// run:   if pending.swap(false, SeqCst) { return Stop::Kicked }
//        loop { match KVM_RUN {
//            EINTR    => { take SIG if it's waiting; if pending.swap(false, SeqCst) { return Kicked } }
//            Doorbell => bell.ring(id),      // straight back in: KVM finishes the instruction there
//            ..
//        } }
```

A kick after the first check leaves the signal waiting, so `KVM_RUN` returns at once. The doorbell case doesn't check the flag, because KVM completes an I/O instruction only on the next entry. A kick still gets out, with the instruction finished. A debugger attaching to the host process also gives `EINTR`; the flag is clear, so the loop re-enters. That case used to end the run (#2962).

### Hard limits, and where each one shows

| Backend | Limit | Evidence | Where it appears |
|---|---|---|---|
| HVF | Run and destroy work only on the creating thread. Register access from another thread *succeeds* and races. | facts 2a, 2c in `docs/design/hvf-adapter-facts-l7a.md` | `bind` runs on the CPU's thread. `Cpu` isn't `Send`, and registers need `&mut`. |
| HVF | CPUs are fixed once one runs | `hv_gic.h`, quoted in `vcpu_topology.rs:3-7` | `Seat`, `Sealed` |
| HVF | One VM per process, 64 CPUs per VM, 127 VMs per Mac | fact 3a; `carrick-vmm-hvf/src/trap/vcpu_admission.rs:36-60`; "one VM per process" in `vcpu_topology.rs` | `CreateError::Busy`; `MAX_CPUS = 64`. **This can't be hidden from an embedder.** |
| HVF | 16 KiB pages (4 KiB from macOS 26) | Apple docs, `hv_vm_config_set_ipa_granule` | Only in `give_back_unit`. The guest's own page tables use 4 KiB regardless. |
| HVF | `WFI` parks only if the interrupt controller exists; otherwise it exits | fact 3b | We require it, so **macOS 15 is the minimum**. No second mode. |
| HVF | Without the controller the timer costs two exits a tick; with it, none | `docs/superpowers/specs/2026-09-24-el1-kernel.md:119-120` | Same |
| HVF | A sleeping CPU's timer can be 260 µs late at normal thread priority; about 5 µs under a real-time policy. A later test with raised QoS saw no gain. | same file, `:136-140`, `:789` and below | Thread policy is set in `bind`. Worth one measurement. |
| HVF | A CPU stopped responding to `hv_vcpus_exit` in two old experiments, unexplained | same file, `:141-144`, `:192-196` | Crash capture never depends on a CPU answering (section 8) |
| HVF | No hardware accessed or dirty bits | same file, `:157-161` | The kernel tracks dirty pages with write faults, on every backend |
| HVF | x86 memory order for Rosetta is a CPU mode that old task switches didn't carry | `carrick-runtime/src/vcpu_loop/binding.rs:4146-4154` | Out of scope now; see section 7 |
| KVM | A vCPU can't be destroyed, and its ids are finite | `carrick-vmm-kvm/src/kvm.rs:752-756` | CPUs are never destroyed |
| KVM | Absent on many cloud and CI machines | the case for the soft CPU, #1486 | `CreateError::Absent` |
| KVM nested | One exit costs roughly 15 to 27 µs of guest time | **Inferred** from 90 to 160 µs for about six exits per call, #2679 | The exit budget in section 2 |
| KVM on AMD | Reading `CR4` exits | #2679 | A list of instructions banned from hot paths |
| KVM arm64 | The old code never had an interrupt controller there, and we have no such host | `carrick-vmm-kvm/src/kvm_aarch64_engine.rs`; reuse.md 2.2 | Designed, **not provable today** |
| Soft | Guest and host must be the same instruction set. Linux hosts only. | `carrick-softcpu-aarch64-host/src/lib.rs:1-9`, #3856 | `CreateError::Lacks` |
| Soft | Interrupts arrive between blocks, not between instructions | `softcpu-x86/src/machine.rs`, `run_chain` | Nowhere; the architecture allows it |

The soft *engine* may still report doorbell and idle to the soft *adapter*, as reuse.md 2.1 proposes. The adapter handles both, like the others.

### Where it comes from

| Piece | Old source | Use | Confidence |
|---|---|---|---|
| Run loop, `Roster`, RAM, loader, debug | none | new, about 1,500 lines (inferred) | high; it's ordinary host code |
| KVM adapter | `carrick-vmm-kvm` | new, from the API document. Don't copy `kvm.rs`: it names private Linux functions (reuse.md section 3). | high on x86-64; medium on arm64, which has never run |
| Guest CPUID for KVM and soft x86 | `carrick-x86/src/cpuid.rs` | take; add the x2APIC bit | high |
| HVF adapter | creation and geometry in `carrick-vmm-hvf/src/gic.rs`; the rest new | take about a quarter; its per-CPU setup moves into the guest | high on creation, kick and idle; medium on `interrupt` |
| HVF acceptance test | `carrick-vmm-hvf/tests/hvf_adapter_facts.rs` | take whole | high; all eight facts passed on an M4 |
| Image build | `carrick-el1-image/build.rs:60-110` | reference: it lists the outer build settings that must not leak into the kernel build | high |

---

## 2. How little the monitor does

| Event | Who handles it | Exits to the monitor |
|---|---|---|
| System call, page fault, fork, exec, signal | guest kernel | 0 |
| Timer set, timer fires, preemption | guest kernel and the in-kernel controller | 0 |
| Wake another CPU, flush its TLB | guest kernel | 0 |
| Idle | hypervisor | 0 |
| First touch of RAM the host hasn't backed yet | host kernel, inside the hypervisor | 0 |
| Host requests | doorbell | 1 per batch |
| Host completion | interrupt | 0 |
| Pause, debugger, crash, shutdown | monitor | 1 |

**What the numbers say.** All on an M4 under HVF:

| Operation | Cost | Source |
|---|---:|---|
| Kernel thread switch, same process / another process / with vector state | 28 / 42 / 54 ns | `el1-kernel.md:116-117` |
| A system call served in the guest | 42 ns | `docs/superpowers/specs/2026-09-22-el1-kernel-design.md:14` |
| One exit and re-entry, doing nothing | 540 to 650 ns | same file, `:12` |
| Wake a running CPU / a sleeping CPU | 2 µs / 6 to 10 µs | `el1-kernel.md:121` and next line |

So one exit costs about 15 context switches on a Mac. On nested KVM it's several hundred (inferred). Five rules follow for the guest:

1. **Ring once per batch,** when the thread is about to sleep or the outbox is full.
2. **Move the alarm only when the new deadline is earlier.** On x86 each change traps to the hypervisor. An alarm that fires early costs one spurious wake.
3. **No instruction that traps, on a hot path:** `CPUID`, control register reads, debug registers, cache-wide flushes. A test disassembles the kernel image and lists every privileged instruction. The same list tells us what the soft CPU must implement.
4. **Hand out frames densely.** Fill one 2 MiB block before starting the next, so the host can back it with one large page. On nested KVM a first-touch fault cost about 42 µs, or 7.6 µs when prepared in bulk (#3148).
5. **Poll briefly before sleeping.** A sleeping CPU costs 4 to 8 µs more to wake than a running one. How long is the kernel core's choice.

**The exit count is a test, not a hope.** The monitor counts every return from `run` and every doorbell. A system call loop, a futex ping-pong and a fork loop must each show zero growth per iteration.

---

## 3. The guest architecture leaf

### The trait

```rust
#![no_std]  // carrick-arch: what neutral code may ask of a CPU. Names no instruction set.

pub trait Arch: Sized + 'static {
    type Regs: UserRegs;     // general registers, pc, sp, flags. Saved on every entry.
    type Extra: Default;     // vector state and thread pointer. Saved on a thread switch.
    type Pte: Pte;           // page-table entry format
    type Space: Space;       // root table, hardware tag, flush state
    type Flush: Flush;       // a TLB flush that has started

    // --- user mode ---
    /// Run the program until it needs the kernel.
    fn enter_user(regs: &mut Self::Regs) -> Trap;
    fn save_extra(out: &mut Self::Extra);
    fn load_extra(from: &Self::Extra);

    // --- kernel threads ---
    /// # Safety
    /// Both stacks are live, and no CPU is running on `to`.
    unsafe fn switch(from: &mut SavedSp, to: SavedSp);
    fn prepare_stack(s: &mut KernelStack, entry: extern "C" fn(usize) -> !, arg: usize) -> SavedSp;

    // --- address spaces ---
    fn activate(space: &Self::Space);
    fn activate_kernel();                     // no user mappings at all
    fn flush(space: &Self::Space, range: VaRange) -> Self::Flush;
    /// Call before a frame is first mapped executable.
    fn publish_code(frame: Frame);

    // --- user memory: never sleeps, never repairs a fault ---
    fn copy_in(dst: &mut [MaybeUninit<u8>], src: UserVa) -> Result<(), CopyFault>;
    fn copy_out(dst: UserVa, src: &[u8]) -> Result<(), CopyFault>;
    fn load_u32(at: UserVa) -> Result<u32, CopyFault>;
    fn cas_u32(at: UserVa, old: u32, new: u32) -> Result<u32, CopyFault>;

    // --- this CPU ---
    fn cpu() -> &'static CpuHead;
    fn now() -> Ticks;
    fn alarm(at: Option<Ticks>);
    fn idle();                                // returns once `pending` is non-zero

    // --- others ---
    fn wake(cpu: CpuId);
    fn doorbell();
    fn halt(code: HaltCode) -> !;
}

/// Why user mode stopped. There are exactly four reasons.
pub enum Trap {
    Syscall,
    PageFault { va: u64, access: Access, mapped: bool },
    Fault(UserFault),        // undefined instruction, breakpoint, step, divide, alignment, FP
    Pending,                 // look at the pending word
}

/// First bytes of each CPU's private data.
#[repr(C)]
pub struct CpuHead { pub id: CpuId, pub pending: AtomicU32, /* leaf-private scratch */ }

pub const ALARM: u32 = 1;    // the timer fired
pub const WAKE:  u32 = 2;    // another CPU has something for us
pub const HOST:  u32 = 4;    // the host finished something

#[must_use = "frames and table pages may not be reused until the flush is done"]
pub trait Flush { fn wait(self); }
```

**How a kernel is chosen.** The kernel core is generic over `A: Arch`. One small binary crate per architecture says `type A = X86;` and nothing else. Neutral crates contain no `cfg`. The old tree shows the alternative: its shared trait took an ARM frame, so the x86 version of half its methods was a fatal error (`carrick-el1/src/sched/hw.rs:364-398`).

**What the types rule out**

- `Regs` can't describe kernel mode. On x86 there is no field for the code or stack segment; the exit path writes constants. On arm64 the saved state is a `UserPstate`, whose only constructor clears everything but the user-changeable bits. So a forged signal frame can't raise privilege.
- Neutral code can't mask interrupts, so it can't hold a lock with interrupts off.
- `Flush` must be used, and the frames being freed travel with it.
- The leaf doesn't know a system call convention. It exposes registers. Which ones hold the number and arguments is the business of a small personality-and-architecture crate, because Linux and NT differ on the same CPU.

### Entry and exit

`enter_user` is an ordinary function. It saves the kernel's callee-saved registers on the current thread's stack, checks `pending`, loads the user registers and drops to user mode. Every later exception from user mode saves the user registers and *returns from that same call*. So the kernel's main loop is plain Rust, with no callback from assembly:

```rust
fn user_thread(t: &Thread<A>) -> ! {
    loop {
        match A::enter_user(t.regs()) {
            Trap::Syscall => personality::syscall(t),
            Trap::PageFault { va, access, .. } => t.space().resolve(va, access, t),
            Trap::Fault(f) => personality::fault(t, f),
            Trap::Pending => {}
        }
        take_pending();          // swap the word to 0 and act on each bit
        t.before_user_return();  // signals, exit, preemption: may switch threads
    }
}
```

| | x86-64 | arm64 |
|---|---|---|
| Kernel level | ring 0 | EL1, or EL2 with host extensions if a later guest needs it |
| Into the kernel | `SYSCALL`, or an interrupt gate that pushes straight into `Regs` | exception vector |
| Back to user | `IRETQ` only at first. `SYSRET` can follow with a measured gain and its non-canonical address check. | `ERET` |
| Kernel stack | thread's own; double fault, NMI, machine check and debug get separate stacks | thread's own, in `SP_EL0`; exceptions always land on a per-CPU stack in `SP_EL1` |
| Per-CPU pointer | `GS` base, swapped on entry | `TPIDR_EL1` |
| Required features | x86-64-v3, SMEP, SMAP, FSGSBASE, x2APIC, a TSC with deadline timer. It should be constant, but a host that doesn't promise that isn't refused (#4981) | ARMv8.1: LSE atomics and PAN; CRC32; GICv3; on hardware also FEAT_IDST (`DESIGN.md` 4.3) |

- **A kernel fault is fatal, with one exception.** If the faulting instruction is in the short table of user-copy instructions, the handler jumps to its recorded recovery point. The old code wrote a recovery address to memory before every access and cleared it after (`carrick-el1/src/isa/x86/user_access.rs:270-305`). A static table costs nothing.
- **A stack overflow is caught,** not silent. The guard page faults, and the handler has its own stack on both architectures.
- **x2APIC, not the memory-mapped APIC.** RAM then has no hole in it, and starts at 4 GiB on x86 so that no address below matters. The soft CPU doesn't model x2APIC registers yet (reuse.md section 7), so that's new work, about 150 lines (inferred).

### Interrupts

An interrupt handler does three things: acknowledge, set a bit in `pending`, return. On x86 the flush interrupt also flushes. It takes no lock, calls no neutral code and never waits.

**Who sets, who clears, who wakes:**

| State of a CPU | Leaves on | Owner | Waker |
|---|---|---|---|
| **User** | any trap or interrupt | the program | alarm, `wake`, host interrupt |
| **Kernel** | `enter_user` with `pending == 0`; or `idle` | the current kernel thread | nobody: it checks before leaving |
| **Checking** (interrupts masked, a few instructions, inside the leaf) | `pending != 0`: back to Kernel. `pending == 0`: User or Asleep | the leaf | a pending interrupt is taken at the first moment it can be |
| **Asleep** | any interrupt | the hypervisor | alarm, `wake`, host interrupt |

`wake(cpu)` does `pending.fetch_or(WAKE)`, and sends the interrupt only if the word was zero. Whoever made it non-zero has already sent one, or is that CPU itself. Only the owning CPU clears the word, with one `swap(0)`.

`pending` is checked in exactly three places: before user mode, before sleep, and by long kernel loops that choose to look. A CPU in the kernel isn't preempted.

### Page tables

- Both architectures use four levels of 512 entries over 4 KiB pages, so one neutral walker serves both. The `Pte` trait only encodes and decodes one entry: absent (with spare bits for the kernel), table, or leaf.
- **One rule replaces an architecture difference:** *a live leaf's frame never changes in place.* It goes through absent: clear, flush, wait, set. arm64 requires this. On x86 a copy-on-write break needs the same flush anyway. A thread that faults in the gap finds the address space's lock held, waits, and retries.
- The kernel sets "accessed" when it maps, and learns "dirty" from a write fault. HVF can't do either in hardware, so nobody relies on it.
- **Kernel mappings are fixed after boot:** the image, and a *direct window* where every byte of RAM appears at `DIRECT_BASE + gpa`. Kernel stacks live in a third area with guard pages, and only they come and go. So a flush of kernel addresses is for them alone (`DESIGN.md` 3, STACK).

**Caches.** `publish_code` is the only cache maintenance in the kernel. On arm64 it makes new bytes visible to instruction fetch; on x86 it's empty. Host writes need nothing extra, because both sides use ordinary cached memory. arm64 programs that generate code may do their own maintenance, as on Linux.

**Tags.** arm64 has 65,535 address-space ids. A space takes one for its whole life. When it dies, its id is flushed everywhere before reuse. There's no rollover scheme; running out is an ordinary "try again" from fork. On x86 I use no tag at first: writing `CR3` flushes user entries, and kernel entries are global. Adding PCID later is private to the leaf.

### TLB flush

**arm64:** `flush` issues the broadcast instruction, `wait` is `DSB ISH`. Nothing else is involved.

**x86-64** needs an interrupt and an answer. One generation counter serves the whole machine. Each CPU publishes which space it's using, and the newest generation it has flushed for.

```rust
static GEN: AtomicU64;
struct CpuTlb { active: AtomicU64 /* space id */, next: AtomicU64, seen: AtomicU64 }

// Editor, after changing the table:
let g = GEN.fetch_add(1, SeqCst) + 1;
flush_local(range);
let uses = |c| c.next.load(SeqCst) == id || c.active.load(SeqCst) == id;   // in this order
for c in others { if uses(c) { send_flush_interrupt(c) } }
// wait(): for each CPU interrupted, until c.seen >= g, or !uses(c)

// Flush interrupt:   let g = GEN.load(SeqCst); reload CR3; seen.store(g)

// Activating B while A is active (interrupts masked, inside the leaf):
next.store(B); let g = GEN.load(SeqCst);
write CR3;                               // every entry for A is gone from here on
seen.store(g); active.store(B); next.store(0);
```

- **Activation races an edit of B.** Either the editor sees `next == B` and waits, or the CPU published `next` after the editor looked. In the second case its `CR3` write comes after the table change, so it can't hold an old entry.
- **Leaving A races an edit of A.** `active` names A until after `CR3` is written. So the editor never decides that a CPU has left while its hardware can still walk A's tables.
- **The two words are read in a fixed order.** Read the other way round, the editor could see `active` before the switch and `next` after it, and miss B in both.
- **The counter must be shared by all spaces.** I first wrote one per space. Then a CPU arriving from A still shows A's larger number, and the editor of B takes it as an answer. That mistake is why this protocol gets a model before it gets code.

**Why it can't deadlock.** The waiter needs each target to take one interrupt. A target is in user mode, in the kernel, spinning on any lock, asleep, or itself waiting for a flush. In all five, interrupts are on. (`core.md` differs here; see section 12.) The only masked stretches are a few instructions inside the leaf, and none of them waits. Holding a lock across `wait()` is slow but safe. The old design masked interrupts while spinning, so two CPUs could wait for each other until a five-second limit killed the run (#3226; the patch in `carrick-el1/src/lock.rs:7-31`).

An idle CPU first calls `activate_kernel()`, so no program's flush ever interrupts it. A flush of kernel stacks does, because every CPU may know where they were. It sleeps with interrupts on, so it answers and sleeps again.

### A context switch

```rust
fn switch_to(next: &Thread<A>) {
    let prev = current();
    if prev.is_user() { A::save_extra(prev.extra()) }
    if next.space() != prev.space() { A::activate(next.space()) }
    unsafe { A::switch(prev.saved_sp(), next.saved_sp()) }
    // We are `prev` again, later, perhaps on another CPU.
    after_switch();     // tells the core that the thread we came from is fully saved
    if current().is_user() { A::load_extra(current().extra()) }
}
```

`switch` pushes the callee-saved registers, stores the stack pointer, loads the other one and pops. It's about 15 instructions on each architecture. The kernel is built without floating point, so vector state is saved only here, and always eagerly. Lazy saving is a known side channel, and measured cost is 12 ns (54 against 42).

`after_switch` matters. Between "chosen to stop running" and "registers saved", another CPU must not run `prev`. The receipt comes from the *next* thread, because only then has the stack been left. A new thread doesn't return from `switch`, so its entry function calls `after_switch` first.

### Where it comes from

| Piece | Old source | Use | Confidence |
|---|---|---|---|
| Vector save and restore, arm64 | `carrick-el1/src/sched/aarch64_context.rs:32-95` | copy | high |
| User copy and compare-and-swap instructions | `isa/x86/user_access.rs:270-420`; `sched/hw.rs:108-215` | copy the inner instructions, replace the recovery scheme | medium-high |
| Timer, IPI and acknowledge sequences | `sched/hw.rs:270-362`; `isa/x86/interrupts.rs` | reference | high |
| Entry and exit | `carrick-x86-carrier/src/entry.rs` | write new; keep its stack-guard lesson | the shape is new here, so medium |
| x86 flush protocol | `isa/x86/interrupt.rs:103-480` | write new | medium; model-check it |
| Entry formats, table walkers | `carrick-mmu-core/src/stage1.rs`, `aarch64/stage1_walk.rs`, hardware half of `x86/descriptor_txn.rs` | take | high |

---

## 4. The soft CPU as a real backend

It implements `Backend`. It runs the same ELF file, with the same page tables, interrupts and timers. The kernel can't tell, and nothing in the guest asks.

### Running several CPUs in parallel

One host thread per CPU, with **no lock on the run path**. The x86 engine already runs two CPUs in parallel (`carrick-vmm-soft/tests/soft_siblings.rs:581`). The arm64 one never has: it allows one CPU (`carrick-softcpu-aarch64-host/src/facade.rs:97-105`), and extra seats would take turns on a lock over all of RAM (`:4135`, `:5063`).

**Flat RAM removes most of what stood in the way.** Host address is `base + gpa`, forever. The extent tables, owner generations, placement maps and the reader-writer lock around them all go. Two of them showed up in profiles (#4171, comment of 2026-12-21; #3920, first comment).

**Memory order comes free, with one discipline.** Guest and host are the same architecture, so a guest load is a host load. The hardware gives exactly the order the program expects. The rule for the translator is: never split, merge or reorder a guest access; and a helper that performs one for the guest uses the same width and ordering.

**Safe points.** Each CPU has one control word, read with a plain load at the end of every block. Interrupts, kicks, the timer and requests from other CPUs all set bits in it. One host timer thread sets the bit when an alarm is due. This replaces fixed-length runs. The old engine returned to Rust every 256 blocks just to look at a clock, about 55 million times in one test (#4171). The arm64 one could miss a timer for 250,000 blocks (#4191).

| State of a soft CPU | Leaves on | Owner | Waker |
|---|---|---|---|
| **Running** | control word non-zero, at the next block end; or the program traps | its thread | whoever sets a bit |
| **Serving** | all requests done, each acknowledged | its thread | nobody |
| **Parked** (idle, held, or waiting for another CPU) | timer, event, or the thing it waits for | its thread | that event; it serves its requests before running again |

**A CPU that waits counts as parked.** Nobody waits for a parked CPU, so two CPUs that each need the other can't deadlock.

| Case | How |
|---|---|
| Broadcast TLB flush (arm64) | `TLBI ...IS` sets a request on every other CPU. `DSB` then waits until each running one has served it. Today the `DSB` doesn't wait (reuse.md 2.1). |
| Flush interrupt (x86) | an ordinary interrupt; the kernel's own protocol does the rest |
| Atomic instructions | run natively on the guest's bytes. This needs LSE on arm64, and the guest must be *told* it has LSE. Today it's hidden from programs (`carrick-softcpu-aarch64/src/cpu_profile.rs:12-19`), so every atomic becomes an exclusive pair and a trip into Rust. **Decision: LSE is required and advertised on every arm64 backend.** |
| `LDXR` … `STXR` | Translate the whole pair, and the few register-only instructions between them, into native exclusives in one block. The address is looked up before the pair. Hardware then does the rest, including clearing the reservation when another CPU stores. |
| Exclusives that don't fit that shape, and x86 locked operations across two pages | **Exclusive section:** ask all other CPUs to park, wait for them, run at most 64 instructions alone, release. Slow, rare, and exactly right. |
| Self-modifying code | below |

The old arm64 engine tracks reservations in software, in a table by 64-byte granule. A plain store on another CPU would have to check it too, and the fast path doesn't (reuse.md 2.1, inferred there). Native pairs plus the exclusive section delete that table.

### Self-modifying code

One byte per frame says whether translated code came from it.

| State of a frame | Event | Next | Who acts |
|---|---|---|---|
| **Data** | a CPU wants to translate from it | **Arming** | it sets the byte, then asks every CPU to drop its fast write entries for the frame |
| **Arming** | every running CPU has passed a block end | **Code** | the same CPU reads the bytes and translates |
| **Code** | any store to the frame: guest or host | **Data** | the slow path does the store, drops the frame's blocks, tells other CPUs to unlink them, and ends the current block |

Without the wait in **Arming**, a peer could store through an entry it looked up earlier, and the translation would miss it (#2397). Host writes enter through the same door: every completed host write into RAM reports its range (section 6).

**The block cache** is shared by all CPUs. It's keyed by physical frame, virtual page and mode, instead of by address space (as in `softcpu-aarch64/src/dispatch.rs:673-677` and `softcpu-x86/src/cpu.rs:72-87`). So a forked child reuses its parent's translations. When it fills up, an exclusive section clears all of it. That's far simpler than per-block eviction, and rare at a sensible size.

### Speed

**Today:** the same stack runs CPython about 15 times slower on soft x86 than on KVM (reuse.md 2.1). Go's crypto tests on soft arm64 run 30 to 40 times slower than native (#4171).

**Where it goes.** A fit over four Go test suites gives 2.0 ns per translated block and 596 ns per trip to the Rust dispatcher. On the largest, 87% of the time is dispatcher trips. 72% of those trips are memory accesses that missed the fast path, and 96% of *those* are in the kernel (#4171, comment of 2026-12-17). That's good news: we write the kernel.

1. **The kernel window.** The direct window is a fixed linear map that never changes permission. So a kernel access there needs only a bounds check and an add; a store also tests the code byte. No TLB, no walk, no trip.
2. **Unprivileged loads and stores, and vector pairs, inline.** The kernel's user copies use them.
3. **Atomics native,** as above.
4. **Returns and indirect jumps inside translated code,** through a per-CPU target table. This is designed and unbuilt for x86 (`docs/design/soft-x86-indirect-branch.md`). It's about half of host time on CPython (#3863).
5. **AVX inline.** Today each one is a helper call (`softcpu-x86/src/avx.rs`; #3920).

**What to expect. Inferred:** removing the memory and polling trips from that Go test leaves 29 s of translated code and 13 s of jump-table misses, against 7.6 s native. That's about 5.5 times native, and 4 with a better table. For x86 I have no such fit. Prototype 1 exists because this is arithmetic, not evidence.

### Should only user code be translated, with the kernel native?

It's possible: build the kernel core as host code, with a third kind of architecture leaf whose `enter_user` calls the translator. On Linux it could go further and run user code natively in a host process with trapped system calls.

**I wouldn't build it.**

- It's a second kernel build and a second leaf per architecture. Entry, page tables, flushes and interrupts would no longer be tested by the soft lane, and that testing is half its value.
- Its gain is the kernel's share of the cost. The kernel window takes most of that for a few hundred lines.
- Address spaces, stacks and faults would work differently, so its bugs would be its own.

**What would change my mind:** after steps 1 to 4, soft is still more than 10 times slower than native on ordinary compute. Then the native-user variant is the only thing that helps, and it's a product decision. The trait doesn't rule it out: `enter_user` is already the only door.

### What's reused

| Piece | From | Change | Confidence |
|---|---|---|---|
| Decoders, instruction semantics, emitters | `softcpu-x86`; `softcpu-aarch64` | drop hand-off and tenure; add the steps above | high that it's correct on one CPU; medium on x86 in parallel (#3724 is unexplained); **low on arm64 in parallel** |
| Code arena | `carrick-host-jit` | none | high |
| Soft TLB, block cache | `carrick-softmmu` | cut extents, placement and `arbiter.rs`; new cache key | medium |
| Cross-CPU request and acknowledge | `softmmu/src/retirement.rs` and the two core files it uses | keep; make the code-page wait park, not spin (`walker.rs:1214-1234`) | medium-high; it has loom models |
| Local APIC | `softcpu-x86/src/apic.rs` | add x2APIC; drop the timer grace rule | medium |
| GIC CPU interface | `softcpu-aarch64/src/gic.rs` | add the distributor and redistributor registers the kernel programs, and shared interrupts | medium |

---

## 5. Boot and image format

**One ELF file per architecture,** ordinary and unstripped, built by a `carrick-kernel-image` crate and embedded with `include_bytes!`. Cargo rebuilds it when its sources change, so a stale image isn't possible in our own tree. An embedder may pass its own file instead.

```rust
// carrick-boot: no_std. The only crate that both sides compile.
pub const PROTOCOL: u32 = 1;

/// ELF note, owner "carrick". Read from the image before anything is loaded.
#[repr(C)]
pub struct ImageNote {
    pub protocol: u32,
    pub machine: u16,                       // ELF machine number, checked again
    pub entry_regs: [(RegId, u64); 12],     // what the first instruction expects to find
}

/// Written by the monitor into the first page of free RAM.
#[repr(C)]
pub struct BootRecord {
    pub protocol: u32,
    pub bytes: u32,
    pub cpus: u32,
    pub fresh_is_zero: u32,     // untouched RAM reads as zero
    pub ram_base: u64,
    pub ram_len: u64,
    pub free_base: u64,         // first byte the loader didn't use
    pub counter_hz: u64,
    pub channel: u64,           // the host interface's queues; that design owns the contents
    pub crash: u64,             // CrashRecord, one per CPU
    pub trace: u64,             // trace rings
    pub seed: [u8; 32],
}
const _: () = assert!(size_of::<BootRecord>() == 104 && PROTOCOL == 1);
```

**Starting it, step by step**

1. Read the note. Refuse a different `PROTOCOL` or machine, naming both numbers.
2. Copy the load segments to their fixed physical addresses at the bottom of RAM.
3. Write the boot record, then the seed.
4. Bind each CPU with the note's registers, plus the record's address and the CPU's number in the first two argument registers.
5. Every CPU enters at the same address at the same time. CPU 0 initialises; the others wait for its flag, then set up themselves. There's no firmware protocol for starting CPUs.

**The image brings its own first page tables,** laid out by the assembler, and the note gives the register values that switch them on. So the monitor knows nothing about page tables, and entry is always with translation on. That avoids a real trap on arm64, where code running with translation off can miss data that the loader wrote through its cache.

**Versions.** One number, compared for equality. Kernel and monitor ship together, so there's no compatibility range to manage. The assertion beside the struct names both its size and the number, so changing the layout fails to compile until someone edits the line that holds the version. The old tree folded a hash over every shared record (`carrick-core-abi/src/shared_layout.rs:34-66`). It needed that because host and guest shared dozens of live structures. This design shares the boot record, the queues, the crash record and the trace.

**The doorbell** is an `OUT` to one port on x86, and a store to one unmapped address on arm64. HVF's own hypercall is about 0.07 µs cheaper (`2026-09-22-el1-kernel-design.md:12-13`). But a guest hypercall doesn't reach the monitor under KVM (`docs/design/soft-aarch64-carrier.md:125-127`), and one image shouldn't need two doorbells. A second port or address means halt.

**The kernel programs its own interrupt controller.** On arm64 it writes the GIC's registers as any guest would. The alternative is a copy of that setup in each backend. libkrun, which drives the same Apple controller, leaves it to its guest too (`2026-09-24-el1-increment1a-hv-gic.md:90-121`).

---

## 6. Memory ownership

**The guest kernel owns every frame. The host owns one mapping.**

- `create` reserves the maximum size once, aligned to 2 MiB, and gives it to the hypervisor as one slot. The backend allocates it, not the embedder, because some hypervisors insist on owning guest RAM (section 7, FreeBSD). The embedder sets the limit.
- **It grows by being touched.** The host kernel backs a page on first use, with no exit to us. Apple's framework is relied on for the same thing today, though that was never measured on its own (`docs/perf-results/2026-08-07-microvmm-syscall-tax.md:219-223`).
- **It shrinks by request.** The kernel sends a "give back" request naming a free block, and the monitor tells the host OS that the contents don't matter.

| State of a block | Event | Next | Owner |
|---|---|---|---|
| **Untouched** (above the high-water mark, known zero) | first allocation | **In use** | guest allocator |
| **In use** | freed | **Free** | whoever holds the frame |
| **Free** | allocated | **In use**, after zeroing | guest allocator |
| **Free** | the kernel decides to shrink | **Leaving** | moved into the request; nobody can allocate it |
| **Leaving** | the completion arrives | **Cold**: contents unknown | guest allocator |
| **Cold** | allocated | **In use**, after zeroing | guest allocator |

**Leaving** exists because the host's "forget this" would otherwise race with a new owner's first write. Cold blocks are always zeroed, so nothing depends on how each host treats discarded pages.

### How the host touches guest bytes

```rust
/// The whole of guest RAM. The mapping never changes while this exists.
pub struct GuestRam { base: NonNull<u8>, gpa: Gpa, len: u64, on_write: Option<Box<dyn CodeWatch>> }

impl GuestRam {
    /// One bounds check. The answer can't go stale.
    pub fn readable(&self, at: Gpa, len: u32) -> Result<ReadSpan<'_>, OutsideRam>;
    pub fn writable(&self, at: Gpa, len: u32) -> Result<WriteSpan<'_>, OutsideRam>;
}

/// Bytes that a program may be changing right now. No method returns a
/// reference to them, so nothing can be checked in place and then used.
impl ReadSpan<'_> {
    pub fn copy_to(&self, out: &mut [u8]);
    pub fn read<T: Pod>(&self) -> T;             // one copy
    pub fn as_iovec(&self) -> RawIoVec;          // for a host system call
}
impl WriteSpan<'_> {
    pub fn copy_from(&mut self, src: &[u8]);
    pub fn as_iovec(&mut self) -> RawIoVec;
    pub fn wrote(self, n: u32);                  // reports the range to the soft CPU
}
impl Drop for WriteSpan<'_> { /* not told how much: reports all of it */ }
```

| Hole | What closes it |
|---|---|
| The address is checked, then the mapping changes | The mapping can't change |
| A value is checked, then the program changes it | Requests, paths and socket addresses are copied out once and parsed from the copy. The span types offer nothing else. |
| The frame is reused while the host still writes to it | The kernel moves a reference to each frame into the request. Only the completion gives it back, even if the process has died. |
| The program unmaps the buffer during a read | The data lands in the old frame, which is then freed. Native Linux does the same. |
| The host writes over code the soft CPU has translated | `wrote`, or the drop |
| The machine is torn down with a request in flight | `GuestRam` is reference-counted, and each request holds it. RAM goes last. |

**The host never sees a guest virtual address** and never walks a guest page table. The old host did both, and also copied frames for copy-on-write; at 185 µs per page that was 47 times native (#3099). Bytes in a file or socket buffer may still change while the host copies them. That's the program racing itself, as on native Linux.

---

## 7. Room for later

**Virtualization for guests.** A program with `/dev/kvm` needs the kernel to run a nested VM. Hardware offers this on some hosts: `hv_vm_config_set_el2_enabled` on Apple, nested KVM on Linux. *Don't rule out:* the arm64 kernel must be able to run at EL2, so the leaf must read its level at boot and never assume EL1. The leaf must not use x86's virtualization controls for itself. The frame allocator must hand out frames for a second level of tables. On soft, a nested guest would be one more translation regime.

**Device passthrough.** A device reads and writes guest-physical addresses directly. One flat, unmoving mapping is exactly what an IOMMU wants. *Don't rule out:* device memory in the address map, so keep the guest-physical range above RAM reserved, and give `Pte` a device memory type from the start. `interrupt(cpu)` would need a companion that names a line. Passthrough pins all RAM, so growing by touch and giving back are off for that machine.

**Snapshots.** Don't save hypervisor state. Ask the guest to suspend: each CPU stores its own registers in RAM and halts, and RAM *is* the snapshot. Resuming is a boot whose record says "resume". It then works across backends, even from KVM to soft. *Don't rule out:* host requests must be able to finish or be reissued, no guest state may live only in the monitor, and the kernel must accept that time has jumped.

**Windows hosts.** The Windows Hypervisor Platform has the same shape: map RAM, run a CPU on a thread, cancel a run, in-kernel APIC, doorbell events. **Inferred** from its public API; nothing was tried. *Don't rule out:* no Unix types in neutral traits. There are none in section 1.

**FreeBSD hosts.** bhyve allocates guest RAM itself and maps it into the host process, never the reverse (`docs/bhyve-shared-memory.md`, "Two rejected approaches"). That's why `create` returns RAM, instead of accepting it. `HLT` exits to the monitor there (`carrick-vmm-bhyve/src/vmm_x86.rs:80`), so that adapter would park the thread itself, inside `run`.

**x86-64 programs on a Mac.** Rosetta needs x86 memory order, a CPU mode set per thread. Apple's documentation ("Accelerating the performance of Rosetta") describes a guest kernel switching it on each thread switch, under its higher-level framework. Whether plain HVF lets the guest do so is unmeasured. *Don't rule out:* it would be one field in `Extra`. If only the host can set it, the whole machine must run in that mode.

---

## 8. Debugging from the first day

**Trace ring, always on.** Each CPU has its own ring of 2,048 events in RAM. An event is 32 bytes: time, event number, thread, two values. Writing one takes a relaxed increment and four stores, with no lock and no exit. The event number is written last, so a reader can tell a torn entry. The host can read the rings while the guest runs, and they survive a crash. Event names come from one Rust enum, compiled into the kernel and the reader. Ten events are enough to start: enter user, leave user, switch, wake, idle, flush sent, flush done, request sent, completion seen, fatal.

**Crash capture.** A kernel fatal error writes its reason, registers and stack pointer to its `CrashRecord`, then halts. The monitor kicks the other CPUs and collects registers from each that answers within a second. One that doesn't is written down as *not responding*, with its last trace events; the old Mac experiments say to expect this. The result is a standard ELF core: touched RAM, one register note per CPU, rings included. `lldb` or `gdb` opens it with the unstripped kernel. A panic in the monitor does the same.

**Live attach.** A gdb remote server in the monitor, built on the `gdbstub` crate (MIT or Apache-2.0). It uses `kick`, `registers` and `set_debug`, so it works on every backend, and `lldb` speaks the same protocol. A stopped CPU may be anywhere in the kernel, even holding a lock. That's safe, because the only thing the monitor can do next is resume it.

**Deterministic replay on the soft CPU: yes, it's cheap, and it's the best race finder we'd have.** One host thread runs all the soft CPUs in turn. The switch points come from a seeded random generator, counted in blocks. The clock is the number of blocks run. If every CPU is idle, the clock jumps to the next alarm, so sleeps take no time.

- The only inputs from outside are the seed, host completions and host writes to RAM. Recording those makes a run repeatable exactly.
- A failure prints its seed. The same seed gives the same failure, with a debugger attached if wanted.
- It needs the control word and block counts, which exist, plus a scheduler and a log: about 600 lines (inferred).
- **What it can't find:** bugs that need real weak memory ordering, since only one CPU runs at a time. Those stay with the model checker and the parallel runs.

---

## 9. The hard interleavings, by name

| Name | What happens | Why it's safe |
|---|---|---|
| **Kick before the first run** | `kick` arrives before `bind` finishes | It's a flag; the first `run` returns at once. HVF does this itself (facts 1a, 1e). |
| **Kick against an exit** | the CPU is leaving anyway | It's owed to the next `run`. On HVF, 2,000 of 2,000 were (fact 1d). |
| **Kick in the kernel's critical section** | a CPU stops while holding a lock | The register state stays in the CPU, and the only next step is resuming it. No host code ever takes a guest lock. |
| **Wake against sleep** | a wake lands between the last check and `HLT` or `WFI` | The check runs with interrupts masked. The interrupt stays pending and ends the sleep at once. x86 uses `STI; HLT`, which can't be split. |
| **Wake against user entry** | the same, on the way to user mode | The same check. The interrupt fires on the first user instruction. |
| **Two wakers** | both find work for a sleeping CPU | The first turns `pending` non-zero and interrupts. The second sees that and doesn't. The CPU takes both bits in one swap. If the host deschedules the first waker between its two steps, the wake is late, not lost. |
| **Alarm in the past** | the deadline passes while it's being set | Both timers fire at once for a past deadline. |
| **Two editors flush each other** | each waits for the other's answer | Both wait with interrupts on, so both answer. |
| **Flush against activation** | section 3 | `next` is published before the generation is read. |
| **Flush target spins on the editor's lock** | the old five-second death | Spinning never masks interrupts. |
| **Two threads break one copy-on-write page** | the second faults in the absent gap | It waits for the space's lock, then retries. |
| **Interrupt before the controller is on** | the host completes something during boot | It may be dropped. The kernel enables the controller first, *then* empties the queue once. KVM reports "blocked", which isn't an error. |
| **Completion against a sleeping CPU** | the reply lands as the CPU drains its ring for the last time | The host interface's protocol, with a full fence on each side. If the host raises the interrupt, `idle` returns. |
| **Fork child's thread runs too early** | a CPU picks up a thread whose registers aren't saved | `after_switch` publishes it, from the next thread. |
| **Code page against an old write entry** | section 4, **Arming** | Translation waits for every running CPU. |
| **Halt while another CPU rings** | the machine is stopping | The bell rings; nobody acts on it. Requests hold RAM until they end. |

The first seven and the flush rows should be model-checked before they're trusted. The old checker's explorer can do that (reuse.md 2.6).

---

## 10. The three riskiest guesses

**1. The soft CPU can run arm64 in parallel correctly, at about five times native.**
*Prototype:* the existing arm64 engine over flat RAM, with native exclusives, the kernel window, waiting `DSB` and the control word. Four CPU threads run a bare test image with no kernel. *It must show:* the standard two-thread ordering tests give the same set of results as native; a lock-free stack built on `LDXR`/`STXR` survives reuse of nodes; an unmap is never seen late; a rewritten page never runs stale after its barrier; and a big-integer loop and a memory-copy loop each run within five times native. *Size:* about 2,500 changed or new lines, 600 of them the test image, on an arm64 Linux host. *If it fails on speed,* reconsider native user code. *If it fails on correctness,* the first proof has no soft arm64.

**2. On a Mac, a host-raised interrupt reliably wakes an idle CPU, and a kick always works.**
The timer and another CPU's interrupt are known to end `WFI` without an exit (`el1-kernel.md:785-792`). A *host-raised* one isn't: the old experiment never got `hv_gic_set_spi` to arrive, and one CPU ignored `hv_vcpus_exit` (`:141-144`). libkrun relies on the first, with the guest programming the controller, which is what I propose. *Prototype:* eight CPUs in a bare guest that sets up its own controller; a million host interrupts at random moments around `WFI`, with kicks mixed in; count every one. *Size:* about 500 lines in the existing `hvf_adapter_facts` harness, on a signed Mac. *If the interrupt fails:* `interrupt` becomes a kick that the CPU's own thread turns into a pending interrupt, which the old tree already does (`carrick-vmm-hvf/src/gic.rs`, `arm_resched`). That costs about a microsecond and changes nothing outside the adapter. *If the unresponsive CPU returns,* a Mac needs a rule for when to declare a machine dead.

**3. One flat mapping can grow and shrink cheaply on both hypervisors.**
*Prototype:* a bare guest touches 8 GiB densely, then sparsely. It gives half back while other CPUs run, then touches it again. Measure exits, time per 2 MiB, and the host's resident memory. *It must show:* no exits; one fault per 2 MiB when dense; memory returned within a second; no stale or lost bytes. *Size:* about 300 lines per host, on nested KVM and on a Mac. On KVM, giving back works but the re-touch is slow (`carrick-x86-cpl0-host/src/carrier_memory.rs:2673-2690`). On a Mac I found no evidence either way. *If a Mac won't give memory back* through a live mapping, the adapter unmaps and remaps that block inside the request. That's safe, because nobody owns a Leaving block.

*Also watched, not a guess to settle now:* a flush waits for the slowest CPU. If the host has descheduled that thread, the wait is as long as the host takes. Measure it once the stress test runs with more CPUs than cores.

**What to build first:** a bare image that uses only the `Arch` trait and runs four CPUs through entry, faults, flushes, wakes, alarms and idle on all four backends. All three prototypes are pieces of it, and it stays as the acceptance test for a new backend.

---

## 11. The choices, and what would change my mind

| Choice | Rejected | Why | I'd switch if |
|---|---|---|---|
| CPUs fixed at start | add and remove as load changes | HVF forbids it, KVM can't destroy one, and an idle CPU is a sleeping thread | idle CPUs cost real host time |
| Doorbell and idle handled inside the backend | return them from `run` | every backend can, and returning them invites policy into the monitor | a backend needs a decision only the monitor can make |
| Doorbell is an exit on the CPU's own thread | KVM signals an eventfd without returning to us | it's what `host.md` asks for: the host reads the outbox while that CPU is stopped, so one direction needs no lock-free protocol. It behaves the same everywhere. | the exit shows up as a real share of a cached-miss read on KVM |
| One flat RAM mapping | slots added on demand | slots save address space, not memory. They cost a lookup on each host access, and an ordering rule on every backend (reuse.md section 4). Most of the old Mac backend existed to manage them. | prototype 3 fails on both hosts |
| Handlers only set bits | run the scheduler from the interrupt | then every shared lock masks interrupts, which produced the flush deadlock | wake latency in long kernel calls shows up in a real workload |
| `enter_user` returns | assembly calls into the kernel | one plain Rust loop, testable on a host with a fake `Arch` | saving the extra registers is more than a few percent of a system call |
| Absent-first page changes on both | overwrite in place on x86 | one rule, and the flush is needed anyway | a single-threaded copy-on-write loop is measurably slower |
| Address-space ids for life | rollover by generation | 65,535 is plenty, and rollover adds a race | somebody needs more live processes |
| The kernel programs the GIC | each backend does | one copy instead of three | prototype 2 shows Apple's needs host-side setup |
| Same image on soft | native kernel, translated user code | section 4 | section 4 |
| One version number | layout hash | few shared structures, shipped together | an embedder needs to mix versions |

---

## 12. Contracts with the neighbours

`core.md` and `host.md` appeared while I was finishing. I've checked this design against both.

**Kernel core: one open conflict, the rest fits**

> **Conflict: are interrupts on while the kernel runs?** `core.md` M2 masks them everywhere except in user mode, in idle and in short windows. I leave them on, and make handlers do nothing but set a bit. Both are correct. The difference is the x86 TLB flush. With interrupts on, a CPU in the kernel answers in about 2 µs, so the asker can spin. With them masked, the answer waits for the next window (`core.md` estimates up to 50 µs), so the asker has to sleep and be woken, and must never hold a spinlock while it waits.
>
> **I recommend on.** Nothing is lost: a handler still never runs core code inside a critical section, because it never runs core code. **To settle it:** time one copy-on-write break with a peer busy in the kernel, both ways, on the bare image. If the core keeps its rule, my `Flush` must report *which CPUs still owe*, as their M8 asks, instead of offering `wait`.

| # | Assumption | In `core.md` |
|---|---|---|
| K1 | Each kernel thread has its own stack, and blocks by switching away | agrees (M1) |
| K2 | You act on `pending` before user mode, after idle, and in long loops. Nothing calls you from an interrupt. | their sticky `kick` is my `wake` (M3); see the conflict |
| K3 | An idle CPU calls `activate_kernel()` first | not mentioned: **please confirm** |
| K4 | A live leaf's frame never changes without absent, flush and wait. Frames and table pages are freed only afterwards. | agrees; their `Flush` owns the pages |
| K5 | A user copy that faults returns to you. You repair it in thread context and try again. | not stated: **please confirm** |
| K6 | A space is destroyed only when no CPU has it active | agrees |
| K7 | Registers for system calls, signal frames and the vDSO live in a personality-and-architecture crate, over `Regs` and `Extra` | fits (M7) |
| K8 | Kernel mappings are fixed after boot, except for stack slots, which come and go | fits; a slot that goes is flushed on every CPU, and the stacks also have guard pages |

**Host interface: fits**

| # | Assumption | In `host.md` |
|---|---|---|
| H1 | The outbox count is in RAM; the doorbell carries nothing. `Bell::ring` runs on the CPU's thread. | their M1, apart from where the count lives |
| H2 | `interrupt(cpu)` may be called from any thread, merges, and ends an idle sleep | their M2 |
| H3 | Requests name guest-physical ranges, pinned by the kernel. You reach them only through spans, which report writes. | their K4 and M8 |
| H4 | Your machine requests include *give back this block*, and your events include *memory is short* | **please confirm** |
| H5 | You drain the completion ring from the kernel's `pending` check, not from the handler | they allow either |
| H6 | At teardown, each request holds RAM until it ends | their M3 |

Their M4 asked for confirmation: yes, no backend installs a signal handler. KVM uses `KVM_SET_SIGNAL_MASK`, and the API document supports it (section 1).

**Reuse.** Your RAM type and mine are the same idea; let's use one. I differ from your section 7 in two places. LSE is required and advertised everywhere, which settles your item 5. The x86 kernel uses x2APIC, so the soft APIC must learn it (your item 7).

**Lessons.** Please keep native results for: a two-CPU flush storm, lost wake around idle, alarm against wake, and self-modifying code across two CPUs.

---

## 13. Where I'd question the charter

I've designed within it. Three wordings need the owner:

1. **"A soft CPU where the host has no virtualization"** holds only when guest and host share an instruction set, and only on Linux. An x86-64 server can't run arm64 programs. #3856 records a ruling to change that. The notes I have say it was then deferred. The charter should say which.
2. **"An embedder supplies memory"** should read "sets the memory limit". Accepting an embedder's own allocation rules out bhyve, and risks the flat mapping.
3. **"Hardware and soft are equals"** is true for behaviour, not for speed. I'd write a target down, such as five times native on compute, and treat a miss as a bug.

KVM on arm64 is designed here, but we have no machine to prove it on. The arm64 hardware half of the first proof is a Mac.

## 14. Left out on purpose

Adding CPUs or RAM to a running machine. Huge pages for user memory. PCID. `SYSRET`. SVE, SME, AVX-512 and AMX, which are hidden from programs. Pointer authentication, whose instructions do nothing when it's off. 32-bit programs. Steal-time hints. Macs or Windows as soft hosts. Mitigations against a guest reading its own kernel's memory by speculation. The last one is a security decision, and nobody has reviewed this design for security.

//! VM-free CPL0 + CPL3 x86_64 machine harness (`SoftMachine`) over [`SoftCpu`] and [`SoftMmuMemory`].
//!
//! Connects user-mode `SYSCALL`, CPL0 privileged instructions (`WRMSR`/`RDMSR`, `LGDT`/`LIDT`/`LTR`,
//! `SWAPGS`, `SYSRET`/`IRETQ`, `MOV CR`/`DR`, `INVLPG`, `HLT`, `CPUID`), 64-bit `IDT` exception
//! and software-interrupt delivery (with `TSS` `RSP0`/`IST` stack switching and `#DF` / triple-fault
//! escalation), and Ring-0 port I/O exits so CPL0 kernels (including `carrick-x86-cpl0-fixture`)
//! execute deterministically without `/dev/kvm`.

use carrick_wire::wrong;
use std::num::NonZeroU64;
use std::sync::Arc;
use std::time::Duration;

use crate::apic::{ApicCluster, ApicNode, BLOCK_TSC_FOLD_BLOCKS, MonotonicTscClock, TscClock};
use crate::context::{SoftCpuContext, SoftSegment, X86Exception, X86ExceptionVector, reg};
use crate::cpu::{SoftCpu, SoftCpuExit, SoftCpuNewError};
use crate::cpuid::CpuidAuthority;
use crate::decode::SensitiveOp;
use crate::emit::EmitError;
use crate::mmu::{SoftMmuMemory, is_canonical_va, read_system_bytes, write_idt_stack_frame};
use crate::segment::{Selector, load_segment_descriptor};

const RFLAGS_TF: u64 = 1 << 8;
const RFLAGS_IF: u64 = 1 << 9;
const RFLAGS_NT: u64 = 1 << 14;
const RFLAGS_RF: u64 = 1 << 16;
const RFLAGS_VM: u64 = 1 << 17;

/// Host-observable machine exit returned by [`SoftMachine::step`] and [`SoftMachine::run`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SoftMachineExit {
    /// Guest CPL0 executed `HLT` (`ctx.rip` points at `next_rip`, `ctx.halted == true`).
    Hlt { rip: u64, next_rip: u64 },
    /// Guest CPL0 executed `OUT` (`ctx.rip` is already advanced to `next_rip`, matching KVM PIO exit completion).
    IoOut {
        rip: u64,
        next_rip: u64,
        port: u16,
        size: u8,
        value: u32,
    },
    /// Guest CPL0 executed `IN` (`ctx.rip` is advanced to `next_rip`; call [`SoftMachine::complete_io_in`] to deposit `AL`/`AX`/`EAX`).
    IoIn {
        rip: u64,
        next_rip: u64,
        port: u16,
        size: u8,
    },
    /// An unemulated sensitive instruction (`INVD`, `WBINVD`, `MOV segreg`, etc.) exited at CPL0.
    UnhandledSensitive {
        rip: u64,
        next_rip: u64,
        op: SensitiveOp,
    },
    /// Escalated exception faulted while delivering `#DF` (or `IDTR` was unmapped/empty).
    TripleFault { last_exception: X86Exception },
    /// `SoftMachine::run` exhausted `max_steps` basic blocks without hitting a terminal exit.
    StepBudgetExhausted { steps: usize, rip: u64 },
}

/// Self-contained 64-bit x86 (`CPL0` + `CPL3`) virtual machine pairing [`SoftCpu`] with `M: SoftMmuMemory`.
pub struct SoftMachine<M: SoftMmuMemory> {
    cpu: SoftCpu,
    mem: M,
    hlt_wait_timeout: Option<Duration>,
    wait_for_armed_timer: bool,
}

impl<M: SoftMmuMemory> SoftMachine<M> {
    /// Create a [`SoftMachine`] seated in `mem.extents()` with `cpuid`.
    pub fn new(mem: M, cpuid: Box<dyn CpuidAuthority>) -> Result<Self, SoftCpuNewError> {
        let cpu = mem.with_extents(|extents| SoftCpu::with_cpuid_view(extents, cpuid))?;
        Ok(Self {
            cpu,
            mem,
            hlt_wait_timeout: None,
            wait_for_armed_timer: false,
        })
    }

    /// Construct a [`SoftMachine`] from an existing [`SoftCpu`] and `mem`.
    #[must_use]
    pub fn from_parts(cpu: SoftCpu, mem: M) -> Self {
        Self {
            cpu,
            mem,
            hlt_wait_timeout: None,
            wait_for_armed_timer: false,
        }
    }

    /// Split into the underlying `(SoftCpu, M)`.
    #[must_use]
    pub fn into_parts(self) -> (SoftCpu, M) {
        (self.cpu, self.mem)
    }

    #[must_use]
    pub fn cpu(&self) -> &SoftCpu {
        &self.cpu
    }

    pub fn cpu_mut(&mut self) -> &mut SoftCpu {
        &mut self.cpu
    }

    #[must_use]
    pub fn mem(&self) -> &M {
        &self.mem
    }

    pub fn mem_mut(&mut self) -> &mut M {
        &mut self.mem
    }

    /// Borrow the CPU and its memory together, e.g. for a stopped
    /// [`crate::read_guest_bytes`] through the CPU's translation state.
    pub fn parts_mut(&mut self) -> (&mut SoftCpu, &mut M) {
        (&mut self.cpu, &mut self.mem)
    }

    #[must_use]
    pub fn context(&self) -> &SoftCpuContext {
        self.cpu.context()
    }

    pub fn context_mut(&mut self) -> &mut SoftCpuContext {
        self.cpu.context_mut()
    }

    /// Attach an injectable [`TscClock`] for `RDTSC` and APIC timer deadlines.
    pub fn set_clock(&mut self, clock: Arc<dyn TscClock>) {
        self.cpu.set_clock(clock);
        self.wait_for_armed_timer = false;
    }

    /// Attach a [`TscClock`] while keeping `HLT` parked until an armed timer or kick.
    pub fn set_clock_with_timer_wait(&mut self, clock: Arc<dyn TscClock>) {
        self.cpu.set_clock(clock);
        self.wait_for_armed_timer = true;
    }

    /// Start a host-monotonic TSC with a floor of `ticks_per_block` per executed block.
    /// An interruptible HLT uses the host deadline of any timer that can wake this vCPU.
    pub fn set_block_tsc_clock(&mut self, ticks_per_block: NonZeroU64) {
        self.set_shared_block_tsc_clock(Arc::new(MonotonicTscClock::with_block_floor(
            0,
            ticks_per_block.get(),
        )));
    }

    /// Share a host-monotonic block-floor TSC across sibling vCPUs.
    pub fn set_shared_block_tsc_clock(&mut self, clock: Arc<MonotonicTscClock>) {
        self.set_clock(clock);
        self.wait_for_armed_timer = true;
    }

    /// Attach this machine's local APIC to `cluster` for cross-vCPU `ICR` IPI routing.
    pub fn attach_apic_cluster(&mut self, cluster: Arc<ApicCluster>) {
        self.cpu.attach_apic_cluster(cluster);
    }

    /// Shared local APIC node handle for external interrupt injection and `HLT` kick signaling.
    #[must_use]
    pub fn apic_node(&self) -> Arc<ApicNode> {
        self.cpu.apic_node()
    }

    /// Inject a fixed external interrupt `vector` into this machine's local APIC `IRR`.
    pub fn inject_interrupt(&mut self, vector: u8) {
        self.cpu.inject_interrupt(vector);
    }

    /// Poll the local APIC timer against the current TSC, latching its LVT vector into `IRR` on expiry.
    pub fn poll_apic_timer(&mut self) -> bool {
        self.cpu.poll_apic_timer()
    }

    /// Configure the maximum bounded wait duration when `HLT` executes with no immediately
    /// deliverable local APIC interrupt. When `None` (the default), `HLT` exits immediately
    /// unless an APIC interrupt or expired timer is already pending. A machine configured
    /// with [`Self::set_block_tsc_clock`] still waits for a timer that can wake it.
    pub fn set_hlt_wait_timeout(&mut self, timeout: Option<Duration>) {
        self.hlt_wait_timeout = timeout;
    }

    /// Returns the configured bounded wait timeout for `HLT`.
    #[must_use]
    pub const fn hlt_wait_timeout(&self) -> Option<Duration> {
        self.hlt_wait_timeout
    }

    /// Deposit the input value for a preceding [`SoftMachineExit::IoIn`] into `AL`/`AX`/`EAX`.
    pub fn complete_io_in(&mut self, size: u8, value: u32) {
        let rax = &mut self.cpu.context_mut().gpr[reg::RAX];
        match size {
            1 => *rax = (*rax & !0xff) | u64::from(value & 0xff),
            2 => *rax = (*rax & !0xffff) | u64::from(value & 0xffff),
            _ => *rax = u64::from(value),
        }
    }

    /// Execute one basic block and resolve internal architectural transitions (`SYSCALL`,
    /// 64-bit `IDT` exception/interrupt delivery, local APIC timer/IPI recognition, and `HLT` wake).
    /// Returns `Ok(None)` when guest execution continues inside the machine, or `Ok(Some(exit))`
    /// on a host-visible exit (`HLT`, PIO, triple fault).
    pub fn step(&mut self) -> Result<Option<SoftMachineExit>, EmitError> {
        self.step_with_kick(&|| false)
    }

    /// Like [`Self::step`], but returns from an HLT wait on a host kick.
    /// The caller publishes the kick predicate before notifying the APIC node.
    ///
    /// Parks the CPU's invalidation seat on return. A loop of blocks should use
    /// [`Self::running`] (or [`Self::run`]) so block entry costs own-line loads
    /// only instead of entering and parking the seat per block.
    pub fn step_with_kick(
        &mut self,
        host_kicked: &dyn Fn() -> bool,
    ) -> Result<Option<SoftMachineExit>, EmitError> {
        self.running().step_with_kick(host_kicked)
    }

    /// Enter a multi-block execution session that keeps the CPU's invalidation
    /// seat running across blocks and parks it on drop or before blocking in `HLT`.
    pub fn running(&mut self) -> RunningMachine<'_, M> {
        RunningMachine { machine: self }
    }

    /// Run up to `max_steps` basic blocks until a [`SoftMachineExit`] occurs.
    pub fn run(&mut self, max_steps: usize) -> Result<SoftMachineExit, EmitError> {
        self.cpu.context().whole()?;
        let mut session = self.running();
        for _ in 0..max_steps {
            if let Some(exit) = session.step_with_kick(&|| false)? {
                return Ok(exit);
            }
        }
        let rip = session.context().rip;
        Ok(SoftMachineExit::StepBudgetExhausted {
            steps: max_steps,
            rip,
        })
    }
}

impl<M: SoftMmuMemory> carrick_soft::GuardedCpu for SoftMachine<M> {
    #[cold]
    #[inline(never)]
    fn break_on_panic(&mut self) {
        self.cpu.context_mut().break_from_panic();
    }
}

/// Multi-block execution session over [`SoftMachine`]; keeps the CPU's
/// invalidation seat entered across blocks and parks it on drop or before
/// blocking in `HLT`.
pub struct RunningMachine<'a, M: SoftMmuMemory> {
    machine: &'a mut SoftMachine<M>,
}

impl<M: SoftMmuMemory> RunningMachine<'_, M> {
    #[must_use]
    pub fn context(&self) -> &SoftCpuContext {
        self.machine.cpu.context()
    }

    /// Inject a fixed external interrupt `vector` into this machine's local APIC `IRR`.
    pub fn inject_interrupt(&mut self, vector: u8) {
        self.machine.cpu.inject_interrupt(vector);
    }

    /// Execute one basic block within this running session.
    pub fn step_with_kick(
        &mut self,
        host_kicked: &dyn Fn() -> bool,
    ) -> Result<Option<SoftMachineExit>, EmitError> {
        self.run_chain(1, host_kicked, |_, _| {})
            .map(|launch| launch.exit)
    }

    /// One launch: poll the timer and recognise a pending interrupt, then run
    /// up to `budget` blocks, following each block's plain control flow to
    /// its successor without returning here (#3644).
    ///
    /// If there is a kick already, it does nothing at all.
    ///
    /// The chain ends, and the next launch polls again, as soon as any of
    /// these holds after a block:
    ///
    /// - `budget` blocks ran (the caller bounds it by
    ///   [`carrick_soft::block_cache::CHAIN_QUANTUM`], so an armed timer
    ///   is polled at least that often);
    /// - `host_kicked` reports a kick, or the CPU would recognize a request
    ///   in `IRR` (an IPI, an injected interrupt or an expired timer) with
    ///   `IF` set and above `PPR`: both are read before every successor, so
    ///   neither waits for the budget. A request `IF` or `PPR` holds back
    ///   does not end the chain (#3828, `interrupt_recognizable`);
    /// - the block did not end in plain control flow: a syscall, a sensitive
    ///   instruction (`MOV CR3`, `WRMSR`, `STI`, `IRETQ`, `HLT`, ...), a
    ///   restart, a fault, or any exit other than `Continue`. Plain control
    ///   flow is a near jump, call or return, which cannot change the
    ///   privilege level, the address-space root or the interrupt flag.
    ///
    /// Every block entry inside the chain is still the invalidation safe
    /// point and still validates the block it enters, so a retirement, a TLB
    /// flush or a write to code is honoured by the very next block.
    ///
    /// # TSC floor publication bound
    ///
    /// The launch counts each block as it retires in a local, and stores the
    /// vCPU's running total into its own `MsrFile`: a private store, not a call
    /// on the shared [`TscClock`]. The blocks not yet published are folded into
    /// the clock ([`TscClock::account_blocks`]):
    ///
    /// - every [`crate::BLOCK_TSC_FOLD_BLOCKS`] blocks, mid-chain if need be,
    ///   so the shared floor trails a running vCPU by fewer than that whatever
    ///   `budget` is;
    /// - before every counter value the guest can see (`RDTSC`, `IA32_TSC`
    ///   read or written, a local APIC register access, which is also where a
    ///   timer's deadline is computed), so a read in a later block of the same
    ///   chain includes every block the chain retired before it;
    /// - when the vCPU's timer fires, before it halts, and when it leaves its
    ///   block loop ([`RunningMachine`]'s drop).
    ///
    /// Guest-visible time stays monotonic per CPU and across CPUs (#3703).
    ///
    /// `retired(start, next)` is called for each block the chain follows past
    /// (not for the last one, whose start is [`ChainedLaunch::last_rip`]).
    pub fn run_chain(
        &mut self,
        budget: u64,
        host_kicked: &dyn Fn() -> bool,
        mut retired: impl FnMut(u64, u64),
    ) -> Result<ChainedLaunch, EmitError> {
        self.machine.cpu.context().whole()?;
        carrick_soft::guard_panic(self.machine, |machine| {
            let head_rip = machine.cpu.context().rip;
            // This comes before an interrupt is delivered, too: whoever kicks wants the CPU as it is.
            if !wrong!(KickWaitsForABlock) && host_kicked() {
                return Ok(ChainedLaunch {
                    blocks: 0,
                    last_rip: head_rip,
                    exit: None,
                });
            }
            let _ = machine.cpu.poll_apic_timer();

            let ctx = machine.cpu.context();
            // IRR still latches at the deadline. Apply the grace only at CPU recognition
            // in CPL3. CPL0 and HLT must handle a ready timer at the usual boundary.
            let bypass_timer_grace = ctx.cpl != 3 || ctx.halted;
            if (ctx.rflags & RFLAGS_IF) != 0
                && !ctx.interrupt_shadow
                && let Some(vector) = machine
                    .cpu
                    .context_mut()
                    .accept_eligible_apic_interrupt(bypass_timer_grace)
            {
                machine.cpu.context_mut().halted = false;
                let _ = machine.cpu.apic_node().take_kick();
                if let Some(exit) =
                    deliver_external_interrupt(machine.cpu.context_mut(), &mut machine.mem, vector)
                {
                    return Ok(ChainedLaunch::unchained(head_rip, Some(exit)));
                }
            }

            if machine.cpu.context().halted {
                let next_rip = machine.cpu.context().rip;
                let rip = machine.cpu.context().halted_rip;
                return Ok(ChainedLaunch::unchained(
                    head_rip,
                    handle_cpu_exit(
                        &mut machine.cpu,
                        &mut machine.mem,
                        SoftCpuExit::Hlt { rip, next_rip },
                        machine.hlt_wait_timeout,
                        machine.wait_for_armed_timer,
                        host_kicked,
                    ),
                ));
            }

            let mut blocks = 0u64;
            // The launch counts blocks in locals: the vCPU's running total, stored
            // back as each block retires, and the total at which it next publishes.
            // A publication inside a block (a counter read) only moves the published
            // mark up, so the vCPU never holds back `BLOCK_TSC_FOLD_BLOCKS` or more.
            let msrs = machine.cpu.context().msrs();
            let mut retired_total = msrs.retired_blocks();
            let mut publish_at = msrs.published_blocks() + BLOCK_TSC_FOLD_BLOCKS;
            let (last_rip, exit) = loop {
                let ctx = machine.cpu.context();
                let (rip, cpl_before) = (ctx.rip, ctx.cpl);
                // Translated code may follow links for as many blocks as the
                // launch has left, and never past the next TSC fold (#3863): it
                // counts them in its fuel and leaves when the fuel is spent.
                let fuel = budget
                    .saturating_sub(blocks)
                    .min(publish_at.saturating_sub(retired_total))
                    .max(1);
                // SAFETY: `RunningMachine::drop` parks the seat on every exit or unwind,
                // and `handle_cpu_exit` parks before blocking in `HLT`.
                let exit = unsafe { machine.cpu.step_block_in_run_polled(&mut machine.mem, fuel) };
                // Before the clock hears of this block. Perhaps it was the clock that panicked.
                machine.cpu.context().whole()?;
                // The blocks this entry ran: its first, and those it chained to
                // inside translated code, which the CPU already added to the
                // vCPU's retired total (before any counter read of the launch).
                let chained = machine.cpu.take_chained_blocks();
                blocks += 1 + chained;
                let msrs = machine.cpu.context().msrs();
                retired_total = msrs.retired_blocks() + 1;
                // Before the successor runs: its counter reads include this block.
                msrs.set_retired_blocks(retired_total);
                if retired_total >= publish_at {
                    msrs.publish_blocks();
                    publish_at = retired_total + BLOCK_TSC_FOLD_BLOCKS;
                }
                if cpl_before == 3 {
                    // A block ending in a syscall, software interrupt or fault also
                    // consumes the budget. Kernel execution and user returns cannot reload it.
                    // Chained blocks run at the launch's privilege level.
                    machine
                        .cpu
                        .context_mut()
                        .lapic
                        .account_user_blocks(1 + chained);
                }
                let exit = exit?;
                let ctx = machine.cpu.context();
                // The start of the last block that ran.
                let last = if chained == 0 {
                    rip
                } else {
                    ctx.block_start_va
                };
                // Clear, then look: a kick or a latched interrupt that lands
                // after this store leaves the attention word set, and the next
                // chained edge returns here. One that landed before it is seen
                // by the look below. (A word left set from before the launch
                // costs its first entry one refused edge, then is cleared here.)
                ctx.lapic.node_ref().clear_attention();
                let follow = blocks < budget
                    && matches!(exit, SoftCpuExit::Continue { .. })
                    && machine.cpu.last_exit_plain()
                    && !interrupt_recognizable(ctx)
                    && !host_kicked();
                if !follow {
                    break (last, exit);
                }
                retired(last, ctx.rip);
            };
            Ok(ChainedLaunch {
                blocks,
                last_rip,
                exit: handle_cpu_exit(
                    &mut machine.cpu,
                    &mut machine.mem,
                    exit,
                    machine.hlt_wait_timeout,
                    machine.wait_for_armed_timer,
                    host_kicked,
                ),
            })
        })
    }
}

/// What one [`RunningMachine::run_chain`] launch did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainedLaunch {
    /// Budget steps the launch spent: the blocks it ran, or one for a launch
    /// that only delivered an interrupt or stayed halted. None if it was kicked before.
    pub blocks: u64,
    /// Start RIP of the launch's last block (or the launch's RIP when it ran none).
    pub last_rip: u64,
    /// The host-visible exit, as [`RunningMachine::step_with_kick`] returns it.
    pub exit: Option<SoftMachineExit>,
}

impl ChainedLaunch {
    const fn unchained(rip: u64, exit: Option<SoftMachineExit>) -> Self {
        Self {
            blocks: 1,
            last_rip: rip,
            exit,
        }
    }
}

impl<M: SoftMmuMemory> Drop for RunningMachine<'_, M> {
    fn drop(&mut self) {
        let cpu = &mut self.machine.cpu;
        // First of all, so that nobody waits for this CPU if the clock panics.
        cpu.park_seat();
        // A vCPU that is not in its block loop holds no blocks back. If something has panicked, that may have been the clock.
        // Then nobody asks it again: a second panic would hide the first, or end the process. A CPU that goes on tells it
        // the next time.
        let gone = cpu.context().is_broken() && !wrong!(BrokenCpuAsksTheTime);
        if !gone && !std::thread::panicking() {
            carrick_soft::guard_panic(cpu.context_mut(), |ctx| {
                ctx.msrs().publish_blocks();
            });
        }
    }
}

/// Whether the CPU would recognize an `IRR` request at the next boundary:
/// `IF` set and a request that outranks `PPR`.
///
/// A launch ends its chain only on this, not on any pending request. A
/// request held back by `IF = 0` or `PPR` cannot be taken until an
/// instruction changes one of them, and each such change is seen here before
/// the successor runs: `STI`, `POPF` and `IRETQ` end their block, and a `TPR`,
/// `CR8` or `EOI` write lands in the APIC before this check (#3828). An
/// interrupt shadow is not tested: it ends with the next instruction, so at
/// most it costs a one-block launch.
fn interrupt_recognizable(ctx: &SoftCpuContext) -> bool {
    (ctx.rflags & RFLAGS_IF) != 0 && ctx.has_deliverable_apic_interrupt()
}

fn wait_for_apic_event(
    cpu: &SoftCpu,
    max_wait: Option<Duration>,
    wait_for_armed_timer: bool,
    host_kicked: &dyn Fn() -> bool,
) {
    let ctx = cpu.context();
    // A halted vCPU holds no blocks back, whether it parks below or not.
    ctx.msrs().publish_blocks();
    let interruptible = (ctx.rflags & RFLAGS_IF) != 0;
    let deadline = if interruptible && ctx.lapic().timer_outranks_ppr() {
        ctx.next_timer_deadline_tsc()
            .map(|deadline| ctx.msrs().clock_deadline(deadline))
    } else {
        None
    };
    let Some(max_wait) =
        max_wait.or_else(|| (wait_for_armed_timer && deadline.is_some()).then_some(Duration::MAX))
    else {
        return;
    };
    let tsc_hz = ctx.tsc_hz();
    let node = cpu.apic_node();
    let ready = || host_kicked() || (interruptible && ctx.has_deliverable_apic_interrupt());
    if let Some(clock) = cpu.context().msrs().clock() {
        let _ = clock.wait_until(deadline, tsc_hz, &node, max_wait, &ready);
    } else {
        let _ = node.wait_for_event(max_wait, ready);
    }
}

fn deliver_external_interrupt<M: SoftMmuMemory>(
    ctx: &mut SoftCpuContext,
    mem: &mut M,
    vector: u8,
) -> Option<SoftMachineExit> {
    let rip = ctx.rip;
    match deliver_idt_vector(ctx, mem, vector, rip, rip, None, false, true, false) {
        Ok(()) => {
            let lvt_timer = ctx.lapic().lvt_timer();
            if (lvt_timer & crate::apic::LAPIC_LVT_MASKED) == 0 && vector == lvt_timer as u8 {
                ctx.lapic().node().record_timer_delivery();
            }
            None
        }
        Err(fault) => deliver_exception_with_escalation(ctx, mem, fault),
    }
}

fn handle_cpu_exit<M: SoftMmuMemory>(
    cpu: &mut SoftCpu,
    mem: &mut M,
    exit: SoftCpuExit,
    hlt_wait_timeout: Option<Duration>,
    wait_for_armed_timer: bool,
    host_kicked: &dyn Fn() -> bool,
) -> Option<SoftMachineExit> {
    match exit {
        SoftCpuExit::Continue { .. } => None,
        SoftCpuExit::Hlt { rip, next_rip } => {
            let _ = cpu.poll_apic_timer();
            if (cpu.context().rflags & RFLAGS_IF) == 0
                || !cpu.context().has_deliverable_apic_interrupt()
            {
                // Park the invalidation seat before blocking in HLT so concurrent
                // retirements never wait on a halted vCPU.
                cpu.park_seat();
                wait_for_apic_event(cpu, hlt_wait_timeout, wait_for_armed_timer, host_kicked);
                let _ = cpu.poll_apic_timer();
            }
            if (cpu.context().rflags & RFLAGS_IF) != 0
                && cpu.context().has_deliverable_apic_interrupt()
            {
                cpu.context_mut().halted = false;
                let _ = cpu.apic_node().take_kick();
                if (cpu.context().rflags & RFLAGS_IF) != 0
                    && let Some(vector) = cpu.context_mut().accept_apic_interrupt()
                {
                    return deliver_external_interrupt(cpu.context_mut(), mem, vector);
                }
                None
            } else {
                Some(SoftMachineExit::Hlt { rip, next_rip })
            }
        }
        SoftCpuExit::Syscall { next_rip, .. } => {
            deliver_syscall(cpu.context_mut(), next_rip);
            None
        }
        SoftCpuExit::Exception(exc) => {
            deliver_exception_with_escalation(cpu.context_mut(), mem, exc)
        }
        SoftCpuExit::SoftwareInterrupt {
            vector,
            rip,
            next_rip,
        } => {
            let ctx = cpu.context_mut();
            match deliver_idt_vector(ctx, mem, vector, rip, next_rip, None, true, false, false) {
                Ok(()) => None,
                Err(fault) => deliver_exception_with_escalation(ctx, mem, fault),
            }
        }
        SoftCpuExit::Sensitive { rip, next_rip, op } => {
            let ctx = cpu.context_mut();
            let dx_port = (ctx.gpr[reg::RDX] & 0xffff) as u16;
            let (is_out, port, size) = match op {
                SensitiveOp::OutImm { port, size } => (true, u16::from(port), size),
                SensitiveOp::OutDx { size } => (true, dx_port, size),
                SensitiveOp::InImm { port, size } => (false, u16::from(port), size),
                SensitiveOp::InDx { size } => (false, dx_port, size),
                _ => return Some(SoftMachineExit::UnhandledSensitive { rip, next_rip, op }),
            };
            ctx.rip = next_rip;
            if is_out {
                let value = match size {
                    1 => (ctx.gpr[reg::RAX] & 0xff) as u32,
                    2 => (ctx.gpr[reg::RAX] & 0xffff) as u32,
                    _ => (ctx.gpr[reg::RAX] & 0xffff_ffff) as u32,
                };
                Some(SoftMachineExit::IoOut {
                    rip,
                    next_rip,
                    port,
                    size,
                    value,
                })
            } else {
                Some(SoftMachineExit::IoIn {
                    rip,
                    next_rip,
                    port,
                    size,
                })
            }
        }
    }
}

/// IA-32e `SYSCALL` transition into Ring 0 (`LSTAR`, `STAR[47:32]`, `FMASK`).
fn deliver_syscall(ctx: &mut SoftCpuContext, next_rip: u64) {
    ctx.gpr[reg::RCX] = next_rip;
    ctx.gpr[reg::R11] = (ctx.rflags & 0x003c_7fd7) | 0x2;
    ctx.rflags = ((ctx.rflags & !ctx.msrs().fmask()) & !(RFLAGS_RF | RFLAGS_VM)) | 0x2;
    let star_k = ((ctx.msrs().star() >> 32) & 0xfffc) as u16;
    ctx.cs = SoftSegment::kernel_code64(star_k);
    ctx.ss = SoftSegment::kernel_data(star_k.wrapping_add(8));
    ctx.set_cpl(0);
    ctx.halted = false;
    ctx.rip = ctx.msrs().lstar();
}

/// Architectural exception class for double-fault resolution (Intel SDM Vol. 3A §6.15, Table 6-4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExceptionClass {
    Benign,
    Contributory,
    PageFault,
    DoubleFault,
}

const fn exception_class(vector: X86ExceptionVector) -> ExceptionClass {
    match vector {
        X86ExceptionVector::DivideError
        | X86ExceptionVector::InvalidTss
        | X86ExceptionVector::SegmentNotPresent
        | X86ExceptionVector::StackSegmentFault
        | X86ExceptionVector::GeneralProtection => ExceptionClass::Contributory,
        X86ExceptionVector::PageFault => ExceptionClass::PageFault,
        X86ExceptionVector::DoubleFault => ExceptionClass::DoubleFault,
        X86ExceptionVector::Debug
        | X86ExceptionVector::NonMaskableInterrupt
        | X86ExceptionVector::Breakpoint
        | X86ExceptionVector::Overflow
        | X86ExceptionVector::BoundRangeExceeded
        | X86ExceptionVector::InvalidOpcode
        | X86ExceptionVector::DeviceNotAvailable
        | X86ExceptionVector::X87FloatingPoint
        | X86ExceptionVector::AlignmentCheck
        | X86ExceptionVector::MachineCheck
        | X86ExceptionVector::SimdFloatingPoint => ExceptionClass::Benign,
    }
}

/// SDM Vol. 3A §6.15, Table 6-5: conditions for generating a double fault (`#DF`).
const fn escalates_to_double_fault(first: ExceptionClass, second: ExceptionClass) -> bool {
    matches!(
        (first, second),
        (ExceptionClass::Contributory, ExceptionClass::Contributory)
            | (
                ExceptionClass::PageFault,
                ExceptionClass::Contributory | ExceptionClass::PageFault
            )
    )
}

fn deliver_exception_with_escalation<M: SoftMmuMemory>(
    ctx: &mut SoftCpuContext,
    mem: &mut M,
    initial: X86Exception,
) -> Option<SoftMachineExit> {
    let mut current = initial;
    // SDM Vol. 3A §6.13 / Vol. 2A `INT n`:
    // - `INT3` (`Breakpoint`) checks gate `DPL` and sets `EXT = 0`;
    // - `INT1` / `ICEBP` (`0xF1`) bypasses gate `DPL` like hardware `#DB`, while keeping `EXT = 0`;
    // - Hardware exceptions bypass gate `DPL` and set `EXT = 1`.
    let icebp = current.vector == X86ExceptionVector::Debug && ctx.icebp_trap;
    ctx.icebp_trap = false;
    let mut check_dpl = current.vector == X86ExceptionVector::Breakpoint;
    let mut external_event = !(check_dpl || icebp);
    let mut fault_va = if check_dpl || icebp {
        ctx.exit_insn_va
    } else {
        current.rip
    };
    let mut saved_rip = current.rip;

    loop {
        // SDM Vol. 3A §6.15 (Interrupt 14): CR2 is loaded when the #PF is recognized,
        // before delivery, so it holds even if delivery itself then faults.
        if let Some(cr2) = current.cr2 {
            ctx.cr2 = cr2;
        }
        let arch_error_code = if current.vector.has_error_code() {
            Some(current.error_code.unwrap_or(0))
        } else {
            None
        };
        // SDM Vol. 3B §17.3.1.1: faults save RF=1, except instruction
        // breakpoints. A GD #DB is a fault; TF and INT1 are traps.
        let fault_rf = match current.vector {
            X86ExceptionVector::Debug => ctx.debug_register_fault,
            X86ExceptionVector::DivideError
            | X86ExceptionVector::BoundRangeExceeded
            | X86ExceptionVector::InvalidOpcode
            | X86ExceptionVector::DeviceNotAvailable
            | X86ExceptionVector::InvalidTss
            | X86ExceptionVector::SegmentNotPresent
            | X86ExceptionVector::StackSegmentFault
            | X86ExceptionVector::GeneralProtection
            | X86ExceptionVector::PageFault
            | X86ExceptionVector::X87FloatingPoint
            | X86ExceptionVector::AlignmentCheck
            | X86ExceptionVector::SimdFloatingPoint => true,
            _ => false,
        };
        ctx.debug_register_fault = false;
        match deliver_idt_vector(
            ctx,
            mem,
            current.vector as u8,
            fault_va,
            saved_rip,
            arch_error_code,
            check_dpl,
            external_event,
            fault_rf,
        ) {
            Ok(()) => return None,
            Err(secondary) => {
                if let Some(cr2) = secondary.cr2 {
                    ctx.cr2 = cr2;
                }
                let first_class = exception_class(current.vector);
                if first_class == ExceptionClass::DoubleFault {
                    return Some(SoftMachineExit::TripleFault {
                        last_exception: secondary,
                    });
                }
                let second_class = exception_class(secondary.vector);
                current = if escalates_to_double_fault(first_class, second_class) {
                    X86Exception::double_fault(fault_va)
                } else {
                    secondary
                };
                check_dpl = false;
                external_event = true;
                fault_va = current.rip;
                saved_rip = current.rip;
            }
        }
    }
}

#[expect(clippy::too_many_arguments, reason = "it came so: 1.7c")]
fn deliver_idt_vector<M: SoftMmuMemory>(
    ctx: &mut SoftCpuContext,
    mem: &mut M,
    vector: u8,
    fault_va: u64,
    saved_rip: u64,
    error_code: Option<u32>,
    check_dpl: bool,
    external_event: bool,
    fault_rf: bool,
) -> Result<(), X86Exception> {
    let ext = u32::from(external_event);
    let gate_err = (u32::from(vector) << 3) | 0x2 | ext;
    let offset = u64::from(vector) * 16;
    if offset.saturating_add(15) > u64::from(ctx.idtr.limit) {
        return Err(X86Exception::general_protection(fault_va, gate_err));
    }
    let gate_va = ctx.idtr.base.wrapping_add(offset);
    if !is_canonical_va(gate_va) || !is_canonical_va(gate_va.wrapping_add(15)) {
        return Err(X86Exception::general_protection(fault_va, gate_err));
    }

    let mut gate = [0u8; 16];
    read_system_bytes(ctx, mem, gate_va, &mut gate).map_err(|fault| fault.exception(fault_va))?;

    let offset_low = u16::from_le_bytes([gate[0], gate[1]]);
    let target_cs_sel = u16::from_le_bytes([gate[2], gate[3]]);
    let ist = gate[4] & 0x7;
    let attrs = gate[5];
    let offset_mid = u16::from_le_bytes([gate[6], gate[7]]);
    let offset_high = u32::from_le_bytes([gate[8], gate[9], gate[10], gate[11]]);
    let reserved = u32::from_le_bytes([gate[12], gate[13], gate[14], gate[15]]);

    let gate_type = attrs & 0x1f;
    // Must be a 64-bit Interrupt Gate (0x0e) or Trap Gate (0x0f) with S=0 and upper bits [12:8] == 0.
    if !matches!(gate_type, 0x0e | 0x0f) || (reserved & 0x1f00) != 0 {
        return Err(X86Exception::general_protection(fault_va, gate_err));
    }
    let gate_dpl = (attrs >> 5) & 3;
    let gate_p = (attrs & 0x80) != 0;
    if check_dpl && ctx.cpl > gate_dpl {
        return Err(X86Exception::general_protection(fault_va, gate_err));
    }
    if !gate_p {
        return Err(X86Exception::segment_not_present(fault_va, gate_err));
    }

    let entry_rip =
        u64::from(offset_low) | (u64::from(offset_mid) << 16) | (u64::from(offset_high) << 32);
    if !is_canonical_va(entry_rip) {
        // SDM Vol. 2A `INT n`: a non-canonical gate RIP raises #GP(EXT).
        return Err(X86Exception::general_protection(fault_va, ext));
    }

    let target_cs = Selector::new(target_cs_sel);
    if target_cs.is_null() {
        return Err(X86Exception::general_protection(fault_va, ext));
    }
    let cs_err = target_cs.error() | ext;
    let mut cs_loaded = load_segment_descriptor(ctx, mem, fault_va, target_cs, cs_err)?;
    let cs_desc = cs_loaded.desc;
    if !cs_desc.is_code64() || cs_desc.dpl() > ctx.ring() {
        return Err(X86Exception::general_protection(fault_va, cs_err));
    }
    if !cs_desc.is_present() {
        return Err(X86Exception::segment_not_present(fault_va, cs_err));
    }
    let old_cpl = ctx.ring();
    let new_cpl = if cs_desc.is_conforming() {
        old_cpl
    } else {
        cs_desc.dpl()
    };
    cs_loaded.seg.selector = target_cs.with_rpl(new_cpl);

    let old_rsp = ctx.gpr[reg::RSP];
    let old_ss = ctx.ss.selector;
    let old_cs = ctx.cs.selector;
    // Event images never inherit RF; only the classified fault may set it.
    // This also covers APIC delivery before retirement and #DF escalation.
    let old_rflags = (ctx.rflags & 0x003c_7fd7) | 0x2 | if fault_rf { RFLAGS_RF } else { 0 };

    let raw_target_rsp = if ist != 0 {
        read_tss_stack_ptr(ctx, mem, fault_va, 36 + (u64::from(ist) - 1) * 8, ext)?
    } else if new_cpl < old_cpl {
        read_tss_stack_ptr(ctx, mem, fault_va, 4 + u64::from(new_cpl.number()) * 8, ext)?
    } else {
        old_rsp
    };

    // SDM Vol. 3A §6.14.2: IA-32e mode aligns RSP to a 16-byte boundary before pushing the frame.
    let aligned_rsp = raw_target_rsp & !0xf;
    let frame_len = if error_code.is_some() {
        48usize
    } else {
        40usize
    };
    let new_rsp = aligned_rsp.wrapping_sub(frame_len as u64);
    if !is_canonical_va(new_rsp) || !is_canonical_va(new_rsp.wrapping_add((frame_len - 1) as u64)) {
        return Err(X86Exception::stack_segment_fault(fault_va, ext));
    }

    let mut frame_buf = [0u8; 48];
    let mut cursor = 0usize;
    if let Some(ec) = error_code {
        frame_buf[0..8].copy_from_slice(&u64::from(ec).to_le_bytes());
        cursor = 8;
    }
    frame_buf[cursor..cursor + 8].copy_from_slice(&saved_rip.to_le_bytes());
    frame_buf[cursor + 8..cursor + 16].copy_from_slice(&u64::from(old_cs.bits()).to_le_bytes());
    frame_buf[cursor + 16..cursor + 24].copy_from_slice(&old_rflags.to_le_bytes());
    frame_buf[cursor + 24..cursor + 32].copy_from_slice(&old_rsp.to_le_bytes());
    frame_buf[cursor + 32..cursor + 40].copy_from_slice(&u64::from(old_ss.bits()).to_le_bytes());

    cs_loaded.precheck_accessed_write(ctx, mem, fault_va)?;
    write_idt_stack_frame(ctx, mem, new_rsp, new_cpl, &frame_buf[..frame_len])
        .map_err(|fault| fault.exception(fault_va))?;
    cs_loaded.commit_accessed_write(ctx, mem, fault_va)?;

    ctx.cs = cs_loaded.seg;
    if new_cpl < old_cpl {
        // SDM Vol. 3A §6.14.4 / Vol. 2A `INT n` INTER-PRIVILEGE-LEVEL-INTERRUPT: an IA-32e
        // privilege change loads a NULL SS with RPL = new CPL. A same-CPL IST switch only
        // replaces RSP; SS is left unchanged (INTRA-PRIVILEGE-LEVEL-INTERRUPT).
        ctx.ss = SoftSegment::null_stack(new_cpl);
    }
    ctx.gpr[reg::RSP] = new_rsp;
    // SDM Vol. 3A §6.12.1.3 and Vol. 2A `INT n` Operation: gate delivery clears TF, NT, RF and
    // VM (plus IF for an interrupt gate) after pushing RFLAGS. AC is cleared only by real-address
    // mode delivery; a protected/IA-32e handler keeps the interrupted AC and must `CLAC` itself.
    ctx.rflags &= !(RFLAGS_TF | RFLAGS_NT | RFLAGS_RF | RFLAGS_VM);
    if gate_type == 0x0e {
        ctx.rflags &= !RFLAGS_IF;
    }
    ctx.set_cpl(new_cpl.number());
    ctx.halted = false;
    ctx.interrupt_shadow = false;
    ctx.rip = entry_rip;
    Ok(())
}

fn read_tss_stack_ptr<M: SoftMmuMemory>(
    ctx: &mut SoftCpuContext,
    mem: &mut M,
    fault_va: u64,
    tss_offset: u64,
    ext: u32,
) -> Result<u64, X86Exception> {
    let tr_err = ctx.tr.selector.error() | ext;
    if ctx.tr.is_unusable() || tss_offset.saturating_add(7) > u64::from(ctx.tr.limit) {
        return Err(X86Exception::invalid_tss(fault_va, tr_err));
    }
    let va = ctx.tr.base.wrapping_add(tss_offset);
    if !is_canonical_va(va) || !is_canonical_va(va.wrapping_add(7)) {
        return Err(X86Exception::invalid_tss(fault_va, tr_err));
    }
    let mut b = [0u8; 8];
    read_system_bytes(ctx, mem, va, &mut b).map_err(|fault| fault.exception(fault_va))?;
    Ok(u64::from_le_bytes(b))
}

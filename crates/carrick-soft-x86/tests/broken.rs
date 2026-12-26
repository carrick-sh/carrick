//! Translated code calls Rust for what it can't do itself. If that panics, one CPU ends and says why. The process goes on, and
//! so do the other CPUs.
//!
//! Each test has a panic of its own, in what the engine is given: its memory, or its clock. The clock is one that panics each
//! time after that, as one with a lock does.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use carrick_machine::GuestRam;
use carrick_soft_x86::{
    ApicNode, BLOCK_TSC_FOLD_BLOCKS, CpuidAuthority, CpuidRegs, DescriptorTablePtr, EmitError,
    ExtentRecord, ExtentTable, FrameGpa, GuestCpuidView, LinearPlacement, OwnerGeneration, RootGpa,
    SoftCpuContext, SoftMachine, SoftMachineExit, SoftMmuMemory, SoftSegment, SoftVcpuSeat,
    TscClock, reg, write_guest_bytes,
};
use carrick_wire::{Gpa, bytes_of};
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    process::Command,
    sync::{
        Arc, RwLock, Weak,
        atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
        mpsc::channel,
    },
    thread,
    time::Duration,
};

const RAM: u64 = 2 << 20;
const PML4: u64 = 0x1000;
const CODE: u64 = 0x40_0000;
const DATA: u64 = 0x40_1000;
/// The page of the code again. Behind it comes the APIC, a second time too.
const CODE_AGAIN: u64 = 0x40_2000;
/// The task priority, a register of the local APIC. Its page is where every x86 has it.
const PRIORITY: u64 = LAPIC + 0x80;
const LAPIC: u64 = 0xfee0_0000;
/// The next instruction stores here, and where that is in the machine's memory.
const NEXT: u64 = DATA + 0x100;
const NEXT_IN_RAM: Gpa = Gpa(0x8100);
/// So far behind [`CODE`] is `LOCK INC dword [RBX]`, and the end. With an operand across two lines, all the others have to be
/// out.
const ALONE: u64 = 0x800;
const GEN: OwnerGeneration = OwnerGeneration::FIRST;

struct Vm {
    ram: GuestRam,
    place: LinearPlacement,
    extents: RwLock<ExtentTable>,
    /// It panics once in `with_placement`.
    fuse: AtomicBool,
    /// It panics once in `is_seat_member`.
    seat_fuse: AtomicBool,
}
#[derive(Clone)]
struct Memory(Arc<Vm>);
// SAFETY: `Vm` has the RAM for as long as any CPU has the `Vm`.
unsafe impl SoftMmuMemory for Memory {
    fn with_placement<R>(&self, f: impl FnOnce(&LinearPlacement) -> R) -> R {
        assert!(!self.0.fuse.swap(false, SeqCst), "the fuse has blown");
        f(&self.0.place)
    }
    fn with_extents<R>(&self, f: impl FnOnce(&ExtentTable) -> R) -> R {
        f(&self.0.extents.read().unwrap())
    }
    fn with_extents_mut<R>(&mut self, f: impl FnOnce(&mut ExtentTable) -> R) -> R {
        f(&mut self.0.extents.write().unwrap())
    }
    fn is_seat_member(&self, seat: &SoftVcpuSeat) -> bool {
        assert!(
            !self.0.seat_fuse.swap(false, SeqCst),
            "the seat fuse has blown"
        );
        self.0.extents.read().unwrap().is_member(seat)
    }
}
impl Memory {
    fn new(code: &[u8]) -> Memory {
        let ram = GuestRam::new(Gpa(0), RAM).unwrap();
        let put = |at, value: u64| ram.bytes(Gpa(at), 8).unwrap().write(0, &value).unwrap();
        // Present and writable. The APIC's page isn't cached either.
        put(PML4, 0x2000 | 3);
        put(0x2000, 0x3000 | 3);
        put(0x2000 + (LAPIC >> 30) * 8, 0x5000 | 3);
        put(0x3000 + (CODE >> 21) * 8, 0x4000 | 3);
        put(0x4000, 0x7000 | 3);
        put(0x4008, 0x8000 | 3);
        put(0x4010, 0x7000 | 3);
        put(0x4018, LAPIC | 0x1b);
        put(0x5000 + ((LAPIC >> 21) & 0x1ff) * 8, 0x6000 | 3);
        put(0x6000, LAPIC | 0x1b);
        ram.write(Gpa(0x7000), &[code]).unwrap();
        let alone = [0xf0, 0xff, 0x03, 0xe6, 0xf4];
        ram.write(Gpa(0x7000 + ALONE), &[&alone]).unwrap();
        let mut extents = ExtentTable::new();
        assert!(extents.install(ExtentRecord::new(FrameGpa::new(0), RAM, GEN)));
        let root = RootGpa::page_aligned(FrameGpa::new(PML4)).unwrap();
        assert!(extents.set_root_generation(root, GEN));
        let (base, len) = ram.mapping();
        // SAFETY: `Vm` keeps the RAM.
        let place = unsafe { LinearPlacement::with_x86_defaults(base.as_ptr().addr(), len) };
        Memory(Arc::new(Vm {
            ram,
            place: place.unwrap(),
            extents: RwLock::new(extents),
            fuse: AtomicBool::new(false),
            seat_fuse: AtomicBool::new(false),
        }))
    }
    fn next(&self) -> u64 {
        let ram = self.0.ram.bytes(NEXT_IN_RAM, 8).unwrap();
        ram.read(0).unwrap()
    }
    fn cpu(&self, data: u64) -> SoftMachine<Memory> {
        let cpuid = Box::new(GuestCpuidView::default());
        let mut cpu = SoftMachine::new(self.clone(), cpuid).unwrap();
        let ctx = cpu.context_mut();
        (ctx.cr3, ctx.rip) = (PML4, CODE);
        (ctx.gpr[reg::RBX], ctx.gpr[reg::RDI]) = (data, data);
        (ctx.gpr[reg::RSI], ctx.gpr[reg::RCX]) = (NEXT, 1);
        ctx.set_cpl(0);
        ctx.cs = SoftSegment::kernel_code64(8);
        ctx.ss = SoftSegment::kernel_data(16);
        cpu
    }
}

/// It never moves. Once it has stopped, whoever asks it anything panics.
#[derive(Debug, Default)]
struct Clock {
    stopped: AtomicBool,
}
impl Clock {
    fn look(&self) -> u64 {
        let now = 1;
        // Unlike the memory's, these words have to be put together first.
        assert!(!self.stopped.load(SeqCst), "the clock has stopped at {now}");
        now
    }
}
impl TscClock for Clock {
    fn now_tsc(&self, _: u64) -> u64 {
        self.look()
    }
    fn peek_tsc(&self, _: u64, _: u64) -> Option<u64> {
        Some(self.look())
    }
    fn account_block(&self) {
        self.look();
    }
    fn account_blocks(&self, _: u64) {
        self.look();
    }
    fn register_node(&self, _: Weak<ApicNode>) {}
    fn wait_until(
        &self,
        _: Option<u64>,
        _: u64,
        _: &ApicNode,
        _: Duration,
        _: &dyn Fn() -> bool,
    ) -> bool {
        unreachable!("nobody waits here")
    }
}

fn is_out(end: Result<SoftMachineExit, EmitError>) -> bool {
    matches!(end, Ok(SoftMachineExit::IoOut { port: 0xf4, .. }))
}

/// If a panic goes through translated code, or comes on top of another one, that's the end of the process. So `run` is in
/// another process, which is this test once more.
fn in_a_child(test: &str, run: impl FnOnce()) {
    const CHILD: &str = "CARRICK_BREAKS";
    if std::env::var_os(CHILD).is_some() {
        return run();
    }
    let mut child = Command::new(std::env::current_exe().unwrap());
    let end = child.args(["--exact", test]).env(CHILD, "1").output();
    let end = end.unwrap();
    // Indented, so that nobody takes the child's lines for this process's own.
    let said = String::from_utf8_lossy(&end.stdout).replace('\n', "\n    ");
    let why = match end.status.code() {
        Some(_) => "it went wrong",
        None => "the process ended with its CPU",
    };
    assert!(
        end.status.success() && said.contains("1 passed"),
        "{why}: {}\n{said}",
        end.status
    );
}

/// How many blocks run before the one with the instruction. A CPU tells the clock of so many at once, and with that one it
/// would be time.
const BEFORE: usize = BLOCK_TSC_FOLD_BLOCKS as usize - 1;

/// A CPU that has run `insn`, which works with `data`, and is about to do so again. The blocks are there, and only the page of
/// the data must be looked for.
fn ready(insn: &[u8], data: u64) -> (Memory, SoftMachine<Memory>, Arc<Clock>) {
    // JMP to the next instruction, each a block of its own. Behind `insn` comes MOV [RSI], ECX, and the end: OUT 0xf4, AL.
    let before = [0xeb, 0].repeat(BEFORE);
    let memory = Memory::new(&[&before, insn, &[0x89, 0x0e, 0xe6, 0xf4]].concat());
    let mut cpu = memory.cpu(data);
    let clock = Arc::new(Clock::default());
    cpu.set_clock(clock.clone());
    // The APIC is on.
    let ctx = cpu.context_mut();
    ctx.lapic_mmio_write(0xf0, bytes_of(&0x1ff_u32));
    ctx.gpr[reg::RSP] = DATA + 0x800;
    assert!(is_out(cpu.run(100)), "it doesn't work at all");
    assert_eq!(memory.next(), 1, "it doesn't work at all");

    memory.0.ram.write(NEXT_IN_RAM, &[&[0; 8]]).unwrap();
    let ctx = cpu.context_mut();
    (ctx.rip, ctx.gpr[reg::RDI]) = (CODE, data);
    ctx.evict_tlb_va(data);
    (memory, cpu, clock)
}
/// Another CPU translates the page of the code, and then has to be alone.
fn another_gets_on(memory: &Memory) -> bool {
    let (tell, news) = channel();
    let mut cpu = memory.cpu(DATA + 62);
    cpu.context_mut().rip = CODE + ALONE;
    thread::spawn(move || tell.send(is_out(cpu.run(10))));
    news.recv_timeout(Duration::from_secs(30)) == Ok(true)
}

enum Panics {
    Memory,
    Clock,
}
/// Runs `insn` twice. The second time one of its helpers panics, because `what` does. In that block nothing else asks for it.
fn breaks(test: &str, insn: &[u8], data: u64, what: Panics) {
    in_a_child(test, || {
        let (memory, mut cpu, clock) = ready(insn, data);
        // Whatever panics first, the clock does so from now on.
        memory.0.fuse.store(matches!(what, Panics::Memory), SeqCst);
        let mut session = cpu.running();
        let mut end = Ok(Ok(None));
        for block in 0..=BEFORE {
            assert_eq!(end, Ok(Ok(None)), "block {block} ended it");
            if block == BEFORE {
                clock.stopped.store(true, SeqCst);
            }
            let step = AssertUnwindSafe(|| session.step_with_kick(&|| false));
            end = catch_unwind(step).map_err(|_| "it panicked");
        }
        let broken = EmitError::Broken {
            va: CODE + 2 * BEFORE as u64,
            why: match what {
                Panics::Memory => "the fuse has blown",
                Panics::Clock => "the clock has stopped at 1",
            }
            .to_owned(),
        };
        let wanted = Ok(Err(broken.clone()));
        assert_eq!(end, wanted, "it doesn't say what went wrong");
        assert_eq!(memory.next(), 0, "the block went on");
        // Whoever hears that is in the middle of the session, and may wait for the other CPUs right there.
        assert!(another_gets_on(&memory), "another CPU doesn't get on");
        let end = catch_unwind(AssertUnwindSafe(|| drop(session)));
        assert!(end.is_ok(), "it asked the time again");

        // It stays where it is, even if there is an interrupt.
        let ctx = cpu.context_mut();
        let rip = ctx.rip;
        ctx.rflags |= 1 << 9;
        cpu.inject_interrupt(0x41);
        assert_eq!(cpu.run(10), Err(broken), "it ran again");
        assert_eq!(cpu.context().rip, rip, "it ran again");
    });
}

/// `LOCK INC dword [RBX]` across two lines. All the others stand still at this moment.
#[test]
fn a_panic_while_it_looks_for_memory() {
    let insn = [0xf0, 0xff, 0x03];
    let test = "a_panic_while_it_looks_for_memory";
    breaks(test, &insn, DATA + 62, Panics::Memory);
}
/// `MOV [RBX], EAX` into the APIC. Translated code stores into a copy, and a helper takes it to the APIC, which wants to know
/// the time.
#[test]
fn a_panic_while_it_stores_a_copy() {
    let test = "a_panic_while_it_stores_a_copy";
    breaks(test, &[0x89, 0x03], PRIORITY, Panics::Clock);
}
/// `STOSD`. The engine does the whole instruction itself.
#[test]
fn a_panic_in_an_instruction_of_our_own() {
    let test = "a_panic_in_an_instruction_of_our_own";
    breaks(test, &[0xab], DATA, Panics::Memory);
}
/// `STOSQ`. Its first half goes into the page of the code. Nobody may translate that page before the store is done. The other
/// half goes into the APIC, which wants to know the time.
#[test]
fn a_panic_in_a_store_into_code() {
    let (test, insn) = ("a_panic_in_a_store_into_code", [0x48, 0xab]);
    breaks(test, &insn, CODE_AGAIN + 0xffc, Panics::Clock);
}

/// Where a panic comes from that no translated code is waiting for.
#[derive(Clone, Copy, Debug)]
enum Between {
    /// `SMSW [RBX]` stores two bytes: one into the page of the code, and one into the APIC.
    AnInstruction,
    /// The same, but it's the memory that panics. The session ends while that goes through it, and has something to tell the
    /// clock, which would be the second panic at once.
    ItsMemory,
    /// The embedder writes to the same place.
    ItsOwnWrite,
    /// The session's end, which tells the clock how many blocks have run.
    TheEnd,
}
/// Nobody has to catch this one: the panic goes to whoever runs the CPU. They may keep the CPU or not, and nobody waits for it.
#[test]
fn a_panic_between_two_blocks() {
    in_a_child("a_panic_between_two_blocks", || {
        for way in [
            Between::AnInstruction,
            Between::ItsMemory,
            Between::ItsOwnWrite,
            Between::TheEnd,
        ] {
            let data = CODE_AGAIN + 0xfff;
            let (memory, mut cpu, clock) = ready(&[0x66, 0x0f, 0x01, 0x23], data);
            let mut its = memory.clone();
            let end = catch_unwind(AssertUnwindSafe(|| {
                let mut session = cpu.running();
                for _ in 0..BEFORE {
                    assert_eq!(session.step_with_kick(&|| false), Ok(None));
                }
                clock.stopped.store(true, SeqCst);
                match way {
                    Between::AnInstruction => drop(session.step_with_kick(&|| false)),
                    Between::ItsMemory => {
                        memory.0.fuse.store(true, SeqCst);
                        drop(session.step_with_kick(&|| false));
                    }
                    Between::ItsOwnWrite => {
                        // The session tells the clock nothing, so that this is the first to ask.
                        clock.stopped.store(false, SeqCst);
                        drop(session);
                        clock.stopped.store(true, SeqCst);
                        let ctx = cpu.context_mut();
                        let end = write_guest_bytes(ctx, &mut its, data, &[0; 2]);
                        unreachable!("the clock let it through: {end:?}");
                    }
                    Between::TheEnd => drop(session),
                }
            }));
            let why = end.expect_err("nothing panicked");
            let words = why.downcast_ref::<String>().map(String::as_str);
            let words = words.or(why.downcast_ref::<&str>().copied());
            let wanted = match way {
                Between::ItsMemory => "the fuse has blown",
                Between::AnInstruction | Between::ItsOwnWrite | Between::TheEnd => {
                    "the clock has stopped at 1"
                }
            };
            assert_eq!(words, Some(wanted), "{way:?}");
            assert!(another_gets_on(&memory), "another CPU doesn't get on");
            let end = catch_unwind(AssertUnwindSafe(|| drop(cpu)));
            assert!(end.is_ok(), "it still held something");
        }
    });
}

#[derive(Debug, PartialEq, Eq)]
struct Snapshot {
    gpr: [u64; 16],
    rip: u64,
    rflags: u64,
    cr0: u64,
    cr2: u64,
    cr3: u64,
    cr4: u64,
    cr8: u64,
    dr: [u64; 8],
    cs: SoftSegment,
    ss: SoftSegment,
    ds: SoftSegment,
    es: SoftSegment,
    fs: SoftSegment,
    gs: SoftSegment,
    ldtr: SoftSegment,
    tr: SoftSegment,
    gdtr: DescriptorTablePtr,
    idtr: DescriptorTablePtr,
    efer: u64,
    fs_base: u64,
    gs_base: u64,
    kernel_gs_base: u64,
    xcr0: u64,
    fxsave: [u8; 512],
    ymm_hi128: [u8; 256],
}

impl Snapshot {
    fn of(ctx: &SoftCpuContext) -> Self {
        Self {
            gpr: ctx.gpr,
            rip: ctx.rip,
            rflags: ctx.rflags,
            cr0: ctx.cr0,
            cr2: ctx.cr2,
            cr3: ctx.cr3,
            cr4: ctx.cr4,
            cr8: ctx.cr8,
            dr: ctx.dr,
            cs: ctx.cs,
            ss: ctx.ss,
            ds: ctx.ds,
            es: ctx.es,
            fs: ctx.fs,
            gs: ctx.gs,
            ldtr: ctx.ldtr,
            tr: ctx.tr,
            gdtr: ctx.gdtr,
            idtr: ctx.idtr,
            efer: ctx.efer(),
            fs_base: ctx.fs_base(),
            gs_base: ctx.gs_base(),
            kernel_gs_base: ctx.kernel_gs_base(),
            xcr0: ctx.xcr0,
            fxsave: ctx.fxsave.0,
            ymm_hi128: ctx.ymm_hi128,
        }
    }
}

fn panic_words(payload: Box<dyn std::any::Any + Send>) -> Option<String> {
    payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_owned()))
}

fn assert_broken_and_frozen(cpu: &mut SoftMachine<Memory>, mem: &mut Memory, label: &str) {
    let at_panic = Snapshot::of(cpu.context());
    for (entry, outcome) in [
        ("SoftMachine::step", cpu.step().map(|_| ())),
        (
            "SoftMachine::step_with_kick(true)",
            cpu.step_with_kick(&|| true).map(|_| ()),
        ),
        ("SoftMachine::run(10)", cpu.run(10).map(|_| ())),
        ("SoftMachine::run(0)", cpu.run(0).map(|_| ())),
        (
            "SoftCpu::step_block",
            cpu.cpu_mut().step_block(mem).map(|_| ()),
        ),
        (
            "RunningCpu::step_block",
            cpu.cpu_mut().run().step_block(mem).map(|_| ()),
        ),
    ] {
        assert!(
            matches!(outcome, Err(EmitError::Broken { .. })),
            "it ran again after a panic between blocks ({label} via {entry}): got {outcome:?}"
        );
    }
    assert_eq!(
        Snapshot::of(cpu.context()),
        at_panic,
        "registers changed after a panic between blocks ({label})"
    );

    // Even with IF set and an injected interrupt, the CPU must stay broken and untouched.
    cpu.context_mut().rflags |= 1 << 9;
    let with_if = Snapshot::of(cpu.context());
    cpu.inject_interrupt(0x41);
    assert!(
        matches!(cpu.run(10), Err(EmitError::Broken { .. })),
        "it ran again after a panic between blocks ({label}, interrupt)"
    );
    assert!(
        matches!(cpu.step(), Err(EmitError::Broken { .. })),
        "it ran again after a panic between blocks ({label}, interrupt step)"
    );
    assert_eq!(
        Snapshot::of(cpu.context()),
        with_if,
        "registers changed on interrupt after a panic between blocks ({label})"
    );
}

struct PanickingCpuid {
    inner: GuestCpuidView,
    fuse: Arc<AtomicBool>,
}

impl CpuidAuthority for PanickingCpuid {
    fn cpuid(&self, leaf: u32, subleaf: u32) -> CpuidRegs {
        assert!(!self.fuse.swap(false, SeqCst), "the cpuid fuse has blown");
        self.inner.cpuid(leaf, subleaf)
    }

    fn mirrors_osxsave(&self) -> bool {
        self.inner.mirrors_osxsave()
    }
}

/// Whole instructions executed by the engine between blocks (`SMSW [RBX]`, `RET`) mark the CPU
/// `Broken` if a panic leaves them, whether caught inside an open session or outside it.
#[test]
fn a_panic_in_an_instruction_between_blocks_breaks_the_cpu() {
    // 1. `SMSW [RBX]` across code page + APIC MMIO: clock panics, caught while session stays open.
    {
        let data = CODE_AGAIN + 0xfff;
        let (memory, mut cpu, clock) = ready(&[0x66, 0x0f, 0x01, 0x23], data);
        let mut mem = memory.clone();
        let mut session = cpu.running();
        for _ in 0..BEFORE {
            assert_eq!(session.step_with_kick(&|| false), Ok(None));
        }
        clock.stopped.store(true, SeqCst);
        let caught = catch_unwind(AssertUnwindSafe(|| session.step_with_kick(&|| false)));
        assert_eq!(
            panic_words(caught.expect_err("SMSW clock did not panic")).as_deref(),
            Some("the clock has stopped at 1")
        );
        let at_panic = Snapshot::of(session.context());
        assert!(
            matches!(
                session.step_with_kick(&|| false),
                Err(EmitError::Broken { .. })
            ),
            "it ran again after a panic between blocks (SMSW open session)"
        );
        assert!(
            matches!(
                session.step_with_kick(&|| true),
                Err(EmitError::Broken { .. })
            ),
            "it ran again after a panic between blocks (SMSW open session kicked)"
        );
        assert!(
            matches!(
                session.run_chain(10, &|| false, |_, _| panic!("retired on broken CPU")),
                Err(EmitError::Broken { .. })
            ),
            "it ran again after a panic between blocks (SMSW open session run_chain)"
        );
        assert_eq!(
            Snapshot::of(session.context()),
            at_panic,
            "registers changed in open session after SMSW panic"
        );
        // Dropping the session must not ask the broken clock again.
        let drop_res = catch_unwind(AssertUnwindSafe(|| drop(session)));
        assert!(drop_res.is_ok(), "it asked the time again after SMSW panic");
        // Clear clock panic so a non-broken CPU would execute cleanly instead of re-panicking.
        clock.stopped.store(false, SeqCst);
        assert_broken_and_frozen(&mut cpu, &mut mem, "SMSW clock");
        assert_eq!(memory.next(), 0, "the instruction after SMSW ran");
    }

    // 2. `SMSW [RBX]` with a memory hook panic via RunningMachine and via SoftCpu::step_block.
    for via_soft_cpu in [false, true] {
        let data = CODE_AGAIN + 0xfff;
        let (memory, mut cpu, _clock) = ready(&[0x66, 0x0f, 0x01, 0x23], data);
        let mut mem = memory.clone();
        if via_soft_cpu {
            let mut run = cpu.cpu_mut().run();
            for _ in 0..BEFORE {
                run.step_block(&mut mem).unwrap();
            }
            memory.0.fuse.store(true, SeqCst);
            let caught = catch_unwind(AssertUnwindSafe(|| run.step_block(&mut mem)));
            assert_eq!(
                panic_words(caught.expect_err("SMSW memory did not panic")).as_deref(),
                Some("the fuse has blown")
            );
            let at_panic = Snapshot::of(run.context());
            assert!(
                matches!(run.step_block(&mut mem), Err(EmitError::Broken { .. })),
                "it ran again after a panic between blocks (SMSW RunningCpu::step_block)"
            );
            assert_eq!(Snapshot::of(run.context()), at_panic);
            drop(run);
            assert_broken_and_frozen(&mut cpu, &mut mem, "SMSW memory via SoftCpu");
        } else {
            let mut session = cpu.running();
            for _ in 0..BEFORE {
                assert_eq!(session.step_with_kick(&|| false), Ok(None));
            }
            memory.0.fuse.store(true, SeqCst);
            let caught = catch_unwind(AssertUnwindSafe(|| session.step_with_kick(&|| false)));
            assert_eq!(
                panic_words(caught.expect_err("SMSW memory did not panic")).as_deref(),
                Some("the fuse has blown")
            );
            drop(session);
            assert_broken_and_frozen(&mut cpu, &mut mem, "SMSW memory via RunningMachine");
        }
        assert_eq!(memory.next(), 0, "the instruction after SMSW ran");
    }

    // 3. `RET` (control-flow resolution in `resolve_cflow`) panicking in memory hook on cold stack.
    {
        // At CODE: RET (0xc3). At CODE + 0x100: MOV [RSI], ECX; OUT 0xf4, AL.
        let mut code = vec![0x90u8; 0x104];
        code[0] = 0xc3;
        code[0x100..0x104].copy_from_slice(&[0x89, 0x0e, 0xe6, 0xf4]);
        let memory = Memory::new(&code);
        let return_target: u64 = CODE + 0x100;
        memory
            .0
            .ram
            .write(Gpa(0x8800), &[bytes_of(&return_target)])
            .unwrap();
        let mut cpu = memory.cpu(DATA);
        cpu.context_mut().gpr[reg::RSP] = DATA + 0x800;
        assert!(is_out(cpu.run(10)), "RET warmup failed");
        assert_eq!(memory.next(), 1, "RET warmup did not store");

        memory.0.ram.write(NEXT_IN_RAM, &[&[0; 8]]).unwrap();
        let ctx = cpu.context_mut();
        ctx.rip = CODE;
        ctx.gpr[reg::RSP] = DATA + 0x800;
        ctx.evict_tlb_va(DATA);
        let mut mem = memory.clone();
        memory.0.fuse.store(true, SeqCst);
        let caught = catch_unwind(AssertUnwindSafe(|| cpu.step()));
        assert_eq!(
            panic_words(caught.expect_err("RET did not panic")).as_deref(),
            Some("the fuse has blown")
        );
        assert_broken_and_frozen(&mut cpu, &mut mem, "RET resolve_cflow");
        assert_eq!(memory.next(), 0, "RET target ran after panic");
    }
}

/// Memory hook panics during fetch, cached block validation, seat membership check, and IDT
/// delivery mark the CPU `Broken`.
#[test]
fn a_panic_in_memory_hooks_between_blocks_breaks_the_cpu() {
    // 1. Cold block fetch (`plan_block_from_memory`) via SoftMachine::step and SoftCpu::step_block.
    for via_soft_cpu in [false, true] {
        let memory = Memory::new(&[0x90, 0x89, 0x0e, 0xe6, 0xf4]);
        let mut cpu = memory.cpu(DATA);
        let mut mem = memory.clone();
        memory.0.fuse.store(true, SeqCst);
        let caught = catch_unwind(AssertUnwindSafe(|| {
            if via_soft_cpu {
                drop(cpu.cpu_mut().step_block(&mut mem));
            } else {
                drop(cpu.step());
            }
        }));
        assert_eq!(
            panic_words(caught.expect_err("cold fetch did not panic")).as_deref(),
            Some("the fuse has blown")
        );
        assert_broken_and_frozen(
            &mut cpu,
            &mut mem,
            if via_soft_cpu {
                "plan_block via SoftCpu"
            } else {
                "plan_block via SoftMachine"
            },
        );
        assert_eq!(memory.next(), 0);
    }

    // 2. Cached block validation (`code_page_tlb_matches_running`) on cold code TLB.
    {
        let memory = Memory::new(&[0x90, 0x89, 0x0e, 0xe6, 0xf4]);
        let mut cpu = memory.cpu(DATA);
        assert!(is_out(cpu.run(10)), "warmup failed");
        memory.0.ram.write(NEXT_IN_RAM, &[&[0; 8]]).unwrap();
        let ctx = cpu.context_mut();
        ctx.rip = CODE;
        ctx.evict_tlb_va(CODE);
        let mut mem = memory.clone();
        memory.0.fuse.store(true, SeqCst);
        let caught = catch_unwind(AssertUnwindSafe(|| cpu.step()));
        assert_eq!(
            panic_words(caught.expect_err("cached validation did not panic")).as_deref(),
            Some("the fuse has blown")
        );
        assert_broken_and_frozen(&mut cpu, &mut mem, "code_page_tlb_matches_running");
        assert_eq!(memory.next(), 0);
    }

    // 3. `SoftMmuMemory::is_seat_member` panic via SoftCpu::step_block.
    {
        let memory = Memory::new(&[0x90, 0x89, 0x0e, 0xe6, 0xf4]);
        let mut cpu = memory.cpu(DATA);
        let mut mem = memory.clone();
        memory.0.seat_fuse.store(true, SeqCst);
        let caught = catch_unwind(AssertUnwindSafe(|| cpu.cpu_mut().step_block(&mut mem)));
        assert_eq!(
            panic_words(caught.expect_err("is_seat_member did not panic")).as_deref(),
            Some("the seat fuse has blown")
        );
        assert_broken_and_frozen(&mut cpu, &mut mem, "is_seat_member");
        assert_eq!(memory.next(), 0);
    }

    // 4. External interrupt IDT read (`deliver_external_interrupt` -> `deliver_idt_vector`).
    {
        let memory = Memory::new(&[0x90, 0x89, 0x0e, 0xe6, 0xf4]);
        let mut cpu = memory.cpu(DATA);
        let ctx = cpu.context_mut();
        ctx.lapic_mmio_write(0xf0, bytes_of(&0x1ff_u32));
        ctx.idtr = DescriptorTablePtr::new(0xfff, DATA);
        ctx.rflags |= 1 << 9;
        ctx.evict_tlb_va(DATA);
        cpu.inject_interrupt(0x41);
        let mut mem = memory.clone();
        memory.0.fuse.store(true, SeqCst);
        let caught = catch_unwind(AssertUnwindSafe(|| cpu.step()));
        assert_eq!(
            panic_words(caught.expect_err("external interrupt IDT did not panic")).as_deref(),
            Some("the fuse has blown")
        );
        assert_broken_and_frozen(&mut cpu, &mut mem, "deliver_external_interrupt");
    }

    // 5. Exception IDT delivery (`UD2` -> `deliver_exception_with_escalation` -> `deliver_idt_vector`).
    {
        let memory = Memory::new(&[0x0f, 0x0b]);
        let mut cpu = memory.cpu(DATA);
        cpu.context_mut().idtr = DescriptorTablePtr::new(0xfff, DATA);
        // Warm up the UD2 block and CODE TLB (all-zero IDT escalates cleanly to TripleFault).
        assert!(matches!(
            cpu.step(),
            Ok(Some(SoftMachineExit::TripleFault { .. }))
        ));
        let ctx = cpu.context_mut();
        ctx.rip = CODE;
        ctx.evict_tlb_va(DATA);
        let mut mem = memory.clone();
        memory.0.fuse.store(true, SeqCst);
        let caught = catch_unwind(AssertUnwindSafe(|| cpu.step()));
        assert_eq!(
            panic_words(caught.expect_err("exception IDT did not panic")).as_deref(),
            Some("the fuse has blown")
        );
        assert_broken_and_frozen(&mut cpu, &mut mem, "deliver_exception_with_escalation");
    }
}

/// Clock (`TscClock`) panics in timer polling, mid-chain block publication, `HLT` wait, and
/// session close (`RunningMachine::drop`) mark the CPU `Broken`.
#[test]
fn a_panic_in_the_clock_between_blocks_breaks_the_cpu() {
    // 1. `poll_apic_timer` at run_chain entry and in SoftCpu::step_block.
    for via_soft_cpu in [false, true] {
        let memory = Memory::new(&[0x90, 0x89, 0x0e, 0xe6, 0xf4]);
        let mut cpu = memory.cpu(DATA);
        let clock = Arc::new(Clock::default());
        cpu.set_clock(clock.clone());
        let ctx = cpu.context_mut();
        ctx.lapic_mmio_write(0xf0, bytes_of(&0x1ff_u32));
        // Arm a one-shot APIC timer (unmasked, vector 0x40, initial count 1000).
        ctx.lapic_mmio_write(0x320, bytes_of(&0x40_u32));
        ctx.lapic_mmio_write(0x380, bytes_of(&1000_u32));
        let mut mem = memory.clone();
        clock.stopped.store(true, SeqCst);
        let caught = catch_unwind(AssertUnwindSafe(|| {
            if via_soft_cpu {
                drop(cpu.cpu_mut().step_block(&mut mem));
            } else {
                drop(cpu.step());
            }
        }));
        assert_eq!(
            panic_words(caught.expect_err("poll_apic_timer did not panic")).as_deref(),
            Some("the clock has stopped at 1")
        );
        clock.stopped.store(false, SeqCst);
        assert_broken_and_frozen(
            &mut cpu,
            &mut mem,
            if via_soft_cpu {
                "poll_apic_timer via SoftCpu"
            } else {
                "poll_apic_timer via SoftMachine"
            },
        );
        assert_eq!(memory.next(), 0);
    }

    // 2. Mid-chain `msrs.publish_blocks()` inside `RunningMachine::run_chain`.
    {
        let mut code = [0xeb, 0].repeat(BLOCK_TSC_FOLD_BLOCKS as usize + 2);
        code.extend_from_slice(&[0x89, 0x0e, 0xe6, 0xf4]);
        let memory = Memory::new(&code);
        let mut cpu = memory.cpu(DATA);
        let clock = Arc::new(Clock::default());
        cpu.set_clock(clock.clone());
        let mut mem = memory.clone();
        clock.stopped.store(true, SeqCst);
        let caught = catch_unwind(AssertUnwindSafe(|| {
            let mut session = cpu.running();
            drop(session.run_chain(BLOCK_TSC_FOLD_BLOCKS + 4, &|| false, |_, _| {}));
        }));
        assert_eq!(
            panic_words(caught.expect_err("mid-chain publish_blocks did not panic")).as_deref(),
            Some("the clock has stopped at 1")
        );
        clock.stopped.store(false, SeqCst);
        assert_broken_and_frozen(&mut cpu, &mut mem, "mid-chain publish_blocks");
        assert_eq!(memory.next(), 0);
    }

    // 3. `HLT` wait (`wait_for_apic_event` -> `Clock::wait_until` panics).
    {
        let memory = Memory::new(&[0xf4, 0x89, 0x0e, 0xe6, 0xf4]);
        let mut cpu = memory.cpu(DATA);
        let clock = Arc::new(Clock::default());
        cpu.set_clock(clock);
        cpu.set_hlt_wait_timeout(Some(Duration::from_millis(10)));
        let mut mem = memory.clone();
        let caught = catch_unwind(AssertUnwindSafe(|| cpu.step()));
        assert_eq!(
            panic_words(caught.expect_err("HLT wait_until did not panic")).as_deref(),
            Some("internal error: entered unreachable code: nobody waits here")
        );
        cpu.set_hlt_wait_timeout(None);
        assert_broken_and_frozen(&mut cpu, &mut mem, "HLT wait_until");
        assert_eq!(memory.next(), 0);
    }

    // 4. `RunningMachine::drop` (`msrs.publish_blocks()` on session close).
    {
        let data = CODE_AGAIN + 0xfff;
        let (memory, mut cpu, clock) = ready(&[0x90], data);
        let mut mem = memory.clone();
        let caught = catch_unwind(AssertUnwindSafe(|| {
            let mut session = cpu.running();
            for _ in 0..BEFORE {
                assert_eq!(session.step_with_kick(&|| false), Ok(None));
            }
            clock.stopped.store(true, SeqCst);
            drop(session);
        }));
        assert_eq!(
            panic_words(caught.expect_err("RunningMachine::drop did not panic")).as_deref(),
            Some("the clock has stopped at 1")
        );
        clock.stopped.store(false, SeqCst);
        assert_broken_and_frozen(&mut cpu, &mut mem, "RunningMachine::drop");
        assert_eq!(memory.next(), 0);
    }
}

/// Embedder callbacks (`host_kicked`, `retired`, `CpuidAuthority`) that panic while running or
/// stepping mark the CPU `Broken`.
#[test]
fn a_panic_in_embedder_callbacks_breaks_the_cpu() {
    // 1. `host_kicked` panicking at `run_chain` entry.
    {
        let memory = Memory::new(&[0x90, 0x89, 0x0e, 0xe6, 0xf4]);
        let mut cpu = memory.cpu(DATA);
        let mut mem = memory.clone();
        let caught = catch_unwind(AssertUnwindSafe(|| {
            cpu.step_with_kick(&|| panic!("host_kicked entry panicked"))
        }));
        assert_eq!(
            panic_words(caught.expect_err("host_kicked entry did not panic")).as_deref(),
            Some("host_kicked entry panicked")
        );
        assert_broken_and_frozen(&mut cpu, &mut mem, "host_kicked entry");
        assert_eq!(memory.next(), 0);
    }

    // 2. `host_kicked` panicking mid-chain (on the 2nd check, after block 0 retires).
    {
        let mut code = [0xeb, 0].repeat(4);
        code.extend_from_slice(&[0x89, 0x0e, 0xe6, 0xf4]);
        let memory = Memory::new(&code);
        let mut cpu = memory.cpu(DATA);
        cpu.cpu_mut().set_jit_chaining(false);
        let mut mem = memory.clone();
        let calls = AtomicUsize::new(0);
        let caught = catch_unwind(AssertUnwindSafe(|| {
            let mut session = cpu.running();
            drop(session.run_chain(
                4,
                &|| {
                    assert!(
                        calls.fetch_add(1, SeqCst) == 0,
                        "host_kicked mid-chain panicked"
                    );
                    false
                },
                |_, _| {},
            ));
        }));
        assert_eq!(
            panic_words(caught.expect_err("host_kicked mid-chain did not panic")).as_deref(),
            Some("host_kicked mid-chain panicked")
        );
        assert_broken_and_frozen(&mut cpu, &mut mem, "host_kicked mid-chain");
        assert_eq!(memory.next(), 0);
    }

    // 3. `retired` callback panicking mid-chain in `RunningMachine::run_chain`.
    {
        let mut code = [0xeb, 0].repeat(4);
        code.extend_from_slice(&[0x89, 0x0e, 0xe6, 0xf4]);
        let memory = Memory::new(&code);
        let mut cpu = memory.cpu(DATA);
        cpu.cpu_mut().set_jit_chaining(false);
        let mut mem = memory.clone();
        let caught = catch_unwind(AssertUnwindSafe(|| {
            let mut session = cpu.running();
            drop(session.run_chain(4, &|| false, |_, _| panic!("retired callback panicked")));
        }));
        assert_eq!(
            panic_words(caught.expect_err("retired callback did not panic")).as_deref(),
            Some("retired callback panicked")
        );
        assert_broken_and_frozen(&mut cpu, &mut mem, "retired callback");
        assert_eq!(memory.next(), 0);
    }

    // 4. `CpuidAuthority::cpuid` callback panicking during guest `CPUID` (`0F A2`).
    for via_soft_cpu in [false, true] {
        let memory = Memory::new(&[0x0f, 0xa2, 0x89, 0x0e, 0xe6, 0xf4]);
        let fuse = Arc::new(AtomicBool::new(false));
        let cpuid = Box::new(PanickingCpuid {
            inner: GuestCpuidView::default(),
            fuse: fuse.clone(),
        });
        let mut cpu = SoftMachine::new(memory.clone(), cpuid).unwrap();
        let ctx = cpu.context_mut();
        (ctx.cr3, ctx.rip) = (PML4, CODE);
        (ctx.gpr[reg::RSI], ctx.gpr[reg::RCX]) = (NEXT, 1);
        ctx.set_cpl(0);
        ctx.cs = SoftSegment::kernel_code64(8);
        ctx.ss = SoftSegment::kernel_data(16);
        let mut mem = memory.clone();
        fuse.store(true, SeqCst);
        let caught = catch_unwind(AssertUnwindSafe(|| {
            if via_soft_cpu {
                drop(cpu.cpu_mut().step_block(&mut mem));
            } else {
                drop(cpu.step());
            }
        }));
        assert_eq!(
            panic_words(caught.expect_err("CPUID did not panic")).as_deref(),
            Some("the cpuid fuse has blown")
        );
        assert_broken_and_frozen(
            &mut cpu,
            &mut mem,
            if via_soft_cpu {
                "CpuidAuthority via SoftCpu"
            } else {
                "CpuidAuthority via SoftMachine"
            },
        );
        assert_eq!(memory.next(), 0);
    }
}

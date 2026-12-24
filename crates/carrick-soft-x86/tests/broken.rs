//! Translated code calls Rust for what it can't do itself. If that panics, one CPU ends and says why. The process goes on, and
//! so do the other CPUs.
//!
//! Each test has a panic of its own, in what the engine is given: its memory, or its clock. The clock is one that panics each
//! time after that, as one with a lock does.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use carrick_machine::GuestRam;
use carrick_soft_x86::{
    ApicNode, BLOCK_TSC_FOLD_BLOCKS, EmitError, ExtentRecord, ExtentTable, FrameGpa,
    GuestCpuidView, LinearPlacement, OwnerGeneration, RootGpa, SoftMachine, SoftMachineExit,
    SoftMmuMemory, SoftSegment, SoftVcpuSeat, TscClock, reg, write_guest_bytes,
};
use carrick_wire::{Gpa, bytes_of};
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    process::Command,
    sync::{
        Arc, RwLock, Weak,
        atomic::{AtomicBool, Ordering::SeqCst},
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
    /// It panics once.
    fuse: AtomicBool,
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
                        drop(write_guest_bytes(
                            cpu.context_mut(),
                            &mut its,
                            data,
                            &[0; 2],
                        ));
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

//! Translated code calls Rust for what it can't do itself. If that panics, one CPU ends and says why. The process goes on, and
//! so do the other CPUs.
//!
//! Each test has a panic of its own, in what the engine is given: its memory, or its clock.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use carrick_machine::GuestRam;
use carrick_soft_x86::{
    ApicNode, EmitError, ExtentRecord, ExtentTable, FrameGpa, GuestCpuidView, LinearPlacement,
    OwnerGeneration, RootGpa, SoftMachine, SoftMachineExit, SoftMmuMemory, SoftSegment,
    SoftVcpuSeat, TscClock, reg,
};
use carrick_wire::{Gpa, bytes_of};
use std::{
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
const GEN: OwnerGeneration = OwnerGeneration::FIRST;

#[derive(Debug, Default)]
struct Fuse(AtomicBool);
impl Fuse {
    /// It panics once.
    fn look(&self) {
        assert!(!self.0.swap(false, SeqCst), "the fuse has blown");
    }
}

struct Vm {
    _ram: GuestRam,
    place: LinearPlacement,
    extents: RwLock<ExtentTable>,
    fuse: Arc<Fuse>,
}
#[derive(Clone)]
struct Memory(Arc<Vm>);
// SAFETY: `Vm` has the RAM for as long as any CPU has the `Vm`.
unsafe impl SoftMmuMemory for Memory {
    fn with_placement<R>(&self, f: impl FnOnce(&LinearPlacement) -> R) -> R {
        self.0.fuse.look();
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
        let mut extents = ExtentTable::new();
        assert!(extents.install(ExtentRecord::new(FrameGpa::new(0), RAM, GEN)));
        let root = RootGpa::page_aligned(FrameGpa::new(PML4)).unwrap();
        assert!(extents.set_root_generation(root, GEN));
        let (base, len) = ram.mapping();
        // SAFETY: `Vm` keeps the RAM.
        let place = unsafe { LinearPlacement::with_x86_defaults(base.as_ptr().addr(), len) };
        Memory(Arc::new(Vm {
            _ram: ram,
            place: place.unwrap(),
            extents: RwLock::new(extents),
            fuse: Arc::default(),
        }))
    }
    fn cpu(&self, data: u64) -> SoftMachine<Memory> {
        let cpuid = Box::new(GuestCpuidView::default());
        let mut cpu = SoftMachine::new(self.clone(), cpuid).unwrap();
        let ctx = cpu.context_mut();
        (ctx.cr3, ctx.rip) = (PML4, CODE);
        (ctx.gpr[reg::RBX], ctx.gpr[reg::RDI]) = (data, data);
        ctx.set_cpl(0);
        ctx.cs = SoftSegment::kernel_code64(8);
        ctx.ss = SoftSegment::kernel_data(16);
        cpu
    }
}

/// It never moves.
#[derive(Debug)]
struct Clock(Arc<Fuse>);
impl TscClock for Clock {
    fn now_tsc(&self, _: u64) -> u64 {
        self.0.look();
        1
    }
    fn peek_tsc(&self, _: u64, _: u64) -> Option<u64> {
        Some(1)
    }
    fn account_block(&self) {}
    fn account_blocks(&self, _: u64) {}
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

enum Panics {
    Memory,
    Clock,
}
/// Runs `insn`, which works with `data`, twice. The second time, one of its helpers panics, because `what` does.
fn breaks(test: &str, insn: &[u8], data: u64, what: Panics) {
    // If the panic goes on, that's the end of the process. So this one is another process.
    const CHILD: &str = "CARRICK_BREAKS";
    if std::env::var_os(CHILD).is_none() {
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
        return;
    }
    // OUT 0xf4, AL is the end.
    let memory = Memory::new(&[insn, &[0xe6, 0xf4]].concat());
    let mut cpu = memory.cpu(data);
    let clock = Arc::new(Clock(Arc::default()));
    cpu.set_clock(clock.clone());
    assert!(is_out(cpu.run(10)), "it doesn't work at all");

    // Now the block is there, and only the page of the data must be looked for.
    let ctx = cpu.context_mut();
    (ctx.rip, ctx.gpr[reg::RDI]) = (CODE, data);
    ctx.evict_tlb_va(data);
    let fuse = match what {
        Panics::Memory => &memory.0.fuse,
        Panics::Clock => &clock.0,
    };
    fuse.0.store(true, SeqCst);
    let broken = Err(EmitError::Broken {
        va: CODE,
        why: "the fuse has blown".to_owned(),
    });
    assert_eq!(cpu.run(10), broken, "it doesn't say what went wrong");

    // It stays where it is, even if there is an interrupt.
    let ctx = cpu.context_mut();
    let rip = ctx.rip;
    ctx.rflags |= 1 << 9;
    ctx.lapic_mmio_write(0xf0, bytes_of(&0x1ff_u32));
    cpu.inject_interrupt(0x41);
    assert_eq!(cpu.run(10), broken, "it ran again");
    assert_eq!(cpu.context().rip, rip, "it ran again");

    // And nobody waits for it.
    let (tell, news) = channel();
    thread::spawn(move || tell.send(is_out(memory.cpu(DATA + 62).run(10))));
    let went_on = news.recv_timeout(Duration::from_secs(30));
    assert_eq!(went_on, Ok(true), "another CPU doesn't get on");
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

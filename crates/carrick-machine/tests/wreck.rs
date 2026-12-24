//! What a machine leaves behind. Its CPUs are host code that does what a dying kernel does.
use carrick_machine::*;
use carrick_wire::{Atomics, BootRecord, Count, CrashRecord, Cursor, TraceRing};
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering::*},
    },
    thread,
    time::{Duration, Instant},
};

const CPUS: u32 = 3;
/// Neither the first nor the last.
const DYING: CpuId = CpuId(1);
const PC: (&str, u64) = ("PC", 0xffff_8000_0000_1234);

fn record() -> BootRecord {
    let zero = [0; size_of::<BootRecord>()];
    BootRecord {
        cpus: CPUS,
        crash: RAM_BASE.0 + 0x1000,
        trace: RAM_BASE.0 + 0x10000,
        ..Cursor::new(&zero).take().unwrap()
    }
}
fn ram() -> Arc<GuestRam> {
    Arc::new(GuestRam::new(RAM_BASE, 2 << 20).unwrap())
}
/// What `cpu` has of those that start at `first`, as the guest finds it.
fn own<T: Atomics>(ram: &GuestRam, first: u64, cpu: CpuId) -> &T {
    let len = size_of::<T>() as u64;
    let all = ram.bytes(Gpa(first + u64::from(cpu.0) * len), len);
    all.unwrap().view(0).unwrap()
}
fn die(ram: &GuestRam, cpu: CpuId, why: &[u8]) {
    let words: &CrashRecord = own(ram, record().crash, cpu);
    words.thread.store(0xfeed, Relaxed);
    for (to, value) in words.site.iter().zip([1, 2, 3, 4, 5]) {
        to.store(value, Relaxed);
    }
    for (to, &byte) in words.text.iter().zip(why) {
        to.store(byte, Relaxed);
    }
    words.text_len.store(why.len() as u32, Release);
}

struct Toy {
    ram: Arc<GuestRam>,
    kicked: [AtomicBool; CPUS as usize],
}
struct ToyCpu {
    vm: Arc<Toy>,
    seat: Seated,
}
impl Backend for Toy {
    type Cpu = ToyCpu;
    type Options = ();
    const MACHINE: Machine = Machine::X86_64;
    fn create(_: &VmConfig, _: (), _: Arc<dyn Bell>) -> Result<(Toy, HostFacts), CreateError> {
        unreachable!()
    }
    fn ram(&self) -> &Arc<GuestRam> {
        &self.ram
    }
    fn map_image(&self, _: ImageFile) -> Result<Gpa, MapError> {
        unreachable!()
    }
    fn bind(self: &Arc<Self>, seat: Seat, _: &EntryState) -> Result<ToyCpu, CpuError> {
        Ok(ToyCpu {
            vm: self.clone(),
            seat: seat.sit(),
        })
    }
    fn interrupt(&self, _: CpuId) {
        unreachable!()
    }
    fn kick(&self, cpu: CpuId) {
        self.kicked[cpu.0 as usize].store(true, SeqCst);
    }
    fn entry_refusals(&self) -> u64 {
        0
    }
    fn entry_moves(&self) -> u64 {
        0
    }
    fn exits(&self) -> u64 {
        0
    }
}
impl Cpu for ToyCpu {
    fn seat(&self) -> &Seated {
        &self.seat
    }
    fn run(&mut self, _: &Sealed) -> Stop {
        let id = self.seat.id();
        if id == DYING {
            die(&self.vm.ram, id, b"a fault in the kernel");
            return Stop::Halted(HaltCode::FATAL);
        }
        let end = Instant::now() + Duration::from_secs(10);
        while !self.vm.kicked[id.0 as usize].load(SeqCst) {
            assert!(Instant::now() < end, "nobody kicked {id:?} after the halt");
            thread::yield_now();
        }
        Stop::Kicked
    }
    fn registers(&mut self) -> Result<RegisterFile, CpuError> {
        Ok(RegisterFile(vec![PC]))
    }
}

/// The CPU's own thread asks for its registers while it still has the CPU. The rest is in RAM, which is
/// there for as long as somebody wants it.
#[test]
fn a_crash_is_read_after_the_halt() {
    let ram = ram();
    let vm = Arc::new(Toy {
        ram: ram.clone(),
        kicked: [const { AtomicBool::new(false) }; CPUS as usize],
    });
    let (roster, seats) = Roster::new(CpuCount::new(CPUS).unwrap());
    let registers = Mutex::new(Vec::new());
    let entry = EntryState {
        pc: 0,
        record: 0,
        registers: Vec::new(),
    };
    thread::scope(|all| {
        for seat in seats {
            let (vm, roster) = (vm.clone(), roster.clone());
            let (registers, entry) = (&registers, &entry);
            all.spawn(move || {
                run_cpu(vm.clone(), roster, seat, entry, &|cpu, stop| {
                    if let Stop::Halted(code) = stop {
                        assert_eq!(code, HaltCode::FATAL);
                        let file = cpu.registers().unwrap();
                        registers.lock().unwrap().push((cpu.seat().id(), file));
                        (0..CPUS).for_each(|peer| vm.kick(CpuId(peer)));
                    }
                    Next::Leave
                });
            });
        }
    });
    drop(vm);

    let wreck = Wreck {
        why: "halt 1".to_owned(),
        crashes: crashes(&ram, &record()),
        registers: registers.into_inner().unwrap(),
    };
    let [crash] = &wreck.crashes[..] else {
        panic!("one CPU died: {wreck}");
    };
    assert_eq!((crash.cpu, crash.thread), (DYING, 0xfeed));
    assert_eq!(crash.why, "a fault in the kernel");
    assert_eq!(crash.site, [1, 2, 3, 4, 5]);
    let want = "halt 1\n\
        cpu 1 thread 0xfeed crashed: a fault in the kernel (pc=0x1 sp=0x2 fp=0x3 cause=0x4 addr=0x5)\n\
        cpu 1 registers: PC=0xffff800000001234";
    assert_eq!(wreck.to_string(), want);
}

#[test]
fn a_wreck_says_that_it_has_no_registers() {
    let wreck = Wreck {
        why: "nobody answers".to_owned(),
        crashes: Vec::new(),
        registers: Vec::new(),
    };
    let want = "nobody answers\nnobody read the registers";
    assert_eq!(wreck.to_string(), want);
}

/// A kernel that gives up may have broken this too.
#[test]
fn last_words_may_be_anything() {
    let ram = ram();
    let died = || crashes(&ram, &record());
    assert!(died().is_empty());

    die(&ram, CpuId(2), &[b'x', 0xff, b'y']);
    die(&ram, CpuId(0), b"first");
    let words: &CrashRecord = own(&ram, record().crash, CpuId(0));
    words.text_len.store(u32::MAX, Relaxed);
    let [first, last] = &died()[..] else {
        panic!("two CPUs died: {:?}", died());
    };
    assert_eq!((first.cpu, last.cpu), (CpuId(0), CpuId(2)));
    let all = words.text.len();
    assert_eq!(first.why, format!("first{}", "\0".repeat(all - 5)));
    assert_eq!(last.why, "x\u{fffd}y");
}

/// It may be on its way to a terminal, or into a file that somebody reads line by line.
#[test]
fn last_words_are_harmless_when_they_are_shown() {
    let ram = ram();
    let said = "it's \"bad\"\n\x1b[2J\r\u{202e}\\";
    die(&ram, DYING, said.as_bytes());
    let [crash] = &crashes(&ram, &record())[..] else {
        panic!("one CPU died")
    };
    assert_eq!(crash.why, said);
    let shown = crash.to_string();
    let safe = r#"it's "bad"\n\u{1b}[2J\r\u{202e}\\ (pc="#;
    assert!(shown.contains(safe), "{shown}");
}

#[test]
fn counts_are_added_up_over_all_cpus() {
    let ram = ram();
    assert_eq!(counts(&ram, &record()), [0; Count::ALL]);
    for cpu in 0..CPUS {
        let ring: &TraceRing = own(&ram, record().trace, CpuId(cpu));
        for (at, count) in ring.counts.iter().enumerate() {
            count.store((at as u64 + 1) * 10u64.pow(cpu), Relaxed);
        }
    }
    let want = std::array::from_fn(|at| (at as u64 + 1) * 111);
    assert_eq!(counts(&ram, &record()), want);

    let broken: &TraceRing = own(&ram, record().trace, CpuId(0));
    broken.counts[0].store(u64::MAX, Relaxed);
    assert_eq!(counts(&ram, &record())[0], u64::MAX);
}

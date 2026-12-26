//! What a machine leaves behind. Its CPUs are host code that does what a dying kernel does.
use carrick_machine::*;
use carrick_wire::{Atomics, BootRecord, Count, CrashRecord, Cursor, Event, TraceRing};
use std::{
    fmt::Write,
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
        stood: Vec::new(),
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
        stood: Vec::new(),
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

/// A kernel's words can be longer than its record. What is left out is no part of them.
#[test]
fn last_words_are_cut() {
    let ram = ram();
    for (more, cpu) in [("bcd", CpuId(0)), ("b", CpuId(1)), ("", CpuId(2))] {
        let left: &CrashRecord = own(&ram, record().crash, cpu);
        let most = left.text.len();
        let first = "a".repeat(most - 1);
        let mut words = left.last_words();
        let all_of_it = write!(words, "{first}{more}").is_ok();
        assert_eq!(all_of_it, more.len() < 2, "{more:?} is left out");
        let read = || left.text_len.load(Relaxed) as usize;
        assert_eq!(read(), 0, "nobody reads them before they are whole");
        words.end();
        let there: String = (first + more).chars().take(most).collect();
        assert_eq!(read(), there.len(), "how many bytes are there");
        let died = crashes(&ram, &record());
        assert_eq!(died.last().expect("it has died").why, there);
    }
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

#[test]
fn stock_pages_reads_cpu_zero_ring() {
    let ram = ram();
    assert_eq!(carrick_machine::stock_pages(&ram, &record()), 0);
    let ring: &TraceRing = own(&ram, record().trace, CpuId(0));
    ring.stock_pages.store(8192, Relaxed);
    assert_eq!(carrick_machine::stock_pages(&ram, &record()), 8192);
}

/// As the kernel does it. Each part of a note says which one it is.
fn note(ring: &TraceRing, number: u64) {
    let entry = &ring.entries[number as usize % ring.entries.len()];
    entry.time.store(number, Relaxed);
    entry.event.store(Event::Switch as u32, Relaxed);
    entry.thread.store(number as u32, Relaxed);
    entry.a.store(number, Relaxed);
    ring.next.store(number + 1, Release);
}
#[test]
fn the_latest_notes_are_there_in_their_order() {
    let ram = ram();
    let ring: &TraceRing = own(&ram, record().trace, DYING);
    let numbers = || {
        let mut all = trace(&ram, &record());
        assert_eq!(all.len(), CPUS as usize);
        let its = all.remove(DYING.0 as usize);
        assert!(all.iter().all(Vec::is_empty), "they are another CPU's");
        its.iter().map(|noted| noted.number).collect::<Vec<_>>()
    };
    assert_eq!(numbers(), []);
    (0..3).for_each(|number| note(ring, number));
    assert_eq!(numbers(), [0, 1, 2]);
    (3..5_000).for_each(|number| note(ring, number));
    // The ring has more. But the CPU could be writing over the first of those already, and we wouldn't know.
    assert_eq!(numbers(), (3_081..5_000).collect::<Vec<_>>());
    // Not one of ours. Whatever wrote that, the others are still right.
    ring.entries[4_999 % ring.entries.len()]
        .event
        .store(0xbad, Relaxed);
    assert_eq!(numbers(), (3_081..4_999).collect::<Vec<_>>());
}
/// A CPU writes on and on, and we look until it has written over what we were reading a thousand times.
#[test]
fn notes_are_whole_while_a_cpu_goes_on() {
    let ram = ram();
    let ring: &TraceRing = own(&ram, record().trace, DYING);
    let enough = AtomicBool::new(false);
    thread::scope(|scope| {
        scope.spawn(|| {
            let numbers = (0..).take_while(|_| !enough.load(Relaxed));
            numbers.for_each(|number| note(ring, number))
        });
        let mut met = 0;
        let mut whole = || {
            while met < 1_000 {
                let before = ring.next.load(Relaxed);
                let notes = trace(&ram, &record()).remove(DYING.0 as usize);
                met += u32::from(ring.next.load(Relaxed) > before + 1);
                for noted in notes {
                    let parts = [noted.time, noted.about, noted.thread.into()];
                    if parts != [noted.number, noted.number, noted.number & 0xffff_ffff] {
                        return Err(noted);
                    }
                }
            }
            Ok(())
        };
        let whole = whole();
        enough.store(true, Relaxed);
        assert!(whole.is_ok(), "it's half of another note: {whole:?}")
    })
}

//! Starts the bare guest on any backend, and says how a test ended.
use crate::{Shared, TESTS};
use carrick_machine::{
    Backend, Bell, CpuCount, CpuId, Gpa, GuestRam, HaltCode, KernelFile, Next, Roster, Stop,
    VmConfig, run_cpu,
};
use carrick_wire::{Atomics, BootRecord, CrashRecord, MAX_CPUS};
use std::{
    fmt,
    mem::offset_of,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering::*},
        mpsc::{RecvTimeoutError, channel},
    },
    thread,
    time::Duration,
};

const RAM: u64 = 64 << 20;
const PAGE: u64 = 4096;
/// Far longer than any test takes.
const STUCK: Duration = Duration::from_secs(60);

/// How a guest stopped, and what it left behind.
#[derive(Debug)]
pub struct End {
    pub halt: HaltCode,
    /// What a failed test says about itself.
    pub words: String,
    /// What each CPU whose kernel gave up says about it.
    pub crashes: Vec<Crash>,
    /// What the test reports, each in its own way.
    pub out: [u64; 8],
    pub rings: u64,
}
impl fmt::Display for End {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "halt {}", self.halt.0)?;
        if !self.words.is_empty() {
            write!(f, ": {}", self.words)?;
        }
        for crash in &self.crashes {
            write!(f, "; {crash}")?;
        }
        if self.out.iter().any(|&v| v != 0) {
            write!(f, "; out={:x?}", self.out)?;
        }
        Ok(())
    }
}

#[derive(Debug)]
pub struct Crash {
    pub cpu: CpuId,
    pub thread: u64,
    pub why: String,
    /// The program counter, the stack pointer, the frame pointer, the cause and the address.
    pub site: [u64; 5],
}
impl fmt::Display for Crash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "cpu {} thread {:#x} crashed: {} (pc={:#x} sp={:#x} fp={:#x} cause={:#x} addr={:#x})",
            self.cpu.0,
            self.thread,
            self.why,
            self.site[0],
            self.site[1],
            self.site[2],
            self.site[3],
            self.site[4],
        )
    }
}

/// Runs a test, and fails with the guest's own words if the guest does.
pub fn passes<B: Backend>(
    kernel: &[u8],
    own: B::Options,
    test: &str,
    cpus: u32,
    rounds: u32,
) -> End {
    let end = run::<B>(kernel, own, test, cpus, rounds);
    assert_eq!(end.halt, HaltCode::DONE, "{test} on {cpus} CPUs: {end}");
    end
}

/// Runs one of [`TESTS`] on a machine of its own, until the guest halts.
///
/// # Panics
/// If the machine can't be made or breaks, or the guest never halts.
pub fn run<B: Backend>(kernel: &[u8], own: B::Options, test: &str, cpus: u32, rounds: u32) -> End {
    let number = TESTS.iter().position(|name| *name == test);
    let number = number.unwrap_or_else(|| panic!("unknown test {test:?}")) as u32;
    let kernel = KernelFile::parse(kernel, B::ELF_MACHINE).expect("the guest's own file");
    let cpus = CpuCount::new(cpus).expect("a possible number of CPUs");
    let rings = Arc::new(Rings(AtomicU64::new(0)));
    let (vm, facts) =
        B::create(&VmConfig { cpus, ram: RAM }, own, rings.clone()).expect("a machine");
    let vm = Arc::new(vm);
    let ram = vm.ram();

    // The guest allocates upward from `free_base`, so the crash records sit at the top of RAM.
    let crashes = Gpa(ram.base().0 + RAM - (MAX_CPUS * size_of::<CrashRecord>()) as u64);
    let record = BootRecord {
        // The loader fills in the first ones.
        protocol: 0,
        bytes: 0,
        _pad: 0,
        ram_base: 0,
        ram_len: 0,
        free_base: 0,
        cpus: cpus.get(),
        images_base: facts.images_base.0,
        images_len: facts.images_len,
        counter_hz: facts.counter_hz.get(),
        slots: 0,
        trace: 0,
        crash: crashes.0,
        platform: facts.platform,
        seed: [0; 32],
    };
    let entry = kernel.load(ram, record).expect("room for the guest");
    let free = view::<AtomicU64>(
        ram,
        Gpa(entry.record + offset_of!(BootRecord, free_base) as u64),
    )
    .load(Relaxed);
    assert!(
        free + PAGE <= crashes.0,
        "no room for shared page and crash records"
    );
    let shared: &Shared = view(ram, Gpa(free));
    shared.test.store(number, Relaxed);
    shared.rounds.store(rounds, Relaxed);

    let (roster, seats) = Roster::new(cpus);
    let over = Arc::new(AtomicBool::new(false));
    let last: Arc<Vec<Mutex<String>>> = Arc::new(
        (0..cpus.get())
            .map(|_| Mutex::new("not bound yet".to_owned()))
            .collect(),
    );
    let (tell, news) = channel();
    let threads: Vec<_> = seats
        .into_iter()
        .map(|seat| {
            let (vm, roster, entry) = (vm.clone(), roster.clone(), entry.clone());
            let (over, tell, last) = (over.clone(), tell.clone(), last.clone());
            thread::spawn(move || {
                let seat_id = seat.id().0 as usize;
                let set_state = |state: String| {
                    *last[seat_id]
                        .lock()
                        .expect("nothing panics while it holds this") = state;
                };
                set_state("running".to_owned());
                run_cpu(vm, roster, seat, &entry, &|id, stop| match stop {
                    Stop::Kicked if !over.load(SeqCst) => {
                        set_state("kicked (re-entering)".to_owned());
                        Next::Again
                    }
                    Stop::Kicked => {
                        set_state("kicked (leaving)".to_owned());
                        Next::Leave
                    }
                    stop => {
                        set_state(match &stop {
                            Stop::Halted(code) => format!("halted({})", code.0),
                            Stop::Broken(why) => format!("broken({})", why.0),
                            Stop::Kicked => unreachable!(),
                        });
                        let _ = tell.send((id, stop));
                        Next::Leave
                    }
                });
            })
        })
        .collect();
    drop(tell);
    let first = news.recv_timeout(STUCK);
    over.store(true, SeqCst);
    for cpu in 0..cpus.get() {
        vm.kick(CpuId(cpu));
    }
    for thread in threads {
        thread.join().expect("a CPU's thread");
    }

    let crashes = (0..cpus.get()).filter_map(|cpu| {
        let at = crashes.0 + cpu as u64 * size_of::<CrashRecord>() as u64;
        let left: &CrashRecord = view(ram, Gpa(at));
        let why = text(&left.text_len, &left.text);
        let thread = left.thread.load(Relaxed);
        let site = left.site.each_ref().map(|word| word.load(Relaxed));
        let cpu = CpuId(cpu);
        (!why.is_empty()).then_some(Crash {
            cpu,
            thread,
            why,
            site,
        })
    });
    let end = End {
        halt: HaltCode::FATAL,
        words: text(&shared.words_len, &shared.words),
        crashes: crashes.collect(),
        out: shared.out.each_ref().map(|word| word.load(Relaxed)),
        rings: rings.0.load(Relaxed),
    };
    let broken = news
        .try_iter()
        .find(|(_, stop)| matches!(stop, Stop::Broken(_)));
    let failed = roster.failure();
    let states = || {
        (0..cpus.get())
            .map(|cpu| {
                let state = last[cpu as usize]
                    .lock()
                    .expect("nothing panics while it holds this");
                format!("cpu {cpu}: {state}")
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    match (first, broken) {
        (Ok((_, Stop::Halted(halt))), None) => End { halt, ..end },
        (Err(RecvTimeoutError::Timeout), broken) => panic!(
            "{test} on {} CPUs: timed out after {STUCK:?}; last state per CPU: [{}]; broken={broken:x?}, bind_failure={failed:?}, {end}",
            cpus.get(),
            states(),
        ),
        (Err(RecvTimeoutError::Disconnected), broken) => panic!(
            "{test} on {} CPUs: every CPU stopped without halting; last state per CPU: [{}]; broken={broken:x?}, bind_failure={failed:?}, {end}",
            cpus.get(),
            states(),
        ),
        (first, broken) => panic!(
            "{test} on {} CPUs: first={first:x?}, last state per CPU: [{}], broken={broken:x?}, bind_failure={failed:?}, {end}",
            cpus.get(),
            states(),
        ),
    }
}

struct Rings(AtomicU64);
impl Bell for Rings {
    fn ring(&self, _: CpuId) {
        self.0.fetch_add(1, Relaxed);
    }
}

fn view<T: Atomics>(ram: &GuestRam, at: Gpa) -> &T {
    let bytes = ram.bytes(at, size_of::<T>() as u64).expect("inside RAM");
    bytes.view(0).expect("aligned")
}

fn text(len: &AtomicU32, bytes: &[AtomicU8]) -> String {
    let len = (len.load(Acquire) as usize).min(bytes.len());
    let raw: Vec<u8> = bytes[..len].iter().map(|b| b.load(Relaxed)).collect();
    String::from_utf8_lossy(&raw).into_owned()
}

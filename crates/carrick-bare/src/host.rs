//! Starts the bare guest on any backend, and says how a test ended.
use crate::{CountRule, Shared, TESTS, TestRule, TestSpec};
use carrick_machine::{
    Backend, Bell, CpuCount, CpuId, Gpa, GuestRam, HaltCode, KernelFile, Next, Roster, Stop,
    VmConfig, run_cpu,
};
use carrick_wire::{Atomics, BootRecord, CrashRecord, MAX_CPUS};
use std::{
    any::Any,
    fmt,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering::*},
        mpsc::{RecvTimeoutError, Sender, channel},
    },
    thread,
    time::{Duration, Instant},
};

const RAM: u64 = 64 << 20;
const PAGE: u64 = 4096;
/// Far longer than any test takes.
const STUCK: Duration = Duration::from_secs(60);
/// How long to wait for kicked CPU threads to leave `run_cpu` before giving up and naming them.
const JOIN_WAIT: Duration = Duration::from_secs(10);

/// How the guest is built that a test boots. A planted test needs a planted guest.
pub const GUEST_PROFILE: &str = if cfg!(carrick_planted) {
    "checked"
} else {
    "release"
};
/// Where Cargo puts the guest for `target`: beside the test's own `CARGO_TARGET_TMPDIR`, so that no test
/// ever takes the guest of another build.
pub fn guest_file(tmpdir: &str, target: &str) -> PathBuf {
    let ours = Path::new(tmpdir).parent().expect("a target directory");
    ours.join(target).join(GUEST_PROFILE).join("guest")
}

/// How a guest stopped, and what it left behind.
#[derive(Debug)]
pub struct End {
    pub halt: HaltCode,
    /// The backend's `HostFacts::platform` words.
    pub platform: [u64; 4],
    /// How many rounds each CPU reported completing, indexed by `CpuId`.
    pub done: Vec<u32>,
    /// What a failed test says about itself.
    pub words: String,
    /// What each CPU whose kernel gave up says about it.
    pub crashes: Vec<Crash>,
    /// What the test reports, each in its own way.
    pub out: [u64; 8],
    pub rings: u64,
}
impl End {
    fn details(&self) -> Details<'_> {
        Details(self)
    }
}
struct Details<'a>(&'a End);
impl fmt::Display for Details<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let end = self.0;
        write!(f, "done={:?}", end.done)?;
        if !end.words.is_empty() {
            write!(f, ": {}", end.words)?;
        }
        for crash in &end.crashes {
            write!(f, "; {crash}")?;
        }
        if end.out.iter().any(|&v| v != 0) {
            write!(f, "; out={:x?}", end.out)?;
        }
        Ok(())
    }
}
impl fmt::Display for End {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "halt {} ({})", self.halt.0, self.details())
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

/// Runs a test, and fails with the guest's own words if the guest fails, leaves a crash record or
/// message, or finishes fewer rounds than asked for.
pub fn passes<B: Backend>(
    kernel: &[u8],
    own: B::Options,
    test: &str,
    cpus: u32,
    rounds: u32,
) -> End {
    passes_with::<B>(kernel, own, test, cpus, rounds, |_| {})
}

/// Like [`passes`], but runs `before_bind` on each CPU's thread before it binds to the VM.
pub fn passes_with<B: Backend>(
    kernel: &[u8],
    own: B::Options,
    test: &str,
    cpus: u32,
    rounds: u32,
    before_bind: impl Fn(CpuId) + Send + Sync + 'static,
) -> End {
    let end = run_with::<B>(kernel, own, test, cpus, rounds, before_bind);
    assert_passed(test, cpus, rounds, &end);
    end
}

/// Like [`passes`], for another kernel file with a list of its own.
pub fn passes_of<B: Backend>(
    tests: &[TestSpec],
    kernel: &[u8],
    own: B::Options,
    test: &str,
    cpus: u32,
    rounds: u32,
) -> End {
    let end = run_of::<B>(tests, kernel, own, test, cpus, rounds);
    assert_passed_of(tests, test, cpus, rounds, &end);
    end
}

/// Asserts that `end` finished cleanly with no message, no crash record, and satisfied the test's
/// [`crate::TestSpec`] rule in [`TESTS`].
pub fn assert_passed(test: &str, cpus: u32, rounds: u32, end: &End) {
    assert_passed_of(TESTS, test, cpus, rounds, end)
}
fn assert_passed_of(tests: &[TestSpec], test: &str, cpus: u32, rounds: u32, end: &End) {
    let spec = tests
        .iter()
        .find(|spec| spec.name == test)
        .unwrap_or_else(|| panic!("unknown test {test:?}"));
    let TestRule::Done(rule) = spec.rule else {
        panic!("{test} expects FATAL; call run instead of passes");
    };
    assert_eq!(end.halt, HaltCode::DONE, "{test} on {cpus} CPUs: {end}");
    assert!(
        end.words.is_empty(),
        "{test} on {cpus} CPUs left a message despite DONE: {end}"
    );
    assert!(
        end.crashes.is_empty(),
        "{test} on {cpus} CPUs left a crash record despite DONE: {end}"
    );
    assert_eq!(
        end.done.len(),
        cpus as usize,
        "{test} on {cpus} CPUs returned {} done counts: {end}",
        end.done.len()
    );
    for (cpu, &count) in end.done.iter().enumerate() {
        assert!(
            count > 0,
            "{test} on {cpus} CPUs: cpu {cpu} never ran: {end}"
        );
    }
    match rule {
        CountRule::EachCpu => {
            for (cpu, &count) in end.done.iter().enumerate() {
                assert!(
                    count >= rounds,
                    "{test} on {cpus} CPUs: cpu {cpu} finished only {count} of {rounds} rounds: {end}"
                );
            }
        }
        CountRule::FirstCpu => {
            assert!(
                end.done[0] >= rounds,
                "{test} on {cpus} CPUs: cpu 0 finished only {} of {rounds} rounds: {end}",
                end.done[0]
            );
        }
        CountRule::TotalInOut0 => {
            assert!(
                end.out[0] >= u64::from(rounds),
                "{test} on {cpus} CPUs finished only {} of {rounds} rounds: {end}",
                end.out[0]
            );
        }
    }
}

/// Runs one of [`TESTS`] on a machine of its own, until the guest halts.
///
/// # Panics
/// If `rounds` is 0, the machine can't be made or breaks, a CPU thread panics, or the guest never
/// halts or leaves within the timeout.
pub fn run<B: Backend>(kernel: &[u8], own: B::Options, test: &str, cpus: u32, rounds: u32) -> End {
    run_with::<B>(kernel, own, test, cpus, rounds, |_| {})
}

/// Like [`run`], for another kernel file with a list of its own.
pub fn run_of<B: Backend>(
    tests: &[TestSpec],
    kernel: &[u8],
    own: B::Options,
    test: &str,
    cpus: u32,
    rounds: u32,
) -> End {
    run_inner::<B>(
        tests,
        kernel,
        own,
        test,
        cpus,
        rounds,
        Arc::new(|_| {}),
        STUCK,
        JOIN_WAIT,
    )
}

/// Like [`run`], but runs `before_bind` on each CPU's thread before it binds to the VM.
pub fn run_with<B: Backend>(
    kernel: &[u8],
    own: B::Options,
    test: &str,
    cpus: u32,
    rounds: u32,
    before_bind: impl Fn(CpuId) + Send + Sync + 'static,
) -> End {
    run_inner::<B>(
        TESTS,
        kernel,
        own,
        test,
        cpus,
        rounds,
        Arc::new(before_bind),
        STUCK,
        JOIN_WAIT,
    )
}

#[derive(Debug)]
enum Event {
    Stopped(CpuId, Stop),
    Panicked,
}

struct FinishGuard {
    id: CpuId,
    finished: Sender<(CpuId, bool)>,
    news: Sender<Event>,
}
impl Drop for FinishGuard {
    fn drop(&mut self) {
        let panicked = thread::panicking();
        if panicked {
            let _ = self.news.send(Event::Panicked);
        }
        let _ = self.finished.send((self.id, panicked));
    }
}

struct AbortOnPanic {
    roster: Option<Arc<Roster>>,
    id: CpuId,
}
impl Drop for AbortOnPanic {
    fn drop(&mut self) {
        if thread::panicking()
            && let Some(roster) = self.roster.take()
        {
            let why = std::io::Error::other("thread panicked before binding");
            roster.abort(self.id, carrick_machine::CpuError(why));
        }
    }
}

#[expect(clippy::too_many_arguments, reason = "each caller varies its own few")]
fn run_inner<B: Backend>(
    tests: &[TestSpec],
    kernel: &[u8],
    own: B::Options,
    test: &str,
    cpus: u32,
    rounds: u32,
    before_bind: Arc<dyn Fn(CpuId) + Send + Sync>,
    run_wait: Duration,
    join_wait: Duration,
) -> End {
    assert!(rounds > 0, "{test}: rounds must be at least 1");
    let number = tests.iter().position(|spec| spec.name == test);
    let number = number.unwrap_or_else(|| panic!("unknown test {test:?}")) as u32;
    let kernel = KernelFile::parse(kernel, B::MACHINE).expect("the guest's own file");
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
        planted: 0,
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
    let record: BootRecord = ram
        .bytes(Gpa(entry.record), size_of::<BootRecord>() as u64)
        .expect("inside RAM")
        .read(0)
        .expect("a whole record");
    let free = record.free_base;
    assert!(
        free + PAGE <= crashes.0,
        "no room for shared page and crash records"
    );
    let shared: &Shared = view(ram, Gpa(free));
    shared.test.store(number, Relaxed);
    shared.rounds.store(rounds, Relaxed);
    for slot in &shared.done[..cpus.get() as usize] {
        slot.store(0, Relaxed);
    }

    let (roster, seats) = Roster::new(cpus);
    let over = Arc::new(AtomicBool::new(false));
    let last: Arc<Vec<Mutex<String>>> = Arc::new(
        (0..cpus.get())
            .map(|_| Mutex::new("not bound yet".to_owned()))
            .collect(),
    );
    let (tell, news) = channel();
    let (done_tx, done_rx) = channel();
    let mut threads: Vec<Option<thread::JoinHandle<()>>> = seats
        .into_iter()
        .map(|seat| {
            let (vm, roster, entry) = (vm.clone(), roster.clone(), entry.clone());
            let (over, tell, last, done_tx, before_bind) = (
                over.clone(),
                tell.clone(),
                last.clone(),
                done_tx.clone(),
                before_bind.clone(),
            );
            Some(thread::spawn(move || {
                let id = seat.id();
                let _guard = FinishGuard {
                    id,
                    finished: done_tx,
                    news: tell.clone(),
                };
                let set_state = |state: String| {
                    *last[id.0 as usize]
                        .lock()
                        .expect("nothing panics while it holds this") = state;
                };
                let mut abort = AbortOnPanic {
                    roster: Some(roster.clone()),
                    id,
                };
                set_state("preparing".to_owned());
                before_bind(id);
                abort.roster = None;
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
                    stop @ (Stop::Halted(_) | Stop::Broken(_)) => {
                        set_state(match &stop {
                            Stop::Halted(code) => format!("halted({})", code.0),
                            Stop::Broken(why) => format!("broken({})", why.0),
                            Stop::Kicked => unreachable!(),
                        });
                        let _ = tell.send(Event::Stopped(id, stop));
                        Next::Leave
                    }
                });
            }))
        })
        .collect();
    drop(tell);
    drop(done_tx);

    let first = news.recv_timeout(run_wait);
    over.store(true, SeqCst);
    for cpu in 0..cpus.get() {
        vm.kick(CpuId(cpu));
    }

    let deadline = Instant::now() + join_wait;
    let mut exited = vec![false; cpus.get() as usize];
    let mut panicked = Vec::new();
    let mut left_count = 0usize;
    while left_count < exited.len() {
        let left = deadline.saturating_duration_since(Instant::now());
        match done_rx.recv_timeout(left) {
            Ok((id, was_panic)) => {
                let idx = id.0 as usize;
                if !exited[idx] {
                    exited[idx] = true;
                    left_count += 1;
                }
                if was_panic {
                    *last[idx]
                        .lock()
                        .expect("nothing panics while it holds this") = "panicked".to_owned();
                    let msg = threads[idx]
                        .take()
                        .and_then(|t| t.join().err())
                        .map_or_else(|| "unknown panic".to_owned(), panic_message);
                    panicked.push(format!("cpu {}: {msg}", id.0));
                } else if let Some(handle) = threads[idx].take() {
                    let _ = handle.join();
                }
            }
            Err(RecvTimeoutError::Timeout) | Err(RecvTimeoutError::Disconnected) => break,
        }
    }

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
    let end = read_end(
        ram,
        crashes,
        shared,
        cpus.get(),
        facts.platform,
        rings.0.load(Relaxed),
    );
    let details = end.details();
    let stuck: Vec<String> = exited
        .iter()
        .enumerate()
        .filter(|(_, done)| !**done)
        .map(|(cpu, _)| format!("cpu {cpu}"))
        .collect();
    if !stuck.is_empty() {
        let failed = roster.failure();
        if roster.is_panicked() {
            panic!(
                "{test} on {} CPUs: timed out after {join_wait:?} waiting for [{}] to stop after kick; CPU panicked while running: {failed:?}; last state per CPU: [{}]; panicked={panicked:?}, {details}",
                cpus.get(),
                stuck.join(", "),
                states(),
            );
        }
        panic!(
            "{test} on {} CPUs: timed out after {join_wait:?} waiting for [{}] to stop after kick; last state per CPU: [{}]; panicked={panicked:?}, bind_failure={failed:?}, {details}",
            cpus.get(),
            stuck.join(", "),
            states(),
        );
    }
    if !panicked.is_empty() {
        panic!(
            "{test} on {} CPUs: CPU thread panicked: [{}]; last state per CPU: [{}]; {details}",
            cpus.get(),
            panicked.join("; "),
            states(),
        );
    }

    let mut stops = Vec::new();
    let first_err = match first {
        Ok(Event::Stopped(id, stop)) => {
            stops.push((id, stop));
            None
        }
        other => Some(other),
    };
    for ev in news.try_iter() {
        if let Event::Stopped(id, stop) = ev {
            stops.push((id, stop));
        }
    }
    let failed = roster.failure();
    // Every non-DONE stop wins over an earlier DONE so a late failure is never dropped.
    if let Some((id, stop)) = stops
        .iter()
        .find(|(_, s)| !matches!(s, Stop::Halted(HaltCode::DONE)))
    {
        return match stop {
            Stop::Halted(halt) => End { halt: *halt, ..end },
            other @ (Stop::Broken(_) | Stop::Kicked) => panic!(
                "{test} on {} CPUs: cpu {} stopped with {other:x?}; last state per CPU: [{}]; bind_failure={failed:?}, {details}",
                cpus.get(),
                id.0,
                states(),
            ),
        };
    }
    match first_err {
        None => End {
            halt: HaltCode::DONE,
            ..end
        },
        Some(Err(RecvTimeoutError::Timeout)) => panic!(
            "{test} on {} CPUs: timed out after {run_wait:?}; last state per CPU: [{}]; bind_failure={failed:?}, {details}",
            cpus.get(),
            states(),
        ),
        Some(Err(RecvTimeoutError::Disconnected)) => panic!(
            "{test} on {} CPUs: every CPU stopped without halting; last state per CPU: [{}]; bind_failure={failed:?}, {details}",
            cpus.get(),
            states(),
        ),
        Some(other) => panic!(
            "{test} on {} CPUs: unexpected stop {other:x?}; last state per CPU: [{}]; bind_failure={failed:?}, {details}",
            cpus.get(),
            states(),
        ),
    }
}

fn read_end(
    ram: &GuestRam,
    crashes: Gpa,
    shared: &Shared,
    cpus: u32,
    platform: [u64; 4],
    rings: u64,
) -> End {
    let crashes = (0..cpus).filter_map(|cpu| {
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
    End {
        halt: HaltCode::FATAL,
        platform,
        done: shared.done[..cpus as usize]
            .iter()
            .map(|slot| slot.load(Acquire))
            .collect(),
        words: text(&shared.words_len, &shared.words),
        crashes: crashes.collect(),
        out: shared.out.each_ref().map(|word| word.load(Relaxed)),
        rings,
    }
}

fn panic_message(err: Box<dyn Any + Send>) -> String {
    if let Some(s) = err.downcast_ref::<&str>() {
        (*s).to_owned()
    } else if let Some(s) = err.downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic".to_owned()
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

#[cfg(test)]
mod tests {
    use super::*;
    use carrick_elf::*;
    use carrick_machine::{
        Cpu, CpuError, CreateError, EntryState, HostFacts, ImageFile, MapError, RegisterFile,
        Sealed, Seat, Seated,
    };
    use carrick_wire::{ElfNote, KernelNote, PROTOCOL, PersonalityName, RegisterValue, bytes_of};
    use std::num::NonZeroU64;

    const MACHINE: Machine = if cfg!(target_arch = "x86_64") {
        Machine::X86_64
    } else {
        Machine::AARCH64
    };

    struct StuckVm {
        ram: Arc<GuestRam>,
        release: Arc<AtomicBool>,
        panic_on: Option<CpuId>,
    }
    struct StuckCpu {
        seat: Seated,
        release: Arc<AtomicBool>,
        panic_on: Option<CpuId>,
    }
    impl Backend for StuckVm {
        type Cpu = StuckCpu;
        type Options = (Arc<AtomicBool>, Option<CpuId>);
        const MACHINE: Machine = MACHINE;
        fn create(
            cfg: &VmConfig,
            (release, panic_on): Self::Options,
            _: Arc<dyn Bell>,
        ) -> Result<(Self, HostFacts), CreateError> {
            let ram = Arc::new(GuestRam::new(carrick_machine::RAM_BASE, cfg.ram)?);
            let facts = HostFacts {
                counter_hz: NonZeroU64::new(1).unwrap(),
                max_ram: cfg.ram,
                images_base: Gpa(0),
                images_len: 0,
                platform: [0; 4],
            };
            Ok((
                StuckVm {
                    ram,
                    release,
                    panic_on,
                },
                facts,
            ))
        }
        fn ram(&self) -> &Arc<GuestRam> {
            &self.ram
        }
        fn map_image(&self, _: ImageFile) -> Result<Gpa, MapError> {
            panic!("unused")
        }
        fn bind(self: &Arc<Self>, seat: Seat, _: &EntryState) -> Result<Self::Cpu, CpuError> {
            Ok(StuckCpu {
                seat: seat.sit(),
                release: self.release.clone(),
                panic_on: self.panic_on,
            })
        }
        fn interrupt(&self, _: CpuId) {}
        fn kick(&self, _: CpuId) {}
    }
    impl Cpu for StuckCpu {
        fn seat(&self) -> &Seated {
            &self.seat
        }
        fn run(&mut self, _: &Sealed) -> Stop {
            if self.panic_on == Some(self.seat.id()) {
                panic!("boom inside cpu {}", self.seat.id().0);
            }
            if self.panic_on.is_none() && self.seat.id() == CpuId(0) {
                Stop::Halted(HaltCode::DONE)
            } else {
                while !self.release.load(SeqCst) {
                    thread::yield_now();
                }
                Stop::Kicked
            }
        }
        fn registers(&mut self) -> Result<RegisterFile, CpuError> {
            panic!("unused")
        }
    }

    /// Code that nobody runs, and our note.
    fn tiny_elf() -> Vec<u8> {
        let entry = carrick_machine::RAM_BASE.0;
        let code = [0xc3u8; 16];
        let note = ElfNote::new(KernelNote {
            protocol: PROTOCOL,
            machine: MACHINE.0.into(),
            personalities: [PersonalityName::new("bare"); 4],
            registers: [RegisterValue {
                register: 0,
                _pad: 0,
                value: 0,
            }; 12],
        });
        let header = FileHeader {
            ident: Ident::ELF64,
            kind: FileKind::FIXED,
            machine: MACHINE,
            version: 1,
            entry: Address(entry),
            segments: FileOffset(size_of::<FileHeader>() as u64),
            sections: FileOffset(0),
            flags: 0,
            own_len: size_of::<FileHeader>() as u16,
            segment_len: size_of::<Segment>() as u16,
            segment_count: 2,
            section_len: 0,
            section_count: 0,
            section_names: 0,
        };
        let segment = |kind, offset: usize, at, len: usize| Segment {
            kind,
            flags: SegmentFlags::READ,
            offset: FileOffset(offset as u64),
            address: Address(at),
            physical: Address(at),
            file_len: len as u64,
            memory_len: len as u64,
            align: 4,
        };
        let first = size_of::<FileHeader>() + 2 * size_of::<Segment>();
        let after = first + code.len();
        [
            bytes_of(&header),
            bytes_of(&segment(SegmentKind::LOAD, first, entry, code.len())),
            bytes_of(&segment(SegmentKind::NOTE, after, 0, size_of::<ElfNote>())),
            &code,
            bytes_of(&note),
        ]
        .concat()
    }

    #[test]
    fn a_cpu_ignoring_kicks_times_out_naming_it() {
        let release = Arc::new(AtomicBool::new(false));
        let elf = tiny_elf();
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_inner::<StuckVm>(
                TESTS,
                &elf,
                (release.clone(), None),
                TESTS[0].name,
                2,
                1,
                Arc::new(|_| {}),
                Duration::from_secs(5),
                Duration::from_millis(150),
            )
        }));
        release.store(true, SeqCst);
        let msg = panic_message(res.expect_err("expected join timeout"));
        assert!(msg.contains("cpu 1"), "{msg}");
        assert!(msg.contains("timed out"), "{msg}");
        assert!(!msg.contains("halt 1"), "{msg}");
    }

    #[test]
    fn a_panicking_cpu_with_a_stuck_peer_names_the_panicked_cpu() {
        let release = Arc::new(AtomicBool::new(false));
        let elf = tiny_elf();
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_inner::<StuckVm>(
                TESTS,
                &elf,
                (release.clone(), Some(CpuId(1))),
                TESTS[0].name,
                2,
                1,
                Arc::new(|_| {}),
                Duration::from_millis(100),
                Duration::from_millis(150),
            )
        }));
        release.store(true, SeqCst);
        let msg = panic_message(res.expect_err("expected panic timeout"));
        assert!(msg.contains("CPU panicked while running"), "{msg}");
        assert!(msg.contains("CpuId(1)"), "{msg}");
        assert!(msg.contains("cpu 0"), "{msg}");
        assert!(!msg.contains("bind_failure"), "{msg}");
    }
}

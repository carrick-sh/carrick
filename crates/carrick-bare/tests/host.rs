//! Tests `carrick_bare::run` and `passes` over a test `Backend`.
use carrick_bare::{
    CountRule, Shared, TESTS, TestKernel, TestRule, TestSpec, passes, passes_with, run, run_with,
};
use carrick_elf::*;
use carrick_machine::{
    Backend, Bell, Cpu, CpuError, CpuId, CreateError, EntryState, Gpa, GuestRam, HaltCode,
    HostFacts, ImageFile, MapError, RegisterFile, Sealed, Seat, Seated, Stop, VmConfig,
};
use carrick_wire::{
    Atomics, BootRecord, CrashRecord, ElfNote, KernelNote, PROTOCOL, PersonalityName,
    RegisterValue, WallTime, bytes_of,
};
use std::{
    io,
    num::NonZeroU64,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        Arc, Barrier, Mutex,
        atomic::{AtomicBool, Ordering::*},
    },
};

const MACHINE: Machine = if cfg!(target_arch = "x86_64") {
    Machine::X86_64
} else {
    Machine::AARCH64
};
const PLATFORM: [u64; 4] = [0x1111, 0x2222, 0x3333, 0x4444];
const COUNTER_HZ: u64 = 12_345_678;
const IMAGES_BASE: u64 = 0x2_0000_0000;
const IMAGES_LEN: u64 = 0x400_0000;

struct FakeVm {
    ram: Arc<GuestRam>,
    bell: Arc<dyn Bell>,
    script: Arc<Script>,
    kicked: Vec<AtomicBool>,
    fail_bind: Option<CpuId>,
}

struct Script {
    action: Action,
    kicked_once: AtomicBool,
    park: Mutex<Option<Arc<Barrier>>>,
    bound: Mutex<Vec<(CpuId, std::thread::ThreadId)>>,
}

enum Action {
    PassAfterKickAndRing,
    FailWithWordsAndCrash,
    DoneWhilePeerBreaks,
    DoneBeforePeerFatal,
    DoneWithWords,
    DoneWithCrash,
    DoneCounts { done: [u32; 2], out0: u64 },
    FatalWithoutAWord,
    PeerPanics,
}

struct FakeCpu {
    seat: Seated,
    vm: Arc<FakeVm>,
    entry: EntryState,
    runs: usize,
}

impl Backend for FakeVm {
    type Cpu = FakeCpu;
    type Options = (Arc<Script>, Option<CpuId>);
    const MACHINE: Machine = MACHINE;

    fn create(
        cfg: &VmConfig,
        (script, fail_bind): Self::Options,
        bell: Arc<dyn Bell>,
    ) -> Result<(Self, HostFacts), CreateError> {
        let ram = Arc::new(GuestRam::new(carrick_machine::RAM_BASE, cfg.ram)?);
        let kicked = (0..cfg.cpus.get())
            .map(|_| AtomicBool::new(false))
            .collect();
        let facts = HostFacts {
            counter_hz: NonZeroU64::new(COUNTER_HZ).expect("non-zero"),
            wall: WallTime(0),
            max_ram: cfg.ram,
            images_base: Gpa(IMAGES_BASE),
            images_len: IMAGES_LEN,
            platform: PLATFORM,
        };
        Ok((
            FakeVm {
                ram,
                bell,
                script,
                kicked,
                fail_bind,
            },
            facts,
        ))
    }

    fn ram(&self) -> &Arc<GuestRam> {
        &self.ram
    }

    fn map_image(&self, _: ImageFile) -> Result<Gpa, MapError> {
        panic!("bare tests never map images")
    }

    fn bind(self: &Arc<Self>, seat: Seat, entry: &EntryState) -> Result<Self::Cpu, CpuError> {
        if self.fail_bind == Some(seat.id()) {
            return Err(CpuError(io::Error::other("refused by test")));
        }
        self.script
            .bound
            .lock()
            .expect("unpoisoned")
            .push((seat.id(), std::thread::current().id()));
        Ok(FakeCpu {
            seat: seat.sit(),
            vm: self.clone(),
            entry: entry.clone(),
            runs: 0,
        })
    }

    fn interrupt(&self, _: CpuId) {
        panic!("bare host runner never interrupts")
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

impl Cpu for FakeCpu {
    fn seat(&self) -> &Seated {
        &self.seat
    }

    fn run(&mut self, _: &Sealed) -> Stop {
        let id = self.seat.id();
        if !matches!(self.vm.script.action, Action::DoneBeforePeerFatal)
            && self.vm.kicked[id.0 as usize].swap(false, SeqCst)
        {
            return Stop::Kicked;
        }
        self.runs += 1;
        let record: BootRecord = self
            .vm
            .ram
            .bytes(Gpa(self.entry.record), size_of::<BootRecord>() as u64)
            .expect("inside RAM")
            .read(0)
            .expect("a whole record");
        let crash_base = record.crash;
        assert_eq!(record.counter_hz, COUNTER_HZ);
        assert_eq!(record.images_base, IMAGES_BASE);
        assert_eq!(record.images_len, IMAGES_LEN);
        assert_eq!(record.platform, PLATFORM);
        let shared: &Shared = view(&self.vm.ram, Shared::at(&record));

        match self.vm.script.action {
            Action::PassAfterKickAndRing => {
                if id == CpuId(0) {
                    if self.runs == 1 {
                        // A spurious kick before completion must re-enter `run`.
                        self.vm.script.kicked_once.store(true, SeqCst);
                        return Stop::Kicked;
                    }
                    assert!(self.vm.script.kicked_once.load(SeqCst));
                    assert_eq!(shared.test.load(Relaxed), 1);
                    assert_eq!(shared.rounds.load(Relaxed), 42);
                    self.vm.bell.ring(id);
                    shared.out[0].store(0xbeef, Relaxed);
                    shared.done[0].store(20, Release);
                    while shared.done[1].load(Acquire) == 0 {
                        std::thread::yield_now();
                    }
                    Stop::Halted(HaltCode::DONE)
                } else {
                    shared.done[id.0 as usize].store(22, Release);
                    while !self.vm.kicked[id.0 as usize].swap(false, SeqCst) {
                        std::thread::yield_now();
                    }
                    Stop::Kicked
                }
            }
            Action::FailWithWordsAndCrash => {
                if id == CpuId(0) {
                    write_text(&shared.words_len, &shared.words, "mismatch in round 7");
                    let at = crash_base + id.0 as u64 * size_of::<CrashRecord>() as u64;
                    let crash: &CrashRecord = view(&self.vm.ram, Gpa(at));
                    crash.thread.store(0xfeed_face, Relaxed);
                    for (slot, val) in crash.site.iter().zip([1, 2, 3, 4, 5]) {
                        slot.store(val, Relaxed);
                    }
                    write_text(&crash.text_len, &crash.text, "stack overflow");
                    Stop::Halted(HaltCode::FATAL)
                } else {
                    while !self.vm.kicked[id.0 as usize].swap(false, SeqCst) {
                        std::thread::yield_now();
                    }
                    Stop::Kicked
                }
            }
            Action::DoneWhilePeerBreaks => {
                let barrier = self
                    .vm
                    .script
                    .park
                    .lock()
                    .expect("unpoisoned")
                    .clone()
                    .expect("barrier");
                barrier.wait();
                if id == CpuId(0) {
                    Stop::Halted(HaltCode::DONE)
                } else {
                    Stop::Broken(carrick_machine::BackendFault("bad exit".into()))
                }
            }
            Action::DoneBeforePeerFatal => {
                if id == CpuId(0) {
                    shared.done[0].store(1, Release);
                    Stop::Halted(HaltCode::DONE)
                } else {
                    while !self.vm.kicked[id.0 as usize].swap(false, SeqCst) {
                        std::thread::yield_now();
                    }
                    write_text(
                        &shared.words_len,
                        &shared.words,
                        "register x7 lost in round 4999",
                    );
                    let at = crash_base + id.0 as u64 * size_of::<CrashRecord>() as u64;
                    let crash: &CrashRecord = view(&self.vm.ram, Gpa(at));
                    write_text(&crash.text_len, &crash.text, "a fault in the kernel");
                    Stop::Halted(HaltCode::FATAL)
                }
            }
            Action::DoneWithWords => {
                if id == CpuId(0) {
                    shared.done[0].store(1, Release);
                    while shared.done[1].load(Acquire) == 0 {
                        std::thread::yield_now();
                    }
                    write_text(&shared.words_len, &shared.words, "stray guest warning");
                    Stop::Halted(HaltCode::DONE)
                } else {
                    shared.done[id.0 as usize].store(1, Release);
                    while !self.vm.kicked[id.0 as usize].swap(false, SeqCst) {
                        std::thread::yield_now();
                    }
                    Stop::Kicked
                }
            }
            Action::DoneWithCrash => {
                if id == CpuId(0) {
                    shared.done[0].store(1, Release);
                    while shared.done[1].load(Acquire) == 0 {
                        std::thread::yield_now();
                    }
                    let at = crash_base + id.0 as u64 * size_of::<CrashRecord>() as u64;
                    let crash: &CrashRecord = view(&self.vm.ram, Gpa(at));
                    write_text(&crash.text_len, &crash.text, "silent crash");
                    Stop::Halted(HaltCode::DONE)
                } else {
                    shared.done[id.0 as usize].store(1, Release);
                    while !self.vm.kicked[id.0 as usize].swap(false, SeqCst) {
                        std::thread::yield_now();
                    }
                    Stop::Kicked
                }
            }
            Action::DoneCounts { done, out0 } => {
                if id == CpuId(0) {
                    shared.out[0].store(out0, Relaxed);
                    shared.done[0].store(done[0], Release);
                    shared.done[1].store(done[1], Release);
                    Stop::Halted(HaltCode::DONE)
                } else {
                    while !self.vm.kicked[id.0 as usize].swap(false, SeqCst) {
                        std::thread::yield_now();
                    }
                    Stop::Kicked
                }
            }
            Action::FatalWithoutAWord => {
                shared.done[id.0 as usize].store(1, Release);
                Stop::Halted(HaltCode::FATAL)
            }
            Action::PeerPanics => {
                if id == CpuId(1) {
                    panic!("boom on cpu 1");
                }
                while !self.vm.kicked[id.0 as usize].swap(false, SeqCst) {
                    std::thread::yield_now();
                }
                Stop::Kicked
            }
        }
    }

    fn registers(&mut self) -> Result<RegisterFile, CpuError> {
        panic!("bare host runner never reads registers")
    }
}

fn view<T: Atomics>(ram: &GuestRam, at: Gpa) -> &T {
    ram.bytes(at, size_of::<T>() as u64)
        .expect("inside RAM")
        .view(0)
        .expect("aligned")
}

fn write_text(
    len: &std::sync::atomic::AtomicU32,
    bytes: &[std::sync::atomic::AtomicU8],
    msg: &str,
) {
    for (to, b) in bytes.iter().zip(msg.bytes()) {
        to.store(b, Relaxed);
    }
    len.store(msg.len() as u32, Release);
}

/// Code that nobody runs, and our note.
fn fake_kernel() -> TestKernel {
    let entry = carrick_machine::RAM_BASE.0;
    let code = [0xc3u8; 16];
    let note = ElfNote::new(KernelNote {
        protocol: PROTOCOL,
        machine: MACHINE.0.into(),
        personalities: [PersonalityName::of(b"bare"); 4],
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
    let file = [
        bytes_of(&header),
        bytes_of(&segment(SegmentKind::LOAD, first, entry, code.len())),
        bytes_of(&segment(SegmentKind::NOTE, after, 0, size_of::<ElfNote>())),
        &code,
        bytes_of(&note),
    ]
    .concat();
    TestKernel { file, tests: TESTS }
}

fn script(action: Action, park: Option<Arc<Barrier>>) -> Arc<Script> {
    Arc::new(Script {
        action,
        kicked_once: AtomicBool::new(false),
        park: Mutex::new(park),
        bound: Mutex::new(Vec::new()),
    })
}

fn panic_text(res: Result<(), Box<dyn std::any::Any + Send>>) -> String {
    let err = res.expect_err("expected panic");
    if let Some(s) = err.downcast_ref::<&str>() {
        (*s).to_owned()
    } else if let Some(s) = err.downcast_ref::<String>() {
        s.clone()
    } else {
        panic!("non-string panic")
    }
}

#[test]
fn passes_reads_output_and_rings_on_two_cpus() {
    let kernel = fake_kernel();
    let end = passes::<FakeVm>(
        &kernel,
        (script(Action::PassAfterKickAndRing, None), None),
        TESTS[1].name,
        2,
        42,
    );
    assert_eq!(end.halt, HaltCode::DONE);
    assert_eq!(end.out[0], 0xbeef);
    assert_eq!(end.rings, 1);
    assert!(end.crashes.is_empty());
}

#[test]
fn failure_reports_guest_words_and_crash_record() {
    let kernel = fake_kernel();
    let end = run::<FakeVm>(
        &kernel,
        (script(Action::FailWithWordsAndCrash, None), None),
        TESTS[0].name,
        2,
        1,
    );
    assert_eq!(end.halt, HaltCode::FATAL);
    assert_eq!(end.words, "mismatch in round 7");
    assert_eq!(end.crashes.len(), 1);
    assert_eq!(end.crashes[0].cpu, CpuId(0));
    assert_eq!(end.crashes[0].thread, 0xfeed_face);
    assert_eq!(end.crashes[0].why, "stack overflow");
    assert_eq!(end.crashes[0].site, [1, 2, 3, 4, 5]);

    let msg = panic_text(catch_unwind(AssertUnwindSafe(|| {
        passes::<FakeVm>(
            &kernel,
            (script(Action::FailWithWordsAndCrash, None), None),
            TESTS[0].name,
            2,
            1,
        );
    })));
    assert!(msg.contains("mismatch in round 7"), "{msg}");
    assert!(msg.contains("stack overflow"), "{msg}");
    assert!(msg.contains("0xfeedface"), "{msg}");
}

#[test]
fn broken_peer_is_not_hidden_by_halt() {
    let kernel = fake_kernel();
    let barrier = Arc::new(Barrier::new(2));
    let msg = panic_text(catch_unwind(AssertUnwindSafe(|| {
        let _ = run::<FakeVm>(
            &kernel,
            (script(Action::DoneWhilePeerBreaks, Some(barrier)), None),
            TESTS[0].name,
            2,
            1,
        );
    })));
    assert!(msg.contains("bad exit"), "{msg}");
}

#[test]
fn failed_bind_is_reported() {
    let kernel = fake_kernel();
    let msg = panic_text(catch_unwind(AssertUnwindSafe(|| {
        let _ = run::<FakeVm>(
            &kernel,
            (script(Action::PassAfterKickAndRing, None), Some(CpuId(1))),
            TESTS[0].name,
            2,
            1,
        );
    })));
    assert!(msg.contains("refused by test"), "{msg}");
}

#[test]
fn later_fatal_halt_is_not_hidden_by_done() {
    let kernel = fake_kernel();
    let end = run::<FakeVm>(
        &kernel,
        (script(Action::DoneBeforePeerFatal, None), None),
        TESTS[0].name,
        2,
        1,
    );
    assert_eq!(end.halt, HaltCode::FATAL);
    assert_eq!(end.words, "register x7 lost in round 4999");
    assert_eq!(end.crashes.len(), 1);
    assert_eq!(end.crashes[0].cpu, CpuId(1));

    let msg = panic_text(catch_unwind(AssertUnwindSafe(|| {
        passes::<FakeVm>(
            &kernel,
            (script(Action::DoneBeforePeerFatal, None), None),
            TESTS[0].name,
            2,
            1,
        );
    })));
    assert!(msg.contains("register x7 lost in round 4999"), "{msg}");
    assert!(msg.contains("a fault in the kernel"), "{msg}");
}

#[test]
fn passes_enforces_every_test_rule() {
    let kernel = fake_kernel();
    let fail = |action, test, rounds, needle| {
        let msg = panic_text(catch_unwind(AssertUnwindSafe(|| {
            passes::<FakeVm>(&kernel, (script(action, None), None), test, 2, rounds);
        })));
        assert!(msg.contains(needle), "{test}: {msg}");
    };
    let counts = |done, out0| Action::DoneCounts { done, out0 };

    fail(
        Action::DoneWithWords,
        TESTS[0].name,
        1,
        "stray guest warning",
    );
    fail(Action::DoneWithCrash, TESTS[0].name, 1, "silent crash");
    fail(
        Action::PassAfterKickAndRing,
        TESTS[0].name,
        0,
        "rounds must be at least 1",
    );
    fail(counts([1, 1], 1), "no_such_test", 1, "unknown test");

    // CountRule::EachCpu: every CPU must report > 0 and >= rounds.
    let each = "copy_stops_at_a_hole";
    fail(
        counts([1, 2], 0),
        each,
        2,
        "cpu 0 finished only 1 of 2 rounds",
    );
    fail(
        counts([2, 1], 0),
        each,
        2,
        "cpu 1 finished only 1 of 2 rounds",
    );
    fail(counts([2, 0], 0), each, 2, "cpu 1 never ran");
    let end = passes::<FakeVm>(&kernel, (script(counts([2, 2], 0), None), None), each, 2, 2);
    assert_eq!(end.done, [2, 2]);

    // CountRule::FirstCpu: CPU 0 must reach rounds, and every helper must report > 0.
    for first in [
        "user_registers_survive_a_trap",
        "wake_reaches_the_target",
        "idle_never_misses_a_wake",
    ] {
        fail(
            counts([1, 1], 0),
            first,
            2,
            "cpu 0 finished only 1 of 2 rounds",
        );
        fail(counts([2, 0], 0), first, 2, "cpu 1 never ran");
        let end = passes::<FakeVm>(
            &kernel,
            (script(counts([2, 1], 0), None), None),
            first,
            2,
            2,
        );
        assert_eq!(end.done, [2, 1]);
    }

    // CountRule::TotalInOut0: out[0] must reach rounds (not sum(done)), and every CPU > 0.
    let total = "kernel_switch_keeps_registers";
    fail(counts([2, 2], 1), total, 2, "finished only 1 of 2 rounds");
    fail(counts([1, 0], 5), total, 5, "cpu 1 never ran");
    let end = passes::<FakeVm>(
        &kernel,
        (script(counts([1, 1], 5), None), None),
        total,
        2,
        5,
    );
    assert_eq!(end.done, [1, 1]);
    assert_eq!(end.out[0], 5);

    // TestRule::Fatal: passes refuses tests that are meant to halt with FATAL.
    for fatal in [
        "stack_overflow_is_caught",
        "a_stack_that_has_gone_is_named",
        "null_write_before_any_space_faults",
        "control_flush_without_flush",
        "control_code_without_publish",
    ] {
        fail(counts([1, 1], 1), fatal, 1, "expects FATAL");
    }
}

/// Its first test has a name of ours, and the second is at a place where we have another.
#[test]
fn a_kernel_brings_its_own_list() {
    const OWN: &[TestSpec] = &[
        TestSpec {
            name: TESTS[1].name,
            rule: TestRule::Fatal,
        },
        TestSpec {
            name: "only_here",
            rule: TestRule::Done(CountRule::TotalInOut0),
        },
    ];
    let kernel = TestKernel {
        tests: OWN,
        ..fake_kernel()
    };
    let pass = |test, action| passes::<FakeVm>(&kernel, (script(action, None), None), test, 2, 42);
    // Its CPU sees to it that it is asked for the second.
    let end = pass("only_here", Action::PassAfterKickAndRing);
    assert_eq!(end.done, [20, 22]);
    for (test, why) in [
        (TESTS[1].name, "expects FATAL"),
        (TESTS[0].name, "unknown test"),
    ] {
        let msg = panic_text(catch_unwind(AssertUnwindSafe(|| {
            let done = [42, 42];
            pass(test, Action::DoneCounts { done, out0: 42 });
        })));
        assert!(msg.contains(why), "{test}: {msg}");
    }
}

/// A test in the guest runs only if a file here asks for it, and one that nobody asks for any more would be missed by nobody:
/// not each has a planted mistake that needs it on every CPU.
#[test]
fn every_test_of_the_guest_runs_on_each_cpu() {
    /// They ask for what only KVM on x86-64 has, as do those whose names begin with `x86_`.
    const NOT_ON_ARM64: [&str; 4] = [
        "a_parked_cpu_is_flushed",
        "control_parked_cpu_not_flushed",
        "control_flush_tell_nobody",
        "a_program_cant_read_the_tables_places",
    ];
    let [kvm, arm64] = [include_str!("kvm.rs"), include_str!("arm64.rs")];
    for TestSpec { name, .. } in TESTS {
        let asks = |file: &str| file.contains(&format!("\"{name}\""));
        assert!(asks(kvm), "tests/kvm.rs doesn't run {name}");
        let only_x86 = name.starts_with("x86_") || NOT_ON_ARM64.contains(name);
        assert_eq!(asks(arm64), !only_x86, "does tests/arm64.rs run {name}?");
    }
}

/// Every count is right, and nobody left a word.
#[test]
fn a_fatal_halt_alone_fails_a_test() {
    let kernel = fake_kernel();
    let own = (script(Action::FatalWithoutAWord, None), None);
    let msg = panic_text(catch_unwind(AssertUnwindSafe(|| {
        passes::<FakeVm>(&kernel, own, TESTS[0].name, 2, 1);
    })));
    assert!(msg.contains("halt 1"), "{msg}");
}

#[test]
fn a_panicking_cpu_thread_is_reported_at_once() {
    let kernel = fake_kernel();
    let start = std::time::Instant::now();
    let msg = panic_text(catch_unwind(AssertUnwindSafe(|| {
        let _ = run::<FakeVm>(
            &kernel,
            (script(Action::PeerPanics, None), None),
            TESTS[0].name,
            2,
            1,
        );
    })));
    assert!(start.elapsed() < std::time::Duration::from_secs(5));
    assert!(msg.contains("cpu 1"), "{msg}");
    assert!(msg.contains("boom on cpu 1"), "{msg}");
    assert!(!msg.contains("halt 1"), "{msg}");
}

#[test]
fn before_bind_runs_on_each_cpu_thread_before_bind() {
    let kernel = fake_kernel();
    let run_script = script(Action::PassAfterKickAndRing, None);
    let before = Arc::new(Mutex::new(Vec::new()));
    let before_cb = before.clone();
    let script_cb = run_script.clone();
    let end = passes_with::<FakeVm>(
        &kernel,
        (run_script.clone(), None),
        TESTS[1].name,
        2,
        42,
        move |id| {
            assert!(
                !script_cb
                    .bound
                    .lock()
                    .expect("unpoisoned")
                    .iter()
                    .any(|(cpu, _)| *cpu == id),
                "cpu {id:?} was bound before before_bind ran"
            );
            before_cb
                .lock()
                .expect("unpoisoned")
                .push((id, std::thread::current().id()));
        },
    );
    assert_eq!(end.platform, PLATFORM);
    let mut before = before.lock().expect("unpoisoned").clone();
    let mut bound = run_script.bound.lock().expect("unpoisoned").clone();
    before.sort_by_key(|(id, _)| id.0);
    bound.sort_by_key(|(id, _)| id.0);
    assert_eq!(before.len(), 2);
    assert_eq!(before, bound);
}

#[test]
fn panic_in_before_bind_aborts_peers_at_once() {
    let kernel = fake_kernel();
    let start = std::time::Instant::now();
    let msg = panic_text(catch_unwind(AssertUnwindSafe(|| {
        let _ = run_with::<FakeVm>(
            &kernel,
            (script(Action::PassAfterKickAndRing, None), None),
            TESTS[0].name,
            2,
            1,
            |id| {
                if id == CpuId(1) {
                    panic!("boom before bind");
                }
            },
        );
    })));
    assert!(
        start.elapsed() < std::time::Duration::from_secs(5),
        "waited too long: {msg}"
    );
    assert!(msg.contains("cpu 1"), "{msg}");
    assert!(msg.contains("boom before bind"), "{msg}");
}

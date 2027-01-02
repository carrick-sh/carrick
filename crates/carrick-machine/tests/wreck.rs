//! What a machine leaves behind. Its CPUs are host code that does what a dying kernel does.
use carrick_machine::*;
use carrick_wire::{
    Atomics, BootRecord, Count, CrashRecord, Cursor, EndOfSleep, Event, SLOTS, SlotId, TraceRing,
};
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
    fn now(&self) -> Ticks {
        Ticks(0)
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
    fn image_misses(&self) -> u64 {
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
        stood: None,
        left_behind: Vec::new(),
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
        stood: None,
        left_behind: Vec::new(),
    };
    let want = "nobody answers\nnobody read the registers";
    assert_eq!(wreck.to_string(), want);
}
#[test]
fn a_wreck_names_the_cpus_that_it_was_left_with() {
    let wreck = Wreck {
        why: "too late".to_owned(),
        crashes: Vec::new(),
        registers: Vec::new(),
        stood: None,
        left_behind: vec![CpuId(3)],
    };
    let says = wreck.to_string();
    assert!(says.contains("\ncpu 3 hasn't left: "), "{says}");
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
/// Somebody looks at a ring that can't be read as it should be. It never says that nothing is there.
#[test]
fn nobody_reads_a_ring_and_says_nothing_about_it() {
    let ram = ram();
    let ring: &TraceRing = own(&ram, record().trace, DYING);
    let look = || {
        let all = rings(&ram, &record());
        assert!(all.iter().all(|ring| ring.made >= ring.notes.len() as u64));
        all[DYING.0 as usize].clone()
    };
    let never = look();
    assert_eq!((never.made, never.notes.len()), (0, 0));
    (0..3).for_each(|number| note(ring, number));
    ring.entries[2].event.store(0xbad, Relaxed);
    let strange = look();
    assert_eq!(strange.made, 3);
    let last = Note::Strange {
        number: 2,
        event: 0xbad,
    };
    assert_eq!(strange.notes.last(), Some(&last), "the last one is strange");
    // It is so far on that each of its notes may be another one by now.
    ring.next.store(u64::MAX, Relaxed);
    let fast = look();
    assert_eq!(fast.notes, []);
    assert_eq!(
        fast.made,
        u64::MAX,
        "it made notes, and we couldn't read them"
    );
}

fn read(notes: Vec<Noted>) -> RingRead {
    let made = notes.last().map_or(0, |last| last.number + 1);
    let notes = notes.into_iter().map(Note::Known).collect();
    RingRead { made, notes }
}
/// A counter that goes up once in each microsecond, so that a time is its own age.
fn stood(rang: u64, heard: u64, notes: Vec<Noted>) -> Stand {
    stood_so(rang, heard, 1_000_000, [read(notes), read(Vec::new())])
}
fn stood_so(rang: u64, heard: u64, hz: u64, rings: [RingRead; 2]) -> Stand {
    let cpus = (0..).map(CpuId).zip(rings).map(|(cpu, ring)| CpuStood {
        cpu,
        requests: 1 - cpu.0,
        answers: 0,
        ring,
    });
    Stand {
        programs: vec!["program 1: Loaded".into()],
        kernel: Some(KernelStood {
            rang,
            heard,
            owed: vec![Owed {
                slot: SlotId(3),
                asked: None,
            }],
            now: Ticks(10_000),
            counter_hz: hz.try_into().expect("it isn't 0"),
            cpus: cpus.collect(),
        }),
    }
}
fn noted(number: u64, time: u64, event: Event, and: u64) -> Noted {
    Noted {
        number,
        time,
        event,
        thread: 7,
        about: 0x10,
        and,
    }
}
fn has_line(all: &str, line: &str) {
    assert!(
        all.lines().any(|one| one == line),
        "no line {line:?}: {all}"
    )
}
fn json(stood: Stand) -> String {
    stood.json("")
}
fn has(all: &str, part: &str) {
    assert!(all.contains(part), "nobody says {part:?}: {all}")
}
/// As in #5335: a CPU's old alarm ends its sleep, and it takes a thread that nobody has woken it for.
#[test]
fn it_says_that_an_old_alarm_ended_a_sleep() {
    let alarm = EndOfSleep::ALARM.0.into();
    let notes = vec![
        noted(0, 1_000, Event::Idle, 0),
        noted(1, 4_000, Event::Switch, alarm),
        noted(2, 4_010, Event::EnterUser, 0),
    ];
    let all = stood(4, 4, notes).to_string();
    has_line(&all, "the kernel rang 4 times, and we heard 4");
    has_line(
        &all,
        "cpu 0 is in a program, by its last note, 5990us old. As far as we can see, its last sleep was ended by its own alarm, 6000us ago",
    );
    has_line(&all, "cpu 1: its ring says that it never made a note");
    has_line(
        &all,
        "cpu 0, the last notes that we have, and how old they are: 9000us Idle(thread 7, 0x10) 6000us Switch(thread 7, 0x10, its sleep ended by its own alarm) 5990us EnterUser(thread 7, 0x10)",
    );
    has_line(&all, "cpu 1: none of its 0 notes");
    let last =
        "the last note of all is 5990us old: 0xfaa, by a counter that makes 1000000 ticks a second";
    has_line(&all, last);
}
/// As in #5233: the kernel has rung, everybody sleeps, and the host has heard nothing.
#[test]
fn it_says_that_nobody_heard_the_bell() {
    let stood = stood(1, 0, vec![noted(0, 1_000, Event::Idle, 0)]);
    let all = stood.to_string();
    assert_eq!(
        all,
        format!("{stood:?}"),
        "whoever unwraps it reads the same"
    );
    has_line(
        &all,
        "the kernel rang 1 time, and we heard 0: a bell is lost or just on its way, or the count is wrong",
    );
    has_line(
        &all,
        "cpu 0: 1 requests that we haven't taken, 0 answers that it hasn't taken",
    );
    has_line(
        &all,
        "we owe the kernel an answer in slot 3: nobody can read what it wants",
    );
    has_line(
        &all,
        "cpu 0 sleeps, by its last note, 9000us old. No note that we have says what ended a sleep",
    );
}
/// It went on while we counted, and nothing is lost.
#[test]
fn a_bell_that_we_heard_early_isnt_lost() {
    let all = stood(2, 3, Vec::new()).to_string();
    has_line(
        &all,
        "the kernel rang 2 times, and we heard 3: it rang while we looked, or the count is wrong",
    );
    has_line(&all, "every ring says that its CPU never made a note");
}
/// 30 notes with two sleeps that ended differently, and a counter that isn't as fast as the clock.
#[test]
fn it_tells_the_newest_notes_and_the_last_sleep() {
    let mut notes: Vec<_> = (0..30)
        .map(|number| noted(number, number * 100, Event::LeaveUser, 0))
        .collect();
    let mut put = |number: usize, event, and: u32| {
        notes[number].event = event;
        notes[number].and = and.into();
    };
    put(10, Event::Idle, 0);
    put(11, Event::Switch, EndOfSleep::ALARM.0);
    put(20, Event::Idle, 0);
    put(21, Event::Switch, EndOfSleep::WAKE.0);
    put(25, Event::Wake, 0);
    put(26, Event::Wake, 1);
    put(27, Event::Wake, 0x55);
    // Half a microsecond for each tick.
    let stood = stood_so(1, 1, 2_000_000, [read(notes), read(Vec::new())]);
    let all = stood.to_string();
    has_line(
        &all,
        "cpu 0 is in the kernel, by its last note, 3550us old. As far as we can see, its last sleep was ended by another CPU, 3950us ago",
    );
    let shown = all.lines().find(|line| line.starts_with("cpu 0, the last"));
    let shown = shown.expect("its notes");
    has(shown, "how old they are: 4700us LeaveUser(thread 7, 0x10) ");
    has(
        shown,
        " 4450us Switch(thread 7, 0x10, its sleep ended by its own alarm) ",
    );
    has(
        shown,
        " 3950us Switch(thread 7, 0x10, its sleep ended by another CPU) ",
    );
    has(shown, " 3750us Wake(thread 7, 0x10, queued) ");
    has(shown, " 3700us Wake(thread 7, 0x10, nudge) ");
    has(
        shown,
        " 3650us Wake(thread 7, 0x10, for something unknown (0x55)) ",
    );
    assert!(
        shown.ends_with(" 3550us LeaveUser(thread 7, 0x10)"),
        "{shown}"
    );
    let json = json(stood);
    has(
        &json,
        r#""flight":[{"cpu":0,"notes":[{"number":6,"us":4700,"#,
    );
    has(
        &json,
        r#""sleep_ended_by":["wake"],"sleep_ended":"0x2","sleep_ended_us":3950}"#,
    );
}
/// The three ways to know nothing of a CPU, and the one to know only what it did before.
#[test]
fn it_tells_what_it_couldnt_read() {
    let fast = RingRead {
        made: 60_942_574,
        notes: Vec::new(),
    };
    let mut strange = read(vec![noted(4, 1_000, Event::EnterUser, 0)]);
    strange.made = 6;
    strange.notes.push(Note::Strange {
        number: 5,
        event: 0xbad,
    });
    let both = stood_so(1, 1, 1_000_000, [fast.clone(), strange]);
    let all = both.to_string();
    has_line(
        &all,
        "cpu 0 has made 60942574 notes, and we could read none: it went on too fast, or its ring is broken",
    );
    has_line(&all, "cpu 0: none of its 60942574 notes");
    has_line(
        &all,
        "cpu 1: nobody knows what it does. The last note that we have, number 5, says 0xbad, and there is no such event. Nobody knows what ended its last sleep, because note 5 makes no sense",
    );
    has_line(
        &all,
        "cpu 1, the last notes that we have, and how old they are: 9000us EnterUser(thread 7, 0x10) (number 5 says 0xbad, and there is no such event)",
    );
    has(
        &all,
        "\nthe last note of all that we could read is 9000us old",
    );
    let json = json(both);
    has(
        &json,
        r#"{"cpu":0,"notes":60942574,"unread":60942574,"last_note":"unread","does":null,"last_note_us":null,"#,
    );
    has(
        &json,
        r#"{"cpu":1,"notes":6,"unread":0,"last_note":"strange","does":null,"last_note_us":null,"#,
    );
    has(
        &json,
        r#"{"number":5,"us":null,"event":null,"unknown_event":"0xbad","thread":null,"about":null,"and":null,"sleep_ended_by":null}"#,
    );

    let mut goes_on = read(vec![noted(4, 1_000, Event::EnterUser, 0)]);
    goes_on.made = 12;
    let all = stood_so(1, 1, 1_000_000, [fast.clone(), goes_on]).to_string();
    has(
        &all,
        "\ncpu 1 is in a program, by the last note that we have, 9000us old. It has made 7 more since. ",
    );
    has(&all, " 9000us EnterUser(thread 7, 0x10) and 7 more since");
    let all = stood_so(1, 1, 1_000_000, [fast, read(Vec::new())]).to_string();
    has_line(&all, "there are notes, and we could read none");
}
#[test]
fn it_never_guesses_what_ended_a_sleep() {
    let ends = |and| {
        let notes = vec![
            noted(0, 500, Event::Switch, EndOfSleep::HOST.0.into()),
            noted(1, 1_000, Event::Idle, 0),
            noted(2, 4_000, Event::Switch, and),
        ];
        let stood = stood(1, 1, notes);
        (stood.to_string(), json(stood))
    };
    for (and, words, name) in [
        (1, "its own alarm", r#"["alarm"],"sleep_ended":"0x1""#),
        (2, "another CPU", r#"["wake"],"sleep_ended":"0x2""#),
        (4, "the host", r#"["host"],"sleep_ended":"0x4""#),
        (8, "an earlier time", r#"["earlier"],"sleep_ended":"0x8""#),
        (
            5,
            "its own alarm and the host",
            r#"["alarm","host"],"sleep_ended":"0x5""#,
        ),
        (
            0x11,
            "something unknown (0x11)",
            r#"["unknown"],"sleep_ended":"0x11""#,
        ),
        (
            0x10,
            "something unknown (0x10)",
            r#"["unknown"],"sleep_ended":"0x10""#,
        ),
        (
            1 << 32 | 1,
            "something unknown (0x100000001)",
            r#"["unknown"],"sleep_ended":"0x100000001""#,
        ),
        // And the host, who ended the sleep before that, isn't named.
        (
            0,
            "something that the kernel didn't note",
            r#"[],"sleep_ended":"0x0""#,
        ),
    ] {
        let (text, json) = ends(and);
        has(
            &text,
            &format!("its last sleep was ended by {words}, 6000us ago"),
        );
        has(
            &json,
            &format!(r#""sleep_ended_by":{name},"sleep_ended_us":6000"#),
        );
    }
}
#[test]
fn it_says_what_each_cpu_does() {
    for (event, words, name) in [
        (Event::EnterUser, "is in a program", "program"),
        (Event::LeaveUser, "is in the kernel", "kernel"),
        (Event::Switch, "is in the kernel", "kernel"),
        (Event::Wake, "is in the kernel", "kernel"),
        (Event::Idle, "sleeps", "sleep"),
        (Event::FlushSent, "is in the kernel", "kernel"),
        (Event::FlushDone, "is in the kernel", "kernel"),
        (Event::RequestSent, "is in the kernel", "kernel"),
        (Event::ReplySeen, "is in the kernel", "kernel"),
        (Event::Fatal, "has given up", "fatal"),
        (Event::WaitsForLock, "is in the kernel", "kernel"),
        (Event::UnknownCall, "is in the kernel", "kernel"),
    ] {
        let stood = stood(1, 1, vec![noted(0, 1_000, event, 0)]);
        has(
            &stood.to_string(),
            &format!("\ncpu 0 {words}, by its last note, "),
        );
        has(
            &json(stood),
            &format!(r#""last_note":"known","does":"{name}","#),
        );
    }
}
/// The strange note is neither the last one nor the first. It may be the one that says what ended the sleep.
#[test]
fn a_strange_note_hides_what_ended_a_sleep() {
    let host = EndOfSleep::HOST.0.into();
    let ram = ram();
    let ring: &TraceRing = own(&ram, record().trace, DYING);
    let events = [Event::Switch, Event::Idle, Event::Idle, Event::Switch];
    for (number, event) in (0..).zip(events) {
        note(ring, number);
        ring.entries[number as usize]
            .event
            .store(event as u32, Relaxed);
    }
    ring.entries[0].b.store(host, Relaxed);
    ring.entries[2].event.store(0xbad, Relaxed);
    let read_it = rings(&ram, &record()).remove(DYING.0 as usize);
    let numbers: Vec<_> = read_it.notes.iter().map(Note::number).collect();
    assert_eq!(
        numbers,
        [0, 1, 2, 3],
        "each has its place, also a strange one"
    );
    assert_eq!(read_it.notes[2].known(), None);

    let stood = stood_so(1, 1, 1_000_000, [read_it, read(Vec::new())]);
    let all = stood.to_string();
    has(
        &all,
        "\ncpu 0 is in the kernel, by its last note, 9997us old. Nobody knows what ended its last sleep, because note 2 makes no sense\n",
    );
    has(
        &all,
        " 9999us Idle(thread 1, 0x1) (number 2 says 0xbad, and there is no such event) 9997us Switch(",
    );
    // Nothing else is missing, and that is enough.
    has(
        &all,
        "\nthe last note of all that we could read is 9997us old",
    );
    has(
        &json(stood),
        r#""last_note":"known","does":"kernel","last_note_us":9997,"sleep_ended_by":null,"sleep_ended":null,"sleep_ended_us":null}"#,
    );
}
/// One CPU's clock is wrong. What the other one says is still there.
#[test]
fn a_clock_in_the_future_hides_nobody() {
    let alarm = EndOfSleep::ALARM.0.into();
    let good = read(vec![noted(0, 9_000, Event::EnterUser, 0)]);
    let bad = read(vec![noted(0, 10_500, Event::Switch, alarm)]);
    let all = stood_so(1, 1, 1_000_000, [good, bad]).to_string();
    has(
        &all,
        "\nthe last note of all that isn't from the future is 1000us old: 0x2328,",
    );
    has_line(
        &all,
        "notes from the future: 1, so a clock or a ring is wrong",
    );
    has(
        &all,
        "its last sleep was ended by its own alarm, 500us in the future\n",
    );
}
/// A ring holds as many as there are slots, and not one more.
#[test]
fn a_ring_holds_no_more_than_there_are_slots() {
    let most = SLOTS as u32;
    let mut stood = stood(1, 1, Vec::new());
    let kernel = stood.kernel.as_mut().expect("there is one");
    (kernel.cpus[0].requests, kernel.cpus[0].answers) = (most, most + 1);
    has_line(
        &stood.to_string(),
        &format!(
            "cpu 0: {most} requests that we haven't taken, nobody knows how many answers that it hasn't taken (its ring says {}, so it moved while we looked, or is broken)",
            most + 1
        ),
    );
    let want = format!(r#"{{"cpu":0,"requests":{most},"answers":null}}"#);
    has(&json(stood), &want);
}
/// A broken kernel may have written anything.
#[test]
fn it_says_what_cant_be() {
    let mut stood = stood(1, 1, vec![noted(0, 10_003, Event::Idle, 0)]);
    let kernel = stood.kernel.as_mut().expect("there is one");
    kernel.cpus[1].requests = u32::MAX;
    let all = stood.to_string();
    has_line(
        &all,
        "cpu 1: nobody knows how many requests that we haven't taken (its ring says 4294967295, so it moved while we looked, or is broken), 0 answers that it hasn't taken",
    );
    has(
        &all,
        "\ncpu 0 sleeps, by its last note, which is 3us in the future. ",
    );
    has(&all, " 3us in the future Idle(thread 7, 0x10)");
    has_line(&all, "no note that we could read is from before now");
    has_line(
        &all,
        "notes from the future: 1, so a clock or a ring is wrong",
    );
    let json = json(stood);
    has(&json, r#"{"cpu":1,"requests":null,"answers":0}"#);
    has(&json, r#""does":"sleep","last_note_us":-3,"#);
}
/// Whoever reads it counts on each name. If one changes or goes, `form` goes up.
#[test]
fn the_json_has_one_form() {
    let both = u64::from(EndOfSleep::WAKE.0 | EndOfSleep::HOST.0);
    let mut wreck = Wreck {
        why: "a \"quote\"\n\u{202e}".into(),
        crashes: vec![Crash {
            cpu: CpuId(1),
            thread: 0xfeed,
            why: "it broke".into(),
            site: [1, 2, 3, 4, u64::MAX],
        }],
        registers: vec![(CpuId(0), RegisterFile(vec![PC, ("SP", 0)]))],
        stood: Some(stood(2, 1, vec![noted(5, 9_000, Event::Idle, both)])),
        left_behind: vec![CpuId(1)],
    };
    let want = concat!(
        r#"{"form":1,"why":"a \u0022quote\u0022\u000a\u202e","#,
        r#""crashes":[{"cpu":1,"thread":"0xfeed","why":"it broke","site":["0x1","0x2","0x3","0x4","0xffffffffffffffff"]}],"#,
        r#""registers":[{"cpu":0,"all":{"PC":"0xffff800000001234","SP":"0x0"}}],"#,
        r#""programs":["program 1: Loaded"],"#,
        r#""requests":{"rang":2,"heard":1,"owed":[{"slot":3,"asked":null}],"#,
        r#""cpus":[{"cpu":0,"requests":1,"answers":0},{"cpu":1,"requests":0,"answers":0}]},"#,
        r#""cpus":[{"cpu":0,"notes":6,"unread":0,"last_note":"known","does":"sleep","last_note_us":1000,"sleep_ended_by":["wake","host"],"sleep_ended":"0x6","sleep_ended_us":1000},"#,
        r#"{"cpu":1,"notes":0,"unread":0,"last_note":"never","does":null,"last_note_us":null,"sleep_ended_by":null,"sleep_ended":null,"sleep_ended_us":null}],"#,
        r#""flight":[{"cpu":0,"notes":[{"number":5,"us":1000,"event":"Idle","unknown_event":null,"thread":"0x7","about":"0x10","and":"0x6","sleep_ended_by":["wake","host"]}]},"#,
        r#"{"cpu":1,"notes":[]}],"left_behind":[1]}"#
    );
    assert_eq!(wreck.json(), want);
    let early = wreck.stood.as_ref().expect("there is one").json("not yet");
    let starts = r#"{"form":1,"why":"not yet","crashes":null,"registers":null,"programs":["program 1: Loaded"],"requests":{"#;
    assert!(early.starts_with(starts), "nobody has looked yet: {early}");
    wreck.stood = None;
    wreck.crashes.clear();
    wreck.registers.clear();
    wreck.left_behind.clear();
    let none = r#""crashes":[],"registers":null,"#;
    has(&wreck.json(), none);
    let ends = r#""programs":null,"requests":null,"cpus":null,"flight":null,"left_behind":[]}"#;
    assert!(wreck.json().ends_with(ends), "{}", wreck.json());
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

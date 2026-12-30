//! What scripts answer, to the letter. Each right answer was worked out by hand from the samples in [`by_hand`], and none was taken from a run.
use carrick_d::{
    Answer, ByteLimit, DurationNs, Known, Limits, PLACES, RowLimit, Script, Seen, ThreadRounds,
    VARS, WhyNot, help, parse, run,
};
use carrick_inspect::{Call, Cut, KernelId, NoWay, Stack, StackEnd};
use carrick_look::{KernelThread, Look, Looks, Lost, RoundsASecond, State, Watch, Why};
use carrick_machine::{CpuId, KernelVa, Missed, Ticks};
use std::{
    num::{NonZeroU32, NonZeroU64, NonZeroUsize},
    path::{Path, PathBuf},
};

const MS: u64 = 1_000_000;
/// An address in the kernel, and one behind a call.
const AT: u64 = 0xffff_ffff_8000_1000;
const CALLED: u64 = 0xffff_ffff_8000_2004;

/// Somebody looked from 0 to so many milliseconds, `rate` times a second. The guest's clock counts nanoseconds.
fn watched(ms: u64, rate: u32) -> Looks {
    let hz = NonZeroU64::new(1_000_000_000).unwrap();
    let mut looks = Looks::new(KernelId([0; 32]), hz);
    looks.watch = Some(Watch {
        wanted: a_second(rate),
        began: Ticks(0),
        ended: Ticks(ms * MS),
    });
    looks
}
fn a_second(rate: u32) -> RoundsASecond {
    RoundsASecond(NonZeroU32::new(rate).unwrap())
}
fn stack(calls: &[Call], end: StackEnd) -> Stack {
    let calls = calls.to_vec();
    Stack { calls, end }
}
/// `ms` is when.
fn on_cpu(ms: u64, cpu: u32, thread: Option<u64>, state: State, stack: Stack) -> Look {
    let mut look = Look::new(Ticks(ms * MS), state, stack);
    (look.cpu, look.thread) = (Some(CpuId(cpu)), thread.map(KernelThread));
    look
}
fn on_no_cpu(ms: u64, thread: u64, state: State) -> Look {
    let stack = stack(&[Call::At(KernelVa(AT))], StackEnd::Whole);
    let mut look = Look::new(Ticks(ms * MS), state, stack);
    look.thread = Some(KernelThread(thread));
    look
}
fn lost(ms: u64, why: Why) -> Lost {
    let asked = Ticks(ms * MS);
    Lost { asked, why }
}
fn threads(wanted: u32, rounds: usize) -> ThreadRounds {
    let wanted = Known::Is(a_second(wanted));
    let rounds = NonZeroUsize::new(rounds).unwrap();
    ThreadRounds::Some { wanted, rounds }
}

/// Two CPUs and six threads, in three rounds, 100 ms apart:
///
/// | ms | CPU 0 | CPU 1 | sleep | are ready |
/// |---|---|---|---|---|
/// | 100 | idle | program, thread 7 | 20, 21 | 30 |
/// | 200 | kernel, thread 8, whole stack | idle | 20 | 30, 31 |
/// | 300 | kernel, no thread known, cut stack | program, thread 7 | 20, 21, 22 | |
///
/// They are kept in another order, because no list of looks promises one.
fn by_hand() -> Looks {
    let mut looks = watched(300, 10);
    let whole = [Call::At(KernelVa(AT)), Call::BackTo(KernelVa(CALLED))];
    let whole = stack(&whole, StackEnd::Whole);
    let cut = stack(&[Call::At(KernelVa(AT))], StackEnd::Cut(Cut::NoTable));
    use State::*;
    looks.seen = vec![
        on_cpu(300, 0, None, InTheKernel, cut),
        on_cpu(300, 1, Some(7), InAProgram, Stack::NONE),
        on_no_cpu(300, 20, Sleeps),
        on_no_cpu(300, 21, Sleeps),
        on_no_cpu(300, 22, Sleeps),
        on_cpu(100, 0, None, Idle, Stack::NONE),
        on_cpu(100, 1, Some(7), InAProgram, Stack::NONE),
        on_no_cpu(100, 20, Sleeps),
        on_no_cpu(100, 21, Sleeps),
        on_no_cpu(100, 30, Ready),
        on_cpu(200, 0, Some(8), InTheKernel, whole),
        on_cpu(200, 1, None, Idle, Stack::NONE),
        on_no_cpu(200, 20, Sleeps),
        on_no_cpu(200, 30, Ready),
        on_no_cpu(200, 31, Ready),
    ];
    looks
}
fn script(text: &str) -> Script {
    parse(text).unwrap_or_else(|why| panic!("{text}: {why}"))
}
fn runs(text: &str, looks: &Looks, threads: ThreadRounds, limits: &Limits) -> Answer {
    let seen = Seen {
        looks,
        threads,
        names: None,
    };
    run(&script(text), seen, limits).unwrap_or_else(|why| panic!("{text}: {why}"))
}
fn refused(text: &str, looks: &Looks, threads: ThreadRounds) -> String {
    let seen = Seen {
        looks,
        threads,
        names: None,
    };
    let answer = run(&script(text), seen, &Limits::default());
    answer.map_or_else(|why| why.message, |answer| answer.to_text())
}
/// How wide a column is, `dtrace`'s records say. Here it only makes the answers hard to read.
fn narrow(text: &str) -> String {
    let lines = text.lines().map(|line| {
        let words: Vec<_> = line.split_whitespace().collect();
        words.join(" ")
    });
    lines.collect::<Vec<_>>().join("\n").trim().to_owned()
}
/// `wanted`, and behind it what every answer from [`by_hand`] stands on if the script goes on to the end.
fn whole(wanted: &str) -> String {
    let zeros = "0".repeat(64);
    format!(
        "{wanted}\n\
         basis: CPU samples=6, 10.0 rounds a second of 10\n\
         basis: thread samples: sleeping=6, ready=3, on a CPU or not started=0, 10.0 rounds a second of 10\n\
         basis: length=0.300s, kernel={zeros}"
    )
}

/// What is asked, the script, and all that it says.
const RIGHT: &[(&str, &str, &str)] = &[
    (
        "idle CPUs",
        "profile-10 /idle/ { @i[cpu] = count(); }",
        "@i\n0 1\n1 1",
    ),
    (
        "busy CPUs",
        "profile-10 /!idle/ { @b[cpu] = count(); }",
        "@b\n0 2\n1 2",
    ),
    (
        "one CPU only",
        "profile-* /cpu == 1/ { @[cpu, idle] = count(); }",
        "@\n1 1 1\n1 0 2",
    ),
    (
        "both sides of a condition",
        "profile-10 /cpu >= 0 && (!idle || cpu == 0)/ { @ok[probename, cpu] = count(); }",
        "@ok\nprofile-10 1 2\nprofile-10 0 3",
    ),
    (
        "&& stops at a no",
        "profile-10 /!idle && tid == 7/ { @ = count(); }",
        "@\n2\nerrors: 1 (first: line 1: tid isn't known: whoever looked couldn't say)",
    ),
    (
        "|| stops at a yes",
        "profile-10 /idle || tid == 8/ { @ = count(); }",
        "@\n3\nerrors: 1 (first: line 1: tid isn't known: whoever looked couldn't say)",
    ),
    (
        "sleeping threads",
        "threads:::waits-10 { @w[tid] = count(); }",
        "@w\n22 1\n21 2\n20 3",
    ),
    (
        "threads that wait for a CPU",
        "threads:::ready-10 { @r[tid] = count(); }",
        "@r\n31 1\n30 2",
    ),
    (
        "all threads",
        "threads:::* { @t[probename] = count(); }",
        "@t\nready-10 3\nwaits-10 6",
    ),
    (
        "CPUs and threads in one clause",
        "profile-10, threads:::* { @[probeprov] = count(); }",
        "@\nprofile 6\nthreads 9",
    ),
    (
        "threads on CPUs",
        "profile-10 { @[tid] = count(); }",
        "@\n8 1\n7 2\nerrors: 3 (first: line 1: tid isn't known: an idle CPU has none)",
    ),
    (
        "samples by time",
        "profile-10 { printf(\"%d:%d \", timestamp / 1000000, cpu); }",
        "100:0 100:1 200:0 200:1 300:0 300:1",
    ),
    (
        "the place of the call",
        "profile-10 /!idle/ { printf(\"%x\", caller); }",
        "ffffffff80002003\nerrors: 3 (first: line 1: caller isn't known: that CPU wasn't in the kernel)",
    ),
    (
        "a stack that was cut",
        "profile-10 /cpu == 0 && !idle/ { @[!caller] = count(); }",
        "@\n0 1\nerrors: 1 (first: line 1: caller isn't known: the stack was cut: no table)",
    ),
    (
        "a sleeping thread's caller",
        "threads:::waits-10 { @[caller] = count(); }",
        "@ is empty: line 1: its place came 6 times, 6 times it stopped with an error\n\
         errors: 6 (first: line 1: caller isn't known: the stack ends there)",
    ),
    (
        "two clauses at one tick",
        "tick-100ms { @a = count(); } tick-100ms { @b = count(); }",
        "@a\n3\n@b\n3",
    ),
    (
        "two names for one time",
        "tick-100ms, tick-10hz { @[probename] = count(); }",
        "@\ntick-100ms 3\ntick-10hz 3",
    ),
    (
        "tables in the script's order",
        "tick-300ms { @half = count(); } profile-10 { @all = count(); }",
        "@half\n1\n@all\n6",
    ),
    (
        "an empty table",
        "profile-10 /cpu == 9/ { @nine = count(); } profile-10 { @all = count(); }",
        "@nine is empty: line 1: its place came 6 times, 6 times its condition didn't hold\n\
         @all\n6",
    ),
    (
        "a table whose place never came",
        "tick-1s { @t = count(); }",
        "@t is empty: line 1: its place never came while the script ran",
    ),
    (
        "a printf without a word",
        "profile-10 /cpu == 9/ { printf(\"nine\"); }",
        "printf() wrote nothing: line 1: its place came 6 times, 6 times its condition didn't hold",
    ),
    (
        "BEGIN, a tick and END",
        "BEGIN { printf(\"%08x %d %-5s|\", -1, -7 / 2, \"ok\"); } tick-200ms { @tk = count(); } END { printf(\"done\"); }",
        "ffffffff -3 ok |done\n@tk\n1",
    ),
    (
        "the time of END",
        "tick-250ms { printf(\"tick %d \", timestamp / 1000000); } END { printf(\"end %d\", timestamp / 1000000); }",
        "tick 250 end 300",
    ),
    (
        "a tick before the sample of the same moment",
        "tick-100ms { printf(\"t \"); } profile-10 /cpu == 0/ { printf(\"s \"); }",
        "t s t s t s",
    ),
    (
        "a remainder by zero",
        "profile-10 { @[4294967296 % cpu] = count(); }",
        "@\n0 3\nerrors: 3 (first: line 1: division by zero)",
    ),
    (
        "next to a number without a sign",
        "threads:::waits-10 /tid > -1/ { @never = count(); } threads:::waits-10 /tid < -21/ { @all = count(); }",
        "@never is empty: line 1: its place came 6 times, 6 times its condition didn't hold\n@all\n6",
    ),
    (
        "a number below zero that has no sign",
        "threads:::waits-10 { @[tid - 21] = count(); }",
        "@\n1 1\n0 2\nerrors: 3 (first: line 1: a result that doesn't fit into uint64_t, which has 64 bits)",
    ),
    (
        "two clauses for one table",
        "profile-10 /cpu == 9/ { @a = count(); } threads:::ready-10 /tid == 9/ { @a = count(); }",
        "@a is empty: line 1: its place came 6 times, 6 times its condition didn't hold; line 1: its place came 3 times, 3 times its condition didn't hold",
    ),
    (
        "which samples were left out",
        "profile-10 { @[10 / cpu] = count(); }",
        "@\n10 3\nerrors: 3 (first: line 1: division by zero)",
    ),
];

#[test]
fn each_script_gives_its_right_answer() {
    let looks = by_hand();
    let mut wrong = Vec::new();
    for (what, text, wanted) in RIGHT {
        let answer = runs(text, &looks, threads(10, 3), &Limits::default());
        let (says, wanted) = (narrow(&answer.to_text()), whole(wanted));
        if says != wanted {
            wrong.push(format!(
                "{what}: {text}\nsays:\n{says}\nand should say:\n{wanted}\n"
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// It ends at the tick of 250 ms, so the third round never comes. Whoever was lost in it doesn't count, nor whoever was lost later.
#[test]
fn what_is_lost_after_the_end_doesnt_count() {
    let mut looks = by_hand();
    looks.watch.as_mut().unwrap().ended = Ticks(900 * MS);
    let late = |ms| lost(ms, Why::Cpu(CpuId(2), Missed::Late));
    looks.lost = vec![late(100), late(200), late(300), late(400), late(800)];
    let ends = "profile-10 { @ = count(); } tick-250ms { exit(3); } END { printf(\"%d\", timestamp / 1000000); }";
    let answer = runs(ends, &looks, threads(10, 9), &Limits::default());
    let Known::Is(cpus) = answer.run.cpus() else {
        panic!("somebody looked at CPUs")
    };
    let missed = (cpus.missed.missed, cpus.missed.of);
    assert_eq!(missed, (2, Known::Is(6)), "lost until the end");
    let length = Known::Is(DurationNs::from_millis(250));
    assert_eq!(answer.run.length(), length, "the length until exit()");
    assert_eq!(answer.exit, Some(3));
    assert_eq!(answer.prints.concat(), "250", "the time of END");
    // The limit ends it too, and that isn't the moment of any sample.
    let limits = Limits {
        time: DurationNs::from_millis(230),
        ..Limits::default()
    };
    let ends = "END { printf(\"%d\", timestamp / 1000000); }";
    let by_limit = runs(ends, &looks, threads(10, 9), &limits);
    assert_eq!(by_limit.prints.concat(), "230", "the time of END");
    // In the middle of a round, the share is still that of the whole round: one of its three CPUs was lost.
    let first = runs(
        "profile-10 { exit(0); }",
        &looks,
        threads(10, 9),
        &Limits::default(),
    );
    let says = narrow(&first.to_text());
    let share = "missed: 1 of 3 CPU samples (33.3%): 1 late";
    assert!(says.contains(share), "a share of whole rounds: {says}");
    // Nothing at all has happened yet.
    let never = runs(
        "BEGIN { exit(0); }",
        &looks,
        threads(10, 9),
        &Limits::default(),
    );
    let says = never.to_text();
    assert!(!says.contains("missed"), "before the first look: {says}");
    assert_eq!(never.run.length(), Known::Is(DurationNs(0)));
}

/// Six samples of CPUs, six CPUs that were lost, and 588 threads that slept: half was lost, and not one in a hundred.
#[test]
fn each_kind_has_its_own_share() {
    let mut looks = watched(300, 10);
    let busy = |ms, cpu| on_cpu(ms, cpu, Some(1), State::InAProgram, Stack::NONE);
    let cpus = [100, 200, 300].map(|ms| [0, 1].map(|cpu| busy(ms, cpu)));
    looks.seen = cpus.into_iter().flatten().collect();
    let sleeps = |thread| on_no_cpu(200, thread, State::Sleeps);
    looks.seen.extend((0..588).map(sleeps));
    let missed = |ms, cpu, why| lost(ms, Why::Cpu(CpuId(cpu), why));
    for (ms, last) in [
        (100, Missed::NotRunning),
        (200, Missed::Late),
        (300, Missed::Refused("no".into())),
    ] {
        let two = [missed(ms, 2, Missed::Late), missed(ms, 3, last)];
        looks.lost.extend(two);
    }
    looks.lost.push(lost(200, Why::Moved(KernelThread(900))));
    looks.lost.push(lost(200, Why::Moved(KernelThread(901))));
    let answer = runs(
        "profile-10 { @ = count(); }",
        &looks,
        threads(10, 3),
        &Limits::default(),
    );
    let Known::Is(cpus) = answer.run.cpus() else {
        panic!("somebody looked at CPUs")
    };
    let share = (cpus.missed.missed, cpus.missed.of);
    assert_eq!(share, (6, Known::Is(12)), "a share of CPUs alone");
    let says = narrow(&answer.to_text());
    let why = "missed: 6 of 12 CPU samples (50.0%): 4 late, 1 not running, 1 refused by the host";
    assert!(says.contains(why), "why CPUs were lost: {says}");
    let of_threads = "missed: 2 of 590 thread samples (0.3%): 2 moved meanwhile";
    assert!(
        says.contains(of_threads),
        "a share of threads alone: {says}"
    );
}

#[test]
fn no_share_of_what_nobody_counted() {
    let text = "threads:::* { @ = count(); }";
    for (what, why, words) in [
        (
            "too many threads",
            Why::TooManyThreads,
            "1 rounds with too many of them",
        ),
        (
            "another list",
            Why::ListChanged,
            "1 rounds in which their list changed",
        ),
        (
            "a damaged list",
            Why::ListUnreadable(NoWay::NotMapped),
            "1 rounds in which their list was damaged",
        ),
        (
            "no list",
            Why::NoList,
            "1 rounds in a kernel without a list of them",
        ),
    ] {
        let mut looks = by_hand();
        looks.lost = vec![lost(100, Why::Moved(KernelThread(40))), lost(200, why)];
        let answer = runs(text, &looks, threads(10, 3), &Limits::default());
        let says = narrow(&answer.to_text());
        let wanted = format!(
            "missed: 1 thread samples, and nobody knows how many more: 1 moved meanwhile, {words}"
        );
        assert!(says.contains(&wanted), "{what}: {says}");
        assert!(!says.contains('%'), "{what}: {says}");
    }
}

/// Threads 7 and 8 have a CPU in the first two rounds. The look at that CPU says where they are, so no clause runs for them a second time, and they
/// are in the answer all the same. They are of a round, as anybody else.
#[test]
fn whoever_has_a_cpu_is_only_counted() {
    let mut looks = by_hand();
    let away = [(100, 7), (200, 8)].map(|(ms, thread)| {
        let mut look = Look::new(Ticks(ms * MS), State::HasACpu, Stack::NONE);
        look.thread = Some(KernelThread(thread));
        look
    });
    looks.seen.extend(away.clone());
    looks.lost = vec![lost(200, Why::Moved(KernelThread(40)))];
    let text = "threads:::* { @[probename] = count(); }";
    let answer = runs(text, &looks, threads(10, 3), &Limits::default());
    let says = narrow(&answer.to_text());
    let rows = "@\nready-10 3\nwaits-10 6\nmissed: 1 of 12 thread samples (8.3%)";
    assert!(says.starts_with(rows), "threads on no CPU: {says}");
    let counted = "sleeping=6, ready=3, on a CPU or not started=2,";
    assert!(says.contains(counted), "who had a CPU: {says}");
    let json: serde_json::Value = serde_json::from_str(&answer.to_json()).unwrap();
    assert_eq!(json["threads"]["on_a_cpu"], 2);

    let mut only_these = by_hand();
    only_these.seen = away.to_vec();
    let says = refused(text, &only_these, threads(10, 1));
    assert!(says.contains("threads of 2 rounds"), "their rounds: {says}");
}

/// Whoever asks was held up, and notices it at 700 ms: four rounds were due since 300 ms.
#[test]
fn rounds_that_nobody_asked_in_are_said() {
    let mut looks = by_hand();
    looks.watch.as_mut().unwrap().ended = Ticks(700 * MS);
    looks.lost = vec![lost(700, Why::LeftOut(4))];
    let all = runs(
        "profile-10 { @ = count(); }",
        &looks,
        threads(10, 3),
        &Limits::default(),
    );
    let says = narrow(&all.to_text());
    let wanted = "missed: 4 of 7 rounds (57.1%): 4 whoever asks was held up";
    assert!(says.contains(wanted), "{says}");
    assert!(
        says.contains("warning: more than 5% fewer rounds"),
        "{says}"
    );
    // Some of the four were due by then, and it can't be said which.
    let ends = "tick-500ms { exit(0); }";
    let says = runs(ends, &looks, threads(10, 3), &Limits::default()).to_text();
    assert!(
        says.contains("missed: nobody knows how many rounds"),
        "{says}"
    );
    let ends = "tick-150ms { exit(0); }";
    let says = runs(ends, &looks, threads(10, 3), &Limits::default()).to_text();
    assert!(!says.contains("missed"), "long before: {says}");
}

#[test]
fn what_had_no_room_is_said() {
    let looks = by_hand();
    let limits = Limits {
        rows: RowLimit(1),
        text: ByteLimit(5),
        ..Limits::default()
    };
    let text = "threads:::waits-10 { @t[tid] = count(); } profile-10 { printf(\"%d,\", cpu); }";
    let answer = runs(text, &looks, threads(10, 3), &limits);
    // Threads 21, 21 and 22 have no room beside thread 20.
    let says = narrow(&answer.to_text());
    let dropped = "@t\n20 3\ndropped: 3 counts for @t, which has no more than 1 rows";
    assert!(says.contains(dropped), "counts without room: {says}");
    assert_eq!(answer.prints.concat(), "0,1,");
    let cut = "cut: printf() wrote more than there is room for";
    assert!(says.contains(cut), "text without room: {says}");
}

/// The first text has no room, and a shorter one after it would have. It isn't written, or nobody could see that something is missing there.
#[test]
fn a_text_that_was_cut_has_no_hole() {
    let limits = Limits {
        text: ByteLimit(3),
        ..Limits::default()
    };
    let text = "BEGIN { printf(\"ab\"); printf(\"cdef\"); printf(\"g\"); }";
    let answer = runs(text, &by_hand(), threads(10, 3), &limits);
    assert_eq!(answer.prints.concat(), "ab");
    let limits = Limits {
        text: ByteLimit(1),
        ..limits
    };
    let says = runs(text, &by_hand(), threads(10, 3), &limits).to_text();
    assert!(says.contains("cut: printf()"), "{says}");
    assert!(
        !says.contains("wrote nothing"),
        "it wanted to write: {says}"
    );
}

#[test]
fn a_script_that_was_stopped_says_so() {
    let limits = Limits {
        time: DurationNs::from_millis(200),
        ..Limits::default()
    };
    let looks = by_hand();
    let all = "profile-10 { @ = count(); }";
    let answer = runs(all, &looks, threads(10, 3), &limits);
    let says = narrow(&answer.to_text());
    // The round at the limit itself is still in it.
    let wanted = "@\n4\nstopped: the script went on for 0.200s";
    assert!(says.contains(wanted), "the time limit: {says}");
    assert_eq!(answer.run.length(), Known::Is(limits.time));
    // It ends by itself at that moment.
    let ends = runs("tick-200ms { exit(0); }", &looks, threads(10, 3), &limits);
    assert_eq!(ends.run.time_ran_out(), None);
    let limits = Limits {
        time: DurationNs::from_millis(300),
        ..limits
    };
    let just = runs(all, &looks, threads(10, 3), &limits);
    assert_eq!(just.run.time_ran_out(), None, "the looks ended then too");
}

#[test]
fn ticks_go_on_without_samples() {
    let mut looks = watched(10_000, 10);
    let count = |looks: &Looks| {
        let answer = runs(
            "tick-1s { @t = count(); }",
            looks,
            ThreadRounds::None,
            &Limits::default(),
        );
        narrow(&answer.to_dtrace_text())
    };
    assert_eq!(count(&looks), "10", "ticks after the last sample");
    looks.seen = vec![on_cpu(500, 0, None, State::Idle, Stack::NONE)];
    assert_eq!(count(&looks), "10", "ticks after the last sample");
}

/// 24 million ticks a second, as an M4's guest has.
#[test]
fn the_guests_clock_counts_in_its_own_ticks() {
    let mut looks = by_hand();
    looks.counter_hz = NonZeroU64::new(24_000_000).unwrap();
    looks.watch = Some(Watch {
        wanted: a_second(10),
        began: Ticks(48_000_000),
        ended: Ticks(72_000_000),
    });
    for look in &mut looks.seen {
        look.asked = Ticks(60_000_000)
    }
    let text = "BEGIN { printf(\"%d \", timestamp); } tick-400ms { printf(\"%d \", timestamp); } threads:::ready-10 /tid == 31/ { printf(\"%d \", timestamp); } END { printf(\"%d\", timestamp); }";
    let answer = runs(text, &looks, threads(10, 1), &Limits::default());
    let wanted = "2000000000 2400000000 2500000000 2800000000 3000000000";
    assert_eq!(answer.prints.concat(), wanted, "the guest's clock");
    assert_eq!(answer.run.length(), Known::Is(DurationNs::from_secs(1)));
}

#[test]
fn each_rate_is_said() {
    let mut looks = by_hand();
    looks.watch.as_mut().unwrap().wanted = a_second(40);
    let text = "profile-40, threads:::waits-20 { @[probename] = count(); }";
    let answer = runs(text, &looks, threads(20, 6), &Limits::default());
    let says = narrow(&answer.to_text());
    // Three rounds in 0.3 s, and 40 a second were wanted. The threads had six, at a rate of their own.
    let cpus = "warning: more than 5% fewer rounds than wanted\nbasis: CPU samples=6, 10.0 rounds a second of 40";
    assert!(says.contains(cpus), "the rate that was reached: {says}");
    let own = "basis: thread samples: sleeping=6, ready=3, on a CPU or not started=0, 20.0 rounds a second of 20";
    assert!(says.contains(own), "the threads' own rate: {says}");
    let answer = runs(text, &looks, threads(20, 3), &Limits::default());
    let says = narrow(&answer.to_text());
    let warns = "warning: more than 5% fewer rounds of threads than wanted\n";
    assert!(says.contains(warns), "too few rounds of threads: {says}");
    // 96 and 94 of 100.
    for (rounds, warns) in [(96, false), (94, true)] {
        let mut looks = watched(1000, 100);
        let idle = |ms| on_cpu(ms, 0, None, State::Idle, Stack::NONE);
        looks.seen = (1..=rounds).map(idle).collect();
        let text = "profile-100 { @ = count(); }";
        let says = runs(text, &looks, ThreadRounds::None, &Limits::default()).to_text();
        assert_eq!(says.contains("warning"), warns, "{rounds} rounds: {says}");
    }
}

/// What nobody asked, or nobody looked at, isn't 0. It is said in words, and is `null` for programs.
#[test]
fn what_nobody_asked_isnt_in_the_answer() {
    let mut looks = by_hand();
    looks.seen.retain(|look| look.cpu.is_some());
    let text = "profile-10 { @[cpu] = count(); }";
    let answer = runs(text, &looks, ThreadRounds::None, &Limits::default());
    let why = WhyNot::TheScriptDidntAsk;
    assert_eq!(
        answer.run.lock_waits(),
        Known::Not(why),
        "a count that nobody made"
    );
    let says = answer.to_text();
    assert!(
        !says.contains("lock_waits"),
        "a count that nobody made: {says}"
    );
    assert!(
        says.contains("basis: thread samples: nobody looked"),
        "{says}"
    );
    let json: serde_json::Value = serde_json::from_str(&answer.to_json()).unwrap();
    for name in ["lock_waits", "threads", "time_ran_out_ns", "exit"] {
        assert_eq!(json.get(name), Some(&serde_json::Value::Null), "{name}");
    }
    let wanted = serde_json::json!({
        "samples": 6, "in_the_kernel": 2, "wanted_a_second": 10, "reached_a_second": 10.0,
        "missed": {"missed": 0, "of": 6, "why": {"late": 0, "not running": 0, "refused by the host": 0}},
        "rounds_missed": {"missed": 0, "of": 3, "why": {"whoever asks was held up": 0}},
    });
    assert_eq!(json["cpus"], wanted);
    let tries = serde_json::json!([{"line": 1, "came": 6, "not_so": 0, "failed": 0, "over": 0}]);
    let rows = serde_json::json!([{"key": [0], "count": 3}, {"key": [1], "count": 3}]);
    let table = serde_json::json!([{"name": "", "rows": rows, "dropped": 0, "tries": tries}]);
    assert_eq!(json["tables"], table);
}

/// Programs get the tables in the script's order too, and the empty one with its reason.
#[test]
fn json_has_every_table() {
    let text = "BEGIN /0/ { @z[\"a\\\"\\n\"] = count(); } BEGIN { @a = count(); } BEGIN { @z[\"b\"] = count(); printf(\"\\\\\"); exit(-1); } END /0/ { @never = count(); }";
    let answer = runs(text, &by_hand(), threads(10, 3), &Limits::default());
    let json: serde_json::Value = serde_json::from_str(&answer.to_json()).unwrap();
    let names = ["z", "a", "never"].map(serde_json::Value::from);
    let tables = json["tables"].as_array().unwrap();
    let are: Vec<_> = tables.iter().map(|table| table["name"].clone()).collect();
    assert_eq!(are, names);
    let empty = serde_json::json!({"name": "never", "rows": [], "dropped": 0, "tries": [{"line": 1, "came": 1, "not_so": 1, "failed": 0, "over": 0}]});
    assert_eq!(tables[2], empty);
    assert_eq!(
        (&json["exit"], &json["prints"][0]),
        (&(-1).into(), &"\\".into())
    );
}

/// A few looks by hand, without a clock: they have samples, and no length, no rate and no ticks.
#[test]
fn looks_without_a_clock_say_what_isnt_known() {
    let mut looks = by_hand();
    looks.watch = None;
    let rounds = ThreadRounds::Some {
        wanted: Known::Not(WhyNot::NoClock),
        rounds: NonZeroUsize::new(3).unwrap(),
    };
    let answer = runs(
        "profile-* { @[cpu] = count(); }",
        &looks,
        rounds,
        &Limits::default(),
    );
    let wanted = "@\n0 3\n1 3\n\
        basis: CPU samples=6, rounds a second not known (nobody looked by a clock)\n\
        basis: thread samples: sleeping=6, ready=3, on a CPU or not started=0, rounds a second not known (nobody looked by a clock)\n\
        basis: length=not known (nobody looked by a clock), kernel=";
    let says = narrow(&answer.to_text());
    assert!(says.starts_with(wanted), "{says}");
    // A CPU that was lost is said without a clock too. So is it if somebody had a clock and nobody knows how often they wanted to look.
    looks.lost = vec![lost(100, Why::Cpu(CpuId(2), Missed::Late))];
    let answer = runs("END { exit(0); }", &looks, rounds, &Limits::default());
    let says = answer.to_text();
    let missed = "missed: 1 of 7 CPU samples (14.3%): 1 late";
    assert!(says.contains(missed), "lost without a clock: {says}");
    looks.lost.clear();
    let answer = runs("END { exit(0); }", &by_hand(), rounds, &Limits::default());
    let says = answer.to_text();
    let wanted =
        "10.0 rounds a second, and how many were wanted isn't known (nobody looked by a clock)";
    assert!(says.contains(wanted), "{says}");
    for text in [
        "BEGIN { printf(\"%d\", timestamp); }",
        "END { printf(\"%d\", timestamp); }",
        "profile-* { printf(\"%s\", probename); }",
    ] {
        let answer = runs(text, &looks, rounds, &Limits::default());
        assert_eq!(answer.prints.len(), 0, "{text}");
        assert!(answer.errors.count > 0, "{text}");
    }
    for text in [
        "tick-1s { exit(0); }",
        "profile-10 { exit(0); }",
        "threads:::waits-10 { exit(0); }",
    ] {
        let says = refused(text, &looks, rounds);
        assert!(says.contains("nobody looked by a clock"), "{text}: {says}");
        assert!(says.ends_with("Nothing was run."), "{text}: {says}");
    }
}

/// Whoever is about to look asks this first, so nobody waits for looks that can't answer.
#[test]
fn a_rate_that_wont_do_is_known_before_the_looks() {
    let fits = |text: &str| {
        let script = parse(text).expect("it can be read");
        script.fits(a_second(10)).map_err(|why| why.to_string())
    };
    for place in ["profile", "threads:::waits", "threads:::ready"] {
        for rate in ["10", "*"] {
            assert_eq!(fits(&format!("{place}-{rate} {{ @ = count(); }}")), Ok(()));
        }
        let why = fits(&format!("BEGIN {{ }} {place}-99 {{ @ = count(); }}"));
        let why = why.expect_err(place);
        let wanted = "the script wants 99 a second, and these looks have 10";
        assert!(why.contains(wanted), "{place}: {why}");
    }
    assert_eq!(fits("tick-1s { exit(0); } lock:::waits { }"), Ok(()));
}
#[test]
fn looks_that_cant_answer_are_refused() {
    let looks = by_hand();
    let mut only_cpus = by_hand();
    only_cpus.seen.retain(|look| look.cpu.is_some());
    let mut only_threads = by_hand();
    only_threads.seen.retain(|look| look.cpu.is_none());
    let none = ThreadRounds::None;
    let mut too_late = by_hand();
    too_late.watch.as_mut().unwrap().ended = Ticks(299 * MS);
    for (what, text, looks, threads, wanted) in [
        (
            "another rate",
            "profile-99 { @ = count(); }",
            &looks,
            threads(10, 3),
            "the script wants 99 a second, and these looks have 10",
        ),
        (
            "another rate",
            "threads:::waits-99 { @ = count(); }",
            &looks,
            threads(10, 3),
            "these looks have 10",
        ),
        (
            "another rate",
            "threads:::ready-10 { @ = count(); }",
            &looks,
            threads(20, 6),
            "these looks have 20",
        ),
        (
            "nobody looked at threads",
            "threads:::* { @ = count(); }",
            &only_cpus,
            none,
            "nobody looked at threads",
        ),
        (
            "nobody looked at threads",
            "threads:::waits-* { @ = count(); }",
            &only_cpus,
            none,
            "nobody looked at threads",
        ),
        (
            "nobody looked at threads",
            "profile-10, threads:::ready-* { @ = count(); }",
            &only_cpus,
            none,
            "nobody looked at threads",
        ),
        (
            "nobody looked at a CPU",
            "profile-* { @ = count(); }",
            &only_threads,
            threads(10, 3),
            "nobody looked at a CPU",
        ),
        (
            "threads that nobody looked at",
            "BEGIN { exit(0); }",
            &looks,
            none,
            "somebody says that there were 0",
        ),
        (
            "looks after the end",
            "BEGIN { exit(0); }",
            &too_late,
            threads(10, 3),
            "from after they ended",
        ),
        (
            "a lock without names",
            "lock:::waits { @ = count(); }",
            &looks,
            threads(10, 3),
            "build_kernel_with_names",
        ),
    ] {
        let says = refused(text, looks, threads);
        assert!(says.contains(wanted), "{what}: {text}: {says}");
        assert!(says.ends_with("Nothing was run."), "{what}: {text}: {says}");
    }
    // Nobody slept, and somebody looked. That is an answer.
    let says = narrow(
        &runs(
            "threads:::* { @ = count(); }",
            &only_cpus,
            threads(10, 3),
            &Limits::default(),
        )
        .to_text(),
    );
    assert!(
        says.starts_with("@ is empty: line 1: its place never came while the script ran"),
        "{says}"
    );
    assert!(
        says.contains("sleeping=0, ready=0, on a CPU or not started=0, 10.0 rounds a second of 10"),
        "{says}"
    );
}

/// Every variable at every place: refused before the run, or never 0 for want of something better.
#[test]
fn a_place_has_only_what_it_knows() {
    let known = |place: &str, var: &str| match var {
        "cpu" => matches!(place, "profile-99" | "lock:::waits"),
        "idle" => place == "profile-99",
        "tid" | "caller" => !matches!(place, "BEGIN" | "END" | "tick-1s"),
        _ => true,
    };
    for place in PLACES {
        for var in VARS {
            let (place, var) = (place.name, var.name);
            let format = if var.starts_with("probe") { "%s" } else { "%d" };
            let text = format!("{place} {{ printf(\"{format}\", {var}); }}");
            let says = parse(&text).map_or_else(|why| why.message, |_| String::new());
            assert_eq!(
                says.is_empty(),
                known(place, var),
                "no CPU there: {text}: {says}"
            );
            // One place that has it doesn't help another that hasn't.
            let both = format!("profile-99, {text}");
            if place != "profile-99" {
                let is_known = parse(&both).is_ok();
                assert_eq!(is_known, known(place, var), "no CPU there: {both}");
            }
        }
    }
    for text in [
        "profile-10, tick-100ms { @[cpu] = count(); }",
        "tick-100ms { @[cpu, tid] = count(); }",
        "threads:::waits-10 /cpu < 1/ { @ = count(); }",
    ] {
        let why = parse(text).expect_err("no CPU there");
        assert!(
            why.message.contains("cpu is not available"),
            "{text}: {why}"
        );
    }
}

#[test]
fn a_number_in_a_name_has_no_leading_zero() {
    for text in [
        "tick-0200ms { exit(0); }",
        "tick-010s { exit(0); }",
        "profile-012 { @ = count(); }",
        "threads:::waits-010 { @ = count(); }",
        "profile-0x10 { @ = count(); }",
    ] {
        let why = parse(text).expect_err("a zero in front");
        assert!(why.message.contains("line 1: "), "{text}: {why}");
    }
}

#[test]
fn an_unknown_word_is_refused() {
    let why = parse("BEGIN {\n    frobnicate;\n    exit(0);\n}\n").expect_err("unknown word");
    let wanted = "line 2: unknown statement 'frobnicate'. Nothing was run.";
    assert_eq!(why.message, wanted);
}

/// What is refused without any looks, and some words of the reason.
const REFUSED: &[(&str, &str)] = &[
    (
        "profile-99 /pid == 0/ { @a = count(); }",
        "pid is not available",
    ),
    (
        "profile-99 /execname == \"sh\"/ { @a = count(); }",
        "execname is not available",
    ),
    (
        "profile-99 /arg0 == 0/ { @a = count(); }",
        "arg0 is not available",
    ),
    (
        "profile-99 /!(arg0 != 0)/ { @a = count(); }",
        "arg0 is not available",
    ),
    (
        "profile-99 { printf(\"%x\", arg0); }",
        "arg0 is not available",
    ),
    (
        "profile-99 { @a[arg1] = count(); }",
        "arg1 is not available",
    ),
    (
        "profile-99 { @f[func(0)] = count(); }",
        "func is not available",
    ),
    (
        "profile-99 /func(arg0) != \"wiat\"/ { @a = count(); }",
        "func is not available",
    ),
    (
        "profile-99 { @s[stack()] = count(); }",
        "stack is not available",
    ),
    ("profile-99 { stack(); }", "stack is not available"),
    (
        "threads:::waits-99 { @[stack(8)] = count(); }",
        "stack is not available",
    ),
    (
        "lock:::waits { @w[lock] = count(); }",
        "lock is not available",
    ),
    (
        "lock:::waits { @w[caller_place] = count(); }",
        "caller_place is not available",
    ),
    (
        "lock:::waits, profile-99 { @[idle] = count(); }",
        "idle is not available (lock:::waits has none)",
    ),
    (
        "profile-99, tick-1s { @[idle] = count(); }",
        "idle is not available (tick-1s has none)",
    ),
    // An empty text is no answer to any of these.
    (
        "profile-99 /probefunc == \"wait\"/ { @a = count(); }",
        "use lock:::waits",
    ),
    (
        "profile-99 /probefunc != \"wait\"/ { @a = count(); }",
        "always empty",
    ),
    ("profile-99 { @[probefunc] = count(); }", "always empty"),
    ("BEGIN { @[probemod] = count(); }", "always empty"),
    // Whether it would run once or twice there.
    (
        "profile-99, profile-* { @ = count(); }",
        "the same place twice",
    ),
    (
        "threads:::*, threads:::waits-99 { @ = count(); }",
        "the same place twice",
    ),
    ("tick-1s, tick-1s { @ = count(); }", "the same place twice"),
    // Which places these are.
    ("profile:::* { @ = count(); }", "could be several places"),
    ("dtrace:::* { @ = count(); }", "could be several places"),
    ("lock::: { @ = count(); }", "could be several places"),
    // A provider that somebody may add one day.
    ("gates:::parked { @ = count(); }", "unknown probe"),
    ("syscall:::entry { @ = count(); }", "is DTrace's"),
    ("fbt::wait:entry { @ = count(); }", "is DTrace's"),
    ("BEGIN { @a = sum(cpu); }", "use count()"),
    (
        "BEGIN { printf(\"%hx\", 1); }",
        "printf length modifier 'h'",
    ),
    (
        "BEGIN { printf(\"%d\", \"hi\"); }",
        "incompatible with '%d'",
    ),
    ("BEGIN { printf(\"%s\", 1); }", "incompatible with '%s'"),
    (
        "BEGIN { printf(\"%05s\", \"a\"); }",
        "fill a text with zeros",
    ),
    ("BEGIN { printf(\"%d %d\", 1); }", "expects 2 argument(s)"),
    ("BEGIN { printf(\"%d\", 1, 2); }", "expects 1 argument(s)"),
    ("BEGIN { printf(\"%5.3d\", 1); }", "printf precision"),
    (
        "BEGIN { printf(\"%99999999999999d\", 1); }",
        "exceeds maximum",
    ),
    ("BEGIN { printf(\"%d\", \"a\" + 1); }", "requires integers"),
    ("BEGIN /probename == 0/ { exit(0); }", "cannot compare"),
    (
        "BEGIN /probename/ { exit(0); }",
        "a condition needs a number",
    ),
    (
        "BEGIN { printf(\"%d\", !probename); }",
        "'!' needs a number",
    ),
    ("BEGIN { printf(\"%d\", 1 && \"a\"); }", "needs a number"),
    ("BEGIN { exit(\"0\"); }", "exit() needs an int"),
    ("BEGIN { exit(0xffff800000001000); }", "exit() needs an int"),
    ("BEGIN { exit(4294967297); }", "exit() needs an int"),
    ("tick-0200ms { exit(0); }", "without a zero in front"),
    // What the script says, and not the example in the table.
    (
        "tick-100ms { @[cpu] = count(); }",
        "cpu is not available (tick-100ms has none)",
    ),
    (
        "threads:::waits-10 { @[cpu] = count(); }",
        "cpu is not available (threads:::waits-10 has none)",
    ),
    (
        "profile-99 { @a[cpu] = count(); @a[probename, cpu] = count(); }",
        "do not match first use",
    ),
    (
        "BEGIN { exit(1); exit(2); }",
        "a clause can have one exit()",
    ),
    ("BEGIN { printf(\"%lx\", 1); }", "goes without an l"),
    (
        "BEGIN { printf(\"%d\", -1 < 0x80000000); }",
        "isn't recorded yet",
    ),
    ("tick-1ns { exit(0); }", "below the 200us minimum"),
    ("tick-100us { exit(0); }", "below the 200us minimum"),
    ("tick-0s { exit(0); }", "must not be 0"),
    ("profile-0 { exit(0); }", "must not be 0"),
    ("profile-99999999999 { exit(0); }", "no such rate"),
    ("BEGIN { printf(\"%d\", 1 << 2); }", "bitwise shift '<<'"),
    (
        "profile-99 { printf(\"%d\", --cpu); }",
        "'--', which changes a variable, is DTrace's",
    ),
    (
        "profile-99 { printf(\"%d\", cpu++); }",
        "'++', which changes a variable, is DTrace's",
    ),
    (
        "BEGIN {\n\n    copyin(0, 8);\n}",
        "line 3: copyin() is DTrace's, but carrick doesn't have it. Nothing was run.",
    ),
];
#[test]
fn what_cant_be_answered_is_refused_with_a_sentence() {
    for (text, wanted) in REFUSED {
        let why = parse(text).expect_err(text).message;
        assert!(why.contains(wanted), "{text}: {why}");
        assert!(why.ends_with("Nothing was run."), "{text}: {why}");
    }
}

fn here(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(path)
}
/// Each script in the tree has its question as its first line.
#[test]
fn the_kept_scripts_answer_their_questions() {
    let read = |name: &str| {
        let text = std::fs::read_to_string(here("scripts").join(name)).unwrap();
        assert!(text.starts_with("/* Question: "), "{name}");
        text
    };
    let mut looks = by_hand();
    looks.watch.as_mut().unwrap().wanted = a_second(99);
    for (name, wanted) in [
        ("cpu-idle.d", "@idle\n0 1\n1 1\n"),
        ("thread-waits.d", "@sleeps\n22 1\n21 2\n20 3\n"),
    ] {
        let says = runs(&read(name), &looks, threads(99, 3), &Limits::default()).to_text();
        assert!(narrow(&says).starts_with(wanted), "{name}: {says}");
    }
    // The ladder has a kernel for this one.
    script(&read("lock-waiters.d"));
}
#[test]
fn the_help_has_all_of_the_table() {
    let help = help();
    let places = PLACES.iter().map(|place| place.name);
    for name in places.chain(VARS.iter().map(|var| var.name)) {
        assert!(help.contains(name), "{name}: {help}");
    }
}

/// `dtrace` writes the end of a line as it is, and then a row of a table has two lines.
#[test]
fn a_text_does_nothing_to_a_terminal() {
    let text = r#"BEGIN { printf("[%s]\n", "a\nb\tc"); @["a\n"] = count(); @["a\\n"] = count(); exit(0); }"#;
    let answer = runs(text, &by_hand(), threads(10, 3), &Limits::default());
    assert_eq!(answer.prints, ["[a\\nb\\tc]\n"]);
    for says in [answer.to_text(), answer.to_dtrace_text()] {
        let says = narrow(&says);
        assert!(says.contains("a\\n 1\na\\\\n 1"), "two texts: {says}");
    }
    let text = r#"BEGIN { printf("%c[31m %c %c%3c", 27, 10, 65, 92); }"#;
    let of_numbers = runs(text, &by_hand(), threads(10, 3), &Limits::default());
    assert_eq!(of_numbers.prints, [r"\x1b[31m \n A \\"], "a number");
    // On some terminals 155 is enough to begin an order. The others up to 159 are of its kind, and 160 isn't.
    let text = "BEGIN { printf(\"%c%c%c%c\", 127, 128, 155, 159); printf(\"%c\", 233); }";
    let above = runs(text, &by_hand(), threads(10, 3), &Limits::default());
    assert_eq!(above.prints, [r"\x7f\x80\x9b\x9f", "é"], "above 127");
    let json: serde_json::Value = serde_json::from_str(&answer.to_json()).unwrap();
    let rows = &json["tables"][0]["rows"];
    assert_eq!(
        (&rows[0]["key"][0], &rows[1]["key"][0]),
        (&"a\n".into(), &"a\\n".into())
    );
}

/// No input makes the reader stop, go too deep, or go on for ever.
#[test]
fn any_text_is_read_or_refused() {
    let sample = "profile:::profile-99, threads:::waits-99 /tid >= 0 && (func(arg0) == \"a\" || !0)/ { @t[stack(), tid] = count(); printf(\"%d %s\\n\", tid, probename); exit(0); }";
    for end in 0..=sample.len() {
        drop(parse(&sample[..end]))
    }
    let letters = b"abc0123456789 \n\t:;,./{}()[]@=!<>&|+-*%\"\\#?^~$`";
    let mut seed = 0x5EED_CAFE_BABE_1234u64;
    for case in 0..500 {
        let text: String = (0..case % 97 + 1)
            .map(|_| {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                char::from(letters[(seed >> 33) as usize % letters.len()])
            })
            .collect();
        drop(parse(&text))
    }
    let printed = |what: &str| format!("BEGIN {{ printf(\"%d\", {what}); }}");
    for text in [
        printed(&vec!["1"; 500].join("+")),
        printed(&format!("{}1", "!".repeat(60))),
        printed(&format!("{}1", "- ".repeat(60))),
        format!("BEGIN {{ {} }}", ";".repeat(9000)),
        "BEGIN { @a = count(); }\n".repeat(150),
        " ".repeat(70 * 1024),
    ] {
        assert!(parse(&text).is_err());
    }
}

/// `dtrace` shows the lower 32 bits of such a sum: `37_int_width` has it. We say instead that it doesn't fit.
#[test]
fn an_int_has_32_bits() {
    let say = |what: &str| {
        let text = format!("BEGIN {{ printf(\"%d|%x\", {what}, {what}); }}");
        let answer = runs(&text, &by_hand(), threads(10, 3), &Limits::default());
        (answer.prints.concat(), answer.errors.count)
    };
    for what in ["2147483647 + 1", "65536 * 65536", "0 - 2147483647 - 2"] {
        assert_eq!(say(what), (String::new(), 1), "too big for an int: {what}");
    }
    // Next to one of 64 bits it has room.
    let minus = say("4294967296 - 4294967297");
    assert_eq!(minus, ("-1|ffffffffffffffff".into(), 0));
    assert_eq!(say("0 - 1"), ("-1|ffffffff".into(), 0));
}

/// What `dtrace` on a Mac says to the same words. `said/which-mac.txt` says on which one, and `scripts/ask-dtrace.sh` asks it again. All that it writes
/// has to be the same, and its exit code, and how many errors there were. If it refuses a script, we have to refuse it too, for whatever reason.
#[test]
fn what_dtrace_says_too_is_the_same() {
    let records = here("tests/dtrace-records");
    let mut scripts: Vec<_> = std::fs::read_dir(records.join("scripts"))
        .unwrap()
        .map(|file| file.unwrap().path())
        .collect();
    scripts.sort();
    assert!(!scripts.is_empty());
    for path in scripts {
        let name = path.file_stem().unwrap().to_str().unwrap();
        let read = |end: &str| {
            std::fs::read_to_string(records.join("said").join(format!("{name}.{end}"))).unwrap()
        };
        let (text, said, why) = (
            std::fs::read_to_string(&path).unwrap(),
            read("out"),
            read("err"),
        );
        // Whatever it refuses, we refuse too.
        if why.contains("failed to compile") {
            let ours = parse(&text).expect_err(name);
            assert!(ours.message.ends_with("Nothing was run."), "{name}: {ours}");
            continue;
        }
        let text = match name {
            // It knows the caller, and may not show it on that Mac.
            "22_caller_sign" => continue,
            // We refuse these on purpose, and `REFUSED` has them with our words.
            "32_same_place_twice"
            | "34_exit_twice"
            | "42_leading_zero_in_a_name"
            | "52_wide_exit" => {
                parse(&text).expect_err(name);
                continue;
            }
            // It shows what is left of a number that has no room, and we say that it has none: `an_int_has_32_bits` and
            // `a_wide_sum_that_doesnt_fit_is_an_error`.
            "37_int_width" | "46_wide_minus" | "50_wide_sum" | "51_minus_without_a_sign" => {
                let answer = runs(&text, &by_hand(), threads(10, 3), &Limits::default());
                assert_eq!(answer.errors.count, 1, "{name}");
                continue;
            }
            // It writes them as they are: `a_text_does_nothing_to_a_terminal`.
            "49_text_with_a_line_end" => continue,
            // Nobody knows a process yet, and any 0 will do.
            "20_divide_by_zero" | "28_div0_in_predicate" => {
                text.replace("pid - pid", "0 * timestamp")
            }
            _ => text,
        };
        let mut looks = watched(3000, 99);
        let whole = stack(&[Call::At(KernelVa(AT))], StackEnd::Whole);
        looks.seen = vec![on_cpu(5, 0, Some(1), State::InTheKernel, whole)];
        let answer = runs(&text, &looks, ThreadRounds::None, &Limits::default());
        assert_eq!(answer.to_dtrace_text(), said, "{name}");
        let code = answer.exit.unwrap_or(0);
        assert!(
            why.contains(&format!("exit {code}\n")),
            "{name}: {code}, and {why}"
        );
        let failed = usize::from(why.contains("error on enabled probe"));
        assert_eq!(answer.errors.count, failed, "{name}");
    }
}

/// Whatever a script does in its `END`, after its `exit()` or in how many clauses: what was seen of the run stays the same.
#[test]
fn what_a_script_does_changes_nothing_of_the_run() {
    let mut looks = by_hand();
    looks.lost = vec![lost(200, Why::Cpu(CpuId(2), Missed::Late))];
    let limits = Limits {
        time: DurationNs::from_millis(200),
        ..Limits::default()
    };
    let run = |text: &str| runs(text, &looks, threads(10, 3), &limits);
    let plain = run("profile-10 { @ = count(); }");
    assert_eq!(plain.run.time_ran_out(), Some(limits.time));
    for text in [
        "END { exit(0); }",
        "END { exit(0); } END { exit(1); }",
        "profile-10 { @[0] = count(); @[1] = count(); @[2] = count(); } END { exit(0); }",
        "profile-10 { printf(\"%d\", 1 / 0 * cpu); } END { printf(\"over\"); }",
        "tick-50ms { @t = count(); } END { exit(3); printf(\"over\"); }",
    ] {
        // A division by 0 that everybody can see is refused before the run.
        let text = text.replace("1 / 0 * cpu", "1 / (cpu - cpu)");
        let answer = run(&text);
        assert_eq!(answer.run, plain.run, "the time limit: {text}");
        let says = answer.to_text();
        let stopped = "stopped: the script went on for 0.200s\n";
        assert!(says.contains(stopped), "the limit is said: {text}: {says}");
    }
    // It stopped by itself, at the same moment. Only the limit is another matter then.
    let ends = run("tick-200ms { exit(0); }").run;
    assert_eq!(ends.time_ran_out(), None);
    assert_eq!(ends.length(), plain.run.length());
}

/// Wherever a script stops, the run is what had come to it until then. In each of the three rounds a third CPU was late.
#[test]
fn where_a_script_stops_is_where_its_run_ends() {
    let mut looks = by_hand();
    looks.lost = [100, 200, 300]
        .map(|ms| lost(ms, Why::Cpu(CpuId(2), Missed::Late)))
        .into();
    // Samples of CPUs, how many of them in the kernel, sleeping threads, ready ones. Then the late CPUs, of how many, and the number of rounds. The
    // last three are those of whole rounds.
    for (text, wanted) in [
        ("BEGIN { exit(0); }", [0, 0, 0, 0, 0, 0, 0]),
        // A tick comes before the round of its moment.
        ("tick-100ms { exit(0); }", [0, 0, 0, 0, 0, 0, 0]),
        ("profile-10 { exit(0); }", [1, 0, 0, 0, 1, 3, 1]),
        ("threads:::ready-10 { exit(0); }", [2, 0, 2, 1, 1, 3, 1]),
        ("tick-200ms { exit(0); }", [2, 0, 2, 1, 1, 3, 1]),
        (
            "profile-10 /timestamp == 200000000/ { exit(0); }",
            [3, 1, 2, 1, 2, 6, 2],
        ),
        ("tick-250ms { exit(0); }", [4, 1, 3, 3, 2, 6, 2]),
        (
            "threads:::waits-10 /tid == 22/ { exit(0); }",
            [6, 2, 6, 3, 3, 9, 3],
        ),
        ("END { exit(0); }", [6, 2, 6, 3, 3, 9, 3]),
    ] {
        let run = runs(text, &looks, threads(10, 3), &Limits::default()).run;
        let (Known::Is(cpus), Known::Is(threads)) = (run.cpus(), run.threads()) else {
            panic!("somebody looked at all: {text}")
        };
        let (Known::Is(of), Known::Is(rounds)) = (cpus.missed.of, cpus.rounds_missed.of) else {
            panic!("each was counted: {text}")
        };
        let is = [
            cpus.samples,
            cpus.in_the_kernel,
            threads.sleeping,
            threads.ready,
            cpus.missed.missed,
            of,
            rounds,
        ];
        assert_eq!(is, wanted, "what came until then: {text}");
    }
    // Rounds may have been left out before the first one, but none before anybody began.
    // Somebody went to the threads between two rounds of the CPUs. That is no round of the CPUs.
    looks.seen.push(on_no_cpu(150, 20, State::Sleeps));
    let run = runs(
        "END { exit(0); }",
        &looks,
        threads(20, 4),
        &Limits::default(),
    )
    .run;
    let Known::Is(cpus) = run.cpus() else {
        panic!("somebody looked at CPUs")
    };
    assert_eq!(cpus.rounds_missed.of, Known::Is(3), "rounds of the CPUs");
    looks.seen.pop();
    looks.lost = vec![lost(100, Why::LeftOut(4))];
    let says = runs(
        "BEGIN { exit(0); }",
        &looks,
        threads(10, 3),
        &Limits::default(),
    );
    let says = says.to_text();
    assert!(!says.contains("missed"), "before anybody looked: {says}");
}

/// Somebody began to look a second after the guest's clock did.
#[test]
fn the_limit_counts_from_the_first_look() {
    let mut looks = by_hand();
    let watch = looks.watch.as_mut().unwrap();
    (watch.began, watch.ended) = (Ticks(1000 * MS), Ticks(1300 * MS));
    for look in &mut looks.seen {
        look.asked.0 += 1000 * MS
    }
    let limits = Limits {
        time: DurationNs::from_millis(200),
        ..Limits::default()
    };
    let answer = runs(
        "profile-10 { @ = count(); }",
        &looks,
        threads(10, 3),
        &limits,
    );
    let says = narrow(&answer.to_text());
    let wanted = "@\n4\nstopped: the script went on for 0.200s\nbasis: CPU samples=4,";
    assert!(says.starts_with(wanted), "the time limit: {says}");
}

/// However many counts it has, and whether its turn came or not.
#[test]
fn a_clause_counts_once_for_each_event() {
    let looks = by_hand();
    let says = |text: &str| {
        let answer = runs(text, &looks, threads(10, 3), &Limits::default());
        let json: serde_json::Value = serde_json::from_str(&answer.to_json()).unwrap();
        (narrow(&answer.to_text()), json)
    };
    let (text, json) =
        says("profile-10 /cpu == 9/ { @[0] = count(); @[1] = count(); @[2] = count(); }");
    let wanted =
        "@ is empty: line 1: its place came 6 times, 6 times its condition didn't hold\nbasis";
    assert!(text.starts_with(wanted), "how often its place came: {text}");
    let tries = serde_json::json!([{"line": 1, "came": 6, "not_so": 6, "failed": 0, "over": 0}]);
    assert_eq!(
        json["tables"][0]["tries"], tries,
        "how often its place came"
    );
    let (_, json) = says("profile-10 { @[0] = count(); @[1] = count(); }");
    assert_eq!(
        json["tables"][0]["tries"][0]["came"], 6,
        "how often its place came"
    );

    for (what, wanted) in [
        (
            "BEGIN { exit(0); }\nBEGIN { @a = count(); printf(\"x\"); }",
            "@a is empty: line 2: its place came once, once the script was over before its turn\n\
             printf() wrote nothing: line 2: its place came once, once the script was over before its turn\n",
        ),
        (
            "profile-10 { exit(0); }\nprofile-10 { @a = count(); }",
            "@a is empty: line 2: its place came once, once the script was over before its turn\n",
        ),
        (
            "profile-10 /timestamp == 200000000/ { exit(0); }\nprofile-10 /cpu == 9/ { @a = count(); }",
            "@a is empty: line 2: its place came 3 times, twice its condition didn't hold, once the script was over before its turn\n",
        ),
        (
            "BEGIN { exit(0); }\nprofile-10 { @a = count(); }",
            "@a is empty: line 2: its place never came while the script ran\n",
        ),
    ] {
        let (text, _) = says(what);
        let wanted = wanted.replace("twice", "2 times");
        assert!(text.starts_with(&wanted), "before its turn: {what}: {text}");
    }
}

/// Threads were seen at 100, 200 and 300 ms, and ten times a second make at most four rounds in 0.3 s.
#[test]
fn rounds_of_threads_fit_the_looks() {
    let looks = by_hand();
    let text = "BEGIN { exit(0); }";
    for rounds in [1, 2, 5, 300] {
        let says = refused(text, &looks, threads(10, rounds));
        let wanted = format!("{rounds}");
        assert!(
            says.ends_with("Nothing was run."),
            "so many rounds: {rounds}: {says}"
        );
        assert!(says.contains(&wanted), "{rounds}: {says}");
    }
    for rounds in [3, 4] {
        runs(text, &looks, threads(10, rounds), &Limits::default());
    }
    // A thread that was missed was looked at too.
    let mut only_lost = by_hand();
    only_lost.seen.retain(|look| look.cpu.is_some());
    only_lost.lost = vec![lost(100, Why::ListChanged), lost(200, Why::ListChanged)];
    let says = refused(text, &only_lost, threads(10, 1));
    assert!(
        says.contains("threads of 2 rounds"),
        "so many rounds: {says}"
    );
}

/// Whoever goes to the threads has the host's clock, and the looks have the guest's counter.
#[test]
fn a_faster_clock_is_no_wrong_number() {
    let text = "BEGIN { exit(0); }";
    // Ten seconds by one clock are 9.997 by the other. A tenth is the most that a host's clock is ever made faster.
    for (ms, rounds, is_right) in [
        (9997, 10_000, true),
        (9997, 10_997, true),
        (9997, 10_998, false),
        (9997, 20_000, false),
    ] {
        let seen = Seen {
            looks: &watched(ms, 10),
            threads: threads(1000, rounds),
            names: None,
        };
        let is = run(&parse(text).unwrap(), seen, &Limits::default());
        assert_eq!(is.is_ok(), is_right, "two clocks: {rounds} in {ms} ms");
    }
}

#[test]
fn a_wide_sum_that_doesnt_fit_is_an_error() {
    let run = |what: &str| {
        let text = format!("BEGIN {{ printf(\"%d\", {what}); }}");
        runs(&text, &by_hand(), threads(10, 3), &Limits::default())
    };
    for (what, ty) in [
        ("9223372036854775807 + 1", "int64_t"),
        ("4294967296 * 4294967296", "int64_t"),
        ("0 - 9223372036854775807 - 2", "int64_t"),
        ("(0 - 9223372036854775807 - 1) / -1", "int64_t"),
        ("0xffff800000001000 + 0xffff800000001000", "uint64_t"),
        ("0xffff800000001000 * 0xffff800000001000", "uint64_t"),
        ("1 - 0xffff800000001000", "uint64_t"),
        ("-0xffff800000001000", "uint64_t"),
        ("-1 / 0xffff800000001000", "uint64_t"),
        ("-1 % 0xffff800000001000", "uint64_t"),
    ] {
        let answer = run(what);
        assert_eq!(answer.prints, [""; 0], "too big for 64 bits: {what}");
        let wanted = format!("doesn't fit into {ty}, which has 64 bits");
        let first = answer.errors.first.unwrap();
        assert!(first.contains(&wanted), "{what}: {first}");
    }
    for (what, wanted) in [
        ("9223372036854775806 + 1", "9223372036854775807"),
        ("(0 - 9223372036854775807 - 1) % -1", "0"),
        ("0xffff800000001000 + -1", "18446603336221200383"),
        ("0xffff800000001000 - 0xffff800000000fff", "1"),
    ] {
        assert_eq!(run(what).prints, [wanted], "{what}");
    }
}

/// `dtrace` has them so.
#[test]
fn wide_keys_below_zero_come_last() {
    let text =
        "BEGIN { @[-4294967297] = count(); @[4294967298] = count(); @[4294967297] = count(); }";
    let answer = runs(text, &by_hand(), threads(10, 3), &Limits::default());
    let says = narrow(&answer.to_dtrace_text());
    assert_eq!(
        says, "4294967297 1\n4294967298 1\n-4294967297 1",
        "the order of keys"
    );
}

#[test]
fn a_cpu_with_too_big_a_number_isnt_cpu_0() {
    let mut looks = watched(300, 10);
    looks.seen = vec![on_cpu(100, u32::MAX, None, State::Idle, Stack::NONE)];
    let text = "profile-10 { @[cpu] = count(); }";
    let answer = runs(text, &looks, ThreadRounds::None, &Limits::default());
    assert!(answer.tables[0].rows.is_empty(), "a CPU's number");
    assert_eq!(answer.errors.count, 1);
}

#[test]
fn what_isnt_known_is_null_for_programs() {
    let null = serde_json::Value::Null;
    let json = |looks: &Looks, wanted| {
        let rounds = NonZeroUsize::new(3).unwrap();
        let rounds = ThreadRounds::Some { wanted, rounds };
        let answer = runs(
            "profile-* { @ = count(); }",
            looks,
            rounds,
            &Limits::default(),
        );
        serde_json::from_str::<serde_json::Value>(&answer.to_json()).unwrap()
    };
    let mut looks = by_hand();
    looks.watch = None;
    let says = json(&looks, Known::Not(WhyNot::NoClock));
    for who in ["cpus", "threads"] {
        assert_eq!(says[who]["reached_a_second"], null, "a rate: {who}");
        assert_eq!(says[who]["wanted_a_second"], null, "a rate: {who}");
    }
    assert_eq!(says["length_ns"], null, "a length");
    let mut looks = by_hand();
    looks.lost = vec![lost(100, Why::TooManyThreads)];
    let says = json(&looks, Known::Is(a_second(10)));
    assert_eq!(says["threads"]["missed"]["of"], null, "a total");
    assert_eq!(says["cpus"]["missed"]["of"], 6);
}

#[test]
fn each_word_for_a_time_means_what_it_says() {
    let looks = watched(180_000, 10);
    let limits = Limits {
        time: DurationNs::from_secs(180),
        ..Limits::default()
    };
    for (name, count) in [
        ("tick-1m", 3),
        ("tick-1min", 3),
        ("tick-7", 1260),
        ("tick-7hz", 1260),
        ("tick-7s", 25),
        ("tick-7sec", 25),
        ("tick-7ms", 25_714),
        ("tick-7msec", 25_714),
        ("tick-700us", 257_142),
        ("tick-700usec", 257_142),
        ("tick-700000ns", 257_142),
        ("tick-700000nsec", 257_142),
    ] {
        let text = format!("{name} {{ @ = count(); }}");
        let answer = runs(&text, &looks, ThreadRounds::None, &limits);
        let is: Vec<_> = answer.tables[0].rows.values().collect();
        assert_eq!(is, [&count], "{name}");
    }
}

/// Half a millisecond isn't nothing.
#[test]
fn a_short_length_is_said() {
    let looks = by_hand();
    let answer = runs(
        "tick-500us { exit(0); }",
        &looks,
        threads(10, 3),
        &Limits::default(),
    );
    let says = answer.to_text();
    let wanted = "basis: length=0.0005s (the rates are those of all 0.300s of looks), kernel=";
    assert!(says.contains(wanted), "{says}");
}

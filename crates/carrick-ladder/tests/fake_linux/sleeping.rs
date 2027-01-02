//! Sleeping until a time comes: nanosleep(2) and clock_nanosleep(2). The clock stands still here and only a test moves it. So a program
//! wakes up at the very tick, or it doesn't. `nanosleep` and `clock_nanosleep` in `programs` ask real Linux, which can't say that.
use super::*;

pub(super) const NANOSLEEP: u64 = 35;
const CLOCK_NANOSLEEP: u64 = 230;
const RESTART_SYSCALL: u64 = 219;
/// clock_gettime(2) has their names. Nobody else can wake a program so far.
const REAL: u32 = 0;
const MONO: u32 = 1;
const BOOT: u32 = 7;
const TAI: u32 = 11;
/// What the time means that clock_nanosleep(2) gets.
const HOW_LONG: u32 = 0;
const UNTIL: u32 = 1;
const NOWHERE: u32 = 8;
const NOBODY_ASKS: u32 = 0;
pub(super) const HZ: u64 = FakeCpu::HZ;
/// The longest time that a program can say.
const LONGEST: [u64; 2] = [i64::MAX as u64, 999_999_999];

fn nanosleep(time: u32, left: u32) -> [u64; 3] {
    [NANOSLEEP, time.into(), left.into()]
}
fn clock_nanosleep(clock: u32, means: u32, time: u32, left: u32) -> [u64; 3] {
    let (clock, means) = (with_a_third(clock, time), with_a_fourth(means, left));
    [CLOCK_NANOSLEEP, clock, means]
}
/// An alarm never rings here, so a CPU only looks at its clock when somebody wants something of it. This is a container that starts and ends.
pub(super) fn somebody_comes(one: &mut OneByOne) {
    let mut all = Family::new();
    let begins = all.here();
    all.ends();
    one.ran += 1;
    launch_linux(&mut one.host, one.ran, [0; 3], &program(&all.0, begins.0));
    one.slow.serve(&mut one.host, |_, _| ());
    assert!(one.slow.news.contains(&(one.ran, EXITED)))
}

/// A machine whose clock stands a tick behind a whole second at the beginning of each case. No nanosecond is a whole tick, so a program
/// sees 41 ns then.
pub(super) struct InTime {
    pub(super) one: OneByOne,
    pub(super) now: u64,
}
impl InTime {
    pub(super) fn new(cpus: u32) -> InTime {
        InTime {
            one: OneByOne::on(linux_then(cpus)),
            now: THEN.0,
        }
    }
    pub(super) fn passes(&mut self, ticks: u64) {
        self.one.host.time_passes(Ticks(ticks));
        self.now += ticks
    }
    /// So many whole seconds it shows now.
    pub(super) fn next_second(&mut self) -> u64 {
        let second = self.now / HZ + 1;
        self.passes(second * HZ + 1 - self.now);
        second
    }
    pub(super) fn has_ended_well(&self, job: u32) -> bool {
        self.one.slow.news.contains(&(job, EXITED))
    }
}

/// A time ends with the first tick that isn't too early. One CPU, because each has a clock of its own, and somebody has to come to that one.
#[test]
fn a_sleep_ends_with_its_tick_and_not_before() {
    type InCase = (&'static str, [u64; 3], fn(u64) -> [u64; 2], u64);
    let how_long = nanosleep(TAKES, NOBODY_ASKS);
    let of = |clock| clock_nanosleep(clock, HOW_LONG, TAKES, NOBODY_ASKS);
    let until = |clock| clock_nanosleep(clock, UNTIL, TAKES, NOBODY_ASKS);
    let hour: fn(u64) -> [u64; 2] = |_| [3_600, 0];
    let by_the_wall = |second| [SECONDS_AT_ZERO + second + 1, NANOS_AT_ZERO];
    let all: [InCase; 14] = [
        ("an hour", how_long, hour, 3_600 * HZ),
        ("a nanosecond", how_long, |_| [0, 1], 1),
        ("nearly a second", how_long, |_| [0, 999_999_999], HZ),
        ("42 ns less", how_long, |_| [0, 999_999_958], HZ - 1),
        ("CLOCK_REALTIME", of(REAL), hour, 3_600 * HZ),
        ("CLOCK_MONOTONIC", of(MONO), hour, 3_600 * HZ),
        ("CLOCK_BOOTTIME", of(BOOT), hour, 3_600 * HZ),
        ("CLOCK_TAI", of(TAI), hour, 3_600 * HZ),
        ("until", until(MONO), |second| [second + 1, 0], HZ - 1),
        ("1 ns later", until(MONO), |second| [second + 1, 1], HZ),
        ("by boot time", until(BOOT), |second| [second + 1, 1], HZ),
        ("by the wall", until(REAL), by_the_wall, HZ - 1),
        (
            "by the wall, 1 ns later",
            until(REAL),
            |second| [SECONDS_AT_ZERO + second + 1, NANOS_AT_ZERO + 1],
            HZ,
        ),
        ("by CLOCK_TAI", until(TAI), by_the_wall, HZ - 1),
    ];
    alone(
        "sleeping::a_sleep_ends_with_its_tick_and_not_before",
        || {
            let mut machine = InTime::new(1);
            let sleeper = |time: [u64; 2], call| {
                let mut all = Family::new();
                let begins = all.here();
                all.puts(&time);
                all.does(call);
                all.ends();
                (all, begins)
            };
            for (name, call, time, ticks) in all {
                let second = machine.next_second();
                let (all, begins) = sleeper(time(second), call);
                let (end, gaps) = machine.one.goes_through(&all, begins, &[]);
                let job = machine.one.ran;
                assert_eq!(end, News::Loaded, "{name}: it doesn't sleep");
                assert_eq!(gaps, Gaps::NONE, "{name}");
                machine.passes(ticks - 1);
                somebody_comes(&mut machine.one);
                assert!(!machine.has_ended_well(job), "{name}: a tick too early");
                machine.passes(1);
                somebody_comes(&mut machine.one);
                assert!(machine.has_ended_well(job), "{name}: a tick too late")
            }
            // The longest times that a program can say. Linux's clocks end with 2^63 ns less one, and so do ours. The wall clock is ahead, so
            // it gets there first.
            let calls = [until(REAL), how_long, until(MONO)];
            let jobs = calls.map(|call| {
                let (all, begins) = sleeper(LONGEST, call);
                let (end, _) = machine.one.goes_through(&all, begins, &[]);
                assert_eq!(end, News::Loaded, "{call:x?}: it doesn't sleep");
                machine.one.ran
            });
            let mut ended_at = |tick| {
                machine.passes(tick - machine.now);
                somebody_comes(&mut machine.one);
                jobs.map(|job| machine.has_ended_well(job))
            };
            let (by_the_wall, last) = (182_960_928_881_551_657, 221_360_928_884_514_620);
            assert_eq!(ended_at(by_the_wall - 1), [false; 3]);
            assert_eq!(ended_at(by_the_wall), [true, false, false]);
            assert_eq!(ended_at(last - 1), [true, false, false]);
            assert_eq!(ended_at(last), [true; 3]);
            stop(machine.one.host)
        },
    )
}
/// Nothing waits for a time that has come, although no tick goes by here.
#[test]
fn a_time_that_has_come_is_no_sleep() {
    let mut all = Family::new();
    let begins = all.here();
    all.puts(&[0, 0]);
    all.does(nanosleep(TAKES, NOBODY_ASKS));
    for clock in [REAL, MONO, BOOT, TAI] {
        all.puts(&[0, 0]);
        all.does(clock_nanosleep(clock, HOW_LONG, TAKES, NOBODY_ASKS));
        all.does(clock_nanosleep(clock, UNTIL, TAKES, NOBODY_ASKS));
        // Long before the machine began, for the wall clock.
        all.puts(&[90_000, 0]);
        all.does(clock_nanosleep(clock, UNTIL, TAKES, NOBODY_ASKS))
    }
    // The very time that these clocks show.
    for (clock, now) in [
        (MONO, SINCE_ZERO),
        (BOOT, SINCE_ZERO),
        (REAL, SINCE_1970),
        (TAI, SINCE_1970),
    ] {
        all.puts(&now);
        all.does(clock_nanosleep(clock, UNTIL, TAKES, NOBODY_ASKS))
    }
    all.ends();
    alone("sleeping::a_time_that_has_come_is_no_sleep", || {
        assert_eq!(gaps_then(&all, begins), Gaps::NONE)
    })
}
/// A handler ends a sleep, and the program hears what is left, to the nanosecond. It's what Linux promises for a sleep that says how long,
/// also with `SA_RESTART`: signal(7). Whoever sleeps until a time knows it already, and hears nothing.
#[test]
fn a_handler_ends_a_sleep_and_says_what_is_left() {
    type InCase = (&'static str, [u64; 3], Asks, Errno, Hears);
    #[derive(Clone, Copy)]
    enum Asks {
        For([u64; 2]),
        /// So long after this second.
        Until(fn(u64) -> [u64; 2]),
    }
    #[derive(Clone, Copy)]
    enum Hears {
        Nothing,
        WhatIsLeft,
        /// In the place where it said how long.
        InPlace,
    }
    use Asks::*;
    use Hears::*;
    const USR1: Signal = Signal::SIGUSR1;
    let thousand = For([1_000, 0]);
    let of = |clock| clock_nanosleep(clock, HOW_LONG, TAKES, GIVES);
    let until = |clock| clock_nanosleep(clock, UNTIL, TAKES, GIVES);
    let later = Until(|second| [second + 1_000, 0]);
    let by_the_wall = Until(|second| [SECONDS_AT_ZERO + second + 1_000, 0]);
    let (cut, bad) = (Errno::EINTR, Errno::EFAULT);
    let all: [InCase; 13] = [
        (
            "nanosleep",
            nanosleep(TAKES, GIVES),
            thousand,
            cut,
            WhatIsLeft,
        ),
        ("in place", nanosleep(TAKES, TAKES), thousand, cut, InPlace),
        ("nobody asks", nanosleep(TAKES, 0), thousand, cut, Nothing),
        ("nowhere", nanosleep(TAKES, NOWHERE), thousand, bad, Nothing),
        ("CLOCK_REALTIME", of(REAL), thousand, cut, WhatIsLeft),
        ("CLOCK_MONOTONIC", of(MONO), thousand, cut, WhatIsLeft),
        ("CLOCK_BOOTTIME", of(BOOT), thousand, cut, WhatIsLeft),
        ("CLOCK_TAI", of(TAI), thousand, cut, WhatIsLeft),
        ("until", until(MONO), later, cut, Nothing),
        ("by the wall", until(REAL), by_the_wall, cut, Nothing),
        ("longest", of(MONO), For(LONGEST), cut, WhatIsLeft),
        (
            "longest by the wall",
            of(REAL),
            For(LONGEST),
            cut,
            WhatIsLeft,
        ),
        ("until the last", until(MONO), For(LONGEST), cut, Nothing),
    ];
    let name = "sleeping::a_handler_ends_a_sleep_and_says_what_is_left";
    alone(name, || {
        let mut machine = InTime::new(2);
        for (sort, flags) in [("with SA_RESTART", SA_RESTART), ("without", 0)] {
            for (name, call, asks, answer, hears) in all {
                let second = machine.next_second();
                let time = match asks {
                    For(time) => time,
                    Until(time) => time(second),
                };
                // The signal comes 250 s and a tick later. The program sees 83 ns then, and it began at 41.
                let left = if time == LONGEST {
                    let nanos = (1 << 63) - 1 - (second + 250) * 1_000_000_000 - 83;
                    [nanos / 1_000_000_000, nanos % 1_000_000_000]
                } else {
                    [749, 999_999_958]
                };
                let mut all = Family::new();
                let handler = all.handler_marks(HANDLED, 1);
                let sleeper = all.here();
                all.0.push(Step::Store(HANDLED, 0));
                all.catches(USR1, handler, flags, 0);
                all.empties(2);
                all.puts(&time);
                all.asks(call, answer.into());
                all.finds_at(HANDLED, 1);
                let (given, kept) = match hears {
                    Nothing => ([NOT_YET; 2], time),
                    WhatIsLeft => (left, time),
                    InPlace => ([NOT_YET; 2], left),
                };
                all.finds(&given);
                all.finds_at(TAKES.into(), kept[0]);
                all.finds_at(u64::from(TAKES) + 8, kept[1]);
                all.ends();
                let begins = all.here();
                all.forks(sleeper, 2);
                all.comes_to(FIRST);
                all.does([KILL, 2, USR1.get().into()]);
                all.waits_for_a_good_one(2);
                all.ends();
                let passes = 250 * HZ + 1;
                let places = [(FIRST, Ticks(passes))];
                let (end, gaps) = (machine.one).goes_through_in_time(&all, begins, &places);
                machine.now += passes;
                assert_eq!(end, EXITED, "{name}, {sort}: how the parent ended");
                assert_eq!(gaps, Gaps::NONE, "{name}, {sort}")
            }
        }
        stop(machine.one.host)
    })
}
/// A process stops one second after its sleep of five began, and stands for two or for seven. The sleep ends when it would have ended without that, or
/// as soon as the process goes on. The program hears that four seconds were left as the stop came. A handler that comes meanwhile changes nothing about
/// that, and a bad place for it ends the sleep as the process goes on *(records: `stopmatrix-edges`, `stopmatrix-clocks`)*. If the process stops once
/// more, the second number counts. A sleep until a moment has nothing left, and writes nothing.
#[test]
fn a_stop_says_what_is_left_of_a_sleep() {
    #[derive(Clone, Copy, Debug)]
    enum Behind {
        ItSleepsOn,
        AHandlerRuns,
        ItSaysSoNowhere,
        ItStopsOnceMore,
        ItIsUntilAMoment,
    }
    const THIRD: u64 = SECOND + 8;
    const FOURTH: u64 = THIRD + 8;
    use Behind::*;
    alone("sleeping::a_stop_says_what_is_left_of_a_sleep", || {
        let mut machine = InTime::new(1);
        for (stands, behind) in [
            (2, ItSleepsOn),
            (7, ItSleepsOn),
            (2, AHandlerRuns),
            (2, ItSaysSoNowhere),
            (2, ItStopsOnceMore),
            (2, ItIsUntilAMoment),
        ] {
            let name = std::format!("it stands for {stands} seconds, {behind:?}");
            machine.next_second();
            let mut all = Family::new();
            let handler = all.handler_marks(HANDLED, 1);
            let sleeper = all.here();
            all.empties(2);
            let until = matches!(behind, ItIsUntilAMoment);
            all.puts(if until { &LONGEST } else { &[5, 0] });
            let (place, answer, given) = match behind {
                ItSleepsOn => (GIVES, bytes(0), [4, 0]),
                AHandlerRuns => (GIVES, Errno::EINTR.into(), [4, 0]),
                ItSaysSoNowhere => (NOWHERE, Errno::EFAULT.into(), [NOT_YET; 2]),
                ItStopsOnceMore => (GIVES, bytes(0), [1, 0]),
                ItIsUntilAMoment => (GIVES, Errno::EINTR.into(), [NOT_YET; 2]),
            };
            poll_lists::is_about_to_sleep(&mut all);
            let call = match behind {
                ItIsUntilAMoment => clock_nanosleep(REAL, UNTIL, TAKES, place),
                ItSleepsOn | AHandlerRuns | ItSaysSoNowhere | ItStopsOnceMore => {
                    nanosleep(TAKES, place)
                }
            };
            all.asks(call, answer);
            all.finds(&given);
            all.ends();
            let begins = all.here();
            poll_lists::has_two_pipes(&mut all);
            all.catches(Signal::SIGUSR1, handler, SA_RESTART, 0);
            poll_lists::forks_a_sleeper(&mut all, sleeper);
            all.comes_to(FIRST);
            all.does([KILL, 2, Signal::SIGSTOP.get().into()]);
            all.waits_for_a_stop(2, stopped_by(Signal::SIGSTOP));
            all.comes_to(SECOND);
            if let AHandlerRuns | ItIsUntilAMoment = behind {
                all.does([KILL, 2, Signal::SIGUSR1.get().into()])
            }
            all.does([KILL, 2, Signal::SIGCONT.get().into()]);
            let mut places = vec![(FIRST, Ticks(HZ)), (SECOND, Ticks(stands * HZ))];
            if let ItStopsOnceMore = behind {
                // It sleeps on before the next stop.
                all.does([SCHED_YIELD, 0, 0]);
                all.comes_to(THIRD);
                all.does([KILL, 2, Signal::SIGSTOP.get().into()]);
                all.waits_for_a_stop(2, stopped_by(Signal::SIGSTOP));
                all.comes_to(FOURTH);
                all.does([KILL, 2, Signal::SIGCONT.get().into()]);
                // One second is left, and its time goes on.
                places.extend([(THIRD, Ticks(HZ)), (FOURTH, Ticks(HZ))])
            }
            all.waits_for_a_good_one(2);
            all.ends();
            let (_, gaps) = (machine.one).goes_through_in_time(&all, begins, &places);
            let job = machine.one.ran;
            machine.now += places.iter().map(|(_, passes)| passes.0).sum::<u64>();
            assert_eq!(gaps, Gaps::NONE, "{name}");
            if let (2, ItSleepsOn) = (stands, behind) {
                machine.passes(2 * HZ - 1);
                somebody_comes(&mut machine.one);
                assert!(!machine.has_ended_well(job), "{name}: a tick too early");
                machine.passes(1);
                somebody_comes(&mut machine.one)
            }
            assert!(machine.has_ended_well(job), "{name}: how the parent ended")
        }
        stop(machine.one.host)
    })
}
/// Whoever sleeps can be killed, from another CPU too, and then nothing of it is left: [`stop`] looks.
/// No mistake: sleeping uses `Cx::wait_any`, whose kill handling has its own planted mistakes in `carrick-kernel`.
#[test]
fn a_sleeper_is_killed() {
    let mut all = Family::new();
    let sleeper = all.here();
    all.puts(&LONGEST);
    all.does(nanosleep(TAKES, GIVES));
    all.ends();
    let begins = all.here();
    all.forks(sleeper, 2);
    all.comes_to(FIRST);
    all.does([KILL, 2, SIGKILL]);
    all.waits_for_one_that(2, SIGKILL);
    all.ends();
    alone("sleeping::a_sleeper_is_killed", || {
        let mut one = OneByOne::on(linux_then(2));
        let (end, gaps) = one.goes_through_in_time(&all, begins, &[(FIRST, HOUR)]);
        assert_eq!(end, EXITED, "how the parent ended");
        assert_eq!(gaps, Gaps::NONE);
        stop(one.host)
    })
}
/// Each error, and which one comes first if there are two reasons. `nanosleep` and `clock_nanosleep` in `programs` have asked real Linux.
#[test]
fn a_bad_sleep_is_refused_in_linuxs_order() {
    const SECOND_OF_NANOS: u64 = 1_000_000_000;
    let mut all = Family::new();
    let begins = all.here();
    let bad = [
        [0, SECOND_OF_NANOS],
        [1, u64::MAX],
        [u64::MAX, 0],
        [i64::MIN as u64, 1],
    ];
    let invalid = Answer::from(Errno::EINVAL);
    let fault = Answer::from(Errno::EFAULT);
    let nobody = Answer::from(Errno::EOPNOTSUPP);
    all.asks(nanosleep(NOWHERE, GIVES), fault);
    all.asks(nanosleep(0, GIVES), fault);
    for time in bad {
        all.puts(&time);
        all.asks(nanosleep(TAKES, NOWHERE), invalid);
        all.asks(clock_nanosleep(MONO, UNTIL, TAKES, NOWHERE), invalid)
    }
    // Whether anybody may wake the machine comes last.
    for clock in [REAL, BOOT, TAI, 8, 9] {
        let by = |time| clock_nanosleep(clock, HOW_LONG, time, NOWHERE);
        all.asks(by(TAKES), invalid);
        all.asks(by(NOWHERE), fault)
    }
    // The clock of a thread's own work, the raw one and the two coarse ones.
    for clock in [3, 4, 5, 6] {
        let by = |time| clock_nanosleep(clock, HOW_LONG, time, NOWHERE);
        all.asks(by(TAKES), nobody);
        all.asks(by(NOWHERE), nobody)
    }
    for clock in [10, 12, i32::MAX as u32] {
        all.asks(clock_nanosleep(clock, HOW_LONG, NOWHERE, NOWHERE), invalid)
    }
    all.puts(&[0, 0]);
    for (clock, means) in [(8, HOW_LONG), (9, UNTIL)] {
        let call = clock_nanosleep(clock, means, TAKES, NOBODY_ASKS);
        all.asks(call, Errno::EPERM.into())
    }
    // Linux makes a program call this one when a stop has ended its sleep. Nobody else has anything to go on with.
    all.asks([RESTART_SYSCALL, 0, 0], Errno::EINTR.into());
    all.ends();
    alone("sleeping::a_bad_sleep_is_refused_in_linuxs_order", || {
        assert_eq!(gaps_then(&all, begins), Gaps::NONE)
    })
}
/// Nobody counts yet how long a process has worked. So nobody can sleep by that, and the program and we both hear of it.
/// No mistake: sleeping by CPU time delegates to `unwritten`, which has its own planted mistakes; this test holds the unwritten count until slice 5.
#[test]
fn a_sleep_by_work_is_unwritten() {
    const OF_PROCESS_1: u32 = (-6i32 - 8).cast_unsigned();
    let mut all = Family::new();
    let begins = all.here();
    all.puts(&[0, 0]);
    for clock in [2, OF_PROCESS_1] {
        let call = clock_nanosleep(clock, HOW_LONG, TAKES, NOBODY_ASKS);
        all.asks(call, Errno::ENOSYS.into())
    }
    all.ends();
    alone("sleeping::a_sleep_by_work_is_unwritten", || {
        assert_eq!(gaps_then(&all, begins), Gaps::unwritten(2))
    })
}
/// If the wall clock is set back while a program sleeps until a wall-clock time, it looks at the clock again when its timer ends and
/// sleeps on until the new time.
#[test]
fn a_wall_sleep_looks_at_the_clock_again() {
    alone("sleeping::a_wall_sleep_looks_at_the_clock_again", || {
        let mut machine = InTime::new(1);
        let second = machine.next_second();
        let mut all = Family::new();
        let begins = all.here();
        all.puts(&[SECONDS_AT_ZERO + second + 1, NANOS_AT_ZERO]);
        all.does(clock_nanosleep(REAL, UNTIL, TAKES, NOBODY_ASKS));
        all.ends();
        machine.one.ran += 1;
        let job = machine.one.ran;
        launch_linux(
            &mut machine.one.host,
            job,
            [0; 3],
            &program(&all.0, begins.0),
        );
        machine.one.slow.serve(&mut machine.one.host, |_, _| ());
        assert!(!machine.has_ended_well(job), "woke before any time passed");
        // Set the wall clock back by 2 seconds while the program is asleep.
        let back = carrick_wire::Setting::always(WallTime(FakeCpu::WALL.0 - 2_000_000_000));
        machine.one.host.set_wall(back);
        // The original deadline (HZ - 1 ticks from second * HZ + 1) passes: it must look at the wall clock again and keep sleeping.
        machine.passes(HZ - 1);
        somebody_comes(&mut machine.one);
        assert!(
            !machine.has_ended_well(job),
            "woke before the wall clock reached it"
        );
        // One tick before the new deadline (2 more seconds): still asleep.
        machine.passes(2 * HZ - 1);
        somebody_comes(&mut machine.one);
        assert!(
            !machine.has_ended_well(job),
            "woke a tick before the new wall-clock time"
        );
        // On the exact tick of the new deadline: now it wakes and exits.
        machine.passes(1);
        somebody_comes(&mut machine.one);
        assert!(
            machine.has_ended_well(job),
            "did not wake when the wall clock reached it"
        );
        stop(machine.one.host)
    })
}
fn notify_wall_clock(host: &mut Host) {
    let command = carrick_wire::Command {
        verb: carrick_wire::Verb::WallClock as u32,
        job: carrick_wire::JobId(0),
        personality: carrick_wire::PersonalityName::of(b""),
        stdio: [carrick_wire::Offer::NONE; 3],
        payload: 0,
        image: 0,
        image_len: 0,
        most_threads: carrick_wire::ThreadsWord::NO_LIMIT,
        _spare: 0,
    };
    assert!(host.command(&command, &[]), "kernel took WallClock command");
}
/// If the wall clock jumps ahead while a program sleeps on `CLOCK_REALTIME`, `Verb::WallClock`
/// wakes it at once (0 more ticks), while a monotonic sleeper beside it stays asleep.
///
/// No mistake: end-to-end witness for `WallNumberIgnored` (which is already checked by
/// `carrick-kernel model::wall::ships::a_setting_beside_going_to_sleep`).
#[test]
fn a_wall_sleep_wakes_at_once_on_a_jump_ahead() {
    alone(
        "sleeping::a_wall_sleep_wakes_at_once_on_a_jump_ahead",
        || {
            let mut machine = InTime::new(1);
            let second = machine.next_second();
            // Job 1: sleeps 3s on CLOCK_REALTIME.
            let mut wall_prog = Family::new();
            let wall_begins = wall_prog.here();
            wall_prog.puts(&[SECONDS_AT_ZERO + second + 3, NANOS_AT_ZERO]);
            wall_prog.does(clock_nanosleep(REAL, UNTIL, TAKES, NOBODY_ASKS));
            wall_prog.ends();
            // Job 2: sleeps 3s on CLOCK_MONOTONIC.
            let mut mono_prog = Family::new();
            let mono_begins = mono_prog.here();
            mono_prog.puts(&[second + 3, 0]);
            mono_prog.does(clock_nanosleep(MONO, UNTIL, TAKES, NOBODY_ASKS));
            mono_prog.ends();

            machine.one.ran += 1;
            let wall_job = machine.one.ran;
            launch_linux(
                &mut machine.one.host,
                wall_job,
                [0; 3],
                &program(&wall_prog.0, wall_begins.0),
            );
            machine.one.ran += 1;
            let mono_job = machine.one.ran;
            launch_linux(
                &mut machine.one.host,
                mono_job,
                [0; 3],
                &program(&mono_prog.0, mono_begins.0),
            );
            machine.one.slow.serve(&mut machine.one.host, |_, _| ());
            assert!(!machine.has_ended_well(wall_job));
            assert!(!machine.has_ended_well(mono_job));

            // Jump the wall clock 1 hour ahead and notify the kernel.
            let ahead =
                carrick_wire::Setting::always(WallTime(FakeCpu::WALL.0 + 3_600_000_000_000));
            machine.one.host.set_wall(ahead);
            notify_wall_clock(&mut machine.one.host);
            machine.one.slow.serve(&mut machine.one.host, |_, _| ());
            assert!(
                machine.has_ended_well(wall_job),
                "wall sleeper did not wake at once on a jump ahead"
            );
            assert!(
                !machine.has_ended_well(mono_job),
                "monotonic sleeper was woken by a wall-clock jump"
            );

            // Advance 3s so the monotonic sleeper finishes cleanly.
            machine.passes(3 * HZ);
            somebody_comes(&mut machine.one);
            assert!(machine.has_ended_well(mono_job));
            stop(machine.one.host)
        },
    )
}
fn wall_sleep_gradual(name: &str, off_ms: i64) {
    alone(name, || {
        let mut machine = InTime::new(1);
        let second = machine.next_second();
        let mut all = Family::new();
        let begins = all.here();
        all.puts(&[SECONDS_AT_ZERO + second + 3, NANOS_AT_ZERO]);
        all.does(clock_nanosleep(REAL, UNTIL, TAKES, NOBODY_ASKS));
        all.ends();
        machine.one.ran += 1;
        let job = machine.one.ran;
        launch_linux(
            &mut machine.one.host,
            job,
            [0; 3],
            &program(&all.0, begins.0),
        );
        machine.one.slow.serve(&mut machine.one.host, |_, _| ());
        assert!(!machine.has_ended_well(job));

        let hz = core::num::NonZeroU64::new(HZ).unwrap();
        let now = Ticks(second * HZ + 1);
        let right = WallTime(FakeCpu::WALL.0 + off_ms * 1_000_000);
        let setting = carrick_wire::Setting::always(FakeCpu::WALL)
            .corrected(now, hz, right)
            .expect("100 ms correction");
        machine.one.host.set_wall(setting);
        if off_ms > 0 {
            notify_wall_clock(&mut machine.one.host);
            machine.one.slow.serve(&mut machine.one.host, |_, _| ());
        }
        // Expected ticks from `now` (second * HZ + 1): (3000 - off_ms) ms, minus the 1 tick already past `second * HZ`.
        let expected = ((3_000 - off_ms) as u64) * (HZ / 1_000) - 1;
        machine.passes(expected - 1);
        somebody_comes(&mut machine.one);
        assert!(!machine.has_ended_well(job), "woke a tick early");
        machine.passes(1);
        somebody_comes(&mut machine.one);
        assert!(
            machine.has_ended_well(job),
            "did not wake on the exact adjusted tick"
        );
        stop(machine.one.host)
    })
}
/// A wall-clock sleeper follows a gradual faster (+100 ms) correction and wakes 100 ms earlier.
///
/// No mistake: end-to-end witness for `Setting::when` across a faster ramp; wake-on-setting is
/// already checked by `WallNumberIgnored`.
#[test]
fn a_wall_sleep_follows_a_faster_clock() {
    wall_sleep_gradual("sleeping::a_wall_sleep_follows_a_faster_clock", 100)
}
/// A wall-clock sleeper follows a gradual slower (-100 ms) correction and wakes 100 ms later.
///
/// No mistake: end-to-end witness for `Setting::when` across a slower ramp; wake-on-setting is
/// already checked by `WallNumberIgnored`.
#[test]
fn a_wall_sleep_follows_a_slower_clock() {
    wall_sleep_gradual("sleeping::a_wall_sleep_follows_a_slower_clock", -100)
}
/// `FUTEX_WAIT_BITSET` with `FUTEX_CLOCK_REALTIME` wakes at once with `ETIMEDOUT` when the host
/// jumps the wall clock ahead, while a monotonic `FUTEX_WAIT_BITSET` sleeper stays asleep.
///
/// No mistake: end-to-end witness for `WALL_CLOCK_ALERT` on futex wall-clock sleeps; the waker
/// protocol is already checked by `WallNumberIgnored` and `WallWalkStopsAtOneChunk`.
#[test]
fn a_futex_wall_sleep_wakes_at_once_on_a_jump_ahead() {
    const FUTEX: u64 = 202;
    const FUTEX_WAIT_BITSET: u32 = 9;
    const FUTEX_PRIVATE_FLAG: u32 = 128;
    const FUTEX_CLOCK_REALTIME: u32 = 256;
    const WORD: u32 = OWN as u32 + 0x40;
    alone(
        "sleeping::a_futex_wall_sleep_wakes_at_once_on_a_jump_ahead",
        || {
            let mut machine = InTime::new(1);
            let second = machine.next_second();

            // Job 1: FUTEX_WAIT_BITSET with FUTEX_CLOCK_REALTIME for 3s ahead.
            let mut wall_prog = Family::new();
            let wall_begins = wall_prog.here();
            wall_prog.0.push(Step::Store(WORD.into(), 0));
            wall_prog.puts(&[SECONDS_AT_ZERO + second + 3, NANOS_AT_ZERO]);
            wall_prog.asks(
                [
                    carrick_ladder::hosted::with_all_sixth(FUTEX),
                    with_a_third(WORD, 0),
                    with_a_fourth(
                        FUTEX_WAIT_BITSET | FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME,
                        TAKES,
                    ),
                ],
                Errno::ETIMEDOUT.into(),
            );
            wall_prog.ends();
            machine.one.ran += 1;
            let wall_job = machine.one.ran;
            launch_linux(
                &mut machine.one.host,
                wall_job,
                [0; 3],
                &program(&wall_prog.0, wall_begins.0),
            );

            // Job 2: FUTEX_WAIT_BITSET on CLOCK_MONOTONIC for 3s ahead.
            let mut mono_prog = Family::new();
            let mono_begins = mono_prog.here();
            mono_prog.0.push(Step::Store(WORD.into(), 0));
            mono_prog.puts(&[second + 3, 0]);
            mono_prog.asks(
                [
                    carrick_ladder::hosted::with_all_sixth(FUTEX),
                    with_a_third(WORD, 0),
                    with_a_fourth(FUTEX_WAIT_BITSET | FUTEX_PRIVATE_FLAG, TAKES),
                ],
                Errno::ETIMEDOUT.into(),
            );
            mono_prog.ends();
            machine.one.ran += 1;
            let mono_job = machine.one.ran;
            launch_linux(
                &mut machine.one.host,
                mono_job,
                [0; 3],
                &program(&mono_prog.0, mono_begins.0),
            );

            machine.one.slow.serve(&mut machine.one.host, |_, _| ());
            assert!(!machine.has_ended_well(wall_job));
            assert!(!machine.has_ended_well(mono_job));

            // Jump the wall clock 1 hour ahead and notify the kernel.
            let ahead =
                carrick_wire::Setting::always(WallTime(FakeCpu::WALL.0 + 3_600_000_000_000));
            machine.one.host.set_wall(ahead);
            notify_wall_clock(&mut machine.one.host);
            machine.one.slow.serve(&mut machine.one.host, |_, _| ());
            assert!(
                machine.has_ended_well(wall_job),
                "futex wall sleeper did not wake at once on a jump ahead"
            );
            assert!(
                !machine.has_ended_well(mono_job),
                "monotonic futex sleeper was woken by a wall-clock jump"
            );

            // Advance 3s so the monotonic futex sleeper finishes cleanly.
            machine.passes(3 * HZ);
            somebody_comes(&mut machine.one);
            assert!(machine.has_ended_well(mono_job));
            stop(machine.one.host)
        },
    )
}
/// When the wall clock moves, a `FUTEX_CLOCK_REALTIME` sleeper stays in its futex queue and only
/// updates its deadline:
/// 1. Changing the futex word without waking it before a jump past the deadline gives `ETIMEDOUT`,
///    never `EAGAIN`.
/// 2. After `FUTEX_REQUEUE` to a second futex, a partial jump keeps it queued on the second futex
///    so a subsequent `FUTEX_WAKE` on the second futex wakes it.
#[test]
fn a_futex_wall_sleep_stays_in_queue_on_wall_jump() {
    const FUTEX: u64 = 202;
    const FUTEX_WAKE: u32 = 1;
    const FUTEX_REQUEUE: u32 = 3;
    const FUTEX_WAIT_BITSET: u32 = 9;
    const FUTEX_PRIVATE_FLAG: u32 = 128;
    const FUTEX_CLOCK_REALTIME: u32 = 256;
    const WORD_A: u32 = GIVES + 0x40;
    const WORD_B: u32 = WORD_A + 8;
    const NUMBER: u32 = GIVES;
    alone(
        "sleeping::a_futex_wall_sleep_stays_in_queue_on_wall_jump",
        || {
            let mut machine = InTime::new(1);
            let second = machine.next_second();

            // Case 1: word changes without wake, then wall clock jumps past deadline -> ETIMEDOUT.
            let mut changed = Family::new();
            let child = changed.here();
            changed.puts(&[SECONDS_AT_ZERO + second + 10, NANOS_AT_ZERO]);
            changed.asks(
                [
                    carrick_ladder::hosted::with_all_sixth(FUTEX),
                    with_a_third(WORD_A, 0),
                    with_a_fourth(
                        FUTEX_WAIT_BITSET | FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME,
                        TAKES,
                    ),
                ],
                Errno::ETIMEDOUT.into(),
            );
            changed.leaves();
            let begins = changed.here();
            changed.0.push(Step::Store(WORD_A.into(), 0));
            changed.adds(child, 2, NUMBER);
            changed.0.push(Step::Call([SCHED_YIELD, 0, 0]));
            changed.0.push(Step::Store(WORD_A.into(), 1));
            changed.comes_to(FIRST);
            changed.joins(2, NUMBER);
            changed.ends();

            machine.one.host.hold(FIRST);
            machine.one.ran += 1;
            let job1 = machine.one.ran;
            launch_linux(
                &mut machine.one.host,
                job1,
                [0; 3],
                &program(&changed.0, begins.0),
            );
            machine.one.slow.serve(&mut machine.one.host, |_, _| ());
            only_one_is_at(&machine.one.host, FIRST);
            // Jump wall clock 1 hour ahead and notify the kernel while thread 0 is held at FIRST.
            let ahead1 =
                carrick_wire::Setting::always(WallTime(FakeCpu::WALL.0 + 3_600_000_000_000));
            machine.one.host.set_wall(ahead1);
            notify_wall_clock(&mut machine.one.host);
            machine.one.host.let_go(FIRST);
            machine.one.slow.serve(&mut machine.one.host, |_, _| ());
            assert!(
                machine.has_ended_well(job1),
                "changed word without wake returned EAGAIN instead of ETIMEDOUT"
            );

            // Case 2: requeue from WORD_A to WORD_B, partial wall jump (+2s of +10s), then wake WORD_B.
            let mut requeued = Family::new();
            let child2 = requeued.here();
            requeued.puts(&[SECONDS_AT_ZERO + second + 3610, NANOS_AT_ZERO]);
            requeued.asks(
                [
                    carrick_ladder::hosted::with_all_sixth(FUTEX),
                    with_a_third(WORD_A, 0),
                    with_a_fourth(
                        FUTEX_WAIT_BITSET | FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME,
                        TAKES,
                    ),
                ],
                ().into(),
            );
            requeued.leaves();
            let begins2 = requeued.here();
            requeued.0.push(Step::Store(WORD_A.into(), 0));
            requeued.0.push(Step::Store(WORD_B.into(), 0));
            requeued.adds(child2, 2, NUMBER);
            requeued.0.push(Step::Call([SCHED_YIELD, 0, 0]));
            // Requeue 1 waiter from WORD_A to WORD_B (wakes=0, moves=1 -> returns 1).
            requeued.asks(
                [
                    with_a_fifth(FUTEX, WORD_B),
                    with_a_third(WORD_A, 0),
                    with_a_fourth(FUTEX_REQUEUE | FUTEX_PRIVATE_FLAG, 1),
                ],
                ByteCount::capped(1).into(),
            );
            requeued.comes_to(FIRST);
            // Let child2 process the partial wall-clock jump and re-arm in place before waking WORD_B.
            requeued.0.push(Step::Call([SCHED_YIELD, 0, 0]));
            // After the partial wall jump, child2 must still be queued on WORD_B.
            requeued.asks(
                [
                    FUTEX,
                    with_a_third(WORD_B, 1),
                    (FUTEX_WAKE | FUTEX_PRIVATE_FLAG).into(),
                ],
                ByteCount::capped(1).into(),
            );
            requeued.joins(2, NUMBER);
            requeued.ends();

            machine.one.host.hold(FIRST);
            machine.one.ran += 1;
            let job2 = machine.one.ran;
            launch_linux(
                &mut machine.one.host,
                job2,
                [0; 3],
                &program(&requeued.0, begins2.0),
            );
            machine.one.slow.serve(&mut machine.one.host, |_, _| ());
            only_one_is_at(&machine.one.host, FIRST);
            // Jump wall clock +2s (still 8s before target) and notify kernel.
            let ahead2 =
                carrick_wire::Setting::always(WallTime(FakeCpu::WALL.0 + 3_602_000_000_000));
            machine.one.host.set_wall(ahead2);
            notify_wall_clock(&mut machine.one.host);
            machine.one.host.let_go(FIRST);
            machine.one.slow.serve(&mut machine.one.host, |_, _| ());
            assert!(
                machine.has_ended_well(job2),
                "requeued wall futex sleeper left WORD_B on a partial wall jump"
            );

            stop(machine.one.host)
        },
    )
}

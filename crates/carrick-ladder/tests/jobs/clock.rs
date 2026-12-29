//! A page in which programs read the time (#5402). The clock stands still, and only a test moves it. So each one says exactly when an alarm
//! is due, and no test waits for a time.
use super::*;
use carrick_ladder::toy::{
    CLOCK, COUNT, EXEC, IS_OVER, LET_ME_WRITE, NOW, SINCE, SLEEP, TOY_WITH_A_CLOCK, ToyWithAClock,
    WALL_IS_THERE,
};
use carrick_wire::{Cursor, Setting, WallTime};

const MS: u64 = FakeCpu::HZ / 1000;
const ONE_MS: u64 = 1_000_000;
const HALF_MS: u64 = ONE_MS / 2;
/// The program's second page, where it writes down what it finds.
const FOUND: u64 = CODE + PAGE as u64;
const FIRST: CpuId = CpuId(0);
/// So far behind may a CPU's counter be, and the kernel takes it for one. It's more than any host has shown.
const BEHIND: Ticks = Ticks(900);

/// With both of the toy's kinds, and the clock stands. In one of GitHub's jobs it runs until then (`CARRICK_FAKE_CLOCK`), so whoever wants to
/// know where it stands asks [`Host::stop_the_clock`] once more.
fn boot_with_a_clock(cpus: u32) -> Host {
    let mut host = boot_with(cpus, 64 << 20, |record, cpu| {
        run::<FakeCpu>(record, cpu, |kinds, at| {
            let with_a_clock = ToyWithAClock::new(kinds);
            kinds.add(at, with_a_clock)?;
            kinds.add(at, Toy::new(|| ()))
        })
    });
    host.stop_the_clock();
    host
}
/// What a program does, and writes down.
#[derive(Default)]
struct Notes {
    steps: Vec<Step>,
    found: u64,
}
impl Notes {
    fn step(mut self, step: Step) -> Self {
        self.steps.push(step);
        self
    }
    /// The next number that it finds is what this step gives.
    fn finds(mut self, step: Step) -> Self {
        let at = FOUND + 8 * self.found;
        self.found += 1;
        self.step(step).step(Step::Save(at))
    }
    fn reads(self) -> Self {
        self.finds(Step::Load(SINCE))
    }
    /// Two words, because the wall's time doesn't begin at a multiple of 8: [`wall_in`].
    fn reads_the_wall(self) -> Self {
        self.finds(Step::Load(CLOCK + 0x10))
            .finds(Step::Load(CLOCK + 0x18))
    }
    fn asks(self, call: u64, about: u64) -> Self {
        self.finds(Step::Call([call, about, 0]))
    }
    fn sleeps(self, nanoseconds: u64) -> Self {
        self.step(Step::Call([SLEEP, nanoseconds, 0]))
    }
    /// Stops there if the test holds that place.
    fn comes_to(self, place: u64) -> Self {
        self.step(Step::Load(place))
    }
    fn ends(self) -> Vec<u8> {
        code(&self.step(LEAVE).steps)
    }
    /// Says what it has found, and leaves.
    fn code(self) -> Vec<u8> {
        let says = write(FOUND, 8 * self.found as usize);
        self.step(says).ends()
    }
}
fn notes() -> Notes {
    Notes::default()
}
fn wall_in(words: &[u64]) -> u64 {
    let [one, two] = words else {
        panic!("two words: {words:?}")
    };
    let (low, high, again) = (one >> 32, two & 0xffff_ffff, two >> 32);
    assert_eq!(high, again, "the high half and its copy");
    high << 32 | low
}
fn starts(host: &mut Host, slow: &mut Slow, job: u32, code: &[u8]) {
    launch_as(host, TOY_WITH_A_CLOCK, job, [0, job, 0], code);
    serve(host, slow)
}
/// What the last program that has gone has written.
fn found(slow: &mut Slow) -> Vec<u64> {
    let all = slow.closed.pop().expect("a program has gone");
    let mut words = Cursor::new(&all);
    std::iter::from_fn(|| words.take()).collect()
}
fn count(host: &Host, what: Count) -> u64 {
    host.counts()[what as usize]
}
/// What the page shows at this tick.
fn shown_at(tick: u64) -> u64 {
    (u128::from(tick) * 1_000_000_000 / u128::from(FakeCpu::HZ)) as u64
}
const SHORT: &str = "the sleep is shorter by the page";

/// It sleeps for less than the page is ever old, so nothing but the sleep's end has the page written. The thread goes on at a CPU whose
/// counter hasn't come so far: here that is the same one, and its counter goes back while it's in the kernel.
#[test]
fn a_sleep_is_over_in_the_page() {
    alone("clock::a_sleep_is_over_in_the_page", || {
        let (mut host, mut slow) = (boot_with_a_clock(1), Slow::new(PAGE));
        let program = notes()
            .reads()
            .sleeps(HALF_MS)
            .reads()
            .sleeps(HALF_MS)
            .reads();
        starts(&mut host, &mut slow, 1, &program.code());
        for behind in [Ticks(0), BEHIND] {
            host.time_passes(Ticks(MS / 2 + 1));
            // It has no space while it's idle. So it comes here once it knows whose time it is.
            host.hold_activates(FIRST);
            assert_eq!(host.ring_due(), 1, "its time");
            serve(&mut host, &mut slow);
            assert_eq!(host.held().len(), 1, "it's about to go on with the program");
            host.falls_behind(FIRST, behind);
            host.let_go_activates(FIRST);
            serve(&mut host, &mut slow);
            host.falls_behind(FIRST, Ticks(0));
        }
        let found = found(&mut slow);
        assert!(found[1] >= found[0] + HALF_MS, "{SHORT}: {found:?}");
        assert!(found[2] >= found[1] + HALF_MS, "{SHORT}: {found:?}");
        stop(host)
    })
}
/// Whoever has read the page may be at a CPU whose counter is behind. It hears no earlier time there, and doesn't sleep for less.
#[test]
fn a_call_is_never_behind_the_page() {
    alone("clock::a_call_is_never_behind_the_page", || {
        let (mut host, mut slow) = (boot_with_a_clock(1), Slow::new(PAGE));
        host.time_passes(Ticks(MS));
        let program = notes().reads().comes_to(HERE).asks(NOW, 0).sleeps(HALF_MS);
        host.hold(HERE);
        starts(&mut host, &mut slow, 1, &program.reads().code());
        host.falls_behind(FIRST, BEHIND);
        host.let_go(HERE);
        serve(&mut host, &mut slow);
        host.time_passes(Ticks(MS / 2 + 1));
        for _ in 0..2 {
            // If it's too early by its own counter, that goes on.
            host.ring_due();
            serve(&mut host, &mut slow);
            host.time_passes(BEHIND)
        }
        let found = found(&mut slow);
        assert!(found[1] >= found[0], "a call is behind the page: {found:?}");
        assert!(found[2] >= found[0] + HALF_MS, "{SHORT}: {found:?}");
        stop(host)
    })
}
/// It has read a moment in the page, and its CPU's counter isn't there yet. Whoever asks whether that moment has come hears yes.
#[test]
fn what_the_page_shows_has_come() {
    alone("clock::what_the_page_shows_has_come", || {
        let (mut host, mut slow) = (boot_with_a_clock(1), Slow::new(PAGE));
        let Ticks(began) = host.stop_the_clock();
        host.time_passes(Ticks(MS));
        let since = shown_at(began + MS);
        let wall = FakeCpu::WALL.0.cast_unsigned() + since;
        let mut hears = |program: Notes, call, about| {
            host.hold(HERE);
            let program = program.comes_to(HERE).asks(call, about);
            starts(&mut host, &mut slow, 1, &program.code());
            host.falls_behind(FIRST, BEHIND);
            host.let_go(HERE);
            serve(&mut host, &mut slow);
            host.falls_behind(FIRST, Ticks(0));
            found(&mut slow)
        };
        let found = hears(notes().reads(), IS_OVER, since);
        assert_eq!(
            found,
            [since, 1],
            "the page shows it, and a call says not yet"
        );
        let found = hears(notes().reads_the_wall(), WALL_IS_THERE, wall);
        assert_eq!(wall_in(&found[..2]), wall);
        assert_eq!(
            found[2], 1,
            "the page shows the wall's time, and a call says not yet"
        );
        stop(host)
    })
}
/// Nobody sleeps, and no timer fires. The program only asks whether a time has come, and hears yes.
#[test]
fn a_time_that_has_come_is_in_the_page() {
    alone("clock::a_time_that_has_come_is_in_the_page", || {
        let (mut host, mut slow) = (boot_with_a_clock(1), Slow::new(PAGE));
        let Ticks(began) = host.stop_the_clock();
        const OLD: &str = "the page is older than what a call has said";
        let [then, later] = [2, 4].map(|n| shown_at(began + n * MS / 5));
        let mut after = |program: Notes| {
            host.hold(HERE);
            starts(&mut host, &mut slow, 1, &program.code());
            host.time_passes(Ticks(2 * MS / 5));
            host.let_go(HERE);
            serve(&mut host, &mut slow);
            let found = found(&mut slow);
            assert_eq!(found[0], 1, "it has come");
            found
        };
        let found = after(notes().comes_to(HERE).asks(IS_OVER, then).reads());
        assert!(found[1] >= then, "{OLD}: {found:?}");
        let wall = FakeCpu::WALL.0.cast_unsigned() + later;
        let program = notes().comes_to(HERE).asks(WALL_IS_THERE, wall);
        let found = after(program.reads_the_wall());
        assert!(wall_in(&found[1..]) >= wall, "{OLD}: {found:?}");
        stop(host)
    })
}
/// It asks over and over whether something is there, and never waits for it. Its time is over whatever the clock says, so that's no reason to
/// write the page each time.
#[test]
fn a_sleep_of_no_time_writes_nothing() {
    alone("clock::a_sleep_of_no_time_writes_nothing", || {
        let (mut host, mut slow) = (boot_with_a_clock(1), Slow::new(PAGE));
        let program = notes().comes_to(HERE).sleeps(0);
        let again = Step::Until { back: 2, n: 1 };
        host.hold(HERE);
        starts(&mut host, &mut slow, 1, &code(&program.step(again).steps));
        for _ in 0..20 {
            host.time_passes(Ticks(MS / 100));
            host.let_one_pass(HERE);
            serve(&mut host, &mut slow)
        }
        assert_eq!(
            count(&host, Count::ClockPageWritten),
            1,
            "the page is written for a sleep of no time"
        );
        ends_all(host, slow, &[1])
    })
}
/// They compute, and end when the test says so.
fn ends_all(mut host: Host, mut slow: Slow, jobs: &[u32]) {
    host.let_go(HERE);
    for job in jobs {
        kill(&mut host, *job)
    }
    serve(&mut host, &mut slow);
    stop(host)
}
/// It never calls, and waits in a loop until the page shows a later time. Nobody else wants its CPU.
#[test]
fn time_goes_on_while_a_program_computes() {
    const STEP: u64 = 4;
    alone("clock::time_goes_on_while_a_program_computes", || {
        let (mut host, mut slow) = (boot_with_a_clock(1), Slow::new(PAGE));
        let Ticks(began) = host.stop_the_clock();
        let end = shown_at(began + 100 * MS);
        let waits = [
            Step::Load(HERE),
            Step::Load(SINCE),
            Step::Until { back: 2, n: end },
            LEAVE,
        ];
        host.hold(HERE);
        starts(&mut host, &mut slow, 1, &code(&waits));
        // The answer to its report brings it out once more.
        let mut before = 0;
        for ms in 1..=100 {
            assert_eq!(slow.news, [(1, News::Loaded)], "it's too early");
            host.time_passes(Ticks(MS));
            let rings = usize::from(ms % STEP == 0);
            const WHEN: &str = "alarms for a program that reads the time and computes";
            assert_eq!(host.ring_due(), rings, "{WHEN}, after {ms} ms");
            host.let_one_pass(HERE);
            serve(&mut host, &mut slow);
            if ms == 1 {
                before = count(&host, Count::ClockPageWritten)
            }
        }
        assert_eq!(slow.news[1..], [(1, EXITED)], "it has seen the end");
        let [alarms, written] = [Count::Alarm, Count::ClockPageWritten].map(|it| count(&host, it));
        let steps = 100 / STEP;
        assert_eq!(
            [alarms, written - before],
            [steps + 1, steps],
            "one for each step"
        );
        stop(host)
    })
}
/// Two programs that compute share a CPU, and only one reads the time. Its alarm goes when it loses the CPU, so the other one pays only for the
/// turns that they take. If that one is alone, it pays nothing.
#[test]
fn only_a_reader_comes_out_for_the_page() {
    alone("clock::only_a_reader_comes_out_for_the_page", || {
        let (mut host, mut slow) = (boot_with_a_clock(1), Slow::new(PAGE));
        let computes = code(&[Step::Load(HERE), Step::Until { back: 1, n: 1 }]);
        host.hold(HERE);
        launch_as(&mut host, TOY, 1, [0; 3], &computes);
        serve(&mut host, &mut slow);
        let each_ms = |host: &mut Host, slow: &mut Slow| {
            host.time_passes(Ticks(MS));
            let rang = host.ring_due();
            host.let_one_pass(HERE);
            serve(host, slow);
            rang
        };
        for _ in 0..10 {
            each_ms(&mut host, &mut slow);
        }
        let paid = [Count::Alarm, Count::ClockPageWritten].map(|it| count(&host, it));
        assert_eq!(paid, [0; 2], "what a lone program pays that has no page");
        launch_as(&mut host, TOY_WITH_A_CLOCK, 2, [0; 3], &computes);
        serve(&mut host, &mut slow);
        let before = count(&host, Count::SliceEnd);
        let rang: Vec<_> = (1..=24)
            .filter(|_| each_ms(&mut host, &mut slow) != 0)
            .collect();
        let turns = count(&host, Count::SliceEnd) - before;
        assert!(turns >= 7, "each has 3 ms: {turns} turns");
        assert!(
            rang.len() as u64 <= turns + 1,
            "more alarms than turns beside a reader: {turns} turns, and at {rang:?} ms"
        );
        ends_all(host, slow, &[1, 2])
    })
}
/// The program that read the page has gone.
#[test]
fn an_idle_machine_writes_no_page() {
    alone("clock::an_idle_machine_writes_no_page", || {
        let (mut host, mut slow) = (boot_with_a_clock(2), Slow::new(PAGE));
        starts(&mut host, &mut slow, 1, &notes().reads().code());
        assert_eq!(slow.news[1..], [(1, EXITED)]);
        let all = |host: &Host| [Count::Alarm, Count::ClockPageWritten].map(|it| count(host, it));
        let before = all(&host);
        assert_eq!(before[1], 1, "its one program has found the time");
        let mut rang = 0;
        for _ in 0..100 {
            host.time_passes(Ticks(10 * MS));
            rang += host.ring_due();
            serve(&mut host, &mut slow)
        }
        assert_eq!(all(&host), before, "an idle machine writes the page");
        assert!(rang <= 1, "the last alarm rings once at most: {rang}");
        stop(host)
    })
}
#[test]
fn no_program_writes_the_page() {
    alone("clock::no_program_writes_the_page", || {
        let (mut host, mut slow) = (boot_with_a_clock(1), Slow::new(PAGE));
        let Ticks(began) = host.stop_the_clock();
        // It has the kernel write 32 bytes there.
        let asks = notes().finds(Step::Call([COUNT, CLOCK, 32])).reads();
        starts(&mut host, &mut slow, 1, &asks.code());
        let refused = Refusal::BadAddress as u64;
        assert_eq!(
            found(&mut slow),
            [refused, shown_at(began)],
            "the kernel writes the page for a program"
        );
        let does = code(&[Step::Store(SINCE, 1), LEAVE]);
        starts(&mut host, &mut slow, 2, &does);
        let faulted = News::Ended(End {
            how: How::Faulted,
            code: 0,
        });
        assert_eq!(
            slow.news.last(),
            Some(&(2, faulted)),
            "a program writes the page"
        );
        stop(host)
    })
}
/// The page is mapped to be read only, and it is shared memory, which programs may write to elsewhere. So one asks for that right, first for
/// a page of its own.
#[test]
fn no_program_can_ask_to_write_the_page() {
    alone("clock::no_program_can_ask_to_write_the_page", || {
        let (mut host, mut slow) = (boot_with_a_clock(1), Slow::new(PAGE));
        let asks = notes().asks(LET_ME_WRITE, FOUND).asks(LET_ME_WRITE, CLOCK);
        starts(&mut host, &mut slow, 1, &asks.code());
        assert_eq!(
            found(&mut slow),
            [0, Refusal::BadAddress as u64],
            "the page can be made writable"
        );
        stop(host)
    })
}
/// The host sets its clock by an hour, and back. The page isn't a step old, and the next door writes it all the same. The other time goes on.
#[test]
fn a_new_setting_is_in_the_page_at_once() {
    const HOUR: i64 = 3_600_000_000_000;
    alone("clock::a_new_setting_is_in_the_page_at_once", || {
        let (mut host, mut slow) = (boot_with_a_clock(1), Slow::new(PAGE));
        let Ticks(began) = host.stop_the_clock();
        for by in [HOUR, -HOUR] {
            let program = notes().comes_to(HERE).step(Step::Call([NOW, 0, 0]));
            host.hold(HERE);
            starts(
                &mut host,
                &mut slow,
                1,
                &program.reads_the_wall().reads().code(),
            );
            let wall = WallTime(FakeCpu::WALL.0 + by);
            host.set_wall(Setting::always(wall));
            host.let_go(HERE);
            serve(&mut host, &mut slow);
            let found = found(&mut slow);
            assert_eq!(
                wall_in(&found[..2]),
                wall.0.cast_unsigned() + shown_at(began),
                "the page shows the wall's time by an old setting"
            );
            assert_eq!(found[2], shown_at(began), "how long the counter has run");
        }
        stop(host)
    })
}
/// A CPU stops in the middle of writing the page. Another one is there with a later time. It doesn't wait, because the page is only old. What it
/// reads and hears never goes back, also once the first one has written its own time.
#[test]
fn whoever_comes_by_a_writer_goes_on() {
    alone("clock::whoever_comes_by_a_writer_goes_on", || {
        let (mut host, mut slow) = (boot_with_a_clock(2), Slow::new(PAGE));
        let Ticks(began) = host.stop_the_clock();
        // Two processes of one container. The first one's end is the child's too, so both say first what they have found.
        let both = notes().step(Step::Call([FORK, 0, 0])).sleeps(HALF_MS);
        let both = both.comes_to(HERE).step(Step::Call([NOW, 0, 0])).reads();
        let both = both.comes_to(WAIT).reads().step(write(FOUND, 16));
        starts(&mut host, &mut slow, 1, &both.comes_to(THERE).ends());
        [HERE, WAIT, THERE].into_iter().for_each(|at| host.hold(at));
        host.time_passes(Ticks(MS / 2 + 1));
        host.ring_due();
        serve(&mut host, &mut slow);
        assert_eq!(host.held().len(), 2, "each is awake at a CPU of its own");
        host.time_passes(Ticks(MS));
        let cpus = [CpuId(0), CpuId(1)];
        cpus.into_iter().for_each(|cpu| host.hold_the_time(cpu));
        host.let_one_pass(HERE);
        serve(&mut host, &mut slow);
        let is_writing = cpus.map(|cpu| host.is_writing_the_time(cpu));
        let (writer, other) = match is_writing {
            [true, false] => (cpus[0], cpus[1]),
            [false, true] => (cpus[1], cpus[0]),
            [true, true] => panic!("two write the page at once"),
            [false, false] => panic!("nobody writes, and the page is a step old"),
        };
        host.let_go_the_time(other);
        host.time_passes(Ticks(MS / 2));
        host.let_go(HERE);
        serve(&mut host, &mut slow);
        let goes_on = host.held().contains(&(other, WAIT));
        assert!(goes_on, "it doesn't wait for the writer");
        assert!(host.is_writing_the_time(writer), "it still writes");
        host.let_go_the_time(writer);
        serve(&mut host, &mut slow);
        assert_eq!(host.held().len(), 2, "the writer goes on");
        for at in [WAIT, THERE] {
            host.let_go(at);
            serve(&mut host, &mut slow)
        }
        let found = found(&mut slow);
        let written = shown_at(began + MS / 2 + 1 + MS);
        for one in found.chunks(2) {
            assert!(one.is_sorted(), "the page goes back: {found:?}");
            assert_eq!(one.last(), Some(&written), "what the writer wrote")
        }
        assert_eq!(found.len(), 4, "both say what they have found");
        stop(host)
    })
}
/// One of them hears that a moment has come. The other one has a page of its own, and that stays as it is: nobody writes it before it's a step
/// old.
#[test]
fn a_moment_in_one_container_is_none_in_another() {
    const LATER: u64 = MS / 10;
    alone(
        "clock::a_moment_in_one_container_is_none_in_another",
        || {
            let (mut host, mut slow) = (boot_with_a_clock(2), Slow::new(PAGE));
            let Ticks(began) = host.stop_the_clock();
            // Both are at the same moment first, so both pages are fresh. Each stands at a CPU of its own then.
            let stays = notes()
                .sleeps(HALF_MS)
                .comes_to(HERE)
                .step(Step::Call([NOW, 0, 0]));
            starts(&mut host, &mut slow, 1, &stays.reads().code());
            let sleeps = notes().sleeps(HALF_MS).comes_to(THERE).sleeps(ONE_MS / 10);
            starts(&mut host, &mut slow, 2, &sleeps.reads().code());
            [HERE, THERE].into_iter().for_each(|at| host.hold(at));
            let both = MS / 2 + 1;
            host.time_passes(Ticks(both));
            host.ring_due();
            serve(&mut host, &mut slow);
            assert_eq!(host.held().len(), 2, "each at its place");
            host.let_go(THERE);
            serve(&mut host, &mut slow);
            host.time_passes(Ticks(LATER + 1));
            host.ring_due();
            serve(&mut host, &mut slow);
            let [slept] = found(&mut slow)[..] else {
                panic!("it reads once")
            };
            assert!(slept >= shown_at(began + both + LATER), "{SHORT}");
            let written = count(&host, Count::ClockPageWritten);
            host.let_go(HERE);
            serve(&mut host, &mut slow);
            assert_eq!(
                found(&mut slow),
                [shown_at(began + both)],
                "another container's moment"
            );
            assert_eq!(count(&host, Count::ClockPageWritten), written);
            stop(host)
        },
    )
}
/// Each container has a page, and nothing of it is left once its programs have gone, at whichever CPU that was.
#[test]
fn a_page_goes_with_its_container() {
    alone("clock::a_page_goes_with_its_container", || {
        let (mut host, mut slow) = (boot_with_a_clock(2), Slow::new(PAGE));
        // The child may be the last one that has the page.
        let program = notes().step(Step::Call([FORK, 0, 0])).reads().code();
        let mut in_use = |host: &mut Host, jobs: std::ops::Range<u32>| {
            for job in jobs {
                starts(host, &mut slow, job, &program)
            }
            let is_out = |out, back| count(host, out) - count(host, back);
            [
                is_out(Count::FrameOut, Count::FrameBack),
                is_out(Count::PieceOut, Count::PieceBack),
            ]
        };
        let before = in_use(&mut host, 0..1_000);
        let after = in_use(&mut host, 1_000..2_000);
        assert_eq!(after, before, "frames and pieces after more containers");
        stop(host)
    })
}
/// A fork gives its child the same page, and the child's sleep is over in it too.
#[test]
fn a_child_has_the_page_too() {
    // One wakes so much later than the other. That is no step of the page, so the later one finds the other one's time unless its own door
    // writes. And the first one finds the time from before its sleep unless its own does. So it doesn't matter which of them is the child.
    const LATER: u64 = MS / 10;
    alone("clock::a_child_has_the_page_too", || {
        let (mut host, mut slow) = (boot_with_a_clock(1), Slow::new(PAGE));
        let all = notes()
            .step(Step::Call([FORK, 0, 0]))
            .sleeps(HALF_MS)
            .comes_to(HERE)
            .sleeps(HALF_MS)
            .reads();
        // Once the first one leaves, its child ends too.
        let all = all.step(write(FOUND, 8)).sleeps(HALF_MS).step(LEAVE);
        starts(&mut host, &mut slow, 1, &code(&all.steps));
        // Both sleep, and the host has answered all that comes with a start. Otherwise an answer brings the first one out between HERE and its
        // sleep, the other one gets the CPU, and in the end both sleep from the same moment on.
        host.hold(HERE);
        host.time_passes(Ticks(MS / 2 + 1));
        assert_eq!(host.ring_due(), 1, "their time");
        serve(&mut host, &mut slow);
        let Ticks(began) = host.stop_the_clock();
        host.let_one_pass(HERE);
        serve(&mut host, &mut slow);
        host.time_passes(Ticks(LATER));
        host.let_go(HERE);
        serve(&mut host, &mut slow);
        for by in [MS / 2 + 1 - LATER, LATER, MS / 2 + 1] {
            host.time_passes(Ticks(by));
            assert_eq!(host.ring_due(), 1, "each wakes at a time of its own");
            serve(&mut host, &mut slow)
        }
        let found = found(&mut slow);
        assert_eq!(found.len(), 2, "both say what they find");
        for (time, began) in found.iter().zip([began, began + LATER]) {
            assert!(*time >= shown_at(began) + HALF_MS, "{SHORT}: {found:?}")
        }
        stop(host)
    })
}
/// A process goes on as another program, in new memory. The page is there too, and the new program's sleep is over in it.
#[test]
fn another_program_has_the_page_too() {
    alone("clock::another_program_has_the_page_too", || {
        let (mut host, mut slow) = (boot_with_a_clock(1), Slow::new(PAGE));
        let Ticks(began) = host.stop_the_clock();
        let new = notes().reads().sleeps(HALF_MS).reads().code();
        // Its code lies behind the old program's one step.
        let exec = Step::Call([EXEC, CODE + size_of::<[u64; 3]>() as u64, new.len() as u64]);
        let old = [code(&[exec]), new].concat();
        starts(&mut host, &mut slow, 1, &old);
        host.time_passes(Ticks(MS / 2 + 1));
        assert_eq!(host.ring_due(), 1, "its time");
        serve(&mut host, &mut slow);
        assert_eq!(slow.news[1..], [(1, EXITED)]);
        let found = found(&mut slow);
        assert_eq!(found[0], shown_at(began), "what the new program finds");
        assert!(found[1] >= found[0] + HALF_MS, "{SHORT}: {found:?}");
        stop(host)
    })
}

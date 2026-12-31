//! Whoever has got a CPU gets on in each turn, however slow the CPU is and whatever arrives. There is one CPU here, and the time between a switch
//! and the program is as long as a test wants.
use super::{
    threads::{FIFTH, FOURTH, NUMBER, THIRD},
    *,
};

const MICROSECOND: u64 = FakeCpu::HZ / 1_000_000;
/// The first thread sleeps for so long each time.
const SLEEPS: u64 = 10_000;
/// Where each of the others says that it has begun.
const BEGUN: [u64; 3] = [
    NUMBER as u64 + 0x80,
    NUMBER as u64 + 0x88,
    NUMBER as u64 + 0x90,
];

/// Four threads have one CPU, and the way out to a program is long. Each of them gets on in its turn all the same (#5745).
///
/// The CPU sets so many `alarms` meanwhile. Each is a trip out of the guest, so there is one for each arrival that has to wait, and no other for the
/// end of the slice.
fn everybody_begins(test: &'static str, the_way_out_takes: u64, alarms: u64) {
    let mut all = Family::new();
    let others = BEGUN.map(|word| {
        let begins = all.here();
        all.0.push(Step::Store(word, 1));
        let again = all.here();
        all.does([SCHED_YIELD, 0, 0]);
        // For ever: no call says that.
        let back = all.here().0 - again.0;
        all.0.push(Step::Until {
            back,
            n: 0xdead << 32,
        });
        begins
    });
    let begins = all.here();
    // The page is there from now on, so no thread is slow to begin.
    BEGUN
        .iter()
        .for_each(|&word| all.0.push(Step::Store(word, 0)));
    all.puts(&[0, SLEEPS]);
    for (id, does) in (2..).zip(others) {
        all.adds(does, id, NUMBER)
    }
    for _ in 0..20 {
        all.does([super::sleeping::NANOSLEEP, TAKES.into(), 0])
    }
    BEGUN.iter().for_each(|&word| all.finds_at(word, 1));
    all.ends();
    alone(test, move || {
        let mut one = OneByOne::on(linux_then(1));
        one.host
            .the_way_out_takes(Ticks(the_way_out_takes * MICROSECOND));
        let (news, gaps) = one.goes_through(&all, begins, &[]);
        assert_eq!(news, EXITED, "a turn was over before the program had begun");
        assert_eq!(gaps, Gaps::NONE, "nothing here is unwritten");
        let set = one.host.counts()[Count::Alarm as usize];
        assert_eq!(set, alarms, "an alarm too many");
        stop(one.host)
    })
}
#[test]
fn a_turn_isnt_over_before_the_program_has_begun() {
    everybody_begins(
        "turns::a_turn_isnt_over_before_the_program_has_begun",
        50,
        61,
    )
}
/// The first alarms that look whether the thread has got on ring at the door too, and it hasn't.
#[test]
fn a_slow_way_out_is_no_turn() {
    everybody_begins("turns::a_slow_way_out_is_no_turn", 400, 140)
}
/// How a thread gets on.
#[derive(Clone, Copy, PartialEq, Eq)]
enum By {
    Time,
    ACall,
    APageFault,
}
/// The first thread's time comes before the second one has got on, so it waits. It's next once the other one has made a call or a page fault, or has run
/// for as long as the first look at the clock says. Nobody waits for the end of a slice.
fn waits_no_longer(test: &'static str, by: By) {
    const THEIRS: [u64; 2] = [FIRST, SECOND];
    const OURS: u64 = THIRD;
    let mut all = Family::new();
    let second = all.here();
    all.comes_to(THEIRS[0]);
    match by {
        By::Time => (),
        By::ACall => all.is_told(GETPID, 1),
        // Nobody has been there yet.
        By::APageFault => all.0.push(Step::Store(FAR + PAGE as u64, 1)),
    }
    all.comes_to(THEIRS[1]);
    all.leaves();
    let begins = all.here();
    all.0.push(Step::Load(FIRST - 8)); // the page of all three
    all.puts(&[0, SLEEPS]);
    all.comes_to(FIFTH);
    all.adds(second, 2, NUMBER);
    all.does([super::sleeping::NANOSLEEP, TAKES.into(), 0]);
    all.comes_to(OURS);
    all.ends();
    alone(test, move || {
        let (mut host, mut slow) = (linux_then(1), Slow::new(PAGE));
        host.the_way_out_takes(Ticks(50 * MICROSECOND));
        THEIRS.iter().for_each(|&at| host.hold(at));
        host.hold(OURS);
        host.hold(FIFTH);
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        // The host's last answer interrupts it here, and nobody else later.
        only_one_is_at(&host, FIFTH);
        host.let_go(FIFTH);
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, THEIRS[0]);
        if by == By::Time {
            host.time_passes(Ticks(400 * MICROSECOND));
            assert_eq!(
                host.ring_due(),
                1,
                "nobody looks at the clock for the one who waits"
            )
        }
        host.let_go(THEIRS[0]);
        slow.serve(&mut host, |_, _| ());
        let next: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
        assert_eq!(next, [OURS], "who waited isn't the next one");
        for at in [OURS, THEIRS[1]] {
            host.let_go(at)
        }
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(1, EXITED)));
        assert_eq!(
            host.counts()[Count::SliceEnd as usize],
            0,
            "a slice has ended"
        );
        stop(host)
    })
}
#[test]
fn whoever_waits_has_the_next_turn() {
    waits_no_longer("turns::whoever_waits_has_the_next_turn", By::Time)
}
#[test]
fn a_call_lets_in_whoever_waits() {
    waits_no_longer("turns::a_call_lets_in_whoever_waits", By::ACall)
}
#[test]
fn a_page_fault_lets_in_whoever_waits() {
    waits_no_longer("turns::a_page_fault_lets_in_whoever_waits", By::APageFault)
}
/// The way out takes so long that the first four looks at the clock come on that way: they are 100, 200, 400 and 800 us apart, and it takes 900. The
/// next look would be after the way out, and the program would begin. But the slice is over before that, 3 ms after somebody has come.
#[test]
fn a_slice_ends_a_turn_in_which_nothing_happens() {
    let mut all = Family::new();
    let second = all.here();
    all.is_told(GETPID, 1);
    all.leaves();
    let begins = all.here();
    all.puts(&[0, SLEEPS]);
    all.adds(second, 2, NUMBER);
    all.does([super::sleeping::NANOSLEEP, TAKES.into(), 0]);
    all.ends();
    alone(
        "turns::a_slice_ends_a_turn_in_which_nothing_happens",
        move || {
            let (mut host, mut slow) = (linux_then(1), Slow::new(PAGE));
            host.the_way_out_takes(Ticks(900 * MICROSECOND));
            launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
            slow.serve(&mut host, |_, _| ());
            assert_eq!(slow.news.last(), Some(&(1, EXITED)));
            assert_eq!(
                host.counts()[Count::SliceEnd as usize],
                1,
                "nobody ends the turn"
            );
            stop(host)
        },
    )
}
/// The first thread sleeps for 140 µs, the second one for 160 µs, and the third one computes. The first one's time comes while the third one is on its
/// way to its program, so it waits for the brake. The second one's time is before that, and the alarm rings for it.
#[test]
fn a_brake_hides_no_earlier_time() {
    const NEXT: u64 = NUMBER as u64 + 0x40;
    let mut all = Family::new();
    let computes = all.here();
    all.comes_to(FIRST);
    all.leaves();
    let sleeps = all.here();
    all.does([super::sleeping::NANOSLEEP, NEXT, 0]);
    all.leaves();
    let begins = all.here();
    all.0.push(Step::Load(FIRST - 8));
    all.puts(&[0, 140_000]);
    all.0.push(Step::Store(NEXT, 0));
    all.0.push(Step::Store(NEXT + 8, 160_000));
    all.comes_to(FIFTH);
    all.adds(sleeps, 2, NUMBER);
    all.adds(computes, 3, NUMBER);
    all.does([super::sleeping::NANOSLEEP, TAKES.into(), 0]);
    all.ends();
    alone("turns::a_brake_hides_no_earlier_time", move || {
        let (mut host, mut slow) = (linux_then(1), Slow::new(PAGE));
        host.the_way_out_takes(Ticks(50 * MICROSECOND));
        host.hold(FIRST);
        host.hold(FIFTH);
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, FIFTH);
        host.let_go(FIFTH);
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, FIRST);
        // The second one's time is 10 µs from here. If it sleeps for much longer, the next alarm is the brake, 150 µs from here.
        host.time_passes(Ticks(9 * MICROSECOND));
        assert_eq!(host.ring_due(), 0, "it's too early");
        host.time_passes(Ticks(MICROSECOND));
        let rang = host.ring_due();
        assert_eq!(rang, 1, "no alarm for the one whose time is first");
        // One for the first slice, and one for each time. A later look would mend one that is set to the brake, for one trip more.
        let set = host.counts()[Count::Alarm as usize];
        assert_eq!(set, 3, "the brake has taken the earlier one's alarm");
        host.let_go(FIRST);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(1, EXITED)));
        stop(host)
    })
}
/// A program has a new turn and hasn't got on in it. Another one waits, and the host ends that. It goes at once, and so does the first one after that,
/// though no time has passed.
#[test]
fn a_kill_waits_for_nobodys_turn() {
    const KEEPS: u32 = 1;
    const WAITS: u32 = 2;
    let mut waits = Family::new();
    let its = waits.here();
    waits.comes_to(FOURTH);
    let again = waits.here();
    waits.does([SCHED_YIELD, 0, 0]);
    let back = waits.here().0 - again.0;
    waits.0.push(Step::Until {
        back,
        n: 0xdead << 32,
    });
    let mut keeps = Family::new();
    let begins = keeps.here();
    keeps.0.push(Step::Load(FIRST - 8));
    keeps.does([SCHED_YIELD, 0, 0]);
    for at in [FIRST, SECOND, THIRD] {
        keeps.comes_to(at)
    }
    keeps.ends();
    alone("turns::a_kill_waits_for_nobodys_turn", move || {
        let (mut host, mut slow) = (linux_then(1), Slow::new(PAGE));
        for at in [FIRST, SECOND, THIRD, FOURTH] {
            host.hold(at)
        }
        launch_linux(&mut host, WAITS, [0; 3], &program(&waits.0, its.0));
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, FOURTH);
        launch_linux(&mut host, KEEPS, [0; 3], &program(&keeps.0, begins.0));
        host.let_go(FOURTH);
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, FIRST);
        let has_gone = |slow: &Slow, job| {
            let is_its =
                |(whose, news): &(u32, News)| *whose == job && matches!(news, News::Ended(_));
            slow.news.iter().any(is_its)
        };
        kill(&mut host, WAITS);
        host.let_go(FIRST);
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, SECOND);
        assert!(has_gone(&slow, WAITS), "the killed one is still there");
        kill(&mut host, KEEPS);
        host.let_go(SECOND);
        slow.serve(&mut host, |_, _| ());
        assert!(has_gone(&slow, KEEPS), "it goes on after it was killed");
        assert_eq!(host.held(), [], "it goes on after it was killed");
        stop(host)
    })
}

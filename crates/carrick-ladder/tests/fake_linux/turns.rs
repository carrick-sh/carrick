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
fn everybody_begins(test: &'static str, the_way_out_takes: u64) {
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
        stop(one.host)
    })
}
#[test]
fn a_turn_isnt_over_before_the_program_has_begun() {
    everybody_begins("turns::a_turn_isnt_over_before_the_program_has_begun", 50)
}
/// The first alarms that look whether the thread has got on ring at the door too, and it hasn't.
#[test]
fn a_slow_way_out_is_no_turn() {
    everybody_begins("turns::a_slow_way_out_is_no_turn", 400)
}
/// The first thread's time comes before the second one has got on, so it waits. It's next once the other one has made a `call`, or has run for as long
/// as the first look at the clock says. Nobody waits for the end of a slice.
fn waits_no_longer(test: &'static str, call: bool) {
    const THEIRS: [u64; 2] = [FIRST, SECOND];
    const OURS: u64 = THIRD;
    let mut all = Family::new();
    let second = all.here();
    all.comes_to(THEIRS[0]);
    if call {
        all.is_told(GETPID, 1)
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
        if !call {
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
    waits_no_longer("turns::whoever_waits_has_the_next_turn", false)
}
#[test]
fn a_call_lets_in_whoever_waits() {
    waits_no_longer("turns::a_call_lets_in_whoever_waits", true)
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

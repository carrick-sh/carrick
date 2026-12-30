//! rt_sigtimedwait(2) and its time. The clock stands still here and only the test moves it, so what happens at one tick does so each time.
//! There is one CPU: whoever has it goes on until it sleeps.
use super::{threads::NUMBER, *};

const RT_SIGTIMEDWAIT: u64 = 128;
const USR1: Signal = Signal::SIGUSR1;
const MILLISECOND: u64 = FakeCpu::HZ / 1_000;
/// The times of these calls lie apart, because one thread writes its own while the other one is about to read.
const SOON: u32 = TAKES + 0x20;
const LATER: u32 = TAKES + 0x40;
const AT_ONCE: u32 = TAKES + 0x60;

fn waits(time: u32) -> [u64; 3] {
    [
        RT_SIGTIMEDWAIT,
        with_a_third(TAKES, time),
        with_a_fourth(0, SET),
    ]
}
fn sleeps(all: &mut Family, time: u32) {
    all.does([super::sleeping::NANOSLEEP, time.into(), 0])
}
/// The second thread waits 300 ms for SIGUSR1, and then the process ends. The first thread does this beside it, and sleeps.
fn beside_a_wait(soon: u64, answer: Answer, first: impl FnOnce(&mut Family)) -> (Family, Begin) {
    let mut all = Family::new();
    let second = all.here();
    all.asks(waits(TAKES + 0x10), answer);
    all.ends();
    let begins = all.here();
    all.puts(&[1 << (USR1.get() - 1), 0, 0, 300_000_000]);
    for (at, nanos) in [(SOON, soon), (AT_ONCE, 0)] {
        all.0.push(Step::Store(at.into(), 0));
        all.0.push(Step::Store(u64::from(at) + 8, nanos))
    }
    all.0.push(Step::Store(LATER.into(), 3_600));
    all.0.push(Step::Store(u64::from(LATER) + 8, 0));
    all.does(hold_back(TAKES, 0));
    all.adds(second, 2, NUMBER);
    first(&mut all);
    sleeps(&mut all, LATER);
    all.ends();
    (all, begins)
}
fn sends(all: &mut Family) {
    all.does([KILL, 1, USR1.get().into()])
}
/// It has begun, and all its threads sleep.
fn begins(all: &Family, begins: Begin) -> OneByOne {
    let mut one = OneByOne::on(linux_then(1));
    let (news, gaps) = one.goes_through(all, begins, &[]);
    assert_eq!((news, gaps), (News::Loaded, Gaps::NONE), "all sleep");
    one
}
fn passes(one: &mut OneByOne, ticks: u64) -> News {
    one.host.time_passes(Ticks(ticks));
    let _rang = one.host.ring_due();
    one.slow.serve(&mut one.host, |_, _| ());
    one.slow.news.last().expect("the launch").1
}
/// Every 50 ms somebody sends SIGUSR1 and takes it back at once. The thread that waits is woken each time and finds nothing. Its 300 ms go on all the
/// while: it hears EAGAIN at that very tick. No record, because Linux says EINTR at the first of them (`docs/linux.md`).
#[test]
fn a_wait_ends_with_its_tick_however_often_its_woken() {
    let name = "signal_waits::a_wait_ends_with_its_tick_however_often_its_woken";
    let (all, first) = beside_a_wait(50_000_000, Errno::EAGAIN.into(), |all| {
        for _ in 0..5 {
            sleeps(all, SOON);
            sends(all);
            all.asks(waits(AT_ONCE), Answer::from(USR1))
        }
    });
    alone(name, || {
        let mut one = begins(&all, first);
        for _ in 0..5 {
            assert_eq!(
                passes(&mut one, 50 * MILLISECOND),
                News::Loaded,
                "it still waits"
            )
        }
        assert_eq!(
            passes(&mut one, 50 * MILLISECOND - 1),
            News::Loaded,
            "a tick too early"
        );
        assert_eq!(passes(&mut one, 1), EXITED, "a tick too late");
        stop(one.host)
    })
}
/// The signal comes when the time is over, and before the thread has a CPU again. It's still the answer.
#[test]
fn a_signal_beside_the_end_of_its_time_is_the_answer() {
    let name = "signal_waits::a_signal_beside_the_end_of_its_time_is_the_answer";
    // 100 ns earlier. So the sender is the first of the two that go on.
    let (all, first) = beside_a_wait(299_999_900, Answer::from(USR1), |all| {
        sleeps(all, SOON);
        sends(all)
    });
    alone(name, || {
        let mut one = begins(&all, first);
        assert_eq!(
            passes(&mut one, 300 * MILLISECOND),
            EXITED,
            "what the call answers"
        );
        stop(one.host)
    })
}

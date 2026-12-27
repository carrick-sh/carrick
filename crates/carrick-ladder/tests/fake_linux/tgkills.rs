//! `tgkill` to a thread that isn't asleep: one that its maker has just made and that has had no CPU yet, one that is busy in its program, and
//! one in the middle of a call. In the old carrick the caller heard ESRCH for a living thread (#2068), or the signal did nothing and the program
//! hung (#1974). tgkill(2) knows ESRCH only for a thread that isn't there.
use super::threads::{GETTID, NUMBER, TGKILL};
use super::*;
use carrick_wire::{Event, WakeKind};

/// Where the thread is when the signal is sent.
#[derive(Clone, Copy, Debug)]
enum At {
    /// It has been made, and its maker still has the only CPU.
    ItsBeginning,
    /// In its own code. It makes no call before the signal has come.
    ItsProgram,
    /// The kernel copies for it, and the bytes aren't there yet.
    ACall,
}
const USR1: Signal = Signal::SIGUSR1;
const LEN: u32 = 8;
/// What a thread leaves here at its beginning. Nobody else writes there.
const HAS_RUN: u64 = HANDLED + 8;
/// Private memory that nobody has touched.
const BUFFER: u64 = FAR + 0x800;
impl At {
    /// Where the test holds it, and its maker.
    fn places(self) -> &'static [u64] {
        match self {
            At::ItsBeginning => &[],
            At::ItsProgram => &[FIRST, SECOND],
            At::ACall => &[FIRST, BUFFER],
        }
    }
    /// The thread comes there.
    fn comes(self, all: &mut Family) {
        match self {
            // It has had no CPU before the signal, or its maker finds this.
            At::ItsBeginning => all.0.push(Step::Store(HAS_RUN, 1)),
            // It has touched the page that it looks at later. So nothing but the signal brings it into the kernel.
            At::ItsProgram => {
                all.0.push(Step::Load(HANDLED));
                all.comes_to(SECOND)
            }
            At::ACall => all.moves(READ, [3, LEN], BUFFER, bytes(LEN as usize)),
        }
    }
    /// Its maker goes on once it's there.
    fn is_there(self, all: &mut Family) {
        match self {
            At::ItsBeginning => all.finds_at(HAS_RUN, 0),
            At::ItsProgram | At::ACall => all.comes_to(FIRST),
        }
    }
    fn begins(self, all: &mut Family) {
        if let At::ACall = self {
            all.pipes(OWN, 0, [3, 4]);
            all.moves(WRITE, [4, LEN], FAR, bytes(LEN as usize))
        }
    }
}
/// `tgkill` for this thread of this process.
fn tgkill([process, thread]: [u32; 2], signal: u64) -> [u64; 3] {
    let signal = u32::try_from(signal).expect("a small one");
    [TGKILL, with_a_third(process, signal), thread.into()]
}
/// The thread makes no call, and goes on for far longer than a signal takes that was sent before.
fn computes(all: &mut Family) {
    all.0.push(Step::Load(HANDLED));
    all.0.push(Step::Repeat {
        back: 1,
        times: 1_000,
    })
}
/// Its handler runs, and in that thread, though it makes no call after the signal has been sent. Signal 0 finds it too: kill(2).
fn takes_it(at: At) -> (Family, Begin) {
    let mut all = Family::new();
    let handler = all.here();
    all.is_told(GETTID, 2);
    all.0.push(Step::Store(HANDLED, 1));
    all.0.push(Step::Call([RT_SIGRETURN, 0, 0]));
    let second = all.here();
    at.comes(&mut all);
    computes(&mut all);
    all.finds_at(HANDLED, 1);
    all.leaves();
    let begins = all.here();
    all.catches(USR1, handler, 0, 0);
    at.begins(&mut all);
    all.adds(second, 2, NUMBER);
    at.is_there(&mut all);
    all.does(tgkill([1, 2], 0));
    all.does(tgkill([1, 2], USR1.get().into()));
    all.joins(2, NUMBER);
    all.finds_at(HANDLED, 1);
    all.ends();
    (all, begins)
}
/// Nobody handles it. So the whole process goes, and the thread's maker too, which would sleep for ever.
fn ends_all(at: At, signal: u64) -> (Family, Begin) {
    let mut all = Family::new();
    let second = all.here();
    at.comes(&mut all);
    computes(&mut all);
    all.ends();
    // The first process of a container takes no such signal from its own.
    let child = all.here();
    at.begins(&mut all);
    all.adds(second, 3, NUMBER);
    at.is_there(&mut all);
    all.does(tgkill([2, 3], signal));
    all.joins(3, NUMBER);
    all.ends();
    let begins = all.here();
    all.forks(child, 2);
    all.waits_for_one_that(2, signal);
    all.ends();
    (all, begins)
}
fn trace_starts(host: &Host) -> Vec<u64> {
    host.trace()
        .into_iter()
        .map(|notes| notes.last().map_or(0, |n| n.number + 1))
        .collect()
}
fn nudged_since(host: &Host, before: &[u64], target: CpuId) -> bool {
    host.trace()
        .into_iter()
        .zip(before.iter().copied())
        .any(|(notes, start)| {
            notes.into_iter().any(|n| {
                n.number >= start
                    && n.event == Event::Wake
                    && n.about == u64::from(target.0)
                    && n.and == WakeKind::Nudge as u64
            })
        })
}
/// Runs `At::ItsProgram` and asserts right after the sender finishes `tgkill` (while the busy thread is
/// still held at `SECOND`) that the busy thread's CPU was nudged, so a host interrupt arriving on that
/// CPU cannot mask a missing nudge. Still waits for the process to exit as before.
fn goes_checking_nudge(one: &mut OneByOne, all: &Family, begins: Begin, what: &str) -> News {
    one.host.hold(FIRST);
    one.host.hold(SECOND);
    one.ran += 1;
    let program = program(&all.0, begins.0);
    launch_linux(&mut one.host, one.ran, [0; 3], &program);
    one.slow.serve(&mut one.host, |_, _| ());
    let held = one.host.held();
    assert!(
        held.iter().any(|&(_, at)| at == FIRST),
        "nobody has come to place 0: {held:x?}"
    );
    let target = held
        .iter()
        .find(|&&(_, at)| at == SECOND)
        .map(|&(cpu, _)| cpu)
        .expect("the busy thread is held at SECOND");
    let before = trace_starts(&one.host);
    one.host.let_go(FIRST);
    one.slow.serve(&mut one.host, |_, _| ());
    assert!(
        nudged_since(&one.host, &before, target),
        "the signal did not nudge the busy thread's CPU, {what}, {:?}",
        At::ItsProgram
    );
    one.host.let_go(SECOND);
    one.slow.serve(&mut one.host, |_, _| ());
    let &(whose, news) = one.slow.news.last().expect("the launch");
    assert_eq!(whose, one.ran, "news of another one");
    news
}
fn all_at(cpus: u32, places: &[At]) {
    let mut one = OneByOne::on(linux_with(cpus));
    // Nobody's slice ends, or the new thread could take the CPU before the signal is there.
    one.host.stop_the_clock();
    for &at in places {
        let mut goes = |(all, begins): (Family, Begin), what| {
            let end = if matches!(at, At::ItsProgram) {
                goes_checking_nudge(&mut one, &all, begins, what)
            } else {
                one.goes_through(&all, begins, at.places()).0
            };
            assert_eq!(end, EXITED, "{what}, {at:?}")
        };
        goes(takes_it(at), "a handler runs for a thread that is there");
        for signal in [SIGTERM, SIGKILL] {
            goes(
                ends_all(at, signal),
                "a signal for one thread ends them all",
            )
        }
    }
    stop(one.host)
}
/// There is one CPU, and whoever makes the thread has it until after the signal.
#[test]
fn a_signal_right_after_clone() {
    alone("tgkills::a_signal_right_after_clone", || {
        all_at(1, &[At::ItsBeginning])
    })
}
#[test]
fn a_signal_for_a_busy_thread() {
    alone("tgkills::a_signal_for_a_busy_thread", || {
        all_at(2, &[At::ItsProgram, At::ACall])
    })
}

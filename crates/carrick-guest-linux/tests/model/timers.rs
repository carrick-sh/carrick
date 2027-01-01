//! A process's alarm rings at one CPU's clock, and meanwhile somebody else sets it, hears it, or ends the process (`SLICE5.md`, 5.8).
//!
//! The process has one thread. What another thread of it would do, the second CPU does by the process's own entry. That CPU has a clock of its own.
//! A second is one tick here.
use super::{
    family::{Its, leaves, leaves_now, put_off, runs, usual},
    linux_family::{Got, Member},
    machine::{beside, has_worked, it_is, join_all, kernel, run_the_last},
    platform::{Loom, World, drain, has_the_second_clock, top, whole},
    signal::{AtWork, ForThread, ItsWork, Next, Nth},
};
use carrick_kernel::Cx;
use carrick_linux_abi::{Interval, SigAction, Signal, Whom};
use carrick_mem::Ref;
use carrick_sync::{NextTime, Platform, Ticks, WhichWork};
use core::{any::Any, cell::Cell, time::Duration};
use std::sync::{Arc, Mutex};

carrick_kernel::scenarios! {
    a_late_ring_beside_a_taken_alarm = || with_clocks(beside_a_taken_one::<SHIPS>), None;
    an_ignored_alarm_beside_its_ring = || with_clocks(ignored_beside_its_ring::<SHIPS>), None;
    a_new_time_beside_a_taken_alarm = || with_clocks(set_beside_a_taken_one::<SHIPS>), None;
    a_late_ring_beside_a_new_time = || with_clocks(beside_a_new_time::<SHIPS>), None;
    a_ring_beside_a_later_time = || with_clocks(beside_a_later_time::<SHIPS>), None;
    a_taken_alarm_beside_its_end = || with_clocks(taken_beside_its_end::<SHIPS>), None;
    a_late_handler_keeps_the_beat = || with_clocks(a_late_handler::<SHIPS>), None;
    an_end_long_before_its_alarm = || with_clocks(long_before::<SHIPS>), None;
    a_ring_beside_the_end_of_its_process = || with_clocks(beside_an_end::<SHIPS>), None;
    enough_work_beside_a_later_time = || with_clocks(work_beside_a_later_time::<SHIPS>), None;
    whoever_asks_beside_enough_work = || with_clocks(asks_beside_enough_work::<SHIPS>), None;
    a_new_time_beside_enough_work = || with_clocks(a_new_time_beside_enough_work::<SHIPS>), None;
    enough_work_beside_the_end = || with_clocks(work_beside_the_end::<SHIPS>), None;
}

type Cpu<'a, 'b, const SHIPS: bool> = &'a mut Cx<'b, Loom<SHIPS>>;
type Process<const SHIPS: bool> = Ref<Member<Loom<SHIPS>>>;
type OfTheCore<const SHIPS: bool> = Ref<carrick_kernel::Process<Loom<SHIPS>>>;
const SECOND: Duration = Duration::from_secs(1);

/// The clocks are there until every thread has ended.
fn with_clocks<const SHIPS: bool>(scenario: impl Fn(Clocks<SHIPS>)) {
    scenario(Clocks(World::new()))
}
struct Clocks<const SHIPS: bool>(
    #[expect(dead_code, reason = "it only has to be there")] Arc<World<SHIPS>>,
);

/// The alarm comes in so many seconds, and then every second. `None` stops it.
fn sets<const SHIPS: bool>(who: &Process<SHIPS>, left: Option<u64>) {
    let new = left.map_or(Interval::default(), |left| Interval {
        every: SECOND,
        left: Duration::from_secs(left),
    });
    ForThread::new(who, Nth::FIRST).sets_real_timer(&mut top(), kernel::<SHIPS>(), new);
}
/// What `getitimer` says.
fn asks<const SHIPS: bool>(who: &Process<SHIPS>) -> Interval {
    ForThread::new(who, Nth::FIRST).real_timer(&mut top(), kernel::<SHIPS>())
}
/// It's so late, and this CPU's clock hears of it.
fn rings_at<const SHIPS: bool>(now: u64) {
    it_is(Ticks(now));
    while Loom::<SHIPS>::clock().tick(&mut top(), Ticks(now)) == NextTime::ARest {}
    drain()
}
fn has_a_handler<const SHIPS: bool>(who: &Process<SHIPS>) {
    hears_one(who, Signal::SIGALRM)
}
fn hears_one<const SHIPS: bool>(who: &Process<SHIPS>, signal: Signal) {
    let catches = SigAction {
        handler: 0x1000.into(),
        ..SigAction::NONE
    };
    who.signals.wants(&mut top(), signal, catches);
}
/// Whether its handler hears one now.
fn hears<const SHIPS: bool>(cx: Cpu<'_, '_, SHIPS>, who: &Process<SHIPS>) -> bool {
    takes(cx, who) == Some(Signal::SIGALRM)
}
fn takes<const SHIPS: bool>(cx: Cpu<'_, '_, SHIPS>, who: &Process<SHIPS>) -> Option<Signal> {
    let (process, kernel) = (cx.process(), cx.kernel());
    match ForThread::new(who, Nth::FIRST).takes(&mut cx.at, process, kernel) {
        Next::Nothing => None,
        Next::Runs(taken) => Some(taken.signal),
        Next::Stops | Next::HasToStand | Next::Stands | Next::Ends(_) => {
            panic!("a handler is all that it has")
        }
    }
}
/// Nobody sets it any more. It comes again and again, one at a time, and once it's stopped it never does.
fn keeps_coming<const SHIPS: bool>(cx: Cpu<'_, '_, SHIPS>, its: &Its<Loom<SHIPS>>) {
    let who = its.member();
    // One may wait already. Whoever hears it sets the timer again.
    hears(cx, who);
    for now in [100, 200] {
        it_is(Ticks(now));
        assert_ne!(
            asks(who).left,
            Duration::ZERO,
            "its signal is still to come, and it looks as if it were off"
        );
        rings_at::<SHIPS>(now);
        assert!(hears(cx, who), "it doesn't come any more");
        assert!(!hears(cx, who), "it comes twice");
    }
    sets(who, None);
    rings_at::<SHIPS>(300);
    assert!(!hears(cx, who), "it was stopped, and comes");
    assert_eq!(asks(who), Interval::default(), "it was stopped");
    leaves(cx, its)
}

/// It's set to 5 at the first CPU, and that one rings. Meanwhile the second one sets it to a second from now, and that has come too before the first
/// CPU's call has the lock. So that call rings for the new time, and then somebody hears it and sets it again.
fn beside_a_new_time<const SHIPS: bool>(_: Clocks<SHIPS>) {
    runs::<SHIPS>(|cx, its| {
        let who = its.member();
        has_a_handler(who);
        sets(who, Some(5));
        let other = who.clone();
        beside::<SHIPS>(move || {
            has_the_second_clock();
            sets(&other, Some(1));
            rings_at::<SHIPS>(6);
            drop(other)
        });
        rings_at::<SHIPS>(5);
        hears(cx, who);
        join_all::<SHIPS>();
        // It may still stand at the other CPU's clock, which won't tick any more. So it's set once more here.
        sets(who, Some(1));
        keeps_coming(cx, its)
    })
}
/// The second CPU sets it to a time that is far away. A ring that comes late doesn't count for that one.
fn beside_a_later_time<const SHIPS: bool>(_: Clocks<SHIPS>) {
    runs::<SHIPS>(|cx, its| {
        let who = its.member();
        has_a_handler(who);
        sets(who, Some(5));
        let other = who.clone();
        beside::<SHIPS>(move || {
            has_the_second_clock();
            sets(&other, Some(50));
            drop(other)
        });
        rings_at::<SHIPS>(5);
        join_all::<SHIPS>();
        let left = asks(who).left;
        assert!(
            left >= Duration::from_secs(45),
            "it rang for a time that was gone: {left:?} are left"
        );
        // The old one may have come before the new one was set. Taking that signal changes nothing.
        hears(cx, who);
        assert_eq!(asks(who).left, left, "an old alarm has moved the new one");
        sets(who, Some(1));
        keeps_coming(cx, its)
    })
}
/// It has rung, and its signal waits. One thread takes that for its handler, and another one stops the timer. It stays off, whoever comes first.
fn taken_beside_its_end<const SHIPS: bool>(_: Clocks<SHIPS>) {
    runs::<SHIPS>(|cx, its| {
        let who = its.member();
        has_a_handler(who);
        sets(who, Some(5));
        rings_at::<SHIPS>(5);
        let other = who.clone();
        beside::<SHIPS>(move || {
            has_the_second_clock();
            sets(&other, None);
            drop(other)
        });
        assert!(hears(cx, who), "it has rung");
        join_all::<SHIPS>();
        assert_eq!(asks(who), Interval::default(), "it was stopped");
        rings_at::<SHIPS>(100);
        assert!(!hears(cx, who), "it was stopped, and comes");
        leaves(cx, its)
    })
}
/// It comes at 5, and every 10 seconds after that. Its handler runs at 17, so the one at 15 is missed, and the next is the one at 25.
fn a_late_handler<const SHIPS: bool>(_: Clocks<SHIPS>) {
    runs::<SHIPS>(|cx, its| {
        let who = its.member();
        has_a_handler(who);
        let ten = Interval {
            every: 10 * SECOND,
            left: 5 * SECOND,
        };
        ForThread::new(who, Nth::FIRST).sets_real_timer(&mut top(), kernel::<SHIPS>(), ten);
        rings_at::<SHIPS>(5);
        it_is(Ticks(17));
        assert_eq!(asks(who).left, Duration::ZERO, "it stands still");
        assert!(hears(cx, who), "it has rung");
        assert_eq!(asks(who).left, 8 * SECOND, "it has lost its beat");
        sets(who, None);
        leaves(cx, its)
    })
}
/// No clock ever gets there, and nothing of the process is left all the same.
fn long_before<const SHIPS: bool>(_: Clocks<SHIPS>) {
    runs::<SHIPS>(|cx, its| {
        sets(its.member(), Some(1000));
        leaves(cx, its)
    })
}
/// The first CPU's clock has the alarm of a process that ends on the second one. Nothing of it is left once both have come to rest.
fn beside_an_end<const SHIPS: bool>(_: Clocks<SHIPS>) {
    runs::<SHIPS>(|cx, its| {
        let who = its.member();
        sets(who, Some(5));
        let other = who.clone();
        beside::<SHIPS>(move || {
            rings_at::<SHIPS>(5);
            drop(other)
        });
        leaves(cx, its)
    })
}

/// The process's timer that goes by its work rings when so many seconds more are used, and then every second. Says what was left of the old one.
fn sets_by_work<const SHIPS: bool>(
    who: &Process<SHIPS>,
    process: &OfTheCore<SHIPS>,
    left: u64,
) -> (Ref<AtWork<Loom<SHIPS>>>, Interval) {
    let me = || ForThread::new(who, Nth::FIRST);
    let at_work = me().at_work(&mut top()).unwrap_or_else(|| {
        let made = Member::wants_its_work(who, &mut top()).expect("there is memory");
        me().goes_by_its_work(&mut top(), made)
    });
    let kernel = kernel::<SHIPS>();
    let new = Interval {
        every: SECOND,
        left: Duration::from_secs(left),
    };
    let its = ItsWork { kernel, process };
    let before = AtWork::sets(&at_work, &mut top(), &its, WhichWork::All, new);
    (at_work, before)
}
/// It waits until 5 seconds are used, and then every second, and they are used. The second CPU sets it to 50 more meanwhile. A ring that comes late
/// brings no signal for that. If the old time rang before, what was left then was the next second.
fn work_beside_a_later_time<const SHIPS: bool>(_: Clocks<SHIPS>) {
    runs::<SHIPS>(|cx, its| {
        let who = its.member();
        hears_one(who, Signal::SIGPROF);
        let (at_work, _) = sets_by_work(who, cx.process(), 5);
        let (other, process) = (who.clone(), cx.process().clone());
        let was_left = Arc::new(Mutex::new(Duration::ZERO));
        let says = was_left.clone();
        beside::<SHIPS>(move || {
            has_the_second_clock();
            let (_, before) = sets_by_work(&other, &process, 50);
            *says.lock().unwrap() = before.left;
            drop((other, process))
        });
        has_worked(cx.process(), Ticks(5));
        drain();
        join_all::<SHIPS>();
        let has_rung = *was_left.lock().unwrap() == SECOND;
        assert_eq!(
            takes(cx, who) == Some(Signal::SIGPROF),
            has_rung,
            "it rang for a time that was gone, or not for its own"
        );
        drop(at_work);
        leaves(cx, its)
    })
}
/// It waits until 5 seconds are used, and then every second. The second CPU says that they are used, and the timer rings there. The first one asks
/// meanwhile what is left: all 5, or hardly anything, or the next second. So much is never left again: 6 seconds.
fn asks_beside_enough_work<const SHIPS: bool>(_: Clocks<SHIPS>) {
    runs::<SHIPS>(|cx, its| {
        let who = its.member();
        hears_one(who, Signal::SIGPROF);
        let (at_work, _) = sets_by_work(who, cx.process(), 5);
        works_beside::<SHIPS>(cx.process(), 5);
        let its_work = ItsWork {
            kernel: cx.kernel(),
            process: cx.process(),
        };
        let now = at_work.left(&mut top(), &its_work, WhichWork::All);
        join_all::<SHIPS>();
        let _ = has_rung_before(now);
        assert_eq!(takes(cx, who), Some(Signal::SIGPROF), "it never rang");
        drop(at_work);
        leaves(cx, its)
    })
}
/// The same, and the first CPU sets it to 50 more meanwhile. If the old time hasn't rung by then, it never does, although the ring has found already that
/// enough is used for it. The new time comes once, and not before 50 more are used.
fn a_new_time_beside_enough_work<const SHIPS: bool>(_: Clocks<SHIPS>) {
    runs::<SHIPS>(|cx, its| {
        let who = its.member();
        hears_one(who, Signal::SIGPROF);
        let (at_work, _) = sets_by_work(who, cx.process(), 5);
        works_beside::<SHIPS>(cx.process(), 5);
        let (again, before) = sets_by_work(who, cx.process(), 50);
        join_all::<SHIPS>();
        assert_eq!(
            takes(cx, who) == Some(Signal::SIGPROF),
            has_rung_before(before),
            "it rang for a time that was gone, or not for its own"
        );
        let [too_early, in_time, again_then] = [49, 55, 55].map(|used| {
            has_worked(cx.process(), Ticks(used));
            drain();
            takes(cx, who)
        });
        let rings = Some(Signal::SIGPROF);
        assert_eq!(too_early, None, "the new time has an old number");
        assert_eq!(
            (in_time, again_then),
            (rings, None),
            "the new time comes once"
        );
        drop((at_work, again));
        leaves(cx, its)
    })
}
/// The second CPU finds that this process has used so much.
fn works_beside<const SHIPS: bool>(process: &OfTheCore<SHIPS>, used: u64) {
    let other = process.clone();
    beside::<SHIPS>(move || {
        has_worked(&other, Ticks(used));
        drain();
        drop(other)
    })
}
/// The timer was set to 5 seconds and then every one, and this is what was left at some moment. Had it rung by then?
fn has_rung_before(Interval { every, left }: Interval) -> bool {
    assert_eq!(every, SECOND, "the time between two");
    assert!(
        [5 * SECOND, Duration::from_micros(1), SECOND].contains(&left),
        "more is left than there ever was, or what nobody set: {left:?}"
    );
    left == SECOND
}
/// A child has such a timer, and has only its family still to leave. It does that on the first CPU. The second one looks meanwhile, and enough is
/// used. Nothing is left at its gates, and nothing of it is left once both have come to rest.
fn work_beside_the_end<const SHIPS: bool>(_: Clocks<SHIPS>) {
    std::thread_local! {
        /// The child's timers and its process.
        static HAS: Cell<Option<Box<dyn Any>>> = const { Cell::new(None) };
    }
    type Has<const SHIPS: bool> = (Ref<AtWork<Loom<SHIPS>>>, OfTheCore<SHIPS>);
    runs::<SHIPS>(|cx, its| {
        its.forks(cx, |cx, its| {
            let (at_work, _) = sets_by_work(its.member(), cx.process(), 5);
            let has: Has<SHIPS> = (at_work, cx.process().clone());
            HAS.set(Some(Box::new(has)));
            leaves(cx, its)
        });
        let ends = put_off(run_the_last::<SHIPS>).pop().expect("it has ended");
        let has = HAS.take().and_then(|has| has.downcast::<Has<SHIPS>>().ok());
        // Until the end, because loom doesn't see the count of a `Ref`. So it would think that two CPUs drop this at once.
        let (at_work, process) = *has.expect("the child has left them here");
        let other = process.clone();
        beside::<SHIPS>(move || {
            has_worked(&other, Ticks(5));
            drain();
            drop(other)
        });
        let rest = leaves_now(ends);
        join_all::<SHIPS>();
        drop((at_work, process, rest));
        let got = its.waits(cx, Whom::Everybody, usual());
        assert!(matches!(got, Got::Child(..)), "its child has ended");
        leaves(cx, its)
    })
}

/// The first CPU's call is late. The second one sets the timer anew, its clock rings, and a thread there takes the signal. That sets the timer again.
fn beside_a_taken_one<const SHIPS: bool>(_: Clocks<SHIPS>) {
    runs::<SHIPS>(|cx, its| {
        let who = its.member();
        has_a_handler(who);
        sets(who, Some(5));
        let (other, process, kernel) = (who.clone(), cx.process().clone(), cx.kernel());
        beside::<SHIPS>(move || {
            has_the_second_clock();
            sets(&other, Some(1));
            rings_at::<SHIPS>(6);
            if let Next::Runs(_) =
                ForThread::new(&other, Nth::FIRST).takes(&mut top(), &process, kernel)
            {
                assert!(
                    asks(&other).left >= Duration::from_micros(1),
                    "it was heard and stands still"
                );
            }
            drop((other, process))
        });
        rings_at::<SHIPS>(5);
        join_all::<SHIPS>();
        sets(who, Some(1));
        keeps_coming(cx, its)
    })
}
/// The process ignores the signal for a moment, just as the timer rings. Whether that throws the signal away or not, a new time counts.
fn ignored_beside_its_ring<const SHIPS: bool>(_: Clocks<SHIPS>) {
    runs::<SHIPS>(|cx, its| {
        let who = its.member();
        has_a_handler(who);
        sets(who, Some(5));
        let other = who.clone();
        beside::<SHIPS>(move || {
            has_the_second_clock();
            let ignores = SigAction {
                handler: 1.into(),
                ..SigAction::NONE
            };
            other.signals.wants(&mut top(), Signal::SIGALRM, ignores);
            has_a_handler(&other);
            drop(other)
        });
        rings_at::<SHIPS>(5);
        join_all::<SHIPS>();
        if !hears(cx, who) {
            assert_eq!(
                asks(who),
                Interval {
                    every: SECOND,
                    left: Duration::ZERO
                },
                "it has rung and stands still"
            );
        }
        sets(who, Some(1));
        keeps_coming(cx, its)
    })
}
/// It has rung, and its signal waits. A thread takes that at the second CPU, so the timer is set again there, and rings there too. Meanwhile the
/// first CPU sets it to a new time.
fn set_beside_a_taken_one<const SHIPS: bool>(_: Clocks<SHIPS>) {
    runs::<SHIPS>(|cx, its| {
        let who = its.member();
        has_a_handler(who);
        sets(who, Some(5));
        rings_at::<SHIPS>(5);
        let (other, process, kernel) = (who.clone(), cx.process().clone(), cx.kernel());
        beside::<SHIPS>(move || {
            has_the_second_clock();
            let _ = ForThread::new(&other, Nth::FIRST).takes(&mut top(), &process, kernel);
            rings_at::<SHIPS>(6);
            drop((other, process))
        });
        sets(who, Some(1));
        rings_at::<SHIPS>(7);
        hears(cx, who);
        join_all::<SHIPS>();
        sets(who, Some(1));
        keeps_coming(cx, its)
    })
}

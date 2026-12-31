//! A process stops, its parent hears of it, and it goes on (`SLICE5.md`, 5.5). `halts.rs` in the core has the halt alone. Here a signal begins
//! it, another one ends it, and the parent waits.
//!
//! The parent is process 1. Its child has two threads, and each of them runs on a CPU of its own. The threads take their signals and leave by the
//! library's code. Only the few lines that go from there to a register or to a file are the model's.
use super::{
    family::{
        HAS_STOOD, Its, LEAVES_AFTER, LEAVES_ONCE_TOLD, Leaves, Program, holds_back, leaves,
        leaves_now, leaves_with, put_off, runs_where, runs_with_threads, waits_by,
    },
    linux_family::{Begins, Got, Look, ProcSyscall, Wants},
    machine::{beside, join_all, on_pause, reach, run_the_last, runs_beside, wait_for},
    platform::{Loom, top, whole},
    signal::{ItsTimer, Nth, SIGNAL, Sender, To, WaitSignal},
};
use carrick_kernel::Cx;
use carrick_linux_abi::{
    ChildDid, ExitCode, FromArg, Pid, SigAction, Signal, Status, ThreadName, Tid, ToGroup,
    WaitOptions, WaitidOptions, Whom,
};
use carrick_sync::{Alert, Alerts, At, Ended, Top, Until, wait_any};
use carrick_wire::InARow;
use std::{any::Any, cell::Cell};

carrick_kernel::scenarios! {
    one_leaves_as_the_other_stops = one_leaves::<false, SHIPS>, Some(0);
    one_is_leaving_as_the_other_stops = one_leaves::<true, SHIPS>, Some(0);
    a_thread_comes_during_a_stop = one_comes::<SHIPS>, Some(0);
    a_child_stops_as_its_parent_leaves = beside_its_parents_end::<SHIPS>, Some(1);
    a_group_is_orphaned_as_a_member_stops = loses_its_tie::<SHIPS>, Some(1);
    only_the_last_thread_hears_of_the_stop = only_the_last_hears::<SHIPS>, Some(0);
    a_signal_beside_the_end_of_a_stop = beside_the_walk::<SHIPS>, Some(0);
    a_process_ends_as_it_stops = ends_as_it_stops::<SHIPS>, Some(0);
    a_process_ends_thread_by_thread_in_a_stop = ends_thread_by_thread::<SHIPS>, Some(0);
    a_process_is_killed_before_all_stand = is_killed_before_all_stand::<SHIPS>, Some(0);
    a_process_is_killed_as_another_one_leaves = is_killed_as_another_leaves::<SHIPS>, Some(0);
    a_process_is_killed_and_one_isnt_told = is_killed_and_one_isnt_told::<SHIPS>, Some(0);
    a_process_that_stood_is_killed_and_goes_on = is_killed_and_goes_on::<SHIPS>, Some(0);
    a_stop_that_nobody_asked_for_and_a_kill = is_killed_and_nobody_has_asked::<WUNTRACED, 1, SHIPS>, Some(0);
    a_stop_that_nobody_asked_for_a_kill_and_sigcont = is_killed_and_nobody_has_asked::<WUNTRACED, 2, SHIPS>, Some(0);
    a_wait_for_all_news_behind_a_kill = is_killed_and_nobody_has_asked::<{ WUNTRACED | WCONTINUED }, 2, SHIPS>, Some(0);
    an_heir_gets_old_news_behind_a_kill = an_heir_gets_old_news::<SHIPS>, Some(0);
    two_threads_wait_for_one_stop = two_wait_for_one_stop::<SHIPS>, Some(0);
    a_wait_beside_one_that_lost_its_sleep = beside_a_lost_sleep::<SHIPS>, Some(1);
    a_thread_hears_that_it_stood = hears_that_it_stood::<SHIPS>, Some(1);
    a_stop_beside_a_wait_for_a_turn = beside_a_turn::<SHIPS>, Some(0);
    a_stop_beside_a_fork_that_begins_again = beside_a_fork::<SHIPS>, Some(0);
    a_stop_beside_an_execve = beside_an_execve::<SHIPS>, Some(0);
    a_stop_is_cut_short_in_an_execve = is_cut_short_in_an_execve::<SHIPS>, Some(0);
}

type Cpu<'a, 'b, const SHIPS: bool> = &'a mut Cx<'b, Loom<SHIPS>>;
std::thread_local! {
    /// The parent has seen that its child stands, and lets it go on.
    static GOES_ON: Cell<bool> = const { Cell::new(false) };
}
/// Tells a thread that it has its turn.
const TURN: Alert = Alert::new(3);
/// A thread of the child waits for what the other one does.
const WAITS: u32 = 1;
/// Its second thread is on its way out.
const LEAVES: u32 = 1;
/// The signal that stops the process is on its way.
const HAS_SENT: u32 = 1;
const STOP: Signal = Signal::SIGSTOP;

/// A child with this program stops, hears SIGCONT, and ends by itself. Its parent hears of each once. `then` comes when the child has begun.
fn stops_once<const SHIPS: bool>(
    cx: Cpu<'_, '_, SHIPS>,
    its: &Its<Loom<SHIPS>>,
    child: Program<Loom<SHIPS>>,
    then: impl FnOnce(Cpu<'_, '_, SHIPS>, Pid),
) {
    stops_once_and(cx, its, child, then, || ())
}
/// The same, and does this too before the child goes on.
fn stops_once_and<const SHIPS: bool>(
    cx: Cpu<'_, '_, SHIPS>,
    its: &Its<Loom<SHIPS>>,
    child: Program<Loom<SHIPS>>,
    then: impl FnOnce(Cpu<'_, '_, SHIPS>, Pid),
    stands: impl FnOnce(),
) {
    GOES_ON.set(false);
    let child = its.forks(cx, child);
    runs_beside::<SHIPS>();
    then(cx, child);
    let (who, did) = hears(cx, its, WUNTRACED);
    assert_eq!(
        (who, did),
        (child, ChildDid::Stopped(STOP)),
        "what the parent hears first"
    );
    shows_where(cx, its, child);
    stands();
    goes_on(cx, its, child);
    assert_eq!(hears(cx, its, 0), (child, ENDS), "what it hears then");
    leaves(cx, its)
}
/// The parent has heard of the stop. No thread of the child runs any more, and `/proc/<pid>/syscall` says so of the first one, also if that is still
/// on its way to its sleep.
fn shows_where<const SHIPS: bool>(cx: Cpu<'_, '_, SHIPS>, its: &Its<Loom<SHIPS>>, child: Pid) {
    let (me, family) = (its.called(), its.member().family());
    let asker = (its.member().pid(), me.tid(), cx.current_call());
    let at = &mut cx.at.lend();
    let named = family
        .proc_find_root(at, child)
        .expect("the child is there");
    let said = family.proc_syscall(at, named, Some(asker));
    assert!(
        matches!(said, Ok(ProcSyscall::Stands(_))),
        "a child has stopped, and it says {said:?}"
    )
}
const WUNTRACED: u64 = 2;
const WCONTINUED: u64 = 8;
/// As each of these children ends in the end.
const ENDS: ChildDid = ChildDid::Ended(WELL);
const WELL: Status = Status::Exited(ExitCode::from_arg(0));
/// What a wait for anybody says.
fn hears<const SHIPS: bool>(
    cx: Cpu<'_, '_, SHIPS>,
    its: &Its<Loom<SHIPS>>,
    options: u64,
) -> (Pid, ChildDid) {
    let options = WaitOptions::from_arg(options).expect("good ones");
    match its.waits(cx, Whom::Everybody, options) {
        Got::Child(pid, did, _) => (pid, did),
        Got::NotYet | Got::Nobody => panic!("there is a child, and the wait may sleep"),
    }
}
/// SIGCHLD waits, because the parent holds it back. The first one that has come since the last look says this. If it came for a stop or for going on,
/// that is what waits, because the end's comes behind it and adds nothing.
fn sigchld_says<const SHIPS: bool>(
    cx: Cpu<'_, '_, SHIPS>,
    its: &Its<Loom<SHIPS>>,
) -> Option<ChildDid> {
    let signals = &its.member().signals;
    match signals.came_from(&mut cx.at, Signal::SIGCHLD)? {
        Sender::AChild { did, .. } => Some(did),
        Sender::Process(_)
        | Sender::ToOneThread(_)
        | Sender::Outside
        | Sender::ATimer
        | Sender::TheKernel
        | Sender::Nobody => {
            panic!("only a child sends it here")
        }
    }
}
/// The parent hears of the end alone, whatever its wait asks for besides, and SIGCHLD has come for nothing else.
fn hears_only_of<const SHIPS: bool>(
    cx: Cpu<'_, '_, SHIPS>,
    its: &Its<Loom<SHIPS>>,
    options: u64,
    (child, end): (Pid, ChildDid),
) {
    assert_eq!(
        hears(cx, its, options),
        (child, end),
        "what the parent hears"
    );
    assert_eq!(sigchld_says(cx, its), Some(end), "what SIGCHLD says")
}
/// The parent has seen it stand.
fn goes_on<const SHIPS: bool>(cx: Cpu<'_, '_, SHIPS>, its: &Its<Loom<SHIPS>>, child: Pid) {
    GOES_ON.set(true);
    let sent = (its.member()).send_to(
        &mut cx.at,
        Whom::One(child),
        Some(Signal::SIGCONT),
        To::Process,
    );
    assert_eq!(sent, Ok(true), "the child is there");
}
/// Another thread of this process, on a CPU of its own.
fn has_another<const SHIPS: bool>(
    cx: Cpu<'_, '_, SHIPS>,
    its: &Its<Loom<SHIPS>>,
    program: Program<Loom<SHIPS>>,
) {
    let member = its.member();
    let new = member.expects_a_thread(&mut cx.at, Begins::AtOnce);
    let (new, called) = new.ok().expect("there is memory");
    let tid = called.tid();
    let ready = its.sibling_called(cx, program, called);
    let came = member.has_a_thread(&mut cx.at, its.called().nth(), ready, new);
    assert_eq!(came.ok(), Some(tid), "nobody ends it");
    runs_beside::<SHIPS>()
}
/// The thread sends itself a signal that stops its process.
fn stops_itself<const SHIPS: bool>(cx: Cpu<'_, '_, SHIPS>, its: &Its<Loom<SHIPS>>) {
    let sent = (its.member()).sends_to_one(
        &mut cx.at,
        (None, its.called().tid()),
        Some(STOP),
        crate::signal::Sender::ToOneThread(Pid::FIRST).into(),
    );
    assert_eq!(sent, Ok(true), "it's there itself")
}
/// The program goes on until the parent has seen it stand. Then its process ends.
fn works<const SHIPS: bool>(cx: Cpu<'_, '_, SHIPS>) {
    if GOES_ON.get() {
        return leaves_with(cx, 0);
    }
    hears_of_a_signal(cx)
}
/// It sleeps until it's told to look, and leaves its alert there.
fn hears_of_a_signal<const SHIPS: bool>(cx: Cpu<'_, '_, SHIPS>) {
    let until = Until {
        deadline: None,
        accept: Alerts::NONE.with(SIGNAL),
    };
    let ended = wait_any(&mut cx.at, &cx.me, &[], until);
    assert!(
        matches!(ended, Err(Ended::Attention(_) | Ended::Killed(_))),
        "nothing else ends it"
    )
}

/// One of two threads stops the process, and the other one just leaves. It's off the count before that, or it comes off as it goes. If it leaves
/// `LATE`, the stop comes behind its last look at its signals. So it still counts, never stands, and the other one may stand already.
fn one_leaves<const LATE: bool, const SHIPS: bool>() {
    runs_with_threads::<SHIPS>(|cx, its| {
        let child: Program<_> = |cx, its| match its.calls_before() {
            0 => {
                LEAVES_ONCE_TOLD.set(LATE.then_some(LEAVES));
                has_another(cx, its, |cx, _| cx.end_thread(WELL.into()));
                if LATE {
                    wait_for::<SHIPS>(LEAVES)
                }
                stops_itself(cx, its)
            }
            _ => works(cx),
        };
        stops_once(cx, its, child, |_, _| ())
    })
}
/// The parent hears of the stop in the hold in which the only thread is counted, and may make the process go on before that thread sleeps. It has stood
/// in any case, and hears so: a call that is made again behind a stop needs that.
fn hears_that_it_stood<const SHIPS: bool>() {
    runs_with_threads::<SHIPS>(|cx, its| {
        HAS_STOOD.set(false);
        let child: Program<_> = |cx, its| {
            if its.calls_before() == 0 {
                return stops_itself(cx, its);
            }
            assert!(
                !GOES_ON.get() || HAS_STOOD.get(),
                "its parent has seen it stand, and the thread doesn't know"
            );
            works(cx)
        };
        stops_once(cx, its, child, |_, _| ())
    })
}
/// The second thread's program: it stops the process, and then goes on.
fn stops_all<const SHIPS: bool>(cx: Cpu<'_, '_, SHIPS>, its: &Its<Loom<SHIPS>>) {
    match its.calls_before() {
        0 => stops_itself(cx, its),
        _ => works(cx),
    }
}
/// The first thread waits for its turn, as in `wait_until_fatal`: only a signal that ends the process could end that. It takes the alert that
/// tells it to stand, and can't stand there. The parent gives it its turn at any moment.
fn beside_a_turn<const SHIPS: bool>() {
    runs_with_threads::<SHIPS>(|cx, its| {
        let child: Program<_> = |cx, its| match its.calls_before() {
            0 => {
                has_another(cx, its, stops_all);
                waits_for_its_turn(cx, its)
            }
            _ => works(cx),
        };
        stops_once(cx, its, child, |cx, child| {
            wait_for::<SHIPS>(WAITS);
            let thread = runs_where(its.member(), child).thread;
            thread.post(&mut cx.at, TURN)
        })
    })
}
fn waits_for_its_turn<const SHIPS: bool>(cx: Cpu<'_, '_, SHIPS>, its: &Its<Loom<SHIPS>>) {
    reach::<SHIPS>(WAITS);
    let (signals, nth) = (&its.member().signals, its.called().nth());
    let (process, thread) = (cx.process().clone(), cx.thread().clone());
    let until = Until {
        deadline: None,
        accept: Alerts::NONE.with(SIGNAL).with(TURN),
    };
    let mut changed = false;
    loop {
        let ended = wait_any(&mut cx.at, &cx.me, &[], until);
        assert!(matches!(ended, Err(Ended::Attention(_))), "nobody ends it");
        let news = cx.me.word().take_attention();
        if news.has(SIGNAL) {
            let only_fatal = signals.takes_fatal_or_only_fatal(&mut cx.at, nth, &process);
            changed |= only_fatal.expect("a stop ends no process")
        }
        if news.has(TURN) {
            break;
        }
    }
    if changed {
        signals.leave_only_fatal(&mut cx.at, nth, &thread)
    }
}
/// The first thread comes back from its `fork` without a child, because there may be a signal, as in `comes_first`. It looks for that and goes back
/// to its program, which would make the call again.
fn beside_a_fork<const SHIPS: bool>() {
    runs_with_threads::<SHIPS>(|cx, its| {
        let child: Program<_> = |cx, its| match its.calls_before() {
            0 => {
                has_another(cx, its, stops_all);
                hears_of_a_signal(cx);
                cx.me.word().take_attention();
                let (process, thread) = (cx.process(), cx.thread());
                let signals = &its.member().signals;
                let (kernel, member) = (cx.kernel(), its.member());
                let timer = ItsTimer { kernel, member };
                let nth = its.called().nth();
                let next = signals.takes_for_wait(&mut cx.at, nth, process, thread, &timer);
                assert!(
                    !matches!(next, WaitSignal::Ends(_)),
                    "a stop ends no process"
                )
            }
            _ => works(cx),
        };
        stops_once(cx, its, child, |_, _| ())
    })
}

/// Somebody makes another thread, and hears of the stop before that one is there. It's counted, and stands before its first step.
fn one_comes<const SHIPS: bool>() {
    runs_with_threads::<SHIPS>(|cx, its| {
        let child: Program<_> = |cx, its| match its.calls_before() {
            0 => {
                has_another(cx, its, stops_all);
                hears_of_a_signal(cx);
                has_another(cx, its, |cx, _| {
                    assert!(
                        GOES_ON.get(),
                        "a new thread runs, and its process has to stand"
                    );
                    works(cx)
                })
            }
            _ => works(cx),
        };
        stops_once(cx, its, child, |_, _| ())
    })
}
/// Process 2 is just leaving as its child 3 stops. Process 1 gets that child, and hears of the stop. It asks for nothing else, so its parent's end
/// doesn't wake it, and no signal tells it to look. If it sleeps already, only the orphan with its news can.
fn beside_its_parents_end<const SHIPS: bool>() {
    runs_with_threads::<SHIPS>(|cx, its| {
        GOES_ON.set(false);
        let parent = its.forks(cx, |cx, its| {
            its.forks(cx, |cx, its| match its.calls_before() {
                0 => stops_itself(cx, its),
                _ => works(cx),
            });
            leaves_with(cx, 0)
        });
        let parts = put_off(run_the_last::<SHIPS>);
        runs_beside::<SHIPS>();
        let rest: Vec<_> = parts.into_iter().map(leaves_beside::<SHIPS>).collect();
        let only_stops = WaitidOptions::from_arg(WUNTRACED).expect("a good one").0;
        let Got::Child(child, did, _) = its.waits(cx, Whom::Everybody, only_stops) else {
            panic!("a child stops")
        };
        assert_eq!(did, ChildDid::Stopped(STOP), "what it hears first");
        goes_on(cx, its, child);
        let mut ends = [(); 2].map(|()| hears(cx, its, 0));
        ends.sort_by_key(|(who, _)| *who);
        assert_eq!(ends, [(parent, ENDS), (child, ENDS)], "who ends");
        join_all::<SHIPS>();
        drop(rest);
        leaves(cx, its)
    })
}
/// Process 2 leads a session, and its child 3 has a group of its own there. Process 2 ends as SIGTSTP comes to its child. That one doesn't stop, because its
/// group is orphaned by then. Or it stops, and SIGHUP and SIGCONT end it. Nobody sends it anything else, so otherwise it would stand for ever.
fn loses_its_tie<const SHIPS: bool>() {
    runs_with_threads::<SHIPS>(|cx, its| {
        let parent = its.forks(cx, |cx, its| {
            let member = its.member();
            let began = member.begins_a_session(&mut cx.at);
            assert!(began.is_ok(), "it leads no group yet");
            let child = its.forks(cx, |cx, its| match its.calls_before() {
                0 => {
                    let to_itself = Whom::One(its.member().pid());
                    let sent = Some(Signal::SIGTSTP);
                    let sent = (its.member()).send_to(&mut cx.at, to_itself, sent, To::Process);
                    assert_eq!(sent, Ok(true), "it's there itself")
                }
                _ => leaves_with(cx, 0),
            });
            let who = Some(Tid::first_of(child));
            let own = member.moves(&mut cx.at, ToGroup { who, group: None });
            assert_eq!(own, Ok(()), "a parent may do that");
            leaves_with(cx, 0)
        });
        let parts = put_off(run_the_last::<SHIPS>);
        runs_beside::<SHIPS>();
        let rest: Vec<_> = parts.into_iter().map(leaves_beside::<SHIPS>).collect();
        let mut ends = [(); 2].map(|()| hears(cx, its, 0));
        ends.sort_by_key(|(who, _)| *who);
        let [(first, its_end), (_, childs)] = ends;
        assert_eq!(
            (first, its_end),
            (parent, ENDS),
            "the parent ends by itself"
        );
        let let_go = ChildDid::Ended(Status::Signalled(Signal::SIGHUP));
        assert!(
            [ENDS, let_go].contains(&childs),
            "how the child ends: {childs:?}"
        );
        join_all::<SHIPS>();
        drop(rest);
        leaves(cx, its)
    })
}
/// The parent's first thread holds SIGCHLD back, and the second one has a handler. A hold looks at one thread, so whoever stands last has a rest to
/// finish before it sleeps. The child goes on only once the second thread has heard of the stop.
fn only_the_last_hears<const SHIPS: bool>() {
    runs_with_threads::<SHIPS>(|cx, its| {
        const HAS_HEARD: u32 = WAITS + 1;
        let catches = SigAction {
            handler: 0x1000.into(),
            ..SigAction::NONE
        };
        (its.member().signals).wants(&mut cx.at, Signal::SIGCHLD, catches);
        has_another(cx, its, |cx, _| {
            reach::<SHIPS>(WAITS);
            hears_of_a_signal(cx);
            reach::<SHIPS>(HAS_HEARD);
            cx.end_thread(WELL.into())
        });
        holds_back(cx, its, Signal::SIGCHLD);
        wait_for::<SHIPS>(WAITS);
        let child: Program<_> = |cx, its| match its.calls_before() {
            0 => stops_itself(cx, its),
            _ => works(cx),
        };
        stops_once_and(cx, its, child, |_, _| (), || wait_for::<SHIPS>(HAS_HEARD))
    })
}
/// Two threads stand. SIGCONT is on its way through them, one in each hold, and SIGTSTP comes, for which the process has a handler. That one stops
/// nobody, so both threads still go on. Each ends by itself, and with the last one the process.
fn beside_the_walk<const SHIPS: bool>() {
    runs_with_threads::<SHIPS>(|cx, its| {
        let child: Program<_> = |cx, its| {
            if GOES_ON.get() {
                return cx.end_thread(WELL.into());
            }
            if its.calls_before() == 0 && its.called().nth() == Nth::FIRST {
                let catches = SigAction {
                    handler: 0x1000.into(),
                    ..SigAction::NONE
                };
                (its.member().signals).wants(&mut cx.at, Signal::SIGTSTP, catches);
                has_another(cx, its, |cx, _| {
                    if GOES_ON.get() {
                        return cx.end_thread(WELL.into());
                    }
                    hears_of_a_signal(cx)
                });
                return stops_itself(cx, its);
            }
            hears_of_a_signal(cx)
        };
        GOES_ON.set(false);
        let child = its.forks(cx, child);
        runs_beside::<SHIPS>();
        assert_eq!(
            hears(cx, its, WUNTRACED),
            (child, ChildDid::Stopped(STOP)),
            "a stop"
        );
        // SIGCONT has told the first thread, and pauses. The other signal comes, and is through before the next hold.
        const HALFWAY: u32 = 1;
        const IS_THERE: u32 = 2;
        let member = its.member().clone();
        beside::<SHIPS>(move || {
            wait_for::<SHIPS>(HALFWAY);
            let (whom, signal) = (Whom::One(child), Some(Signal::SIGTSTP));
            let _it_may_have_ended = member.send_to(&mut top(), whom, signal, To::Process);
            reach::<SHIPS>(IS_THERE)
        });
        on_pause(Some(|| {
            on_pause(None);
            reach::<SHIPS>(HALFWAY);
            wait_for::<SHIPS>(IS_THERE)
        }));
        goes_on(cx, its, child);
        on_pause(None);
        assert_eq!(hears(cx, its, 0), (child, ENDS), "what it hears in the end");
        join_all::<SHIPS>();
        leaves(cx, its)
    })
}
/// One of two threads stops the process, and the other one ends it. Its last thread goes behind one that stands. The parent hears of the end alone.
fn ends_as_it_stops<const SHIPS: bool>() {
    runs_with_threads::<SHIPS>(|cx, its| {
        holds_back(cx, its, Signal::SIGCHLD);
        GOES_ON.set(false);
        let child = its.forks(cx, |cx, its| match its.calls_before() {
            0 => {
                has_another(cx, its, |cx, _| {
                    reach::<SHIPS>(WAITS);
                    hears_of_a_signal(cx);
                    leaves_with(cx, 0)
                });
                wait_for::<SHIPS>(WAITS);
                stops_itself(cx, its)
            }
            _ => panic!("nobody lets it go on"),
        });
        runs_beside::<SHIPS>();
        hears_only_of(cx, its, WUNTRACED, (child, ENDS));
        leaves(cx, its)
    })
}
/// One of two threads takes the signal that stops the process. Then both leave, each by its own `exit`, and nobody ends the process. As the last one
/// comes off the count, the process doesn't say yet that it ends. But nobody is left who could stand, so there is no news, and the parent hears of the
/// end alone.
fn ends_thread_by_thread<const SHIPS: bool>() {
    const RUNS: u32 = 1;
    const STOPS: u32 = 2;
    runs_with_threads::<SHIPS>(|cx, its| {
        holds_back(cx, its, Signal::SIGCHLD);
        let child = its.forks(cx, |cx, its| match its.calls_before() {
            0 => {
                has_another(cx, its, |cx, _| {
                    reach::<SHIPS>(RUNS);
                    wait_for::<SHIPS>(STOPS);
                    cx.end_thread(WELL.into())
                });
                // Whoever hasn't begun by then would stand before its first step.
                wait_for::<SHIPS>(RUNS);
                stops_itself(cx, its);
                finds(cx, its, [Look::Stops]);
                reach::<SHIPS>(STOPS);
                cx.end_thread(WELL.into())
            }
            _ => panic!("nobody lets it go on"),
        });
        runs_beside::<SHIPS>();
        hears_only_of(cx, its, WUNTRACED, (child, ENDS));
        leaves(cx, its)
    })
}
/// One of two threads stops the process. Before it stands itself, the other one has ended the process and has come off the count. So all stand once
/// it does, and the parent hears of the end alone.
fn is_killed_before_all_stand<const SHIPS: bool>() {
    const ENDS_IT: u32 = WAITS + 1;
    const HAS_ENDED_IT: u32 = WAITS + 2;
    runs_with_threads::<SHIPS>(|cx, its| {
        holds_back(cx, its, Signal::SIGCHLD);
        GOES_ON.set(false);
        let child = its.forks(cx, |cx, its| match its.calls_before() {
            0 => {
                has_another(cx, its, |cx, _| {
                    reach::<SHIPS>(WAITS);
                    wait_for::<SHIPS>(ENDS_IT);
                    leaves_with(cx, 0);
                    reach::<SHIPS>(HAS_ENDED_IT)
                });
                wait_for::<SHIPS>(WAITS);
                stops_itself(cx, its);
                // It begins with the stop, and looks again. Then it has to stand, and in the end it's on its way out.
                let member = its.member();
                let mut each = 0;
                let look = |at: &mut At<'_, Top>| {
                    each += 1;
                    match each {
                        1 => Look::Stops,
                        2 => {
                            reach::<SHIPS>(ENDS_IT);
                            wait_for::<SHIPS>(HAS_ENDED_IT);
                            let other = Nth::FIRST.after().expect("a second one");
                            member.takes_no_more(&mut at.lend(), other);
                            Look::HasToStand
                        }
                        _ => Look::Got(()),
                    }
                };
                member.looks(&mut cx.at, Nth::FIRST, look);
            }
            _ => panic!("nobody lets it go on"),
        });
        runs_beside::<SHIPS>();
        hears_only_of(cx, its, WUNTRACED, (child, ENDS));
        leaves(cx, its)
    })
}
/// This thread looks at its signals, and finds these. The kernel's own look would find that it stands by then, and the thread would sleep.
fn finds<const SHIPS: bool, const N: usize>(
    cx: Cpu<'_, '_, SHIPS>,
    its: &Its<Loom<SHIPS>>,
    these: [Look<()>; N],
) {
    let mut these = these.into_iter();
    let look = |_: &mut At<'_, Top>| these.next().unwrap_or(Look::Got(()));
    its.member().looks(&mut cx.at, its.called().nth(), look);
}
/// One of two threads stops the process and stands. The other one leaves by itself, and has begun with that as the parent kills the process. So when
/// it comes off the count, all that are left stand. The parent hears of the end alone.
fn is_killed_as_another_leaves<const SHIPS: bool>() {
    const RUNS: u32 = 1;
    const STANDS: u32 = 2;
    const IS_LEAVING: u32 = 3;
    const IS_KILLED: u32 = 4;
    runs_with_threads::<SHIPS>(|cx, its| {
        holds_back(cx, its, Signal::SIGCHLD);
        LEAVES_AFTER.set(Some((IS_LEAVING, IS_KILLED)));
        let child = its.forks(cx, |cx, its| match its.calls_before() {
            0 => {
                has_another(cx, its, |cx, _| {
                    reach::<SHIPS>(RUNS);
                    wait_for::<SHIPS>(STANDS);
                    cx.end_thread(WELL.into())
                });
                // Whoever hasn't begun by then would stand before its first step.
                wait_for::<SHIPS>(RUNS);
                stops_itself(cx, its);
                finds(cx, its, [Look::Stops, Look::HasToStand]);
                reach::<SHIPS>(STANDS);
                wait_for::<SHIPS>(IS_KILLED)
            }
            _ => panic!("nobody lets it go on"),
        });
        runs_beside::<SHIPS>();
        wait_for::<SHIPS>(IS_LEAVING);
        let kill = Some(Signal::SIGKILL);
        let sent = (its.member()).send_to(&mut cx.at, Whom::One(child), kill, To::Process);
        assert_eq!(sent, Ok(true), "it hasn't ended yet");
        reach::<SHIPS>(IS_KILLED);
        let end = ChildDid::Ended(Status::Signalled(Signal::SIGKILL));
        hears_only_of(cx, its, WUNTRACED, (child, end));
        leaves(cx, its)
    })
}
/// The first of two threads begins with a stop, ends the process and comes off the count. The other one is the last that has to stand, and hasn't been
/// told of the end: that tells one thread at once here. The parent hears of the end alone.
fn is_killed_and_one_isnt_told<const SHIPS: bool>() {
    const RUNS: u32 = 1;
    const HAS_ENDED_IT: u32 = 2;
    const IS_COUNTED: u32 = 3;
    runs_with_threads::<SHIPS>(|cx, its| {
        holds_back(cx, its, Signal::SIGCHLD);
        let child = its.forks(cx, |cx, its| match its.calls_before() {
            0 => {
                has_another(cx, its, |cx, its| {
                    reach::<SHIPS>(RUNS);
                    wait_for::<SHIPS>(HAS_ENDED_IT);
                    finds(cx, its, [Look::HasToStand]);
                    reach::<SHIPS>(IS_COUNTED)
                });
                wait_for::<SHIPS>(RUNS);
                stops_itself(cx, its);
                finds(cx, its, [Look::Stops]);
                leaves_with(cx, 0);
                (its.member()).takes_no_more(&mut cx.at.lend(), Nth::FIRST);
                reach::<SHIPS>(HAS_ENDED_IT);
                // As it goes, it tells the other one.
                wait_for::<SHIPS>(IS_COUNTED)
            }
            _ => panic!("nobody lets it go on"),
        });
        runs_beside::<SHIPS>();
        hears_only_of(cx, its, WUNTRACED, (child, ENDS));
        leaves(cx, its)
    })
}
/// A process stands, and its parent has heard of that. Then the parent kills it, and sends SIGCONT at once. It hears of the end alone.
fn is_killed_and_goes_on<const SHIPS: bool>() {
    runs_with_threads::<SHIPS>(|cx, its| {
        holds_back(cx, its, Signal::SIGCHLD);
        let child = its.forks(cx, |cx, its| match its.calls_before() {
            0 => stops_itself(cx, its),
            _ => panic!("nobody lets it go on"),
        });
        runs_beside::<SHIPS>();
        let stopped = ChildDid::Stopped(STOP);
        assert_eq!(hears(cx, its, WUNTRACED), (child, stopped), "a stop");
        assert_eq!(sigchld_says(cx, its), Some(stopped), "SIGCHLD for a stop");
        for signal in [Signal::SIGKILL, Signal::SIGCONT] {
            let whom = Whom::One(child);
            let sent = (its.member()).send_to(&mut cx.at, whom, Some(signal), To::Process);
            assert_eq!(sent, Ok(true), "nobody has waited for it yet")
        }
        let end = ChildDid::Ended(Status::Signalled(Signal::SIGKILL));
        hears_only_of(cx, its, WCONTINUED, (child, end));
        leaves(cx, its)
    })
}
/// A process stands. Its parent has only looked at that, and so it's still there to be heard. Then the parent kills it, and perhaps sends SIGCONT too.
/// Each wait behind that hears of the end alone, whatever it asks for: `stop_unread`.
fn is_killed_and_nobody_has_asked<const WAITS_FOR: u64, const SIGNALS: usize, const SHIPS: bool>() {
    runs_with_threads::<SHIPS>(|cx, its| {
        holds_back(cx, its, Signal::SIGCHLD);
        let child = its.forks(cx, |cx, its| match its.calls_before() {
            0 => stops_itself(cx, its),
            _ => panic!("nobody lets it go on"),
        });
        runs_beside::<SHIPS>();
        // `WNOWAIT`.
        let only_looks = WaitidOptions::from_arg(WUNTRACED | 1 << 24)
            .expect("good ones")
            .0;
        let Got::Child(who, did, _) = its.waits(cx, Whom::Everybody, only_looks) else {
            panic!("a child stops")
        };
        let stopped = ChildDid::Stopped(STOP);
        assert_eq!((who, did), (child, stopped), "a look at a stop");
        assert_eq!(sigchld_says(cx, its), Some(stopped), "SIGCHLD for a stop");
        for signal in [Signal::SIGKILL, Signal::SIGCONT].into_iter().take(SIGNALS) {
            let whom = Whom::One(child);
            let sent = (its.member()).send_to(&mut cx.at, whom, Some(signal), To::Process);
            assert_eq!(sent, Ok(true), "nobody has waited for it yet")
        }
        let end = ChildDid::Ended(Status::Signalled(Signal::SIGKILL));
        hears_only_of(cx, its, WAITS_FOR, (child, end));
        leaves(cx, its)
    })
}
/// Process 2 is just leaving as its child 3 stops, and as somebody kills that one. Process 1 gets the orphan, and sleeps in a wait for a stop, for going
/// on or for an end. The news comes to it with the orphan. Whenever that is, the kill is older, so it hears of the end alone.
fn an_heir_gets_old_news<const SHIPS: bool>() {
    const STANDS: u32 = 1;
    const IS_KILLED: u32 = 2;
    runs_with_threads::<SHIPS>(|cx, its| {
        let parent = its.forks(cx, |cx, its| {
            let child = its.forks(cx, |cx, its| match its.calls_before() {
                0 => {
                    stops_itself(cx, its);
                    finds(cx, its, [Look::Stops, Look::HasToStand]);
                    reach::<SHIPS>(STANDS);
                    wait_for::<SHIPS>(IS_KILLED)
                }
                _ => panic!("nobody lets it go on"),
            });
            runs_beside::<SHIPS>();
            wait_for::<SHIPS>(STANDS);
            let kill = Some(Signal::SIGKILL);
            let sent = (its.member()).send_to(&mut cx.at, Whom::One(child), kill, To::Process);
            assert_eq!(sent, Ok(true), "it hasn't ended yet");
            leaves_with(cx, 0)
        });
        let parts = put_off(run_the_last::<SHIPS>);
        let rest: Vec<_> = parts.into_iter().map(leaves_beside::<SHIPS>).collect();
        beside::<SHIPS>(|| reach::<SHIPS>(IS_KILLED));
        let killed = ChildDid::Ended(Status::Signalled(Signal::SIGKILL));
        let mut ends = [(); 2].map(|()| hears(cx, its, WUNTRACED | WCONTINUED));
        ends.sort_by_key(|(who, _)| *who);
        let [(one, did), (orphan, its_end)] = ends;
        assert_eq!((one, did), (parent, ENDS), "who left it an orphan");
        assert_ne!(orphan, parent, "one end for each");
        assert_eq!(its_end, killed, "what an heir hears");
        join_all::<SHIPS>();
        drop(rest);
        leaves(cx, its)
    })
}
/// Two threads of the parent sleep in waits as its child stops. Both are woken, and one of them hears of it. That one lets the child go on, and the other
/// one hears of the end.
fn two_wait_for_one_stop<const SHIPS: bool>() {
    const HAS_HEARD: u32 = 1;
    /// What each of the two does with what it hears first. Whoever hears of the stop hears of nothing else.
    fn hears_once<const SHIPS: bool>(cx: Cpu<'_, '_, SHIPS>, its: &Its<Loom<SHIPS>>) -> ChildDid {
        let (child, did) = hears(cx, its, WUNTRACED);
        if did == ChildDid::Stopped(STOP) {
            goes_on(cx, its, child)
        }
        HEARD.with_borrow_mut(|heard| heard.push(did));
        did
    }
    std::thread_local! {
        static HEARD: std::cell::RefCell<Vec<ChildDid>> = const { std::cell::RefCell::new(Vec::new()) };
    }
    runs_with_threads::<SHIPS>(|cx, its| {
        GOES_ON.set(false);
        HEARD.take();
        its.forks(cx, |cx, its| match its.calls_before() {
            0 => stops_itself(cx, its),
            _ => works(cx),
        });
        has_another(cx, its, |cx, its| {
            hears_once(cx, its);
            reach::<SHIPS>(HAS_HEARD);
            cx.end_thread(WELL.into())
        });
        runs_beside::<SHIPS>();
        hears_once(cx, its);
        wait_for::<SHIPS>(HAS_HEARD);
        assert_eq!(
            HEARD.take(),
            [ChildDid::Stopped(STOP), ENDS],
            "what the two hear"
        );
        leaves(cx, its)
    })
}
/// The parent's first thread sleeps in a wait for a stop. A signal ends that sleep, and before the thread has left the queue, its child stops. So
/// somebody looks for it, finds the stop, and can't tell it. Between the two another child has ended, and the parent's second thread asks for that one
/// and doesn't sleep. Whenever it does, it hears of its own child, or that it's not yet over.
///
/// The forced switch comes while the second thread asks. All before and after that runs in one order, or this would take minutes.
fn beside_a_lost_sleep<const SHIPS: bool>() {
    const SLEEPS_SOON: u32 = 1;
    const ASKS_NOW: u32 = 2;
    const HAS_ASKED: u32 = 3;
    std::thread_local! {
        /// Who has only its family still to leave.
        static ENDS_NOW: Cell<Option<Leaves>> = const { Cell::new(None) };
        static SLEEPS: Cell<Option<Tid>> = const { Cell::new(None) };
        static MEANS: Cell<Option<Pid>> = const { Cell::new(None) };
        static HEARD: Cell<Option<Got>> = const { Cell::new(None) };
    }
    const WNOHANG: u64 = 1;
    const NEWS: Signal = Signal::SIGUSR1;
    loom::stop_exploring();
    runs_with_threads::<SHIPS>(|cx, its| {
        HEARD.set(None);
        SLEEPS.set(Some(its.called().tid()));
        let catches = SigAction {
            handler: 0x1000.into(),
            ..SigAction::NONE
        };
        (its.member().signals).wants(&mut cx.at, NEWS, catches);
        let ends = its.forks(cx, leaves);
        MEANS.set(Some(ends));
        ENDS_NOW.set(put_off(run_the_last::<SHIPS>).pop());
        let stops = its.forks(cx, |cx, its| {
            if its.calls_before() > 0 {
                return leaves(cx, its);
            }
            wait_for::<SHIPS>(ASKS_NOW);
            let sent = (its.member()).sends_to_one(
                &mut cx.at,
                (None, SLEEPS.get().expect("the parent's first thread")),
                Some(NEWS),
                Sender::ToOneThread(its.member().pid()).into(),
            );
            assert_eq!(sent, Ok(true), "the parent is there");
            drop(leaves_now(ENDS_NOW.take().expect("one has ended")));
            stops_itself(cx, its)
        });
        runs_beside::<SHIPS>();
        has_another(cx, its, |cx, its| {
            let how = WaitOptions::from_arg(WNOHANG).expect("a good one");
            let whom = Whom::One(MEANS.get().expect("the first child"));
            wait_for::<SHIPS>(SLEEPS_SOON);
            loom::explore();
            reach::<SHIPS>(ASKS_NOW);
            HEARD.set(Some(waits_by(
                its.member(),
                cx,
                its.called().nth(),
                whom,
                how,
            )));
            loom::stop_exploring();
            reach::<SHIPS>(HAS_ASKED);
            cx.end_thread(WELL.into())
        });
        let how = WaitOptions::from_arg(WUNTRACED).expect("a good one");
        let (whom, by) = (Whom::One(stops), Nth::FIRST);
        reach::<SHIPS>(SLEEPS_SOON);
        let first = loop {
            match its
                .member()
                .waits(&mut cx.at, &cx.me, Wants { whom, how, by })
            {
                Ok(got) => break got,
                Err(_) => {
                    assert!(cx.me.word().take_attention() != Alerts::NONE, "a signal");
                    wait_for::<SHIPS>(HAS_ASKED)
                }
            }
        };
        // The signal may have come behind the stop's news.
        cx.me.word().take_attention();
        let Got::Child(who, did, _) = first else {
            panic!("a child stops")
        };
        assert_eq!(
            (who, did),
            (stops, ChildDid::Stopped(STOP)),
            "whose child stops"
        );
        wait_for::<SHIPS>(HAS_ASKED);
        goes_on(cx, its, stops);
        let mut left = match HEARD.take().expect("it has asked") {
            Got::Child(who, did, _) => {
                assert_eq!((who, did), (ends, ENDS), "whom a wait means");
                vec![stops]
            }
            Got::NotYet => vec![ends, stops],
            Got::Nobody => panic!("the child is there until somebody hears of it"),
        };
        while !left.is_empty() {
            let (who, did) = hears(cx, its, 0);
            let place = left
                .iter()
                .position(|one| *one == who)
                .expect("one end for each");
            left.remove(place);
            assert_eq!(did, ENDS, "how a child ends")
        }
        leaves(cx, its)
    })
}
/// It leaves its family on a CPU of its own. What comes back has to stay until that one is through.
fn leaves_beside<const SHIPS: bool>(Leaves { now, rest }: Leaves) -> Box<dyn Any> {
    beside::<SHIPS>(move || now(&mut top().lend()));
    rest
}
/// The first thread takes the other one away, as `execve` does, and that one has sent the process a stop. It may take the signal before it goes, or
/// leave it to the first one. Either way the new program stands before its first instruction.
fn beside_an_execve<const SHIPS: bool>() {
    runs_with_threads::<SHIPS>(|cx, its| {
        let child: Program<_> = |cx, its| match its.calls_before() {
            0 => {
                has_another(cx, its, stops_the_process);
                wait_for::<SHIPS>(HAS_SENT);
                let sole = cx.narrow().expect("a stop ends no process");
                (its.member().signals).begin_again(
                    &mut cx.at,
                    its.called().nth(),
                    ThreadName::new(&[]),
                );
                cx.reopen(sole)
            }
            _ => works(cx),
        };
        stops_once(cx, its, child, |_, _| ())
    })
}
/// One of two threads stands. The other one is in `execve`, and takes it away. Before it comes off the count, SIGCONT comes from the parent. The process
/// goes on all this time, so the parent hears of that.
fn is_cut_short_in_an_execve<const SHIPS: bool>() {
    const RUNS: u32 = 1;
    const STANDS: u32 = 2;
    const IS_LEAVING: u32 = 3;
    const HAS_GONE_ON: u32 = 4;
    runs_with_threads::<SHIPS>(|cx, its| {
        LEAVES_AFTER.set(Some((IS_LEAVING, HAS_GONE_ON)));
        let child = its.forks(cx, |cx, its| match its.calls_before() {
            0 => {
                has_another(cx, its, |cx, its| {
                    reach::<SHIPS>(RUNS);
                    stops_itself(cx, its);
                    finds(cx, its, [Look::Stops, Look::HasToStand]);
                    reach::<SHIPS>(STANDS)
                });
                // Whoever hasn't begun by then would stand before its first step.
                wait_for::<SHIPS>(RUNS);
                wait_for::<SHIPS>(STANDS);
                let sole = cx.narrow().expect("a stop ends no process");
                let (signals, nth) = (&its.member().signals, its.called().nth());
                signals.begin_again(&mut cx.at, nth, ThreadName::new(&[]));
                cx.reopen(sole)
            }
            _ => leaves(cx, its),
        });
        runs_beside::<SHIPS>();
        wait_for::<SHIPS>(IS_LEAVING);
        let (whom, cont) = (Whom::One(child), Some(Signal::SIGCONT));
        let sent = (its.member()).send_to(&mut cx.at, whom, cont, To::Process);
        assert_eq!(sent, Ok(true), "the child is there");
        // Its end can't take the place of that before it has gone on.
        let first = hears(cx, its, WCONTINUED);
        reach::<SHIPS>(HAS_GONE_ON);
        assert_eq!(first, (child, ChildDid::WentOn), "what the parent hears");
        assert_eq!(hears(cx, its, 0), (child, ENDS), "what it hears then");
        leaves(cx, its)
    })
}
/// Its process gets the signal, and not only this thread.
fn stops_the_process<const SHIPS: bool>(cx: Cpu<'_, '_, SHIPS>, its: &Its<Loom<SHIPS>>) {
    match its.calls_before() {
        0 => {
            let itself = Whom::One(its.member().pid());
            let sent = (its.member()).send_to(&mut cx.at, itself, Some(STOP), To::Process);
            assert_eq!(sent, Ok(true), "it's there itself");
            reach::<SHIPS>(HAS_SENT)
        }
        _ => works(cx),
    }
}

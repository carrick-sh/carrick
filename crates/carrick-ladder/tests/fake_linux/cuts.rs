//! What a handler does to a call that sleeps: whether it runs, what the call answers, and what the program holds back meanwhile.
//! signal(7), "Interruption of system calls and library functions by signal handlers", and sigsuspend(2). `cuts` and `first_wait` in
//! `programs` ask real Linux.
//!
//! Each run of a handler writes a byte into a pipe of its own. So a test sees one that never ran, and one that ran twice.
use super::*;

pub(super) const PAUSE: u64 = 34;
pub(super) const RT_SIGSUSPEND: u64 = 130;
const SA_SIGINFO: u64 = 4;
/// The two sorts of handlers, for the messages.
pub(super) const SORTS: [(&str, u64); 2] =
    [("with SA_RESTART", SA_RESTART), ("without SA_RESTART", 0)];
pub(super) const HUP: Signal = Signal::SIGHUP;
const INT: Signal = Signal::SIGINT;
pub(super) const USR1: Signal = Signal::SIGUSR1;
const USR2: Signal = Signal::SIGUSR2;
const CHLD: Signal = Signal::SIGCHLD;
/// The handlers' pipe. Whoever has it opens it first.
const TOLD: u32 = 3;
const TELLS: u32 = 4;
/// Where a handler has another stack, and where the frame of one that runs there has what: see `handlers.rs`.
const ALT_AT: u32 = 0x1000_0000;
const ALT_LEN: u32 = 2 * PAGE as u32;
const FRAMES_MASK: u64 = ALT_AT as u64 + 6848 + 296;
const FRAMES_INFO: u64 = ALT_AT as u64 + 6840 + 312;
const MASK: u64 = OWN + 0x600;
const NEWS: u64 = OWN + 0x700;

pub(super) fn set(all: &[Signal]) -> u64 {
    all.iter().map(|one| 1 << (one.get() - 1)).sum()
}
pub(super) fn number(signal: Signal) -> u64 {
    signal.get().into()
}
impl Family {
    /// The handlers' pipe. Nobody ever waits for what is in it.
    pub(super) fn has_a_pipe_for_handlers(&mut self) {
        self.pipes(OWN, 0, [TOLD, TELLS]);
        never_waits(self, TOLD)
    }
    /// A handler that says that it ran, after `first`.
    pub(super) fn handler(&mut self, first: impl FnOnce(&mut Family)) -> Begin {
        let begins = self.here();
        first(self);
        self.moves(WRITE, [TELLS, 1], FAR, bytes(1));
        self.0.push(Step::Call([RT_SIGRETURN, 0, 0]));
        begins
    }
    /// So many have run since the last time.
    pub(super) fn heard_of(&mut self, handlers: usize) {
        let answer = match handlers {
            0 => Errno::EAGAIN.into(),
            some => bytes(some),
        };
        self.moves(READ, [TOLD, 64], FAR, answer)
    }
    pub(super) fn holds_back(&mut self, these: &[Signal]) {
        self.puts(&[set(these)]);
        self.does(hold_back(TAKES, 0))
    }
    /// It holds back these, and no others.
    pub(super) fn finds_held_back(&mut self, these: &[Signal]) {
        const ONLY_ASKS: u32 = 0;
        let place = u32::try_from(MASK).expect("half a register");
        self.does(hold_back(ONLY_ASKS, place));
        self.finds_at(MASK, set(these))
    }
    /// `rt_sigsuspend`, which holds back only these. A handler ends it.
    fn suspends(&mut self, these: &[Signal]) {
        self.puts(&[set(these)]);
        let answer = Errno::EINTR.into();
        self.asks([RT_SIGSUSPEND, TAKES.into(), SET.into()], answer)
    }
    /// So the next handler with `SA_ONSTACK` has its frame at a place that a test knows.
    fn has_another_stack(&mut self) {
        let len = with_a_fourth(ALT_LEN, PRIVATE | FIXED | ANONYMOUS);
        let at = UserVa::new(ALT_AT.into()).expect("a user address");
        self.asks([MMAP, with_a_third(ALT_AT, 3), len], at.into());
        self.puts(&[ALT_AT.into(), 0, ALT_LEN.into()]);
        self.does([SIGALTSTACK, TAKES.into(), 0])
    }
}

/// A process sleeps in a call whose mask holds SIGUSR1 back, and the process itself doesn't. It stops, SIGUSR1 comes, and it goes on. The call has ended with
/// the stop, so the handler of SIGUSR1 runs, and then the call is made again and sleeps on. SIGUSR2's handler ends it *(record:
/// `stopmatrix-edges`)*. That goes for `rt_sigsuspend`, and for `ppoll` with and without a time.
#[test]
fn a_stop_gives_a_signal_to_a_call_that_holds_it_back() {
    const USR1: Signal = Signal::SIGUSR1;
    const USR2: Signal = Signal::SIGUSR2;
    let its_mask = TAKES;
    let its_time = TAKES + 8;
    let ppoll = |time| {
        let list = with_a_third(0, time);
        [with_a_fifth(PPOLL, SET), list, with_a_fourth(0, its_mask)]
    };
    let calls = [
        [RT_SIGSUSPEND, its_mask.into(), SET.into()],
        ppoll(its_time),
        ppoll(0),
    ];
    alone(
        "cuts::a_stop_gives_a_signal_to_a_call_that_holds_it_back",
        || {
            let mut one = OneByOne::new();
            // One of the calls has a time of its own, and that mustn't pass before the parent has done its steps.
            one.host.stop_the_clock();
            for call in calls {
                let mut all = Family::new();
                let first = all.handler(|_| ());
                let second = all.handler_marks(HANDLED, 1);
                let child = all.here();
                all.puts(&[set(&[USR1]), 5, 0]);
                all.asks(call, Errno::EINTR.into());
                all.finds_at(HANDLED, 1);
                all.finds_held_back(&[]);
                all.ends();
                let begins = all.here();
                all.pipes(OWN, 0, [TOLD, TELLS]);
                all.catches(USR1, first, SA_RESTART, 0);
                all.catches(USR2, second, SA_RESTART, 0);
                all.forks(child, 2);
                all.comes_to(FIRST);
                all.does([KILL, 2, Signal::SIGSTOP.get().into()]);
                all.waits_for_a_stop(2, stopped_by(Signal::SIGSTOP));
                all.does([KILL, 2, USR1.get().into()]);
                all.does([KILL, 2, Signal::SIGCONT.get().into()]);
                // Its handler runs while the call goes on.
                all.moves(READ, [TOLD, 1], FAR, bytes(1));
                all.comes_to(SECOND);
                all.does([KILL, 2, USR2.get().into()]);
                all.waits_for_a_good_one(2);
                all.ends();
                let (last, _) = one.goes_through(&all, begins, &[FIRST, SECOND]);
                assert_eq!(last, EXITED, "how the parent ended, with {call:x?}")
            }
            stop(one.host)
        },
    )
}

/// This is how a shell waits. It holds SIGCHLD back, looks for a child that has ended, and sleeps in `rt_sigsuspend` until its handler has
/// run. It hears of the child whether that one ends before its sleep or in it, and holds SIGCHLD back again behind it.
///
/// `sleeps::a_child_ends_beside_a_sleep` in the models has every moment in between.
#[test]
fn a_child_ends_and_its_parent_wakes() {
    alone("cuts::a_child_ends_and_its_parent_wakes", || {
        let mut one = OneByOne::new();
        for (sort, flags) in SORTS {
            for ends_first in [true, false] {
                let mut all = Family::new();
                let handler = all.handler(|_| ());
                let child = all.here();
                if !ends_first {
                    all.comes_to(FIRST)
                }
                all.ends();
                let begins = all.here();
                all.has_a_pipe_for_handlers();
                all.catches(CHLD, handler, flags, 0);
                all.holds_back(&[CHLD]);
                all.forks(child, 2);
                if ends_first {
                    all.does(looks_at(2))
                }
                all.heard_of(0);
                all.suspends(&[]);
                all.heard_of(1);
                all.finds_held_back(&[CHLD]);
                all.waits_for_a_good_one(2);
                all.waits_for_nobody();
                all.heard_of(0);
                all.ends();
                let places: &[u64] = if ends_first { &[] } else { &[FIRST] };
                let (end, gaps) = one.goes_through(&all, begins, places);
                let when = if ends_first { "before" } else { "in" };
                let name = format!("{sort}, and the child ends {when} its parent's sleep");
                assert_eq!(end, EXITED, "{name}: how the parent ended");
                assert_eq!(gaps, Gaps::NONE, "{name}")
            }
        }
        stop(one.host)
    })
}
/// Its handler runs with what the sleep holds back and what the handler adds. Its frame has what the program held back before the sleep, and
/// behind the handler it holds that back again. Real Linux said so for this very row: `masks` in `cuts`.
#[test]
fn a_sleeps_mask_is_gone_behind_it() {
    let before = [HUP, USR1];
    let mut all = Family::new();
    let handler = all.handler(|all| {
        all.finds_at(FRAMES_MASK, set(&before));
        all.finds_held_back(&[INT, USR1, Signal::SIGTERM])
    });
    let begins = all.here();
    all.has_a_pipe_for_handlers();
    all.has_another_stack();
    all.catches(USR1, handler, SA_ONSTACK, set(&[Signal::SIGTERM]));
    all.holds_back(&before);
    all.does([KILL, 1, number(USR1)]);
    all.heard_of(0);
    all.suspends(&[INT]);
    all.heard_of(1);
    all.finds_held_back(&before);
    // And so it is the next time.
    all.does([KILL, 1, number(USR1)]);
    all.suspends(&[INT]);
    all.heard_of(1);
    all.finds_held_back(&before);
    all.ends();
    alone("cuts::a_sleeps_mask_is_gone_behind_it", || {
        assert_eq!(gaps_of(&all, begins), Gaps::NONE)
    })
}
/// Two signals wait, and the sleep lets both through. The frame of the first one has what the program held back before the sleep, and that of
/// the second one, which runs over it, what holds in the first handler. So each handler gives back what the one below it needs.
#[test]
fn two_handlers_end_one_sleep() {
    let before = [HUP, USR1, USR2];
    let in_the_first = [INT, USR1, Signal::SIGTERM];
    let mut all = Family::new();
    let first = all.handler(|all| {
        // The second one has run by now.
        all.finds_at(HANDLED, 2);
        all.finds_held_back(&in_the_first);
        all.0.push(Step::Store(HANDLED, 1))
    });
    let second = all.handler(|all| {
        all.finds_at(HANDLED, 0);
        all.finds_held_back(&[&in_the_first[..], &[USR2, Signal::SIGALRM]].concat());
        all.0.push(Step::Store(HANDLED, 2))
    });
    let begins = all.here();
    all.0.push(Step::Store(HANDLED, 0));
    all.has_a_pipe_for_handlers();
    all.catches(USR1, first, 0, set(&[Signal::SIGTERM]));
    all.catches(USR2, second, 0, set(&[Signal::SIGALRM]));
    all.holds_back(&before);
    all.does([KILL, 1, number(USR1)]);
    all.does([KILL, 1, number(USR2)]);
    all.suspends(&[INT]);
    all.finds_at(HANDLED, 1);
    all.heard_of(2);
    all.finds_held_back(&before);
    all.ends();
    alone("cuts::two_handlers_end_one_sleep", || {
        assert_eq!(gaps_of(&all, begins), Gaps::NONE)
    })
}
/// `rt_sigsuspend` and `pause` sleep on when a signal comes that does nothing, or one that they hold back, and also when a child ends of which
/// the program doesn't want to hear. Only a handler ends them. Its `SA_RESTART` changes nothing.
#[test]
fn only_a_handler_ends_a_sleep() {
    const IGNORE: u64 = 1;
    let (winch, urg) = (Signal::SIGWINCH, Signal::SIGURG);
    alone("cuts::only_a_handler_ends_a_sleep", || {
        let mut one = OneByOne::new();
        for (sort, flags) in SORTS {
            for call in ["rt_sigsuspend", "pause"] {
                let mut all = Family::new();
                let handler = all.handler(|_| ());
                let grandchild = all.here();
                all.comes_to(FIRST);
                all.ends();
                let sleeper = all.here();
                all.forks(grandchild, 3);
                if call == "pause" {
                    all.holds_back(&[HUP]);
                    all.asks([PAUSE, 0, 0], Errno::EINTR.into())
                } else {
                    // Behind this it holds nothing back any more, and SIGHUP ends it.
                    all.suspends(&[HUP])
                }
                all.ends();
                let begins = all.here();
                all.has_a_pipe_for_handlers();
                all.catches(USR1, handler, flags, 0);
                all.puts(&[IGNORE, 0, 0, 0]);
                all.does(action(USR2, TAKES, 0));
                all.forks(sleeper, 2);
                all.comes_to(SECOND);
                for nothing in [winch, urg, USR2, HUP] {
                    all.does([KILL, 2, number(nothing)])
                }
                all.comes_to(SECOND + 8);
                all.does([KILL, 2, number(USR1)]);
                all.waits_for_one_that(2, if call == "pause" { 0 } else { number(HUP) });
                all.heard_of(1);
                all.ends();
                let places = [FIRST, SECOND, SECOND + 8];
                let (end, gaps) = one.goes_through(&all, begins, &places);
                assert_eq!(end, EXITED, "{call}, {sort}: how the parent ended");
                assert_eq!(gaps, Gaps::NONE, "{call}, {sort}")
            }
        }
        stop(one.host)
    })
}
/// The length comes before the place, and neither of these errors changes what the program holds back.
#[test]
fn a_sleep_with_a_bad_mask() {
    const NOWHERE: u64 = 8;
    let mut all = Family::new();
    let begins = all.here();
    all.holds_back(&[HUP]);
    all.puts(&[0]);
    for (place, len, why) in [
        (NOWHERE, 7, Errno::EINVAL),
        (TAKES.into(), 16, Errno::EINVAL),
        (NOWHERE, 8, Errno::EFAULT),
        (0, 8, Errno::EFAULT),
    ] {
        all.asks([RT_SIGSUSPEND, place, len], why.into());
        all.finds_held_back(&[HUP])
    }
    all.ends();
    alone("cuts::a_sleep_with_a_bad_mask", || {
        assert_eq!(gaps_of(&all, begins), Gaps::NONE)
    })
}

/// How a call sleeps, and what ends its wait.
struct Sleeps {
    name: &'static str,
    /// Before the child is there, with a pipe at 5 and 6.
    first: fn(&mut Family),
    /// The call itself. It has nothing to say yet, so its answer depends on the handler's flags.
    call: [u64; 3],
    /// What it answers in the end.
    answer: Answer,
    /// The parent helps it, after the handler has run.
    helps: fn(&mut Family),
}
/// Whoever writes into the second pipe, and its reader.
pub(super) const OUT_OF: u32 = 5;
pub(super) const INTO: u32 = 6;
/// The sleeper's own child ends only once it has got a byte from the third pipe.
const LAST_OUT: u32 = 7;
const LAST_INTO: u32 = 8;
const WHOLE: u32 = FULL as u32;
const ONE_PAGE: u32 = PAGE as u32;
/// Every kind of wait that [`waits`](carrick_guest_linux) has, for something that another program does. `write` waits with nothing done.
fn all_sleeps() -> [Sleeps; 6] {
    let third = Answer::from(Pid::new(3).expect("a number"));
    let gives = |all: &mut Family| all.moves(WRITE, [INTO, 1], FAR, bytes(1));
    let ends_its_child = |all: &mut Family| all.moves(WRITE, [LAST_INTO, 1], FAR, bytes(1));
    let fills = |all: &mut Family| all.moves(WRITE, [INTO, WHOLE], FAR, bytes(FULL));
    let takes = |all: &mut Family| all.moves(READ, [OUT_OF, ONE_PAGE], FAR, bytes(PAGE));
    let nothing = |_: &mut Family| ();
    const LIST: u64 = OWN + 0x780;
    let sleeps = |name, first, call, answer, helps| Sleeps {
        name,
        first,
        call,
        answer,
        helps,
    };
    [
        sleeps(
            "read",
            nothing,
            [READ, with_a_third(OUT_OF, 1), FAR],
            bytes(1),
            gives,
        ),
        sleeps(
            "readv",
            |all| all.lists(LIST, &[(FAR, 1)]),
            [READV, with_a_third(OUT_OF, 1), LIST],
            bytes(1),
            gives,
        ),
        sleeps(
            "write",
            fills,
            [WRITE, with_a_third(INTO, ONE_PAGE), FAR],
            bytes(PAGE),
            takes,
        ),
        sleeps(
            "writev",
            |all| {
                all.moves(WRITE, [INTO, WHOLE], FAR, bytes(FULL));
                all.lists(LIST, &[(FAR, PAGE as u64)])
            },
            [WRITEV, with_a_third(INTO, 1), LIST],
            bytes(PAGE),
            takes,
        ),
        sleeps(
            "wait4",
            nothing,
            [WAIT4, ANY.into(), 0],
            third,
            ends_its_child,
        ),
        sleeps(
            "waitid",
            nothing,
            [WAITID, with_a_third(0, 0), with_a_fourth(0, 4)],
            ().into(),
            ends_its_child,
        ),
    ]
}
/// Every call that waits for another program, and has done nothing yet. A handler with `SA_RESTART` runs once, and the call goes on as if
/// nothing had been. Without it the call answers EINTR behind the handler, and made again by the program it does the same as ever.
///
/// In neither case is anything lost: the byte that comes later is there for whoever asks next.
#[test]
fn a_handler_decides_what_a_call_answers() {
    alone("cuts::a_handler_decides_what_a_call_answers", || {
        let mut one = OneByOne::new();
        for this in all_sleeps() {
            for (sort, flags) in SORTS {
                let mut all = Family::new();
                let handler = all.handler(|_| ());
                let grandchild = all.here();
                all.moves(READ, [LAST_OUT, 1], FAR, bytes(1));
                all.ends();
                let child = all.here();
                all.forks(grandchild, 3);
                if flags == 0 {
                    all.asks(this.call, Errno::EINTR.into());
                    all.heard_of(1)
                }
                all.asks(this.call, this.answer);
                all.heard_of(usize::from(flags != 0));
                all.ends();
                let begins = all.here();
                all.has_a_pipe_for_handlers();
                all.pipes(OWN, 0, [OUT_OF, INTO]);
                all.pipes(OWN, 0, [LAST_OUT, LAST_INTO]);
                (this.first)(&mut all);
                all.catches(USR1, handler, flags, 0);
                all.forks(child, 2);
                all.comes_to(FIRST);
                all.does([KILL, 2, number(USR1)]);
                all.comes_to(SECOND);
                (this.helps)(&mut all);
                all.waits_for_a_good_one(2);
                all.ends();
                let (end, gaps) = one.goes_through(&all, begins, &[FIRST, SECOND]);
                let name = this.name;
                assert_eq!(end, EXITED, "{name}, {sort}: how the parent ended");
                assert_eq!(gaps, Gaps::NONE, "{name}, {sort}")
            }
        }
        stop(one.host)
    })
}
/// What has gone in is the answer, whatever the handler's flags say: write(2). If that were lost, or the call were made again, the reader would
/// get it twice.
#[test]
fn a_part_that_is_done_is_the_answer() {
    alone("cuts::a_part_that_is_done_is_the_answer", || {
        let mut one = OneByOne::new();
        for (sort, flags) in SORTS {
            let mut all = Family::new();
            let handler = all.handler(|_| ());
            let child = all.here();
            all.moves(WRITE, [INTO, WHOLE + ONE_PAGE], FAR, bytes(FULL));
            all.heard_of(1);
            all.ends();
            let begins = all.here();
            all.has_a_pipe_for_handlers();
            all.pipes(OWN, 0, [OUT_OF, INTO]);
            all.catches(USR1, handler, flags, 0);
            all.forks(child, 2);
            all.comes_to(FIRST);
            all.does([KILL, 2, number(USR1)]);
            all.waits_for_a_good_one(2);
            all.asks([CLOSE, INTO.into(), 0], ().into());
            all.moves(READ, [OUT_OF, 2 * WHOLE], FAR, bytes(FULL));
            all.moves(READ, [OUT_OF, 1], FAR, bytes(0));
            all.ends();
            let (end, gaps) = one.goes_through(&all, begins, &[FIRST]);
            assert_eq!(end, EXITED, "{sort}: how the parent ended");
            assert_eq!(gaps, Gaps::NONE, "{sort}")
        }
        stop(one.host)
    })
}
/// There is one CPU, so a child can send its parent two signals before that one runs again. Their handlers want different things of the call
/// that sleeps, and the one that the thread takes first decides: the one with the lower number. The other one runs first all the same, because its
/// frame is on top. Real Linux said so: `two` in `cuts`.
#[test]
fn the_first_of_two_signals_decides() {
    alone("cuts::the_first_of_two_signals_decides", || {
        let mut one = OneByOne::on(linux_then(1));
        for (sort, [first, second]) in [
            ("only the first has SA_RESTART", [SA_RESTART, 0]),
            ("only the second has SA_RESTART", [0, SA_RESTART]),
        ] {
            let mut all = Family::new();
            let low = all.handler(|all| {
                all.finds_at(HANDLED, 2);
                all.0.push(Step::Store(HANDLED, 1))
            });
            let high = all.handler(|all| {
                all.finds_at(HANDLED, 0);
                all.0.push(Step::Store(HANDLED, 2))
            });
            let child = all.here();
            all.does([KILL, 1, number(USR1)]);
            all.does([KILL, 1, number(USR2)]);
            all.moves(READ, [LAST_OUT, 1], FAR, bytes(1));
            all.moves(WRITE, [INTO, 1], FAR, bytes(1));
            all.ends();
            // It stands in the queue for the CPU before its parent does. So the child brings the byte only once that one sleeps again.
            let brother = all.here();
            all.moves(WRITE, [LAST_INTO, 1], FAR, bytes(1));
            all.ends();
            let begins = all.here();
            all.0.push(Step::Store(HANDLED, 0));
            all.has_a_pipe_for_handlers();
            all.pipes(OWN, 0, [OUT_OF, INTO]);
            all.pipes(OWN, 0, [LAST_OUT, LAST_INTO]);
            all.catches(USR1, low, first, 0);
            all.catches(USR2, high, second, 0);
            alone_with_its_cpu(&mut all);
            all.forks(child, 2);
            all.forks(brother, 3);
            if first == 0 {
                all.moves(READ, [OUT_OF, 1], FAR, Errno::EINTR.into());
                all.heard_of(2)
            }
            all.moves(READ, [OUT_OF, 1], FAR, bytes(1));
            all.heard_of(if first == 0 { 0 } else { 2 });
            all.finds_at(HANDLED, 1);
            all.ends();
            let (end, gaps) = one.goes_through(&all, begins, &[FIRST]);
            assert_eq!(end, EXITED, "{sort}: how the parent ended");
            assert_eq!(gaps, Gaps::NONE, "{sort}")
        }
        stop(one.host)
    })
}
/// There is one CPU. A child sends its parent a signal, and then does what that one waits for, before that one runs again. So both are there, and
/// the call answers what it waited for. The handler runs behind it.
#[test]
fn what_is_there_wins_over_a_signal() {
    let second = Answer::from(Pid::new(2).expect("a number"));
    type Does = fn(&mut Family);
    let rows: [(_, Does, _, _); 3] = [
        (
            "a byte",
            |all| all.moves(WRITE, [INTO, 1], FAR, bytes(1)),
            [READ, with_a_third(OUT_OF, 1), FAR],
            bytes(1),
        ),
        ("a child", |_| (), [WAIT4, 2, 0], second),
        (
            "the last writer is gone",
            |all| all.asks([CLOSE, INTO.into(), 0], ().into()),
            [READ, with_a_third(OUT_OF, 1), FAR],
            bytes(0),
        ),
    ];
    alone("cuts::what_is_there_wins_over_a_signal", || {
        let mut one = OneByOne::on(linux_then(1));
        for (name, comes, call, answer) in rows {
            let mut all = Family::new();
            let handler = all.handler(|_| ());
            let child = all.here();
            all.does([KILL, 1, number(USR1)]);
            comes(&mut all);
            all.ends();
            let begins = all.here();
            all.has_a_pipe_for_handlers();
            all.pipes(OWN, 0, [OUT_OF, INTO]);
            all.catches(USR1, handler, 0, 0);
            alone_with_its_cpu(&mut all);
            all.forks(child, 2);
            if name == "the last writer is gone" {
                all.asks([CLOSE, INTO.into(), 0], ().into())
            }
            all.asks(call, answer);
            all.heard_of(1);
            all.ends();
            let (end, gaps) = one.goes_through(&all, begins, &[FIRST]);
            assert_eq!(end, EXITED, "{name}: how the parent ended");
            assert_eq!(gaps, Gaps::NONE, "{name}")
        }
        stop(one.host)
    })
}
/// A program has a handler for SIGCHLD and waits for its child. It gets the child, whatever the handler's flags say, and not EINTR, because the
/// child is there before its signal. The end of another child cuts the wait short.
#[test]
fn a_childs_own_signal_doesnt_cut_its_wait() {
    alone("cuts::a_childs_own_signal_doesnt_cut_its_wait", || {
        let mut one = OneByOne::new();
        for (sort, flags) in SORTS {
            let mut all = Family::new();
            let handler = all.handler(|_| ());
            let [first, second] = [FIRST, SECOND].map(|place| {
                let child = all.here();
                all.comes_to(place);
                all.ends();
                child
            });
            let begins = all.here();
            all.has_a_pipe_for_handlers();
            all.catches(CHLD, handler, flags, 0);
            all.forks(first, 2);
            all.forks(second, 3);
            if flags == 0 {
                all.asks([WAIT4, 3, 0], Errno::EINTR.into());
                all.heard_of(1)
            }
            all.waits_for_a_good_one(3);
            all.heard_of(if flags == 0 { 1 } else { 2 });
            all.waits_for_a_good_one(2);
            all.heard_of(0);
            all.waits_for_nobody();
            all.ends();
            let (end, gaps) = one.goes_through(&all, begins, &[FIRST, SECOND]);
            assert_eq!(end, EXITED, "{sort}: how the parent ended");
            assert_eq!(gaps, Gaps::NONE, "{sort}")
        }
        stop(one.host)
    })
}
/// How a child has ended, as `si_code` says it. Or somebody has sent the signal.
const EXITS: u64 = 1;
const IS_KILLED: u64 = 2;
const IS_SENT: u64 = 0;
/// `SI_TKILL`, -6.
const IS_SENT_TO_A_THREAD: u64 = 0xffff_fffa;
impl Family {
    /// A handler for SIGCHLD that brings its siginfo out through a pipe.
    fn brings_news(&mut self) -> Begin {
        self.handler(|all| {
            for n in 0..4 {
                all.0.push(Step::Load(FRAMES_INFO + 8 * n));
                all.0.push(Step::Call([
                    WRITE,
                    with_a_third(INTO, 8),
                    FRAMES_INFO + 8 * n,
                ]))
            }
        })
    }
    /// It has that handler, and holds SIGCHLD back.
    fn wants_news(&mut self, handler: Begin) {
        self.has_a_pipe_for_handlers();
        self.pipes(OWN, 0, [OUT_OF, INTO]);
        self.has_another_stack();
        self.catches(CHLD, handler, SA_ONSTACK | SA_SIGINFO, 0);
        self.holds_back(&[CHLD])
    }
    /// It lets one SIGCHLD through, and that says this.
    fn hears(&mut self, code: u64, child: u64, status: u64) {
        let word = |low: u64, high: u64| low | high << 32;
        self.suspends(&[]);
        self.heard_of(1);
        self.moves(READ, [OUT_OF, 64], NEWS, bytes(32));
        self.finds_at(NEWS, word(number(CHLD), 0));
        self.finds_at(NEWS + 8, word(code, 0));
        self.finds_at(NEWS + 16, word(child, 0));
        self.finds_at(NEWS + 24, word(status, 0))
    }
    /// A program has sent it, with `kill` or with `tkill`.
    fn hears_of_no_child(&mut self, code: u64, sender: u64) {
        self.hears(code, sender, 0)
    }
}
/// What a handler for SIGCHLD hears: which child has ended, and how. If two end while the program holds the signal back, there is one signal, and
/// it's about the first. A SIGCHLD that a program sends is about nobody. wait(2) and sigaction(2); `news` in `cuts` asks real Linux.
#[test]
fn a_handler_hears_which_child_has_ended() {
    let mut all = Family::new();
    let handler = all.brings_news();
    let exits = all.here();
    all.0.push(Step::Call([EXIT_GROUP, 5, 0]));
    let is_killed = all.here();
    all.does([KILL, 3, SIGTERM]);
    let sends = all.here();
    all.does([KILL, 1, number(CHLD)]);
    all.0.push(Step::Load(OWN));
    all.0.push(Step::Call([EXIT_GROUP, 6, 0]));
    let begins = all.here();
    all.wants_news(handler);
    all.forks(exits, 2);
    all.hears(EXITS, 2, 5);
    all.forks(is_killed, 3);
    all.does(looks_at(3));
    all.hears(IS_KILLED, 3, SIGTERM);
    // Two end before anybody hears of the first.
    for number in [4, 5] {
        all.forks(exits, number);
        all.does(looks_at(number))
    }
    all.hears(EXITS, 4, 5);
    // One is sent, and then its sender ends.
    all.forks(sends, 6);
    all.does(looks_at(6));
    all.hears_of_no_child(IS_SENT, 6);
    all.ends();
    alone("cuts::a_handler_hears_which_child_has_ended", || {
        assert_eq!(gaps_of(&all, begins), Gaps::NONE)
    })
}
/// A child has ended, and its signal waits. Then a program sends SIGCHLD by hand, and that one tells of no child, in two cases: if the program has
/// ignored SIGCHLD in between, because then nothing waits any more, and if it sends it to the thread, because those come first.
/// `whose_child` asks real Linux.
#[test]
fn a_signal_by_hand_tells_of_no_child() {
    const TKILL: u64 = 200;
    const IGNORE: u64 = 1;
    let mut all = Family::new();
    let handler = all.brings_news();
    let exits = all.here();
    all.0.push(Step::Call([EXIT_GROUP, 5, 0]));
    let ignores = all.here();
    all.wants_news(handler);
    all.forks(exits, 2);
    all.does(looks_at(2));
    all.puts(&[IGNORE, 0, 0, 0]);
    all.does(action(CHLD, TAKES, 0));
    all.catches(CHLD, handler, SA_ONSTACK | SA_SIGINFO, 0);
    all.does([KILL, 1, number(CHLD)]);
    all.hears_of_no_child(IS_SENT, 1);
    all.ends();
    let to_the_thread = all.here();
    all.wants_news(handler);
    all.forks(exits, 2);
    all.does(looks_at(2));
    all.does([TKILL, 1, number(CHLD)]);
    all.hears_of_no_child(IS_SENT_TO_A_THREAD, 1);
    all.hears(EXITS, 2, 5);
    all.ends();
    alone("cuts::a_signal_by_hand_tells_of_no_child", || {
        let mut one = OneByOne::on(linux_then(1));
        for (what, begins) in [
            ("it has ignored SIGCHLD in between", ignores),
            ("it sends SIGCHLD to the thread", to_the_thread),
        ] {
            let (end, gaps) = one.goes_through(&all, begins, &[]);
            assert_eq!(end, EXITED, "{what}: how the parent ended");
            assert_eq!(gaps, Gaps::NONE, "{what}")
        }
        stop(one.host)
    })
}

#[test]
fn a_woken_thread_says_running_in_proc_syscall() {
    const FILE: u32 = 7;
    let run = |one: &mut OneByOne, name: &[u8], wakes: bool, len: usize| {
        let mut all = Family::new();
        let child = all.here();
        all.moves(WRITE, [6, 1], FAR + 0x800, bytes(1));
        all.moves(READ, [3, 1], FAR + 0x800, bytes(1));
        all.ends();
        let begins = all.here();
        all.pipes(OWN, 0, [3, 4]);
        all.pipes(OWN, 0, [5, 6]);
        alone_with_its_cpu(&mut all);
        all.forks(child, 2);
        all.moves(READ, [5, 1], FAR + 0x800, bytes(1));
        all.asks(
            [257, with_a_third(-100_i32 as u32, 0), FAR],
            Fd::new(FILE.into()).expect("small").into(),
        );
        if wakes {
            all.moves(WRITE, [4, 1], FAR + 0x800, bytes(1));
        }
        all.moves(READ, [FILE, 512], FAR + 0x900, bytes(len));
        all.ends();
        one.ran += 1;
        let ran = one.ran;
        one.host.hold(FIRST);
        launch_linux(
            &mut one.host,
            ran,
            [0; 3],
            &program_with(name, &all.0, begins.0),
        );
        one.slow.serve(&mut one.host, |_, _| ());
        one.host.let_go(FIRST);
        one.slow.serve(&mut one.host, |_, _| ());
        one.slow.news.last() == Some(&(ran, EXITED))
    };
    alone("cuts::a_woken_thread_says_running_in_proc_syscall", || {
        let mut one = OneByOne::on(linux_then(1));
        // Sleeping child is in `READ` (0) with a0=0x100000003, a1=0x80000800, a2..a5=0x0,
        // 12-hex-digit user sp (0x7fffffffff..), and 6-hex-digit pc (AT + step*Step::LEN): 65 bytes.
        const SLEEP_LINE: usize =
            "0 0x100000003 0x80000800 0x0 0x0 0x0 0x0 0x7fffffffff00 0x100000\n".len();
        assert!(
            run(&mut one, b"/proc/2/syscall\0", false, SLEEP_LINE),
            "sleeping child must report its exact {SLEEP_LINE}-byte syscall line"
        );
        assert!(
            run(&mut one, b"/proc/2/syscall\0", true, 8),
            "woken thread must say running before it gets a CPU"
        );
        stop(one.host)
    })
}

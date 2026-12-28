//! Short programs, each of which says what its calls promise. None knows of a place in the kernel.
use super::super::execs::with_another;
use super::super::threads::{FUTEX, NUMBER, PRIVATELY, TGKILL, futex};
use super::super::*;

const PIPE_AT: u64 = OWN + 0x600;
const BYTE: u64 = OWN + 0x700;
const SECONDS: u32 = NUMBER + 0x80;
const CLOEXEC: u32 = 0o2_000_000;
const POLL: u64 = 7;
const SIGCONT: u64 = 18;
impl Family {
    /// It sleeps until that thread has gone, if it hasn't yet.
    fn until_gone(&mut self, id: u32, number: u32) {
        self.0.push(Step::Call(futex(number, 0, id)));
        self.finds_at(number.into(), 0)
    }
    /// Whatever it answers.
    fn tries(&mut self, call: [u64; 3]) {
        self.0.push(Step::Call(call))
    }
    fn gets(&mut self, fd: u32, n: u32) {
        self.moves(READ, [fd, 1], BYTE, bytes(n as _))
    }
    fn no_sigpipe(&mut self) {
        self.puts(&[1, 0, 0, 0]);
        self.does(action(Signal::SIGPIPE, TAKES, 0))
    }
    fn closes_it(&mut self, fd: u64) {
        self.asks([CLOSE, fd, 0], ().into())
    }
}
/// prctl(2), PR_SET_PDEATHSIG: a child hears of the end of the thread that made it. So once that thread is gone, the child has the signal.
pub(super) fn a_child_hears_that_its_maker_has_gone() -> LinuxLaunch {
    const SET_PDEATHSIG: u64 = 1;
    const USR1: u64 = Signal::SIGUSR1.get() as u64;
    const READY: u64 = OWN + 0x600;
    const GONE: u64 = OWN + 0x608;
    let mut all = Family::new();
    let is_still_there = all.here();
    all.ends();
    let child = all.here();
    all.puts(&[1 << (USR1 - 1)]);
    all.does(hold_back(TAKES, 0));
    all.asks([PRCTL, SET_PDEATHSIG, USR1], ().into());
    all.moves(WRITE, [4, 1], AT, bytes(1));
    all.moves(READ, [5, 1], OWN + 0x700, bytes(1));
    all.does([RT_SIGPENDING, GIVES.into(), SET.into()]);
    all.finds_at(GIVES.into(), 1 << (USR1 - 1));
    all.ends();
    let maker = all.here();
    all.forks(child, 3);
    all.moves(READ, [3, 1], OWN + 0x700, bytes(1));
    all.leaves();
    let begins = all.here();
    all.pipes(READY, 0, [3, 4]);
    all.pipes(GONE, 0, [5, 6]);
    all.adds_on_stack(maker, 2, NUMBER, FAR as u32 + 0x800);
    all.0.push(Step::Call(futex(NUMBER, 0, 2)));
    all.finds_at(NUMBER.into(), 0);
    all.0.push(Step::Call([TGKILL, with_a_third(1, 0), 2]));
    let (back, n) = (
        all.here().0 - is_still_there.0,
        Answer::from(Errno::ESRCH).register(),
    );
    all.0.push(Step::Until { back, n });
    all.moves(WRITE, [6, 1], AT, bytes(1));
    all.waits_for_a_good_one(3);
    all.ends();
    program(&all.0, begins.0)
}
/// fork(2): the child is a copy of its parent. A thread writes a word and then installs a handler that needs it. A child that has the handler
/// has the word too.
pub(super) fn a_child_has_what_its_handler_needs() -> LinuxLaunch {
    const WORD: u64 = OWN + 0x600;
    let mut all = Family::new();
    let handler = all.handler_marks(OWN + 0x608, 1);
    let has_the_handler = all.here();
    all.finds_at(WORD, 1);
    all.ends();
    let child = all.here();
    all.does(action(Signal::SIGUSR1, 0, GIVES));
    all.0.push(Step::Load(GIVES.into()));
    all.back(has_the_handler, 0);
    all.ends();
    let other = all.here();
    all.0.push(Step::Store(WORD, 1));
    all.catches(Signal::SIGUSR1, handler, 0, 0);
    all.leaves();
    let begins = all.here();
    all.0.push(Step::Store(WORD, 0));
    all.adds(other, 2, NUMBER);
    all.forks(child, 3);
    all.waits_for_a_good_one(3);
    all.ends();
    program(&all.0, begins.0)
}
/// signal(7) and fork(2): a signal with a handler comes while its process forks. The handler runs once, and there is one child.
pub(super) fn a_fork_beside_a_signal() -> LinuxLaunch {
    const RAN: u64 = OWN + 0x600;
    let mut all = Family::new();
    let handler = all.handler_marks(RAN, 1);
    let child = all.here();
    all.ends();
    let other = all.here();
    all.does([KILL, 1, Signal::SIGUSR1.get().into()]);
    all.ends();
    let begins = all.here();
    all.catches(Signal::SIGUSR1, handler, SA_RESTART, 0);
    all.forks(other, 2);
    all.forks(child, 3);
    all.waits_for_a_good_one(2);
    all.waits_for_a_good_one(3);
    all.finds_at(RAN, 1);
    all.waits_for_nobody();
    all.ends();
    program(&all.0, begins.0)
}
/// futex(2): FUTEX_WAKE_OP is one step for others that use one of its two words. So it wakes who sleeps at the second one, also if somebody
/// moves the sleeper to the first one: before that it's here, and after that there.
pub(super) fn a_wake_at_two_words_beside_a_move() -> LinuxLaunch {
    const REQUEUE: u32 = 3;
    const WAKE_OP: u32 = 5;
    const ONE: u32 = GIVES + 0x40;
    const TWO: u32 = GIVES + 0x48;
    const ITS: u32 = NUMBER + 0x80;
    const ANOTHERS: u32 = NUMBER + 0x88;
    const COMES: u32 = GIVES + 0x50;
    let both = |first: u32, what: u32, n: u32, m: u32, second: u32| {
        let what = with_a_fourth(what | PRIVATELY, m);
        [with_a_fifth(FUTEX, second), with_a_third(first, n), what]
    };
    let mut all = Family::new();
    let sleeper = all.here();
    all.0.push(Step::Store(COMES.into(), 1));
    all.0.push(Step::Call(futex(COMES, PRIVATELY | 1, 1)));
    // It sleeps, or the number has changed. Either is fine.
    all.0.push(Step::Call(futex(TWO, PRIVATELY, 5)));
    all.leaves();
    let mover = all.here();
    all.0.push(Step::Call(both(TWO, REQUEUE, 0, 1, ONE)));
    all.leaves();
    let begins = all.here();
    all.0.push(Step::Store(TWO.into(), 5));
    all.adds(sleeper, 2, ITS);
    all.0.push(Step::Call(futex(COMES, PRIVATELY, 0)));
    all.adds(mover, 3, ANOTHERS);
    all.0.push(Step::Store(TWO.into(), 0));
    all.0.push(Step::Call(both(ONE, WAKE_OP, 1, 1, TWO)));
    for (id, number) in [(2, ITS), (3, ANOTHERS)] {
        all.0.push(Step::Call(futex(number, 0, id)))
    }
    all.finds_at(ITS.into(), 0);
    all.finds_at(ANOTHERS.into(), 0);
    all.ends();
    program(&all.0, begins.0)
}
/// setpgid(2) and wait(2): a child has ended. One thread moves it to a group of its own, and another one waits for it. The wait finds it, and the
/// move either works or says ESRCH.
pub(super) fn a_new_group_beside_a_wait() -> LinuxLaunch {
    let mut all = Family::new();
    let child = all.here();
    all.ends();
    let other = all.here();
    all.waits(2, 2);
    all.leaves();
    let begins = all.here();
    all.forks(child, 2);
    all.does(looks_at(2));
    all.adds(other, 3, NUMBER);
    all.0.push(Step::Call([SETPGID, 2, 0]));
    all.0.push(Step::Call(futex(NUMBER, 0, 3)));
    all.finds_at(NUMBER.into(), 0);
    all.waits_for_nobody();
    all.ends();
    program(&all.0, begins.0)
}
/// signal(7): SIGCONT and a signal that stops take each other back. A process holds both back, and one of its threads leaves while they
/// come. The later one waits for the process then, and the earlier one doesn't.
pub(super) fn a_go_and_a_stop_beside_a_thread_that_leaves() -> LinuxLaunch {
    let tstp: u64 = Signal::SIGTSTP.get().into();
    let mut all = Family::new();
    let leaves = all.here();
    all.leaves();
    let child = all.here();
    all.puts(&[1 << (tstp - 1) | 1 << (SIGCONT - 1)]);
    all.does(hold_back(TAKES, 0));
    all.moves(WRITE, [4, 1], AT, bytes(1));
    all.adds(leaves, 3, NUMBER);
    all.moves(READ, [5, 1], BYTE, bytes(1));
    all.0.push(Step::Call(futex(NUMBER, 0, 3)));
    all.finds_at(NUMBER.into(), 0);
    all.does([RT_SIGPENDING, GIVES.into(), SET.into()]);
    all.finds_at(GIVES.into(), 1 << (tstp - 1));
    all.ends();
    let begins = all.here();
    all.pipes(PIPE_AT, 0, [3, 4]);
    all.pipes(PIPE_AT + 8, 0, [5, 6]);
    all.forks(child, 2);
    all.moves(READ, [3, 1], BYTE, bytes(1));
    all.does([KILL, 2, SIGCONT]);
    all.does([KILL, 2, tstp]);
    all.moves(WRITE, [6, 1], AT, bytes(1));
    all.waits_for_a_good_one(2);
    all.ends();
    program(&all.0, begins.0)
}
/// prctl(2), PR_SET_PDEATHSIG, for a whole process: once its parent has waited for it, its child has the signal.
pub(super) fn a_child_hears_of_its_parents_end() -> LinuxLaunch {
    const USR1: u64 = Signal::SIGUSR1.get() as u64;
    let mut all = Family::new();
    let child = all.here();
    all.puts(&[1 << (USR1 - 1)]);
    all.does(hold_back(TAKES, 0));
    all.asks([PRCTL, 1, USR1], ().into());
    all.moves(WRITE, [4, 1], AT, bytes(1));
    all.moves(READ, [5, 1], BYTE, bytes(1));
    all.does([RT_SIGPENDING, GIVES.into(), SET.into()]);
    all.finds_at(GIVES.into(), 1 << (USR1 - 1));
    all.ends();
    let parent = all.here();
    all.forks(child, 3);
    all.moves(READ, [3, 1], BYTE, bytes(1));
    all.ends();
    let begins = all.here();
    all.pipes(PIPE_AT, 0, [3, 4]);
    all.pipes(PIPE_AT + 8, 0, [5, 6]);
    all.forks(parent, 2);
    all.waits_for_a_good_one(2);
    all.moves(WRITE, [6, 1], AT, bytes(1));
    all.waits_for_a_good_one(3);
    all.ends();
    program(&all.0, begins.0)
}
/// execve(2) and exit_group(2): one thread becomes another program, and its sibling ends the process with 7. The parent hears either of the
/// 7 or of the other program's 0. Nobody has the pipe any more then.
pub(super) fn an_exec_beside_an_end() -> LinuxLaunch {
    let mut other = Family::new();
    let other_begins = other.here();
    other.ends();
    let mut all = Family::new();
    let is_seven = all.here();
    all.finds_at(OWN, u64::MAX << 32 | 7 << 8);
    all.waits_for_nobody();
    all.ends();
    let ends = all.here();
    all.0.push(Step::Call([EXIT_GROUP, 7, 0]));
    let child = all.here();
    all.adds(ends, 3, NUMBER);
    all.asks([EXECVE, FAR, 0], ().into());
    let begins = all.here();
    all.pipes(PIPE_AT, 0, [3, 4]);
    all.forks(child, 2);
    all.asks([CLOSE, 4, 0], ().into());
    all.moves(READ, [3, 1], BYTE, bytes(0));
    all.0.push(Step::Store(OWN, u64::MAX << 32));
    all.0.push(Step::Call([WAIT4, 2, OWN]));
    all.back(WRONG, 2);
    all.0.push(Step::Load(OWN));
    let (back, n) = (all.here().0 - is_seven.0, u64::MAX << 32);
    all.0.push(Step::Until { back, n });
    all.waits_for_nobody();
    all.ends();
    with_another(&all, begins, &other, other_begins)
}
/// kill(2) for a group: its leader forks just then. Nobody of the group is left, so a pipe that all of them have has no writer any more.
pub(super) fn a_kill_for_a_group_beside_a_fork() -> LinuxLaunch {
    let mut all = Family::new();
    let sleeps = all.here();
    all.0.push(Step::Call([READ, with_a_third(5, 1), BYTE]));
    all.ends();
    let leader = all.here();
    all.does([SETPGID, 0, 0]);
    all.moves(WRITE, [4, 1], AT, bytes(1));
    all.forks(sleeps, 3);
    all.0.push(Step::Call([READ, with_a_third(5, 1), BYTE]));
    all.ends();
    let begins = all.here();
    all.pipes(PIPE_AT, 0, [3, 4]);
    all.pipes(PIPE_AT + 8, 0, [5, 6]);
    all.forks(leader, 2);
    all.asks([CLOSE, 4, 0], ().into());
    all.moves(READ, [3, 1], BYTE, bytes(1));
    all.does([KILL, ITS_GROUP, SIGKILL]);
    all.moves(READ, [3, 1], BYTE, bytes(0));
    all.waits_for_one_that(2, SIGKILL);
    all.ends();
    program(&all.0, begins.0)
}
/// A thread gives the only write end another number and closes both, while its process forks. The child ends. Then the pipe has no writer.
/// Another end, which nobody touches, still works in the end.
pub(super) fn a_dup_and_a_close_beside_a_fork() -> LinuxLaunch {
    let mut all = Family::new();
    let child = all.here();
    all.moves(WRITE, [6, 1], AT, bytes(1));
    all.ends();
    let other = all.here();
    all.tries([DUP, 4, 0]);
    all.back(WRONG, 7);
    all.closes_it(4);
    all.closes_it(7);
    all.leaves();
    let begins = all.here();
    all.pipes(PIPE_AT, 0, [3, 4]);
    all.pipes(PIPE_AT + 8, 0, [5, 6]);
    all.adds(other, 2, NUMBER);
    all.forks(child, 3);
    all.waits_for_a_good_one(3);
    all.until_gone(2, NUMBER);
    all.gets(3, 0);
    all.gets(5, 1);
    all.closes_it(6);
    all.gets(5, 0);
    all.ends();
    program(&all.0, begins.0)
}
/// The last writer writes a byte and closes. A reader gets the byte, and then the end.
pub(super) fn the_last_writer_goes_beside_a_read() -> LinuxLaunch {
    let mut all = Family::new();
    let other = all.here();
    all.moves(WRITE, [4, 1], AT, bytes(1));
    all.closes_it(4);
    all.leaves();
    let begins = all.here();
    all.pipes(PIPE_AT, 0, [3, 4]);
    all.adds(other, 2, NUMBER);
    all.gets(3, 1);
    all.gets(3, 0);
    all.until_gone(2, NUMBER);
    all.ends();
    program(&all.0, begins.0)
}
/// The last reader goes while a write is on its way, once with room in the pipe and once with none. The write ends, and the next one says EPIPE.
pub(super) fn the_last_reader_goes_beside_a_write() -> LinuxLaunch {
    let mut all = Family::new();
    let other = all.here();
    all.closes_it(3);
    all.closes_it(5);
    all.leaves();
    let begins = all.here();
    all.no_sigpipe();
    all.pipes(PIPE_AT, 0, [3, 4]);
    all.pipes(PIPE_AT + 8, 0, [5, 6]);
    all.adds(other, 2, NUMBER);
    all.tries([WRITE, with_a_third(4, 1), AT]);
    all.tries([WRITE, with_a_third(6, 70_000), FAR]);
    all.until_gone(2, NUMBER);
    for fd in [4, 6] {
        all.moves(WRITE, [fd, 1], AT, Errno::EPIPE.into())
    }
    all.ends();
    program(&all.0, begins.0)
}
/// A thread closes the read end that another one reads from, and then writes. Nobody sleeps for ever, and then there is no reader.
pub(super) fn a_close_beside_a_read_of_it() -> LinuxLaunch {
    let mut all = Family::new();
    let other = all.here();
    all.closes_it(3);
    all.tries([WRITE, with_a_third(4, 1), AT]);
    all.leaves();
    let begins = all.here();
    all.no_sigpipe();
    all.pipes(PIPE_AT, 0, [3, 4]);
    all.adds(other, 2, NUMBER);
    all.tries([READ, with_a_third(3, 1), BYTE]);
    all.until_gone(2, NUMBER);
    all.moves(WRITE, [4, 1], AT, Errno::EPIPE.into());
    all.ends();
    program(&all.0, begins.0)
}
/// dup3(2): a number changes from one pipe to another in one step. A byte written to that number meanwhile is in one of the two.
pub(super) fn another_file_beside_a_write() -> LinuxLaunch {
    let mut all = Family::new();
    let other = all.here();
    all.tries([DUP3, with_a_third(6, 0), 4]);
    all.back(WRONG, 4);
    all.leaves();
    let second = all.here();
    all.0.push(Step::Until {
        back: second.0,
        n: 0,
    });
    all.gets(5, 1);
    all.gets(5, 0);
    all.ends();
    let begins = all.here();
    all.pipes(PIPE_AT, 0, [3, 4]);
    all.pipes(PIPE_AT + 8, 0, [5, 6]);
    all.adds(other, 2, NUMBER);
    all.moves(WRITE, [4, 1], AT, bytes(1));
    all.until_gone(2, NUMBER);
    all.closes_it(4);
    all.closes_it(6);
    all.tries([READ, with_a_third(3, 1), BYTE]);
    all.back(second, 1);
    all.gets(3, 0);
    all.gets(5, 0);
    all.ends();
    program(&all.0, begins.0)
}
/// A thread opens, copies and closes while another one runs another program. That one has none of the numbers that close on exec.
pub(super) fn new_numbers_beside_an_exec() -> LinuxLaunch {
    let mut next = Family::new();
    let next_begins = next.here();
    for fd in [3, 4, 7] {
        next.asks([FCNTL, fd, 1], Errno::EBADF.into())
    }
    next.ends();
    let mut all = Family::new();
    let other = all.here();
    all.tries([DUP3, with_a_third(4, CLOEXEC), 7]);
    all.tries([CLOSE, 4, 0]);
    all.tries([DUP3, with_a_third(7, CLOEXEC), 4]);
    all.leaves();
    let child = all.here();
    all.adds(other, 3, NUMBER);
    all.asks([EXECVE, FAR, 0], ().into());
    let begins = all.here();
    all.pipes(PIPE_AT, CLOEXEC.into(), [3, 4]);
    all.forks(child, 2);
    all.closes_it(4);
    all.gets(3, 0);
    all.waits_for_a_good_one(2);
    all.ends();
    with_another(&all, begins, &next, next_begins)
}
/// Two threads of number 1 wait for anybody. Its child ends beside that, and leaves a child of its own. Each wait gets one of the two.
pub(super) fn a_parent_ends_beside_two_waits() -> LinuxLaunch {
    let mut all = Family::new();
    let grandchild = all.here();
    all.ends();
    let parent = all.here();
    all.forks(grandchild, 4);
    all.ends();
    let other = all.here();
    all.gets(3, 1);
    all.tries([WAIT4, ANY.into(), 0]);
    all.leaves();
    let begins = all.here();
    all.pipes(PIPE_AT, 0, [3, 4]);
    all.adds(other, 2, NUMBER);
    all.forks(parent, 3);
    all.moves(WRITE, [4, 1], AT, bytes(1));
    all.tries([WAIT4, ANY.into(), 0]);
    all.until_gone(2, NUMBER);
    all.waits_for_nobody();
    all.ends();
    program(&all.0, begins.0)
}
/// Two threads wait for the same child, and a third one kills it as it ends. One wait gets it, and the other says ECHILD.
pub(super) fn two_waits_for_one_child() -> LinuxLaunch {
    let mut all = Family::new();
    let child = all.here();
    all.ends();
    let is_gone = all.here();
    all.0.push(Step::Until {
        back: is_gone.0,
        n: Answer::from(Errno::ECHILD).register(),
    });
    all.leaves();
    let other = all.here();
    all.tries([WAIT4, 2, 0]);
    all.back(is_gone, 2);
    all.moves(WRITE, [4, 1], AT, bytes(1));
    all.leaves();
    let kills = all.here();
    all.tries([KILL, 2, SIGTERM]);
    all.leaves();
    let begins = all.here();
    all.pipes(PIPE_AT, 0, [3, 4]);
    all.forks(child, 2);
    all.adds(other, 3, NUMBER);
    all.adds(other, 4, SECONDS);
    all.adds(kills, 5, SECONDS + 8);
    for (id, number) in [(3, NUMBER), (4, SECONDS), (5, SECONDS + 8)] {
        all.until_gone(id, number)
    }
    all.moves(READ, [3, 2], BYTE, bytes(1));
    all.waits_for_nobody();
    all.ends();
    program(&all.0, begins.0)
}
/// A thread makes two children and leaves. Two others wait for anybody meanwhile, and one of the children moves to a group of its own.
pub(super) fn children_change_hands_beside_two_waits() -> LinuxLaunch {
    let mut all = Family::new();
    let child = all.here();
    all.ends();
    let maker = all.here();
    all.forks(child, 3);
    all.forks(child, 4);
    all.moves(WRITE, [4, 2], AT, bytes(2));
    all.leaves();
    let other = all.here();
    all.gets(3, 1);
    all.tries([WAIT4, ANY.into(), 0]);
    all.leaves();
    let begins = all.here();
    all.pipes(PIPE_AT, 0, [3, 4]);
    all.adds(maker, 2, NUMBER);
    all.moves(READ, [3, 1], BYTE, bytes(1));
    all.adds(other, 5, SECONDS);
    all.tries([SETPGID, 4, 0]);
    all.tries([WAIT4, ANY.into(), 0]);
    all.until_gone(5, SECONDS);
    all.until_gone(2, NUMBER);
    all.waits_for_nobody();
    all.ends();
    program(&all.0, begins.0)
}
/// poll(2) without a limit, while the last writer writes and goes: it finds something.
pub(super) fn a_poll_beside_the_last_writers_end() -> LinuxLaunch {
    let list = LIST as u32;
    let mut all = Family::new();
    let writes = all.here();
    all.moves(WRITE, [4, 1], AT, bytes(1));
    all.closes_it(4);
    all.leaves();
    let begins = all.here();
    all.pipes(PIPE_AT, 0, [3, 4]);
    all.0.push(Step::Store(LIST, 3 | IN << 32));
    all.adds(writes, 2, NUMBER);
    all.tries([POLL, with_a_third(list, u32::MAX), 1]);
    all.back(WRONG, 1);
    all.gets(3, 1);
    all.tries([POLL, with_a_third(list, u32::MAX), 1]);
    all.back(WRONG, 1);
    all.gets(3, 0);
    all.until_gone(2, NUMBER);
    all.ends();
    program(&all.0, begins.0)
}
/// A thread maps, writes and unmaps, while its process forks twice and writes. Each child has the word from before its fork.
pub(super) fn new_memory_beside_a_fork() -> LinuxLaunch {
    const THERE: u32 = 0x9000_0000;
    const WORD: u64 = OWN + 0x780;
    let mut all = Family::new();
    let first = all.here();
    all.finds_at(WORD, 1);
    all.0.push(Step::Store(WORD, 9));
    all.ends();
    let second = all.here();
    all.finds_at(WORD, 2);
    all.ends();
    let maps = all.here();
    for n in 0..3 {
        all.maps([THERE, 2 * PAGE as u32], 3, 0, true);
        all.0.push(Step::Store(THERE.into(), n));
        all.0.push(Step::Store(u64::from(THERE) + PAGE as u64, n));
        all.finds_at(THERE.into(), n);
        all.asks([MUNMAP, THERE.into(), 2 * PAGE as u64], ().into())
    }
    all.leaves();
    let begins = all.here();
    all.0.push(Step::Store(WORD, 1));
    all.adds(maps, 2, NUMBER);
    all.forks(first, 3);
    all.0.push(Step::Store(WORD, 2));
    all.forks(second, 4);
    all.0.push(Step::Store(WORD, 3));
    all.waits_for_a_good_one(4);
    all.waits_for_a_good_one(3);
    all.finds_at(WORD, 3);
    all.until_gone(2, NUMBER);
    all.ends();
    program(&all.0, begins.0)
}
/// dup3(2) looks at the old number and gives its file to the new one in one step. Two threads do it crosswise. Whoever comes first has both
/// numbers on its own pipe, and the other one changes nothing any more. So one pipe gets both bytes.
pub(super) fn two_numbers_crosswise() -> LinuxLaunch {
    let mut all = Family::new();
    let other = all.here();
    all.tries([DUP3, with_a_third(4, 0), 6]);
    all.back(WRONG, 6);
    all.leaves();
    let second = all.here();
    all.0.push(Step::Until {
        back: second.0,
        n: 0,
    });
    all.moves(READ, [5, 3], BYTE, bytes(2));
    all.ends();
    let begins = all.here();
    all.pipes(PIPE_AT, 0, [3, 4]);
    all.pipes(PIPE_AT + 8, 0, [5, 6]);
    all.adds(other, 2, NUMBER);
    all.tries([DUP3, with_a_third(6, 0), 4]);
    all.back(WRONG, 4);
    all.until_gone(2, NUMBER);
    for fd in [4, 6] {
        all.moves(WRITE, [fd, 1], AT, bytes(1));
        all.closes_it(fd.into())
    }
    all.tries([READ, with_a_third(3, 3), BYTE]);
    all.back(second, 2);
    all.gets(5, 0);
    all.ends();
    program(&all.0, begins.0)
}
/// fork(2): a child has the numbers of one moment. A thread gives a file a low number and then closes its high one. So each child has it at
/// one of the two. There are so many numbers between them that the kernel doesn't copy all at once.
pub(super) fn a_file_moves_beside_a_fork() -> LinuxLaunch {
    const HIGH: u32 = 90;
    let is_open = |fd: u32| [FCNTL, fd.into(), 1];
    let mut all = Family::new();
    let is_high = all.here();
    all.asks(is_open(HIGH), CloseOnExec(false).into());
    all.ends();
    let child = all.here();
    all.tries(is_open(4));
    let n = Answer::from(CloseOnExec(false)).register();
    let back = all.here().0 - is_high.0;
    all.0.push(Step::Until { back, n });
    all.ends();
    let other = all.here();
    all.tries([DUP3, with_a_third(HIGH, 0), 4]);
    all.back(WRONG, 4);
    all.closes_it(HIGH.into());
    all.leaves();
    let begins = all.here();
    all.pipes(PIPE_AT, 0, [3, 4]);
    all.fills(5, 68);
    all.tries([DUP3, with_a_third(4, 0), HIGH.into()]);
    all.back(WRONG, HIGH);
    all.closes_it(4);
    all.adds(other, 2, NUMBER);
    all.forks(child, 3);
    all.waits_for_a_good_one(3);
    all.until_gone(2, NUMBER);
    all.ends();
    program(&all.0, begins.0)
}
/// kill(2) for a group reaches everybody in it. The leader ends just then, and number 1 gets its children, who are in the group all the
/// time. There are so many that the kernel doesn't hand all of them over at once. Somebody else has made them for the leader.
pub(super) fn a_kill_for_a_group_whose_leader_ends() -> LinuxLaunch {
    const SET_CHILD_SUBREAPER: u64 = 36;
    let children = 4..21;
    let mut all = Family::new();
    let sleeps = all.here();
    all.tries([READ, with_a_third(5, 1), BYTE]);
    all.ends();
    let maker = all.here();
    for number in children.clone() {
        all.forks(sleeps, number)
    }
    all.ends();
    let leader = all.here();
    all.does([SETPGID, 0, 0]);
    all.asks([PRCTL, SET_CHILD_SUBREAPER, 1], ().into());
    all.forks(maker, 3);
    all.waits_for_a_good_one(3);
    all.moves(WRITE, [4, 1], AT, bytes(1));
    all.ends();
    let begins = all.here();
    all.pipes(PIPE_AT, 0, [3, 4]);
    all.pipes(PIPE_AT + 8, 0, [5, 6]);
    all.forks(leader, 2);
    all.gets(3, 1);
    all.does([KILL, ITS_GROUP, SIGKILL]);
    all.waits(2, 2);
    for number in children {
        all.waits_for_one_that(number, SIGKILL)
    }
    all.waits_for_nobody();
    all.ends();
    program(&all.0, begins.0)
}

//! Several threads in one process: how they come and go, and what a wait finds at a number in their memory. `programs/two_threads.rs` asks
//! real Linux. Here a test holds a thread wherever it wants, so each order happens each time.
use super::*;

const EXIT: u64 = 60;
const GETPGID: u64 = 121;
const GETSID: u64 = 124;
const GETTID: u64 = 186;
const TKILL: u64 = 200;
const FUTEX: u64 = 202;
const SET_TID_ADDRESS: u64 = 218;
const TGKILL: u64 = 234;
/// What pthread_create(3) shares: the memory, the folders, the descriptors, the actions, and the process.
const A_THREAD: u32 = 0x1_0f00;
const ITS_OWN_POINTER: u32 = 0x8_0000;
/// Operations of futex(2), and the flag for a number that only this process means.
const WAIT: u32 = 0;
const WAKE: u32 = 1;
const PRIVATELY: u32 = 128;
pub(super) const THIRD: u64 = SECOND + 8;
pub(super) const FOURTH: u64 = THIRD + 8;
pub(super) const FIFTH: u64 = FOURTH + 8;
pub(super) const SIXTH: u64 = FIFTH + 8;
pub(super) const SEVENTH: u64 = SIXTH + 8;
pub(super) const EIGHTH: u64 = SEVENTH + 8;
/// Where a second thread's number goes, and later the 0.
pub(super) const NUMBER: u32 = GIVES;
/// A number that threads sleep at, and one beside it.
const WORD: u32 = GIVES + 0x40;
const BESIDE: u32 = WORD + 8;

fn futex(number: u32, operation: u32, value: u32) -> [u64; 3] {
    let time = 0;
    [
        FUTEX,
        with_a_third(number, value),
        with_a_fourth(operation, time),
    ]
}
/// The maker hears the new one's number, and the kernel puts it there. Once the thread has gone there is a 0.
fn thread(flags: u32, number: u32, pointer: u32) -> [u64; 3] {
    let flags = A_THREAD | TELLS_PARENT | CLEARS | flags;
    // On the fake CPU nobody uses the stack.
    let stack = 0;
    [
        with_a_fifth(CLONE, pointer),
        with_a_third(flags, number),
        with_a_fourth(stack, number),
    ]
}
/// If a `clone` makes a thread: where its number goes.
pub(super) fn number_of([_, flags, _]: &[u64; 3]) -> Option<u32> {
    let is_a_thread = *flags & u64::from(A_THREAD) == u64::from(A_THREAD);
    is_a_thread.then_some((*flags >> 32) as u32)
}
/// It had this one.
pub(super) fn sleeps_until_its_gone(number: u32, had: u64) -> [u64; 3] {
    futex(number, WAIT, had as u32)
}
/// So often a `clone` that makes a thread needs memory: for its number, for what Linux knows of it, its vector state, its place in the
/// process, and its record. Its stack comes last.
pub(super) const PLACES: u32 = 5;
/// As for a [fork](super::HAS_ITS_OWN).
pub(super) const HAS_ITS_OWN: u64 = 0;
fn so_many(woken: u32) -> Answer {
    ByteCount::capped(woken as usize).into()
}
impl Family {
    /// Another thread, which gets this number.
    pub(super) fn adds(&mut self, does: Begin, id: u32, number: u32) {
        self.0.push(Step::Call(thread(0, number, 0)));
        self.back(does, id)
    }
    /// It sleeps until that thread has gone. It hasn't yet.
    pub(super) fn joins(&mut self, id: u32, number: u32) {
        self.does(futex(number, WAIT, id))
    }
    /// Only this thread goes.
    pub(super) fn leaves(&mut self) {
        self.0.push(Step::Call([EXIT, 0, 0]))
    }
}
/// The maker is held on its way to the word where the new thread's number goes, and nobody comes to the thread's first place, though a CPU
/// is free. So the thread finds its number at its first look. It has a thread pointer of its own, and the maker's stays as it was. Once it has
/// left, its maker wakes.
#[test]
fn a_thread_has_what_its_maker_gives_it() {
    const OURS: u64 = 0x1234_5000;
    const ITS: u32 = 0x1678_9000;
    let mut all = Family::new();
    let keeps = |all: &mut Family, pointer| {
        all.0.push(Step::Kept);
        let back = all.here().0 - WRONG.0;
        all.0.push(Step::Until { back, n: pointer })
    };
    let second = all.here();
    all.comes_to(FIRST);
    all.finds_at(NUMBER.into(), 2);
    keeps(&mut all, ITS.into());
    all.is_told(GETTID, 2);
    all.is_told(GETPID, 1);
    all.leaves();
    let begins = all.here();
    all.0.push(Step::Keep(OURS));
    all.0.push(Step::Call(thread(ITS_OWN_POINTER, NUMBER, ITS)));
    all.back(second, 2);
    keeps(&mut all, OURS);
    all.is_told(GETTID, 1);
    all.joins(2, NUMBER);
    all.finds_at(NUMBER.into(), 0);
    all.ends();
    alone("threads::a_thread_has_what_its_maker_gives_it", || {
        let (mut host, mut slow) = (linux_with(2), Slow::new(PAGE));
        for at in [NUMBER.into(), FIRST] {
            host.hold(at)
        }
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        let held: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
        let want = [u64::from(NUMBER)];
        assert_eq!(held, want, "a thread runs before its number is there");
        host.let_go(NUMBER.into());
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, FIRST);
        host.let_go(FIRST);
        slow.serve(&mut host, |_, _| ());
        let last = slow.news.last();
        assert_eq!(last, Some(&(1, EXITED)), "how the first thread ended");
        stop(host)
    })
}
/// While a thread is there, its number stands for its process, and only a call that wants a process or a leader says no: credentials(7). It is
/// still there while the thread clears the word, and has gone after that.
#[test]
fn a_threads_number_goes_last() {
    let there: [([u64; 3], Answer); 4] = [
        ([KILL, 2, 0], ().into()),
        ([TGKILL, with_a_third(1, 0), 2], ().into()),
        ([SETPGID, 2, 0], Errno::EINVAL.into()),
        ([WAIT4, 2, 0], Errno::ECHILD.into()),
    ];
    let mut all = Family::new();
    let second = all.here();
    all.leaves();
    let begins = all.here();
    all.adds(second, 2, NUMBER);
    all.comes_to(FIRST);
    for (call, answer) in there {
        all.asks(call, answer)
    }
    all.comes_to(SECOND);
    all.comes_to(THIRD);
    all.finds_at(NUMBER.into(), 0);
    all.asks([KILL, 2, 0], Errno::ESRCH.into());
    all.asks([TGKILL, with_a_third(1, 0), 2], Errno::ESRCH.into());
    all.ends();
    alone("threads::a_threads_number_goes_last", || {
        let (mut host, mut slow) = (linux_with(2), Slow::new(PAGE));
        for at in [FIRST, SECOND, THIRD] {
            host.hold(at)
        }
        // The maker comes there first, with the number.
        let word = NUMBER.into();
        host.hold(word);
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, word);
        host.let_one_pass(word);
        slow.serve(&mut host, |_, _| ());
        let mut held: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
        held.sort();
        assert_eq!(held, [word, FIRST], "the second thread clears its word");
        for place in [FIRST, SECOND, word, THIRD] {
            host.let_go(place);
            slow.serve(&mut host, |_, _| ())
        }
        let last = slow.news.last();
        assert_eq!(last, Some(&(1, EXITED)), "who has the thread's number");
        stop(host)
    })
}
/// sigaltstack(2): a new thread has none, and its maker keeps its own.
#[test]
fn a_new_thread_has_no_other_stack() {
    const DISABLED: u64 = 2;
    const LEN: u64 = 8192;
    let mut all = Family::new();
    let looks = |all: &mut Family, flags| {
        all.does([SIGALTSTACK, 0, TAKES.into()]);
        all.finds_at(u64::from(TAKES) + 8, flags)
    };
    let second = all.here();
    all.0.push(Step::Store(u64::from(TAKES) + 8, 7));
    looks(&mut all, DISABLED);
    all.leaves();
    let begins = all.here();
    all.puts(&[FAR, 0, LEN]);
    all.does([SIGALTSTACK, TAKES.into(), 0]);
    all.adds(second, 2, NUMBER);
    all.joins(2, NUMBER);
    all.0.push(Step::Store(u64::from(TAKES) + 8, 7));
    looks(&mut all, 0);
    all.ends();
    alone("threads::a_new_thread_has_no_other_stack", || {
        assert_eq!(
            // The new one waits for the only CPU until its maker sleeps.
            OneByOne::on(linux_then(1)).gaps_and_stops(&all, begins),
            Gaps::NONE,
            "nothing here is unwritten"
        )
    })
}
impl OneByOne {
    fn gaps_and_stops(mut self, all: &Family, begins: Begin) -> Gaps {
        let gaps = self.gaps_of(all, begins);
        stop(self.host);
        gaps
    }
}

/// Two threads sleep at one number. A wake finds nobody at another one, and nobody if only one of the two sides says that the number is this
/// process's own. Asked for 0, it wakes one: futex(2) leaves that open, and Linux does so *(record: `futex`)*. In the end it says how many there
/// were, and not how many it might have woken.
#[test]
fn a_wake_finds_whom_it_means() {
    alone("threads::a_wake_finds_whom_it_means", || {
        let mut one = OneByOne::new();
        for ours in [0, PRIVATELY] {
            let other = ours ^ PRIVATELY;
            let mut all = Family::new();
            let sleeper = all.here();
            all.does(futex(WORD, WAIT | ours, 0));
            all.leaves();
            let begins = all.here();
            all.0.push(Step::Store(WORD.into(), 0));
            for id in [2, 3] {
                all.adds(sleeper, id, NUMBER + 8 * id)
            }
            all.comes_to(FIRST);
            for (number, how, most, woken) in [
                (BESIDE, ours, 1, 0),
                (WORD, other, 1, 0),
                (WORD, ours, 0, 1),
                (WORD, ours, 5, 1),
                (WORD, ours, 5, 0),
            ] {
                all.asks(futex(number, WAKE | how, most), so_many(woken))
            }
            all.ends();
            let (end, gaps) = one.goes_through(&all, begins, &[FIRST]);
            assert_eq!(end, EXITED, "whom a wake finds, with {ours}");
            assert_eq!(gaps, Gaps::NONE, "nothing here is unwritten");
        }
        stop(one.host)
    })
}
/// On one CPU a thread looks at a number and falls asleep, and only then its maker runs. That changes the number and finds a sleeper. If the
/// thread had looked before it takes the lock, somebody could come in between.
#[test]
fn nobody_comes_between_the_look_and_the_sleep() {
    let mut all = Family::new();
    let sleeper = all.here();
    all.does(futex(WORD, WAIT, 0));
    all.leaves();
    let begins = all.here();
    all.0.push(Step::Store(WORD.into(), 0));
    all.adds(sleeper, 2, NUMBER);
    all.does([SCHED_YIELD, 0, 0]);
    all.0.push(Step::Store(WORD.into(), 1));
    all.asks(futex(WORD, WAKE, 1), so_many(1));
    all.joins(2, NUMBER);
    all.ends();
    let name = "threads::nobody_comes_between_the_look_and_the_sleep";
    alone(name, || {
        let mut one = OneByOne::on(linux_then(1));
        let (end, _) = one.goes_through(&all, begins, &[]);
        assert_eq!(end, EXITED, "a wake has missed the sleeper");
        stop(one.host)
    })
}
/// If the number isn't the one that the caller expects, it hears EAGAIN and doesn't sleep. In a child nobody has touched the page yet, so the
/// CPU can't read it, and the kernel gets it first. EFAULT is only for a place where nothing is.
#[test]
fn a_sleeper_looks_at_the_number() {
    const NOWHERE: u32 = 8;
    let far = FAR as u32;
    let mut all = Family::new();
    let child = all.here();
    all.asks(futex(far, WAIT, 7), Errno::EAGAIN.into());
    all.asks(futex(NOWHERE, WAIT, 7), Errno::EFAULT.into());
    let ours = futex(NOWHERE, WAIT | PRIVATELY, 7);
    all.asks(ours, Errno::EFAULT.into());
    all.asks(futex(far + 2, WAIT, 7), Errno::EINVAL.into());
    all.ends();
    let begins = all.here();
    all.0.push(Step::Store(FAR, 8));
    all.forks(child, 2);
    all.waits_for_a_good_one(2);
    all.ends();
    alone("threads::a_sleeper_looks_at_the_number", || {
        assert_eq!(
            gaps_of(&all, begins),
            Gaps::NONE,
            "nothing here is unwritten"
        )
    })
}
/// The number changes and nobody wakes the sleeper, but a signal does. The call says EINTR, as the handler has no `SA_RESTART`: signal(7). It
/// has nothing to say about the number.
#[test]
fn a_signal_ends_a_sleep() {
    let usr1 = Signal::SIGUSR1;
    let mut all = Family::new();
    let handler = all.handler_marks(HANDLED, 1);
    let second = all.here();
    all.comes_to(FIRST);
    all.0.push(Step::Store(WORD.into(), 1));
    all.does([KILL, 1, usr1.get().into()]);
    all.leaves();
    let begins = all.here();
    all.0.push(Step::Store(WORD.into(), 0));
    all.0.push(Step::Store(HANDLED, 0));
    all.catches(usr1, handler, 0, 0);
    all.adds(second, 2, NUMBER);
    all.asks(futex(WORD, WAIT, 0), Errno::EINTR.into());
    all.finds_at(HANDLED, 1);
    all.ends();
    alone("threads::a_signal_ends_a_sleep", || {
        let mut one = OneByOne::new();
        let (end, _) = one.goes_through(&all, begins, &[FIRST]);
        assert_eq!(end, EXITED, "what a sleeper hears of a signal");
        stop(one.host)
    })
}
/// `set_tid_address(2)` says "if the thread is sharing memory with other threads". So a process with one thread leaves the word alone,
/// though others have the page. A child of `vfork` has its parent's memory, and clears it.
#[test]
fn only_a_shared_memory_hears_a_farewell() {
    const SHARED_PAGE: u32 = 0x3000_0000;
    let place = u64::from(SHARED_PAGE);
    let mut all = Family::new();
    let says_where = |all: &mut Family, id| {
        all.0.push(Step::Call([SET_TID_ADDRESS, place, 0]));
        all.back(WRONG, id);
        all.0.push(Step::Call([EXIT, 0, 0]))
    };
    let own = all.here();
    says_where(&mut all, 2);
    let lent = all.here();
    says_where(&mut all, 3);
    let begins = all.here();
    let there = UserVa::new(place).expect("a user address");
    let len = with_a_fourth(PAGE as u32, SHARED | FIXED | ANONYMOUS);
    all.asks([MMAP, with_a_third(SHARED_PAGE, 3), len], there.into());
    all.0.push(Step::Store(place, 5));
    all.forks(own, 2);
    all.waits_for_a_good_one(2);
    all.finds_at(place, 5);
    all.lends(VFORK, lent, 3);
    all.finds_at(place, 0);
    all.waits_for_a_good_one(3);
    all.ends();
    alone("threads::only_a_shared_memory_hears_a_farewell", || {
        let mut one = OneByOne::new();
        let (end, _) = one.goes_through(&all, begins, &[]);
        assert_eq!(end, EXITED, "whose word a farewell clears");
        stop(one.host)
    })
}
/// A thread leaves, and there is no memory for the page where it says so. Its sibling would sleep for ever, so the process is killed, as if
/// a program had written there.
#[test]
fn a_farewell_without_memory_ends_the_process() {
    // The child only ever reads there, so it has the page with its parent. A farewell is the first to write.
    let (word, is_there) = (FAR as u32, 0x0707_0707);
    let flags = (A_THREAD | CLEARS).into();
    let mut all = Family::new();
    let second = all.here();
    all.comes_to(SECOND);
    all.leaves();
    let child = all.here();
    all.comes_to(FIRST);
    all.0
        .push(Step::Call([CLONE, flags, with_a_fourth(0, word)]));
    all.back(second, 3);
    all.joins(is_there, word);
    all.ends();
    let begins = all.here();
    all.forks(child, 2);
    all.waits_for_one_that(2, SIGKILL);
    all.ends();
    let name = "threads::a_farewell_without_memory_ends_the_process";
    alone(name, || {
        without_memory_from(SECOND, &program(&all.0, begins.0))
    })
}
/// There is no memory for a thread, at each place where `clone` needs some. It says ENOMEM each time, and the program goes on. Nothing is left
/// of the thread that never was, its number included.
#[test]
fn a_clone_without_memory_is_refused() {
    let mut all = Family::new();
    let second = all.here();
    all.leaves();
    let begins = all.here();
    all.adds(second, 2, NUMBER);
    // Whoever tries all the places has waited for each thread that came of it.
    all.finds_at(NUMBER.into(), 0);
    all.ends();
    alone("threads::a_clone_without_memory_is_refused", || {
        let (mut host, mut slow) = (short::<false>(), Slow::new(PAGE));
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        let last = slow.news.last();
        assert_eq!(last, Some(&(1, EXITED)), "how the first thread ended");
        stop(host)
    })
}
/// Each is counted, and nobody dies of it: the operations of futex(2) for locks that know their owner, its two newer calls, a thread with
/// folders of its own, and a program that wants to be another one, from a thread that isn't its first.
/// No mistake: checks that each unwritten thread call and flag answers ENOSYS and is counted.
#[test]
fn what_isnt_written_is_counted() {
    const FOLDERS: u32 = 0x200;
    /// Operations for locks that know their owner: LOCK_PI..=TRYLOCK_PI, WAIT_REQUEUE_PI..=LOCK_PI2.
    const OF_AN_OWNER: [u32; 6] = [6, 7, 8, 11, 12, 13];
    const FUTEX_WAITV: u64 = 449;
    const FUTEX_WAIT: u64 = 455;
    let own_folders = [CLONE, u64::from(A_THREAD & !FOLDERS), with_a_fourth(0, 0)];
    let mut all = Family::new();
    let second = all.here();
    all.asks([EXECVE, FAR, 0], Errno::ENOSYS.into());
    all.leaves();
    let begins = all.here();
    let mut unwritten = 1;
    let newer = [FUTEX_WAITV, FUTEX_WAIT].map(|call| [call, WORD.into(), 1]);
    for call in [own_folders]
        .into_iter()
        .chain(newer)
        .chain(OF_AN_OWNER.into_iter().map(|other| futex(WORD, other, 0)))
    {
        all.asks(call, Errno::ENOSYS.into());
        unwritten += 1
    }
    all.adds(second, 2, NUMBER);
    all.joins(2, NUMBER);
    all.ends();
    let first = file(b"/other\0", &all.0, begins.0);
    let other = File {
        path: c"/other",
        ..File::unnamed(&first)
    };
    let file = linux_files(Features::default(), &[File::unnamed(&first), other]);
    alone("threads::what_isnt_written_is_counted", || {
        let (mut host, mut slow) = (linux_then(1), Slow::new(PAGE));
        launch_linux(&mut host, 1, [0; 3], &file);
        slow.serve(&mut host, |_, _| ());
        let last = slow.news.last();
        assert_eq!(last, Some(&(1, EXITED)), "how the first thread ended");
        let counted = host.counts()[Count::UnknownCall as usize];
        assert_eq!(counted, unwritten, "what is counted");
        stop(host)
    })
}
/// A process has one mask for all its threads until 4.8. So only one of them can sleep with another one, and the next is told that
/// nobody has written that. The first one sleeps on.
#[test]
fn only_one_thread_sleeps_with_a_mask() {
    let a_sleep = [cuts::RT_SIGSUSPEND, TAKES.into(), SET.into()];
    let mut all = Family::new();
    let second = all.here();
    all.does(a_sleep);
    let begins = all.here();
    all.0.push(Step::Store(TAKES.into(), 0));
    all.adds(second, 2, NUMBER);
    all.does([SCHED_YIELD, 0, 0]);
    all.asks(a_sleep, Errno::ENOSYS.into());
    all.ends();
    alone("threads::only_one_thread_sleeps_with_a_mask", || {
        let (mut host, mut slow) = (linux_then(1), Slow::new(PAGE));
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        let last = slow.news.last();
        assert_eq!(last, Some(&(1, EXITED)), "how the first thread ended");
        let counted = host.counts()[Count::UnknownCall as usize];
        assert_eq!(counted, 1, "what is counted");
        stop(host)
    })
}
/// A second thread sleeps in `rt_sigsuspend`, and the first one calls `execve`. The new program keeps the mask from before that sleep,
/// and its own `rt_sigsuspend` works.
#[test]
fn an_exec_clears_a_siblings_temporary_mask() {
    let bit = |signal: Signal| 1u64 << (signal.get() - 1);
    let hup = Signal::SIGHUP;
    let int = Signal::SIGINT;
    let a_sleep = [cuts::RT_SIGSUSPEND, TAKES.into(), SET.into()];
    let mut old = Family::new();
    let second = old.here();
    old.puts(&[bit(int)]);
    old.does(a_sleep);
    let begins = old.here();
    old.puts(&[bit(hup)]);
    old.does(hold_back(TAKES, 0));
    old.adds(second, 2, NUMBER);
    old.does([SCHED_YIELD, 0, 0]);
    old.does([EXECVE, FAR, 0]);

    let mut next = Family::new();
    let handler = next.here();
    next.does([RT_SIGRETURN, 0, 0]);
    let starts = next.here();
    next.does(hold_back(0, GIVES));
    next.finds_at(GIVES.into(), bit(hup));
    next.catches(hup, handler, 0, 0);
    next.does([KILL, 1, u64::from(hup.get())]);
    next.puts(&[0]);
    next.asks(a_sleep, Errno::EINTR.into());
    next.does(hold_back(0, GIVES));
    next.finds_at(GIVES.into(), bit(hup));
    next.ends();

    let first = file(b"/other\0", &old.0, begins.0);
    let other = file(b"", &next.0, starts.0);
    let other = File {
        path: c"/other",
        ..File::unnamed(&other)
    };
    let image = linux_files(Features::default(), &[File::unnamed(&first), other]);
    alone("threads::an_exec_clears_a_siblings_temporary_mask", || {
        let (mut host, mut slow) = (linux_then(1), Slow::new(PAGE));
        launch_linux(&mut host, 1, [0; 3], &image);
        slow.serve(&mut host, |_, _| ());
        let last = slow.news.last();
        assert_eq!(last, Some(&(1, EXITED)), "how the new program ended");
        let counted = host.counts()[Count::UnknownCall as usize];
        assert_eq!(counted, 0, "nothing here is unwritten");
        stop(host)
    })
}
/// `FUTEX_WAIT_BITSET` sleeps like `FUTEX_WAIT` when all bits are set, with `FUTEX_CLOCK_REALTIME` or without, and private or not.
/// A zero mask is EINVAL, and an expired time is ETIMEDOUT.
/// No mistake: exercises `FUTEX_WAIT_BITSET` with and without `FUTEX_CLOCK_REALTIME` and `FUTEX_PRIVATE_FLAG`.
#[test]
fn a_wait_with_all_bits_sleeps_and_wakes() {
    const WAIT_BITSET: u32 = 9;
    const CLOCK_REALTIME: u32 = 256;
    let wait_all = |number: u32, op: u32, expected: u32, time: u32| {
        [
            carrick_ladder::hosted::with_all_sixth(FUTEX),
            with_a_third(number, expected),
            with_a_fourth(op, time),
        ]
    };
    let mut all = Family::new();
    let cases = [
        (WAIT_BITSET, WAKE),
        (WAIT_BITSET | PRIVATELY, WAKE | PRIVATELY),
        (WAIT_BITSET | CLOCK_REALTIME, WAKE),
        (WAIT_BITSET | PRIVATELY | CLOCK_REALTIME, WAKE | PRIVATELY),
    ];
    let mut workers = Vec::new();
    for (wait_op, _) in cases {
        let start = all.here();
        all.does(wait_all(WORD, wait_op, 0, 0));
        all.leaves();
        workers.push(start);
    }
    let begins = all.here();
    all.0.push(Step::Store(WORD.into(), 0));
    for (id, ((wait_op, wake_op), start)) in (2u32..).zip(cases.into_iter().zip(workers)) {
        all.adds(start, id, NUMBER);
        all.does([SCHED_YIELD, 0, 0]);
        all.asks(futex(WORD, wake_op, 1), so_many(1));
        all.does(wait_all(NUMBER, WAIT_BITSET | CLOCK_REALTIME, id, 0));
        all.finds_at(NUMBER.into(), 0);
        // Zero bits is EINVAL, and a time of 0 is already over.
        all.asks(wait_all(WORD, wait_op, 0, TAKES), Errno::ETIMEDOUT.into());
        all.asks(futex(WORD, wait_op, 0), Errno::EINVAL.into());
    }
    all.ends();
    alone("threads::a_wait_with_all_bits_sleeps_and_wakes", || {
        let (mut host, mut slow) = (linux_then(1), Slow::new(PAGE));
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        let last = slow.news.last();
        assert_eq!(last, Some(&(1, EXITED)), "how the first thread ended");
        let counted = host.counts()[Count::UnknownCall as usize];
        assert_eq!(counted, 0, "nothing here is unwritten");
        stop(host)
    })
}
/// A second thread's number names its process for `kill`, `tkill`, `tgkill` (with the right process), `getpgid`, `getsid`,
/// `prlimit64`, `get_robust_list` (including non-dumpable self vs another process), and `sched_getaffinity`. For `setpgid` it is
/// `EINVAL` (even when the process is not a session leader), and for `wait4` and `waitid` it is `ECHILD`. Once that thread leaves,
/// every one of those calls says `ESRCH` even while its process lives on.
#[test]
fn a_threads_number_names_its_process() {
    const CPUS: u32 = 3;
    const PR_SET_DUMPABLE: u64 = 4;
    const P_PID: u32 = 1;
    const WNOHANG: u32 = 1;
    const WEXITED: u32 = 4;
    const ROBUST: u64 = 0x5678;
    const AFFINITY_LEN: u64 = 8;
    // Separate from `NUMBER = GIVES`, so the child's thread-exit word never collides with `GIVES`.
    let out = GIVES + 0x80;
    let prlimit =
        |who: u32, new: u32| [PRLIMIT64, with_a_third(who, new), with_a_fourth(CORE, out)];
    let robust_list = |who: u32| [GET_ROBUST_LIST, with_a_third(who, out + 8), out.into()];
    let affinity = |who: u32| [SCHED_GETAFFINITY, with_a_third(who, out), AFFINITY_LEN];
    let pid_ans = |n: u32| Answer::from(Pid::new(n).expect("a pid"));
    let bytes_ans = Answer::from(ByteCount::capped(AFFINITY_LEN as usize));
    let mut all = Family::new();
    // Child's second thread (`tid = 3` of child process `pid = 2`).
    let second = all.here();
    all.comes_to(FIRST);
    // On Linux each thread has its own robust list (per-thread storage comes in L10 / 4.6); set the same list here too.
    all.does([SET_ROBUST_LIST, ROBUST, 24]);
    all.asks([SETPGID, 3, 0], Errno::EINVAL.into());
    all.does([SETPGID, 0, 0]);
    all.asks([GETPGID, 3, 0], pid_ans(2));
    all.asks([GETPGID, 0, 0], pid_ans(2));
    all.asks([GETSID, 3, 0], pid_ans(1));
    all.comes_to(FOURTH);
    // Child is non-dumpable now; own threads still read its robust list by either thread's number.
    for who in [2, 3] {
        all.does(robust_list(who));
        all.finds_at(out.into(), ROBUST);
        all.finds_at((out + 8).into(), 24);
    }
    all.comes_to(SEVENTH);
    all.leaves();

    // Child's first thread (`pid = 2`, `tid = 2`).
    let child = all.here();
    all.puts(&[3, 9]);
    all.does(prlimit(0, TAKES));
    all.does([SET_ROBUST_LIST, ROBUST, 24]);
    all.adds(second, 3, NUMBER);
    // While `tid = 3` is held at `FIRST`, child is still in pgid 1 (not a session leader).
    all.asks([SETPGID, 3, 0], Errno::EINVAL.into());
    all.asks([SETPGID, 0, 3], Errno::EPERM.into());
    all.asks([GETPGID, 3, 0], pid_ans(1));
    all.asks([GETSID, 3, 0], pid_ans(1));
    all.comes_to(THIRD);
    // Make child non-dumpable, then check own sibling's robust list.
    all.does([PRCTL, PR_SET_DUMPABLE, 0]);
    all.does(robust_list(3));
    all.finds_at(out.into(), ROBUST);
    all.finds_at((out + 8).into(), 24);
    all.comes_to(SIXTH);
    all.finds_at(NUMBER.into(), 0);
    all.ends();

    // Parent (`pid = 1`).
    let begins = all.here();
    all.forks(child, 2);
    all.comes_to(SECOND);
    // Child's `tid = 3` is alive, in pgid 2, dumpable = 1.
    all.asks([GETPGID, 3, 0], pid_ans(2));
    all.asks([GETSID, 3, 0], pid_ans(1));
    all.asks([SETPGID, 3, 0], Errno::EINVAL.into());
    all.asks([WAIT4, with_a_third(3, WNOHANG), 0], Errno::ECHILD.into());
    all.asks(
        [
            WAITID,
            with_a_third(P_PID, 0),
            with_a_fourth(3, WEXITED | WNOHANG),
        ],
        Errno::ECHILD.into(),
    );
    all.puts(&[4, 8]);
    all.does(prlimit(3, TAKES));
    all.finds_at(out.into(), 3);
    all.finds_at((out + 8).into(), 9);
    all.does(prlimit(2, 0));
    all.finds_at(out.into(), 4);
    all.finds_at((out + 8).into(), 8);
    all.does(robust_list(3));
    all.finds_at(out.into(), ROBUST);
    all.finds_at((out + 8).into(), 24);
    all.asks(affinity(3), bytes_ans);
    all.finds_at(out.into(), (1 << CPUS) - 1);
    all.does([KILL, 3, 0]);
    all.does([TKILL, 3, 0]);
    all.asks([TKILL, 3, 65], Errno::EINVAL.into());
    all.does([TGKILL, with_a_third(2, 0), 3]);
    all.asks([TGKILL, with_a_third(2, 65), 3], Errno::EINVAL.into());
    all.asks([TGKILL, with_a_third(3, 0), 3], Errno::ESRCH.into());
    all.asks([TGKILL, with_a_third(3, 65), 3], Errno::ESRCH.into());
    all.asks([TGKILL, with_a_third(3, 0), 2], Errno::ESRCH.into());
    all.asks([TGKILL, with_a_third(1, 0), 3], Errno::ESRCH.into());
    all.comes_to(FIFTH);
    // Child is now non-dumpable; parent hears EPERM for child's second thread.
    all.asks(robust_list(3), Errno::EPERM.into());
    all.comes_to(EIGHTH);
    // Child's `tid = 3` has exited while process 2 still lives; every call says ESRCH.
    for call in [
        [GETPGID, 3, 0],
        [GETSID, 3, 0],
        [SETPGID, 3, 0],
        prlimit(3, 0),
        robust_list(3),
        affinity(3),
        [KILL, 3, 0],
        [TKILL, 3, 0],
        [TKILL, 3, 65],
        [TGKILL, with_a_third(2, 0), 3],
    ] {
        all.asks(call, Errno::ESRCH.into());
    }
    all.waits_for_a_good_one(2);
    all.ends();

    alone("threads::a_threads_number_names_its_process", || {
        let order = [FIRST, SECOND, THIRD, FOURTH, FIFTH, SEVENTH, EIGHTH, SIXTH];
        let mut one = OneByOne::on(linux_with(CPUS));
        let (end, gaps) = one.goes_through(&all, begins, &order);
        assert_eq!(end, EXITED, "what a second thread's number names");
        assert_eq!(gaps, Gaps::NONE, "nothing here is unwritten");
        stop(one.host)
    })
}
/// `kill`, `tkill`, and `tgkill` with a child's second thread's number each end that process with the signal (`SLICE4.md` 4.8).
#[test]
fn a_signal_to_a_second_thread_ends_its_process() {
    alone(
        "threads::a_signal_to_a_second_thread_ends_its_process",
        || {
            let calls = [
                ("kill", [KILL, 3, SIGTERM]),
                ("tkill", [TKILL, 3, SIGTERM]),
                ("tgkill", [TGKILL, with_a_third(2, SIGTERM as u32), 3]),
            ];
            let mut one = OneByOne::on(linux_with(2));
            for (name, send_sig) in calls {
                let mut all = Family::new();
                let second = all.here();
                all.does(futex(WORD, WAIT, 0));
                all.leaves();
                let child = all.here();
                all.0.push(Step::Store(WORD.into(), 0));
                all.adds(second, 3, NUMBER);
                all.joins(3, NUMBER);
                all.ends();
                let begins = all.here();
                all.forks(child, 2);
                all.comes_to(FIRST);
                all.does(send_sig);
                all.waits_for_one_that(2, SIGTERM);
                all.ends();
                let (end, gaps) = one.goes_through(&all, begins, &[FIRST]);
                assert_eq!(end, EXITED, "{name} to a second thread ends its process");
                assert_eq!(gaps, Gaps::NONE, "nothing here is unwritten ({name})");
            }
            stop(one.host);
        },
    )
}
/// One CPU, clock stopped: two threads doing `N` `sched_yield`s each produce exactly `2 * N`
/// `Count::GaveWay` switches with 0 slice ends, and forcing `k` 3 ms slice ends during the loop
/// costs at most `k` give-ways (`2 * N - k <= GaveWay <= 2 * N`, `SliceEnd == k`).
///
/// No mistake: holds the exact `2 * N` yield cost and the `2 * N - SliceEnd <= GaveWay <= 2 * N`
/// bound used by `a_yield_costs_exactly_this` on real/soft CPUs.
#[test]
fn a_yield_costs_two_switches_and_each_slice_end_costs_at_most_one() {
    const N: u64 = 5;
    const SLICE: Ticks = Ticks(3 * FakeCpu::HZ / 1000);
    alone(
        "threads::a_yield_costs_two_switches_and_each_slice_end_costs_at_most_one",
        || {
            const HOLDS: [u64; 2] = [FIRST, FIRST + 16];
            let (mut host, mut slow) = (linux_then(1), Slow::new(PAGE));
            for (job, forced) in (1u32..).zip([0u64, 1, 2]) {
                let mut all = Family::new();
                let child = all.here();
                // Fault in the page containing HOLDS before the loop so HOLDS never page-fault there.
                all.0.push(Step::Load(SECOND));
                for round in 0..N {
                    if let Some(&at) = HOLDS.get(round as usize).filter(|_| round < forced) {
                        all.comes_to(at);
                    }
                    all.does([SCHED_YIELD, 0, 0]);
                }
                all.ends();
                let begins = all.here();
                all.0.push(Step::Load(SECOND));
                all.forks(child, 2);
                for _ in 0..N {
                    all.does([SCHED_YIELD, 0, 0]);
                }
                all.waits_for_a_good_one(2);
                all.ends();

                let before = host.counts();
                for &at in &HOLDS[..forced as usize] {
                    host.hold(at);
                }
                launch_linux(&mut host, job, [0; 3], &program(&all.0, begins.0));
                slow.serve(&mut host, |_, _| ());
                for &at in &HOLDS[..forced as usize] {
                    only_one_is_at(&host, at);
                    assert_eq!(host.ring_due(), 0, "no alarm due before SLICE");
                    host.time_passes(Ticks(SLICE.0 - 1));
                    assert_eq!(host.ring_due(), 0, "no alarm due at SLICE-1");
                    host.time_passes(Ticks(1));
                    assert_eq!(host.ring_due(), 1, "forced slice alarm due");
                    host.let_go(at);
                    slow.serve(&mut host, |_, _| ());
                }
                assert_eq!(slow.news.last(), Some(&(job, EXITED)), "parent exited");
                let after = host.counts();
                let gave = after[Count::GaveWay as usize] - before[Count::GaveWay as usize];
                let slices = after[Count::SliceEnd as usize] - before[Count::SliceEnd as usize];
                assert_eq!(slices, forced, "forced={forced}: SliceEnd");
                assert_eq!(
                    gave,
                    2 * N - forced,
                    "forced={forced}: expected 2*N - forced = {} GaveWay, got {gave}",
                    2 * N - forced
                );
                assert!(
                    gave <= 2 * N && gave + slices >= 2 * N,
                    "forced={forced}: bound violated (GaveWay={gave}, SliceEnd={slices})"
                );
            }
            stop(host);
        },
    )
}
/// A parent pins itself to CPU 0, forks a child, and reads the child's affinity with `sched_getaffinity`.
/// The answer is the child's mask (`1`, CPU 0 only), not all CPUs (`3`).
#[test]
fn a_childs_affinity_is_read_by_its_parent() {
    const SET_AFFINITY: u64 = 203;
    const GET_AFFINITY: u64 = 204;
    let mut all = Family::new();
    let child = all.here();
    all.comes_to(FIRST);
    all.ends();
    let begins = all.here();
    all.0.push(Step::Store(OWN, 1));
    all.asks([SET_AFFINITY, with_a_third(0, OWN as u32), 8], ().into());
    all.forks(child, 2);
    all.0.push(Step::Store(OWN, 0));
    all.0
        .push(Step::Call([GET_AFFINITY, with_a_third(0, OWN as u32), 8]));
    all.finds_at(OWN, 1);
    all.0.push(Step::Store(OWN, 0));
    all.0
        .push(Step::Call([GET_AFFINITY, with_a_third(2, OWN as u32), 8]));
    all.finds_at(OWN, 1);
    all.waits_for_a_good_one(2);
    all.ends();
    alone("threads::a_childs_affinity_is_read_by_its_parent", || {
        let (mut host, mut slow) = (linux_then(2), Slow::new(PAGE));
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how the parent ended");
        stop(host)
    })
}
/// One CPU, clock moved by hand: one thread yields just before its slice ends, beside one that computes.
/// Each turn gets a whole slice, so both threads receive comparable CPU time.
#[test]
fn each_turn_is_a_whole_slice() {
    const SLICE: u64 = 3 * FakeCpu::HZ / 1000;
    const COMPUTES: u64 = SECOND;
    const YIELDS: u64 = SECOND + 8;
    let mut all = Family::new();
    let child = all.here();
    all.comes_to(COMPUTES);
    all.0.push(Step::Until { back: 1, n: 1 });
    let begins = all.here();
    // Fault the page before fork so neither thread faults inside the loop.
    all.0.push(Step::Store(COMPUTES, 0));
    all.0.push(Step::Store(YIELDS, 0));
    all.forks(child, 2);
    all.comes_to(YIELDS);
    all.0.push(Step::Call([SCHED_YIELD, 0, 0]));
    all.0.push(Step::Until { back: 2, n: 1 });
    alone("threads::each_turn_is_a_whole_slice", || {
        let (mut host, mut slow) = (linux_then(1), Slow::new(PAGE));
        host.hold(COMPUTES);
        host.hold(YIELDS);
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        let mut time = [0u64; 2];
        let mut left = SLICE;
        for _ in 0..100 {
            let at = host.held()[0].1;
            let runs = if at == YIELDS {
                left.saturating_sub(SLICE / 100).max(1)
            } else {
                left.max(1)
            };
            host.time_passes(Ticks(runs));
            time[usize::from(at == YIELDS)] += runs;
            left = left.saturating_sub(runs);
            let rang = host.ring_due();
            let reset = rang != 0
                || left == 0
                || (at == COMPUTES && host.held().iter().any(|(_, p)| *p == COMPUTES));
            if reset {
                left = SLICE;
            }
            host.let_go(at);
            host.hold(at);
            slow.serve(&mut host, |_, _| ());
        }
        assert!(
            time[0] * 2 >= time[1] && time[1] * 2 >= time[0],
            "each turn gets a fair share: computes={} ticks, yields={} ticks (slice={SLICE})",
            time[0],
            time[1]
        );
        carrick_ladder::hosted::stop_beside(&mut host);
        host.let_go(COMPUTES);
        host.let_go(YIELDS);
        slow.serve(&mut host, |_, _| ());
        host.wait_for_the_end()
    })
}
/// One CPU, clock stopped: two processes pass a byte to and fro through pipes 200 times.
/// An alarm that rings earlier than needed stays, so the entire run writes at most one alarm.
#[test]
fn a_pipe_writes_no_extra_alarm() {
    const TIMES: u64 = 200;
    let mut all = Family::new();
    let child = all.here();
    all.0.push(Step::Call([READ, with_a_third(3, 1), OWN]));
    all.0.push(Step::Call([WRITE, with_a_third(6, 1), OWN]));
    all.0.push(Step::Repeat {
        back: 2,
        times: TIMES - 1,
    });
    all.ends();
    let begins = all.here();
    all.pipes(OWN, 0, [3, 4]);
    all.pipes(OWN, 0, [5, 6]);
    all.forks(child, 2);
    all.0.push(Step::Call([WRITE, with_a_third(4, 1), OWN]));
    all.0.push(Step::Call([READ, with_a_third(5, 1), OWN]));
    all.0.push(Step::Repeat {
        back: 2,
        times: TIMES - 1,
    });
    all.waits_for_a_good_one(2);
    all.ends();
    alone("threads::a_pipe_writes_no_extra_alarm", || {
        let (mut host, mut slow) = (linux_then(1), Slow::new(PAGE));
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(1, EXITED)));
        let alarms = host.counts()[Count::Alarm as usize];
        // One write to arm the slice alarm on fork, and one to clear it when the CPU goes idle;
        // zero writes across the 200 pipe rounds.
        assert!(
            alarms <= 2,
            "pipe rounds write at most two alarms (arm + idle disarm), got {alarms}"
        );
        stop(host)
    })
}
/// A second thread pins itself to CPU 0 while the first thread may use both CPUs.
/// The first thread asks `sched_getaffinity` for the sibling's TID and gets CPU 0 only,
/// while its own mask remains both CPUs.
#[test]
fn a_siblings_affinity_is_read_by_the_first_thread() {
    const SET_AFFINITY: u64 = 203;
    const GET_AFFINITY: u64 = 204;
    let mut all = Family::new();
    let sibling = all.here();
    all.0.push(Step::Store(OWN, 1));
    all.asks([SET_AFFINITY, with_a_third(0, OWN as u32), 8], ().into());
    all.moves(WRITE, [4, 1], OWN + 16, bytes(1));
    all.comes_to(FIRST);
    all.leaves();
    let begins = all.here();
    all.pipes(OWN + 24, 0, [3, 4]);
    all.adds(sibling, 2, NUMBER);
    all.moves(READ, [3, 1], OWN + 16, bytes(1));
    all.0.push(Step::Store(OWN + 8, 0));
    all.0.push(Step::Call([
        GET_AFFINITY,
        with_a_third(2, (OWN + 8) as u32),
        8,
    ]));
    all.finds_at(OWN + 8, 1);
    all.0.push(Step::Store(OWN + 8, 0));
    all.0.push(Step::Call([
        GET_AFFINITY,
        with_a_third(0, (OWN + 8) as u32),
        8,
    ]));
    all.finds_at(OWN + 8, 3);
    all.joins(2, NUMBER);
    all.ends();
    alone(
        "threads::a_siblings_affinity_is_read_by_the_first_thread",
        || {
            let (mut host, mut slow) = (linux_then(2), Slow::new(PAGE));
            host.hold(FIRST);
            launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
            slow.serve(&mut host, |_, _| ());
            only_one_is_at(&host, FIRST);
            host.let_go(FIRST);
            slow.serve(&mut host, |_, _| ());
            assert_eq!(
                slow.news.last(),
                Some(&(1, EXITED)),
                "how the process ended"
            );
            stop(host)
        },
    )
}
/// One CPU, clock stopped: a child with 1,000 open descriptors to a pipe's write end exits after
/// its slice is over while its parent waits for the CPU. The parent runs before the child finishes
/// closing all its descriptors, so a non-blocking read sees `EAGAIN` rather than EOF.
#[test]
fn an_ending_process_gives_way_to_a_waiter() {
    const SLICE: u64 = 3 * FakeCpu::HZ / 1000;
    let mut all = Family::new();
    let child = all.here();
    all.asks([CLOSE, 3, 0], ().into());
    all.asks([CLOSE, 5, 0], ().into());
    all.0.push(Step::Call([DUP, 4, 0]));
    all.0.push(Step::Repeat {
        back: 1,
        times: 999,
    });
    // Pre-fault the page containing THIRD before holding at THIRD.
    all.0.push(Step::Store(THIRD + 16, 0));
    // Wake the parent so it enters the run queue and arms the slice.
    all.moves(WRITE, [6, 1], OWN, bytes(1));
    all.comes_to(THIRD);
    all.ends();
    let begins = all.here();
    all.pipes(OWN, NONBLOCK.into(), [3, 4]);
    all.pipes(OWN, 0, [5, 6]);
    alone_with_its_cpu(&mut all);
    all.forks(child, 2);
    all.asks([CLOSE, 4, 0], ().into());
    all.asks([CLOSE, 6, 0], ().into());
    all.moves(READ, [5, 1], OWN, bytes(1));
    all.comes_to(SECOND);
    all.asks([READ, with_a_third(3, 1), OWN], Errno::EAGAIN.into());
    all.waits_for_a_good_one(2);
    all.ends();
    alone("threads::an_ending_process_gives_way_to_a_waiter", || {
        let (mut host, mut slow) = (linux_then(1), Slow::new(PAGE));
        host.hold(FIRST);
        host.hold(SECOND);
        host.hold(THIRD);
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, FIRST);
        host.let_go(FIRST);
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, THIRD);
        host.time_passes(Ticks(SLICE));
        host.let_go(THIRD);
        host.let_go(SECOND);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(
            slow.news.last(),
            Some(&(1, EXITED)),
            "the waiter ran before the end was over"
        );
        stop(host)
    })
}

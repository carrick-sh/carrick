//! `execve` beside other threads of its process, from the first one or from another: `SLICE4.md` 4.9. `programs/execve_threads.rs` and
//! `programs/execve_shared.rs` ask real Linux. Here a test holds a thread wherever it wants, so each order happens each time.
use super::polls::Which;
use super::sleeping::NANOSLEEP;
use super::threads::{
    A_THREAD, BESIDE, GETTID, NUMBER, PRIVATELY, SET_TID_ADDRESS, TGKILL, THIRD, WAIT, WORD, futex,
    thread,
};
use super::*;

/// The process that becomes another one, and its second thread.
const PROCESS: u32 = 2;
const ANOTHER: u32 = 3;
/// Who makes the call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum By {
    TheFirst,
    Another,
}
const BY_EACH: [By; 2] = [By::TheFirst, By::Another];

/// A container with this first program, which finds `other` under the name that is at [`FAR`].
pub(super) fn with_another(
    all: &Family,
    begins: Begin,
    other: &Family,
    other_begins: Begin,
) -> LinuxLaunch {
    beside_another(all, begins, &file(&[], &other.0, other_begins.0))
}
/// The same with this file as the other one.
pub(super) fn beside_another(all: &Family, begins: Begin, other: &[u8]) -> LinuxLaunch {
    let first = file(b"/other\0", &all.0, begins.0);
    let files = [
        File::unnamed(&first),
        File {
            path: c"/other",
            ..File::unnamed(other)
        },
    ];
    linux_files(Features::default(), &files)
}
/// Runs it. Before each of these places, everything happens that can happen, and nobody else is held then.
fn goes_by(host: &mut Host, job: u32, what: &LinuxLaunch, places: &[u64]) -> Option<(u32, News)> {
    let mut slow = Slow::new(PAGE);
    places.iter().for_each(|&at| host.hold(at));
    launch_linux(host, job, [0; 3], what);
    slow.serve(host, |_, _| ());
    for &at in places {
        only_one_is_at(host, at);
        host.let_go(at);
        slow.serve(host, |_, _| ())
    }
    slow.news.last().copied()
}
impl Family {
    /// It becomes the other program.
    pub(super) fn becomes_another(&mut self) {
        self.asks([EXECVE, FAR, 0], ().into())
    }
    /// Nobody in this process has this number.
    fn is_nobody(&mut self, process: u32, thread: u32) {
        let whom = [TGKILL, with_a_third(process, 0), thread.into()];
        self.asks(whom, Errno::ESRCH.into())
    }
}

/// Where a sibling sleeps while another thread calls `execve`.
#[derive(Clone, Copy, Debug)]
enum Sleeps {
    AtANumber,
    InARead,
    InAPoll,
    ForATime,
    /// Its child is held.
    InAWait,
    /// Its child has the memory, and is held. So the new program has a child that is still in the old memory.
    BehindItsChild,
}
const TIME: u32 = FAR as u32 + 0x800;
const GRANDCHILD: u32 = 4;
impl Sleeps {
    const ALL: [Sleeps; 6] = [
        Sleeps::AtANumber,
        Sleeps::InARead,
        Sleeps::InAPoll,
        Sleeps::ForATime,
        Sleeps::InAWait,
        Sleeps::BehindItsChild,
    ];
    fn has_a_child(self) -> bool {
        matches!(self, Sleeps::InAWait | Sleeps::BehindItsChild)
    }
    /// It never comes back from there.
    fn sleeps(self, all: &mut Family, grandchild: Begin) {
        match self {
            Sleeps::AtANumber => all.does(futex(WORD, WAIT | PRIVATELY, 0)),
            Sleeps::InARead => {
                all.pipes(OWN, 0, [3, 4]);
                all.does([READ, with_a_third(3, 1), OWN])
            }
            Sleeps::InAPoll => {
                all.pipes(OWN, 0, [3, 4]);
                all.sleeps_until(Which::Poll, 3, IN, IN)
            }
            Sleeps::ForATime => {
                all.0.push(Step::Store(TIME.into(), 1000));
                all.does([NANOSLEEP, TIME.into(), 0])
            }
            Sleeps::InAWait => {
                all.forks(grandchild, GRANDCHILD);
                all.does([WAIT4, GRANDCHILD.into(), 0])
            }
            Sleeps::BehindItsChild => all.lends(VFORK, grandchild, GRANDCHILD),
        }
        // Somebody has woken it.
        all.0.push(Step::Call([EXIT_GROUP, 9, 0]))
    }
}
/// A process with two threads. One sleeps, and the other one becomes another program. That has the process's number, whichever thread it was,
/// and nobody has the other number any more. Its parent hears nothing of all this but its end.
fn one_sleeps(how: Sleeps, by: By) -> LinuxLaunch {
    let mut other = Family::new();
    let other_begins = other.here();
    other.is_told(GETPID, PROCESS);
    other.is_told(GETTID, PROCESS);
    other.is_told(GETPPID, 1);
    other.is_nobody(PROCESS, ANOTHER);
    if how.has_a_child() {
        other.comes_to(SECOND);
        other.waits_for_a_good_one(GRANDCHILD)
    }
    other.waits_for_nobody();
    other.ends();

    let mut all = Family::new();
    let grandchild = all.here();
    all.comes_to(THIRD);
    all.ends();
    let execs = |all: &mut Family| {
        all.comes_to(FIRST);
        all.becomes_another()
    };
    let another = all.here();
    match by {
        By::TheFirst => how.sleeps(&mut all, grandchild),
        By::Another => execs(&mut all),
    }
    let process = all.here();
    all.adds(another, ANOTHER, NUMBER);
    match by {
        By::TheFirst => execs(&mut all),
        By::Another => how.sleeps(&mut all, grandchild),
    }
    let begins = all.here();
    all.forks(process, PROCESS);
    all.waits_for_a_good_one(PROCESS);
    all.waits_for_nobody();
    all.ends();
    with_another(&all, begins, &other, other_begins)
}
/// "All threads other than the calling thread are destroyed", execve(2), wherever they sleep.
#[test]
fn an_exec_waits_for_a_sibling_in_each_wait() {
    alone("execs::an_exec_waits_for_a_sibling_in_each_wait", || {
        // Its clock stands still, or a time that somebody waits for would keep the machine from being quiet.
        let mut host = linux_then(4);
        let each = BY_EACH.map(|by| Sleeps::ALL.map(|how| (how, by)));
        for (job, (how, by)) in (1..).zip(each.into_iter().flatten()) {
            let what = one_sleeps(how, by);
            let mut slow = Slow::new(PAGE);
            [FIRST, SECOND, THIRD]
                .into_iter()
                .for_each(|at| host.hold(at));
            launch_linux(&mut host, job, [0; 3], &what);
            slow.serve(&mut host, |_, _| ());
            let mut lets_go = |at| {
                host.let_go(at);
                slow.serve(&mut host, |_, _| ())
            };
            lets_go(FIRST);
            if how.has_a_child() {
                // The new program is there, and the child of the old one still is.
                lets_go(SECOND);
                lets_go(THIRD)
            }
            let last = slow.news.last();
            assert_eq!(
                last,
                Some(&(job, EXITED)),
                "a sibling sleeps, {how:?}, and an execve is made by {by:?}"
            )
        }
        stop(host)
    })
}
/// A child has its parent's memory, and says where its number is. It becomes another program, and there is a 0, because its parent still has
/// that memory. Whoever sleeps there hears of it. A child with a memory of its own leaves the word alone, though its parent has the page
/// too. So does Linux *(record: `execve_shared`)*.
#[test]
fn an_exec_says_farewell_to_whoever_has_the_memory() {
    const SHARED_PAGE: u32 = 0x3000_0000;
    let place = u64::from(SHARED_PAGE);
    let runs = |by: By| {
        let mut other = Family::new();
        let other_begins = other.here();
        other.ends();

        let mut all = Family::new();
        let becomes = |all: &mut Family| {
            all.0.push(Step::Call([SET_TID_ADDRESS, place, 0]));
            all.becomes_another()
        };
        let execs = all.here();
        becomes(&mut all);
        // The process's first thread sleeps, and another one makes the call.
        let has_another = |all: &mut Family, id| match by {
            By::TheFirst => becomes(all),
            By::Another => {
                all.adds(execs, id, NUMBER);
                all.does(futex(WORD, WAIT | PRIVATELY, 0))
            }
        };
        let own = all.here();
        has_another(&mut all, 3);
        let [sleeper, lent] = match by {
            By::TheFirst => [3, 4],
            By::Another => [4, 5],
        };
        let borrows = all.here();
        all.comes_to(FIRST);
        has_another(&mut all, lent + 1);
        let sleeps = all.here();
        all.does(futex(SHARED_PAGE, WAIT, 5));
        all.0.push(Step::Store(BESIDE.into(), 1));
        all.leaves();
        let begins = all.here();
        let there = UserVa::new(place).expect("a user address");
        let len = with_a_fourth(PAGE as u32, SHARED | FIXED | ANONYMOUS);
        all.asks([MMAP, with_a_third(SHARED_PAGE, 3), len], there.into());
        all.0.push(Step::Store(place, 5));
        all.forks(own, 2);
        all.waits_for_a_good_one(2);
        all.finds_at(place, 5);
        all.adds(sleeps, sleeper, NUMBER + 8);
        all.lends(VFORK, borrows, lent);
        if by == By::TheFirst {
            all.finds_at(place, 0)
        }
        // The loan goes back with the child's first thread, and another one says farewell only after that. So here the 0 may come later.
        all.computes_until(BESIDE.into(), 1);
        all.finds_at(place, 0);
        all.waits_for_a_good_one(lent);
        all.ends();
        with_another(&all, begins, &other, other_begins)
    };
    alone(
        "execs::an_exec_says_farewell_to_whoever_has_the_memory",
        || {
            let mut host = linux();
            for (job, by) in (1..).zip(BY_EACH) {
                let last = goes_by(&mut host, job, &runs(by), &[FIRST]);
                assert_eq!(last, Some((job, EXITED)), "whose word it clears, by {by:?}")
            }
            stop(host)
        },
    )
}
/// A child in its parent's memory says that its number is where nothing is, and becomes another program. Nobody can hear of that, and it's
/// no error: the new program runs.
#[test]
fn an_exec_with_a_bad_place_for_its_farewell() {
    const NOTHING: u64 = 0x3000_0000;
    let runs = |by: By| {
        let mut other = Family::new();
        let other_begins = other.here();
        other.ends();
        let mut all = Family::new();
        let becomes = |all: &mut Family| {
            all.0.push(Step::Call([SET_TID_ADDRESS, NOTHING, 0]));
            all.becomes_another()
        };
        let execs = all.here();
        becomes(&mut all);
        let borrows = all.here();
        match by {
            By::TheFirst => becomes(&mut all),
            By::Another => {
                all.adds(execs, ANOTHER, NUMBER);
                all.does(futex(WORD, WAIT | PRIVATELY, 0))
            }
        }
        let begins = all.here();
        all.lends(VFORK, borrows, PROCESS);
        all.waits_for_a_good_one(PROCESS);
        all.waits_for_nobody();
        all.ends();
        with_another(&all, begins, &other, other_begins)
    };
    alone("execs::an_exec_with_a_bad_place_for_its_farewell", || {
        let mut host = linux();
        for (job, by) in (1..).zip(BY_EACH) {
            let last = goes_by(&mut host, job, &runs(by), &[]);
            assert_eq!(last, Some((job, EXITED)), "nothing is there, by {by:?}")
        }
        stop(host)
    })
}
/// A child in its parent's memory becomes another program, and there is no memory for the page where its farewell goes. Whoever sleeps there
/// would sleep for ever, so somebody has to end for that page. Their memory is the largest, so both of them end.
///
/// The new program has all its memory by then, or the old one would hear ENOMEM. So the memory goes while the call waits for a sibling, which
/// is held.
#[test]
fn an_exec_without_memory_for_its_farewell() {
    without_memory(
        By::TheFirst,
        Farewell::NeedsAPage,
        "execs::an_exec_without_memory_for_its_farewell",
    )
}
/// The same for a thread that isn't its process's first.
#[test]
fn another_ones_exec_without_memory_for_its_farewell() {
    without_memory(
        By::Another,
        Farewell::NeedsAPage,
        "execs::another_ones_exec_without_memory_for_its_farewell",
    )
}
/// Whatever the call needs, it has before it waits for its siblings to go. They never come back, so it could no longer say ENOMEM then. All
/// the memory goes while it waits, and it becomes the other program all the same.
#[test]
fn an_exec_that_waits_to_be_alone_needs_no_memory() {
    without_memory(
        By::TheFirst,
        Farewell::NeedsNothing,
        "execs::an_exec_that_waits_to_be_alone_needs_no_memory",
    )
}
/// The same for a thread that isn't its process's first.
#[test]
fn another_ones_exec_that_waits_to_be_alone_needs_no_memory() {
    without_memory(
        By::Another,
        Farewell::NeedsNothing,
        "execs::another_ones_exec_that_waits_to_be_alone_needs_no_memory",
    )
}
/// What the thread that makes the call has promised to say in the old memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Farewell {
    /// Its last word goes into a page that nobody has written to.
    NeedsAPage,
    NeedsNothing,
}
fn without_memory(by: By, farewell: Farewell, name: &str) {
    const LENDER: u32 = 2;
    const BORROWER: u32 = 3;
    const CALLS: u64 = THIRD;
    let runs = || {
        let mut other = Family::new();
        let other_begins = other.here();
        other.ends();
        let mut all = Family::new();
        let execs = |all: &mut Family| {
            if farewell == Farewell::NeedsAPage {
                // The page is still the first process's too. Nobody has written there.
                all.0.push(Step::Call([SET_TID_ADDRESS, FAR + 0x100, 0]))
            }
            all.comes_to(CALLS);
            all.becomes_another()
        };
        let is_held = |all: &mut Family| {
            all.comes_to(SECOND);
            all.leaves()
        };
        let another = all.here();
        match by {
            By::TheFirst => is_held(&mut all),
            By::Another => execs(&mut all),
        }
        let borrows = all.here();
        all.comes_to(FIRST);
        all.adds(another, 4, NUMBER);
        match by {
            By::TheFirst => execs(&mut all),
            By::Another => is_held(&mut all),
        }
        let lends = all.here();
        all.0.push(Step::Store(OWN, 0));
        all.has_the_most();
        all.lends(VFORK, borrows, BORROWER);
        all.waits_for_a_good_one(BORROWER);
        all.waits_for_nobody();
        all.ends();
        let begins = all.here();
        all.forks(lends, LENDER);
        match farewell {
            Farewell::NeedsAPage => all.waits_for_one_that(LENDER, SIGKILL),
            Farewell::NeedsNothing => all.waits_for_a_good_one(LENDER),
        }
        all.ends();
        // Its code lies in a page that it may write to, and the file ends in the middle of that. So the page is there before the farewell, and
        // the new program would end well without any more memory.
        let code = code(&other.0);
        let part = Part {
            at: AT,
            may: SegmentFlags(SegmentFlags::EXECUTE.0 | SegmentFlags::WRITE.0),
            bytes: &code,
            len: PAGE,
        };
        let other = linux_file(&[part], AT + other_begins.0 * Step::LEN);
        beside_another(&all, begins, &other)
    };
    alone(name, || {
        // One for the caller, one for its sibling, and one for the thief.
        let (mut host, mut slow) = (with_a_thief(3), Slow::new(PAGE));
        [FIRST, SECOND, CALLS, HERE, THERE]
            .into_iter()
            .for_each(|at| host.hold(at));
        launch_linux(&mut host, 1, [0, 1, 0], &runs());
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, FIRST);
        launch(&mut host, 2, [0; 3], &code(&THIEF));
        slow.serve(&mut host, |_, _| ());
        let mut goes = |host: &mut Host, lets_go, held: &[u64]| {
            host.let_go(lets_go);
            slow.serve(host, |_, _| ());
            are_held(host, held)
        };
        goes(&mut host, FIRST, &[CALLS, SECOND, HERE]);
        // The caller has its new program now, and waits.
        goes(&mut host, CALLS, &[SECOND, HERE]);
        goes(&mut host, HERE, &[SECOND, THERE]);
        goes(&mut host, SECOND, &[THERE]);
        assert!(
            slow.news.contains(&(1, EXITED)),
            "an execve by {by:?} finds no memory {}: {:?}",
            match farewell {
                Farewell::NeedsAPage => "for its farewell, and its memory ends",
                Farewell::NeedsNothing => "while it waits to be alone, and needs none",
            },
            slow.news
        );
        host.let_go(THERE);
        slow.serve(&mut host, |_, _| ());
        assert!(slow.news.contains(&(2, EXITED)));
        stop(host)
    })
}

/// Where the process is when somebody is killed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum At {
    /// The call hasn't begun.
    Before,
    /// It waits for a sibling, which is held.
    InTheCall,
    /// The new program is there.
    Behind,
}
/// Who is killed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Killed {
    TheBorrower,
    TheLender,
}
/// A child in its parent's memory becomes another program, and one of the two is killed: before that, in the middle, or after it. If it's
/// the child, its parent goes on. If it's the parent, the child gets the first process as its parent, and still becomes the other program.
#[test]
fn a_kill_at_each_step_of_an_exec() {
    const LENDER: u32 = 2;
    const BORROWER: u32 = 3;
    const KILLER: u64 = THIRD + 8;
    let runs = |by: By, killed: Killed| {
        let mut other = Family::new();
        let other_begins = other.here();
        other.comes_to(THIRD);
        other.is_told(GETPID, BORROWER);
        other.is_told(GETTID, BORROWER);
        other.ends();

        let mut all = Family::new();
        let execs = |all: &mut Family| {
            all.comes_to(FIRST);
            all.becomes_another()
        };
        let is_held = |all: &mut Family| {
            all.comes_to(SECOND);
            all.leaves()
        };
        let another = all.here();
        match by {
            By::TheFirst => is_held(&mut all),
            By::Another => execs(&mut all),
        }
        let borrows = all.here();
        all.adds(another, 4, NUMBER);
        match by {
            By::TheFirst => execs(&mut all),
            By::Another => is_held(&mut all),
        }
        let lends = all.here();
        all.lends(VFORK, borrows, BORROWER);
        all.waits_for_one_that(BORROWER, SIGKILL);
        all.waits_for_nobody();
        all.ends();
        let begins = all.here();
        all.forks(lends, LENDER);
        all.comes_to(KILLER);
        let whom = match killed {
            Killed::TheBorrower => BORROWER,
            Killed::TheLender => LENDER,
        };
        all.asks([KILL, whom.into(), SIGKILL], ().into());
        match killed {
            Killed::TheBorrower => all.waits_for_a_good_one(LENDER),
            Killed::TheLender => {
                all.waits_for_one_that(LENDER, SIGKILL);
                all.waits_for_a_good_one(BORROWER)
            }
        }
        all.waits_for_nobody();
        all.ends();
        with_another(&all, begins, &other, other_begins)
    };
    alone("execs::a_kill_at_each_step_of_an_exec", || {
        let mut host = linux();
        let mut job = 0;
        for by in BY_EACH {
            for killed in [Killed::TheBorrower, Killed::TheLender] {
                for at in [At::Before, At::InTheCall, At::Behind] {
                    job += 1;
                    let mut slow = Slow::new(PAGE);
                    [FIRST, SECOND, THIRD, KILLER]
                        .into_iter()
                        .for_each(|at| host.hold(at));
                    launch_linux(&mut host, job, [0; 3], &runs(by, killed));
                    slow.serve(&mut host, |_, _| ());
                    let order = match at {
                        At::Before => [KILLER, FIRST, SECOND, THIRD],
                        At::InTheCall => [FIRST, KILLER, SECOND, THIRD],
                        At::Behind => [FIRST, SECOND, KILLER, THIRD],
                    };
                    for at in order {
                        host.let_go(at);
                        slow.serve(&mut host, |_, _| ())
                    }
                    assert_eq!(
                        slow.news.last(),
                        Some(&(job, EXITED)),
                        "{killed:?} is killed {at:?}, and an execve is made by {by:?}"
                    )
                }
            }
        }
        stop(host)
    })
}
/// A sibling sleeps in poll(2) with the end of a pipe that closes at an `execve`. Its going lets go of that end, so whoever reads at the other
/// one hears that nobody writes any more.
/// No mistake: a sleeper holds its files by a type, and what gives that back is planted where the table is.
#[test]
fn a_siblings_open_pipe_is_closed() {
    const CLOEXEC: u64 = 0o2_000_000;
    const READER: u32 = 2;
    let runs = |by: By| {
        let mut other = Family::new();
        let other_begins = other.here();
        other.waits_for_a_good_one(READER);
        other.waits_for_nobody();
        other.ends();
        let mut all = Family::new();
        let reads = all.here();
        all.asks([CLOSE, 4, 0], ().into());
        all.moves(READ, [3, 1], OWN + 0x40, ByteCount::capped(0).into());
        all.ends();
        let sleeps = |all: &mut Family| {
            // Only an error would wake it, and there is none as long as somebody can read.
            all.sleeps_until(Which::Poll, 4, 0, 0);
            all.0.push(Step::Call([EXIT_GROUP, 9, 0]))
        };
        let execs = |all: &mut Family| {
            all.comes_to(FIRST);
            all.becomes_another()
        };
        let another = all.here();
        match by {
            By::TheFirst => sleeps(&mut all),
            By::Another => execs(&mut all),
        }
        let begins = all.here();
        all.pipes(OWN, CLOEXEC, [3, 4]);
        all.forks(reads, READER);
        all.asks([CLOSE, 3, 0], ().into());
        all.adds(another, 3, NUMBER);
        match by {
            By::TheFirst => execs(&mut all),
            By::Another => sleeps(&mut all),
        }
        with_another(&all, begins, &other, other_begins)
    };
    alone("execs::a_siblings_open_pipe_is_closed", || {
        let mut host = linux();
        for (job, by) in (1..).zip(BY_EACH) {
            let last = goes_by(&mut host, job, &runs(by), &[FIRST]);
            assert_eq!(last, Some((job, EXITED)), "the reader hears it, by {by:?}")
        }
        stop(host)
    })
}
/// So many threads sleep that nobody could tell all of them in one hold of the kernel's lock. One more becomes another program. The kernel
/// counts its steps in each hold, and stops if there are too many. Every other CPU would wait meanwhile.
#[test]
fn the_holds_of_an_exec_are_short() {
    const SLEEPERS: u32 = 1_000;
    const LAST: u64 = WORD as u64 + 8;
    let mut other = Family::new();
    let other_begins = other.here();
    other.is_told(GETPID, 1);
    other.is_told(GETTID, 1);
    other.is_nobody(1, 2);
    other.is_nobody(1, SLEEPERS + 2);
    other.ends();

    let mut all = Family::new();
    let execs = all.here();
    all.comes_to(FIRST);
    all.becomes_another();
    let sleeps = all.here();
    all.does(futex(WORD, WAIT | PRIVATELY, 0));
    all.0.push(Step::Call([EXIT_GROUP, 9, 0]));
    let begins = all.here();
    let flags = with_a_third(A_THREAD | TELLS_PARENT, LAST as u32);
    all.0.push(Step::Call([CLONE, flags, 0]));
    // Only the first thread makes others.
    all.0.push(Step::Call([GETTID, 0, 0]));
    all.back(sleeps, 1);
    all.0.push(Step::Load(LAST));
    all.back(begins, SLEEPERS + 1);
    all.adds(execs, SLEEPERS + 2, NUMBER);
    all.does(futex(WORD, WAIT | PRIVATELY, 0));
    let what = with_another(&all, begins, &other, other_begins);
    alone("execs::the_holds_of_an_exec_are_short", || {
        let mut host = linux();
        let last = goes_by(&mut host, 1, &what, &[FIRST]);
        assert_eq!(last, Some((1, EXITED)), "beside {SLEEPERS} sleepers");
        stop(host)
    })
}
/// Each program makes a thread that becomes the next program, and their process has as much after 2,000 of them as after 1,000.
#[test]
fn execs_leave_nothing() {
    const ROUNDS: usize = 1_000;
    let mut all = Family::new();
    let execs = all.here();
    all.0.push(Step::Call([EXECVE, FAR, 0]));
    all.0.push(Step::Call([EXIT_GROUP, 9, 0]));
    let begins = all.here();
    all.comes_to(FIRST);
    // Its number is another one each time.
    all.0.push(Step::Call(thread(0, NUMBER, 0)));
    all.0.push(Step::Call([GETTID, 0, 0]));
    all.back(execs, 1);
    all.does(futex(WORD, WAIT | PRIVATELY, 0));
    // It is its own next program.
    let itself = file(b"/other\0", &all.0, begins.0);
    let other = File {
        path: c"/other",
        ..File::unnamed(&itself)
    };
    let what = linux_files(Features::default(), &[File::unnamed(&itself), other]);
    alone("execs::execs_leave_nothing", || {
        let (mut host, mut slow) = (linux(), Slow::new(PAGE));
        host.hold(FIRST);
        launch_linux(&mut host, 1, [0; 3], &what);
        slow.serve(&mut host, |_, _| ());
        let has = [(); 2].map(|()| {
            for _ in 0..ROUNDS {
                only_one_is_at(&host, FIRST);
                host.let_one_pass(FIRST);
                slow.serve(&mut host, |_, _| ())
            }
            host.out()
        });
        assert_eq!(has[0], has[1], "what is out after 1,000 and after 2,000");
        kill(&mut host, 1);
        host.let_go(FIRST);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(1, KILLED)));
        stop(host)
    })
}

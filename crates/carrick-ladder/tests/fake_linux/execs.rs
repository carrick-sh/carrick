//! `execve` beside other threads of its process, from the first one or from another: `SLICE4.md` 4.9. `programs/execve_threads.rs` and
//! `programs/execve_shared.rs` ask real Linux. Here a test holds a thread wherever it wants, so each order happens each time.
use super::polls::Which;
use super::sleeping::NANOSLEEP;
use super::threads::{
    BESIDE, GETTID, NUMBER, PRIVATELY, SET_TID_ADDRESS, TGKILL, THIRD, WAIT, WORD, futex,
};
use super::*;

/// The process that becomes another one, and its second thread.
const PROCESS: u32 = 2;
const ANOTHER: u32 = 3;
/// Who makes the call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum By {
    TheFirst,
    Another,
}
const BY_EACH: [By; 2] = [By::TheFirst, By::Another];

/// A container with this first program, which finds `other` under the name that is at [`FAR`].
fn with_another(all: &Family, begins: Begin, other: &Family, other_begins: Begin) -> LinuxLaunch {
    let first = file(b"/other\0", &all.0, begins.0);
    let other = file(&[], &other.0, other_begins.0);
    let files = [
        File::unnamed(&first),
        File {
            path: c"/other",
            ..File::unnamed(&other)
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
    fn becomes_another(&mut self) {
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
        all.finds_at(place, 0);
        all.computes_until(BESIDE.into(), 1);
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

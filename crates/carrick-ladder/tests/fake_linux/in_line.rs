//! Threads stand in line for memory, and somebody kills them there. A kill is no lack of memory: whoever is killed leaves the line and hears
//! nothing of ENOMEM, and nobody ends the process because of it. So an `execve` can end siblings that stand there, and its program goes on.
use super::{cuts::set, execs::beside_another, threads::*, *};

/// So many frames there are for everything, and so many pages the thread at the front wants: too many.
const LEFT: u64 = 64;
const MANY: u32 = 90;
/// The other program wants so many. They are fewer than there are.
const SOME: u32 = 10;
const PLACE: u32 = 0x1000_0000;
const LEN: u32 = PAGE as u32;
/// The first program is in the middle of its wait for its first child. Its CPU may have a frame on its way until it goes on. So whoever is
/// at the front of the line waits for it, and is refused nothing.
const IN_THE_MIDDLE: u64 = FIRST;
const BEGINS: u64 = SECOND;
const ENDS_THEM: u64 = THIRD;
const FILLS: u64 = FOURTH;
const WANTS: u64 = FIFTH;
const ANOTHER_WANTS: u64 = SIXTH;
/// Here the other program has all that it wanted, and the process is another program.
const HAS_ALL: u64 = SEVENTH;
const IS_ANOTHER: u64 = EIGHTH;
/// The first program goes to its wait from here, once memory is taken. Whoever takes it stands in line too, and would wait for its CPU.
const ALL_ARE_THERE: u64 = EIGHTH + 8;
/// Nobody is ever held here.
const NOWHERE: u64 = ALL_ARE_THERE + 16;
/// The first program's own page, so that a wait needs no memory.
const MINE: u64 = ALL_ARE_THERE + 8;
/// The new program's only string, and the list of them.
const STRING: u64 = OWN + 0xe00;
const STRINGS: u64 = OWN + 0xd00;
/// The numbers of a child that is gone at once, of the other program, of the process, and of its two threads that stand in line.
const GONE: u32 = 2;
const OTHER: u32 = 3;
const ITS: u32 = 4;
const AT_THE_FRONT: u32 = 5;
const BEHIND: u32 = 6;
const CPUS: u32 = 6;
const LEFT_IT: &str = "the killed have left the line, and everybody else goes on";

fn touches(all: &mut Family, pages: Range<u32>) {
    let page = |n| u64::from(PLACE + n * LEN);
    all.0.extend(pages.map(|n| Step::Store(page(n), 1)))
}
/// Who ends the two that stand in line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ends {
    /// Their process's first thread becomes another program. It has all its memory by then.
    AnExec,
    /// Their process kills itself.
    AKill,
}
/// A process has a thread at the front of the line and one behind it. Behind both, another program stands there. Then the two are killed. All
/// they had is back at once, and the other program goes on with it, though the CPU that the first one waited for is still held.
///
/// `has` is what the process has before memory is full, and `wants` is what the thread behind does then.
fn two_in_line(
    name: &str,
    ends: Ends,
    none_of: usize,
    has: impl FnOnce(&mut Family),
    wants: impl FnOnce(&mut Family),
) {
    let mut other = Family::new();
    let other_begins = other.here();
    other.is_told(GETPID, ITS);
    other.waits_for_nobody();
    other.comes_to(IS_ANOTHER);
    other.ends();

    let mut all = Family::new();
    let ends_at_once = all.here();
    all.ends();
    let wants_some = all.here();
    all.comes_to(ANOTHER_WANTS);
    touches(&mut all, 0..SOME);
    all.comes_to(HAS_ALL);
    all.ends();
    let fills = all.here();
    all.comes_to(FILLS);
    touches(&mut all, 0..MANY);
    all.0.push(Step::Call([EXIT_GROUP, 9, 0]));
    let behind = all.here();
    all.comes_to(WANTS);
    wants(&mut all);
    all.0.push(Step::Call([EXIT_GROUP, 9, 0]));
    let process = all.here();
    has(&mut all);
    all.0.push(Step::Store(STRING, u64::from(b'x')));
    all.0.push(Step::Store(STRINGS, STRING));
    all.0.push(Step::Store(STRINGS + 8, 0));
    all.adds(fills, AT_THE_FRONT, NUMBER);
    all.adds(behind, BEHIND, NUMBER + 8);
    all.comes_to(ENDS_THEM);
    match ends {
        Ends::AnExec => all.asks([EXECVE, FAR, STRINGS], ().into()),
        // Nobody hears an answer.
        Ends::AKill => all.0.push(Step::Call([KILL, ITS.into(), SIGKILL])),
    }
    let begins = all.here();
    all.maps([PLACE, MANY * LEN], 3, 0, true);
    all.forks(ends_at_once, GONE);
    all.comes_to(BEGINS);
    all.forks(wants_some, OTHER);
    all.forks(process, ITS);
    // From here on that page is its own, and the wait needs no memory for it.
    all.0.push(Step::Store(MINE, 0));
    // By the end of a call its CPU has given the old page back.
    all.0.push(Step::Call([GETPID, 0, 0]));
    all.comes_to(ALL_ARE_THERE);
    all.asks([WAIT4, GONE.into(), IN_THE_MIDDLE], Pid::new(GONE).into());
    match ends {
        Ends::AnExec => all.waits_for_a_good_one(ITS),
        Ends::AKill => all.waits_for_one_that(ITS, SIGKILL),
    }
    all.waits_for_a_good_one(OTHER);
    all.waits_for_nobody();
    all.ends();
    let launch_it = beside_another(&all, begins, &file(&[], &other.0, other_begins.0));
    alone(name, || {
        let (mut host, mut slow) = (with_a_thief(CPUS), Slow::new(PAGE));
        host.stop_the_clock();
        let holds = [
            ALL_ARE_THERE,
            HAS_ALL,
            IS_ANOTHER,
            BEGINS,
            HERE,
            IN_THE_MIDDLE,
            ENDS_THEM,
            FILLS,
            WANTS,
            ANOTHER_WANTS,
        ];
        holds.into_iter().for_each(|at| host.hold(at));
        launch_linux(&mut host, 2, [0; 3], &launch_it);
        slow.serve(&mut host, |_, _| ());
        // It comes before the others do: a CPU that is held may be the one that has to hear of another job.
        let steps = [
            Step::Load(HERE),
            Step::Call([TAKE_AWAY, LEFT, none_of as u64]),
        ];
        launch(&mut host, 1, [0; 3], &code(&steps));
        slow.serve(&mut host, |_, _| ());
        let mut held = vec![HERE, ALL_ARE_THERE, ENDS_THEM, FILLS, WANTS, ANOTHER_WANTS];
        // Nobody else goes on, and then somebody is at each of `then`.
        let mut goes = |host: &mut Host, from: u64, then: &[u64], what: &str| {
            host.let_go(from);
            slow.serve(host, |_, _| ());
            held.retain(|at| *at != from);
            held.extend(then);
            let mut found: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
            found.sort();
            held.sort();
            assert_eq!(found, held, "{what}")
        };
        goes(&mut host, BEGINS, &[], "all are there");
        goes(&mut host, HERE, &[], "memory is taken");
        let comes = match ends {
            Ends::AKill => ENDS_THEM,
            Ends::AnExec => {
                // It reads its string twice, and the second time it has what its new program needs.
                host.hold(STRING);
                goes(&mut host, ENDS_THEM, &[STRING], "it reads its string");
                host.let_one_pass(STRING);
                goes(&mut host, NOWHERE, &[], "it reads it again");
                STRING
            }
        };
        goes(
            &mut host,
            ALL_ARE_THERE,
            &[IN_THE_MIDDLE],
            "a CPU is in the middle",
        );
        // One after the other, and each stands in line before the next one comes.
        for at in [FILLS, WANTS, ANOTHER_WANTS] {
            goes(&mut host, at, &[], "it stands in line")
        }
        match ends {
            Ends::AKill => goes(&mut host, comes, &[HAS_ALL], LEFT_IT),
            Ends::AnExec => {
                goes(&mut host, comes, &[HAS_ALL, IS_ANOTHER], LEFT_IT);
                goes(&mut host, IS_ANOTHER, &[], "it has ended")
            }
        }
        goes(&mut host, HAS_ALL, &[], "the other program has ended");
        goes(&mut host, IN_THE_MIDDLE, &[], "all have ended");
        assert_eq!(slow.news.last(), Some(&(2, EXITED)), "{ends:?}");
        launch(&mut host, 3, [0; 3], &code_of_a_gift());
        slow.serve(&mut host, |_, _| ());
        stop(host)
    })
}
/// What the heap has no piece for either. Otherwise a thread that wants room for a handler's frame finds one, and never stands in line.
///
/// Bare: a count of bytes.
pub(super) const A_FRAME: usize = <X86_64 as carrick_linux_abi::Cpu>::FRAME_ROOM;
const NOTHING_ELSE: usize = 0;
fn nothing(_: &mut Family) {}
fn a_page(all: &mut Family) {
    touches(all, MANY - 1..MANY)
}

#[test]
fn an_exec_ends_siblings_that_want_a_page() {
    two_in_line(
        "in_line::an_exec_ends_siblings_that_want_a_page",
        Ends::AnExec,
        NOTHING_ELSE,
        nothing,
        a_page,
    )
}
/// The same in a call that copies to such a page.
#[test]
fn an_exec_ends_a_sibling_whose_call_wants_a_page() {
    let wants = |all: &mut Family| {
        all.does([
            RT_SIGPENDING,
            u64::from(PLACE + (MANY - 1) * LEN),
            SET.into(),
        ])
    };
    two_in_line(
        "in_line::an_exec_ends_a_sibling_whose_call_wants_a_page",
        Ends::AnExec,
        NOTHING_ELSE,
        nothing,
        wants,
    )
}
/// The same with a fork.
#[test]
fn an_exec_ends_a_sibling_that_forks() {
    let wants = |all: &mut Family| all.does([CLONE, SIGCHLD, 0]);
    two_in_line(
        "in_line::an_exec_ends_a_sibling_that_forks",
        Ends::AnExec,
        NOTHING_ELSE,
        nothing,
        wants,
    )
}
/// The same with a handler: its frame needs memory. If there is none, that ends a process with SIGSEGV.
#[test]
fn an_exec_ends_a_sibling_whose_handler_wants_memory() {
    let has = |all: &mut Family| {
        // Any code will do, because it never runs.
        let entry = all.here();
        all.catches(Signal::SIGUSR1, entry, 0, set(&[]))
    };
    let wants = |all: &mut Family| {
        all.does([
            TGKILL,
            with_a_third(ITS, Signal::SIGUSR1.get().into()),
            BEHIND.into(),
        ])
    };
    two_in_line(
        "in_line::an_exec_ends_a_sibling_whose_handler_wants_memory",
        Ends::AnExec,
        A_FRAME,
        has,
        wants,
    )
}
/// The same at the end of a handler. This thread never had one, so it has no room for a frame yet.
#[test]
fn an_exec_ends_a_sibling_whose_way_back_wants_memory() {
    let wants = |all: &mut Family| all.0.push(Step::Call([RT_SIGRETURN, 0, 0]));
    two_in_line(
        "in_line::an_exec_ends_a_sibling_whose_way_back_wants_memory",
        Ends::AnExec,
        A_FRAME,
        nothing,
        wants,
    )
}
/// If the whole process is killed, all its memory is back before anybody else is refused.
#[test]
fn a_killed_program_leaves_the_line() {
    two_in_line(
        "in_line::a_killed_program_leaves_the_line",
        Ends::AKill,
        NOTHING_ELSE,
        nothing,
        a_page,
    )
}
/// A thread is killed, and its last word goes into a page that it has to copy first. There is no memory, so it stands in line with that,
/// killed as it is. Nobody can end this wait but memory: its number in the memory that it shared becomes 0, or whoever sleeps there sleeps for
/// ever.
#[test]
fn a_last_word_waits_for_memory() {
    has_a_last_word(
        "in_line::a_last_word_waits_for_memory",
        Memory::ItsMakersToo,
    )
}
/// The same thread, but its memory is a copy, and no other thread and no other program has that. So nobody can read its last word any more, and
/// nobody sleeps on it. It is left out: the thread wants no page for it, and is gone while there is no memory at all.
#[test]
fn a_last_word_that_nobody_hears_waits_for_nothing() {
    has_a_last_word(
        "in_line::a_last_word_that_nobody_hears_waits_for_nothing",
        Memory::OnlyIts,
    )
}
/// Who has the memory of the thread that is killed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Memory {
    ItsMakersToo,
    OnlyIts,
}
fn has_a_last_word(name: &'static str, whose: Memory) {
    const FILLER: u32 = 3;
    const LENDER: u32 = 4;
    const KEEPS_PAGES: u32 = 5;
    const BORROWER: u32 = 6;
    const KILLS: u64 = THIRD;
    const KEEPS_THEM: u64 = FIFTH;
    /// Here its maker has heard that it's gone.
    const HEARS: u64 = SIXTH;
    /// The borrower's number, in a page that somebody else has too.
    const ITS_WORD: u64 = FAR + 0x100;
    let mut all = Family::new();
    let ends_at_once = all.here();
    all.ends();
    let fills = all.here();
    all.comes_to(FILLS);
    touches(&mut all, 0..MANY);
    all.ends();
    let keeps_pages = all.here();
    all.comes_to(KEEPS_THEM);
    all.ends();
    let borrows = all.here();
    all.0.push(Step::Call([SET_TID_ADDRESS, ITS_WORD, 0]));
    all.does(futex(MINE as u32, WAIT, 0));
    all.ends();
    let lends = all.here();
    all.0.push(Step::Store(ITS_WORD, BORROWER.into()));
    all.0.push(Step::Store(MINE, 0));
    all.forks(keeps_pages, KEEPS_PAGES);
    // From here on that page is its own, and only the other one is still somebody else's too.
    all.0.push(Step::Store(MINE, 0));
    let word = match whose {
        Memory::ItsMakersToo => {
            all.lends([CLONE, CLONE_VM | SIGCHLD, 0], borrows, BORROWER);
            0
        }
        Memory::OnlyIts => {
            all.forks(borrows, BORROWER);
            // It hears of the child's end on this page, and needs no memory for that: the page is its own again.
            all.0.push(Step::Store(MINE, 0));
            BORROWER
        }
    };
    all.comes_to(KILLS);
    all.does([KILL, BORROWER.into(), SIGKILL]);
    all.waits_for_one_that(BORROWER, SIGKILL);
    all.comes_to(HEARS);
    all.finds_at(ITS_WORD, word.into());
    all.waits_for_a_good_one(KEEPS_PAGES);
    all.ends();
    let begins = all.here();
    all.maps([PLACE, MANY * LEN], 3, 0, true);
    all.forks(ends_at_once, GONE);
    all.comes_to(BEGINS);
    all.forks(fills, FILLER);
    all.forks(lends, LENDER);
    all.0.push(Step::Store(MINE, 0));
    all.comes_to(ALL_ARE_THERE);
    all.asks([WAIT4, GONE.into(), IN_THE_MIDDLE], Pid::new(GONE).into());
    all.waits_for_one_that(FILLER, SIGKILL);
    all.waits_for_a_good_one(LENDER);
    all.waits_for_nobody();
    all.ends();
    let program = program(&all.0, begins.0);
    // The killed one's maker hears of its end once somebody else's memory comes, or before there is any.
    let hears_after = match whose {
        Memory::ItsMakersToo => IN_THE_MIDDLE,
        Memory::OnlyIts => KILLS,
    };
    alone(name, || {
        let (mut host, mut slow) = (with_a_thief(CPUS), Slow::new(PAGE));
        host.stop_the_clock();
        let mut held = vec![HERE, ALL_ARE_THERE, FILLS, KEEPS_THEM, KILLS];
        [BEGINS, IN_THE_MIDDLE, HEARS]
            .iter()
            .chain(&held)
            .for_each(|at| host.hold(*at));
        launch_linux(&mut host, 2, [0; 3], &program);
        slow.serve(&mut host, |_, _| ());
        let steps = [Step::Load(HERE), Step::Call([TAKE_AWAY, LEFT, 0])];
        launch(&mut host, 1, [0; 3], &code(&steps));
        slow.serve(&mut host, |_, _| ());
        host.let_go(BEGINS);
        slow.serve(&mut host, |_, _| ());
        are_held(&host, &held);
        let all = [
            HERE,
            ALL_ARE_THERE,
            FILLS,
            KILLS,
            IN_THE_MIDDLE,
            HEARS,
            KEEPS_THEM,
        ];
        for at in all {
            host.let_go(at);
            slow.serve(&mut host, |_, _| ());
            held.retain(|one| *one != at);
            if at == ALL_ARE_THERE {
                held.push(IN_THE_MIDDLE)
            }
            if at == hears_after {
                held.push(HEARS)
            }
            are_held(&host, &held)
        }
        let end = slow.news.last();
        assert_eq!(end, Some(&(2, EXITED)), "how the first program ended");
        launch(&mut host, 3, [0; 3], &code_of_a_gift());
        slow.serve(&mut host, |_, _| ());
        stop(host)
    })
}

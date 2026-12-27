//! Two threads of one program want memory, and there is none. `carrick-mem` says who is refused then: everybody stands in line.
use super::{threads::*, *};

/// So many frames there are for everything, and so many pages the first program wants: too many.
const FRAMES: u64 = 90;
/// So many are left once all are there. It's more than the other program wants, and fewer than the first one does.
const LEFT: u64 = 40;
const MANY: u32 = 90;
const SOME: u32 = 10;
const PLACE: u32 = 0x1000_0000;
const LEN: u32 = PAGE as u32;
/// The parent is in the middle of its wait for its first child, and the others are about to want memory.
const IN_THE_MIDDLE: u64 = FIRST;
const FILLS: u64 = SECOND;
const BEGINS: u64 = SECOND + 8;
const ANOTHER_WANTS: u64 = BEGINS + 8;
const ITS_SECOND_WANTS: u64 = ANOTHER_WANTS + 8;
const MINE: u64 = ITS_SECOND_WANTS + 8;
/// The programs' numbers: one that is gone at once, the other one, the first one, and the first one's second thread.
const GONE: u32 = 2;
const OTHER: u32 = 3;
const ITS: u32 = 4;
const ITS_SECOND: u32 = 5;

fn page(n: u32) -> u64 {
    (PLACE + n * LEN).into()
}
fn touches(all: &mut Family, pages: Range<u32>) {
    all.0.extend(pages.map(|n| Step::Store(page(n), 1)))
}
/// Memory is full. The first program wants a page, then another program does, and then whoever else is in `wants`. Only the parent's CPU
/// has something on its way, and nothing comes of that. So the first one is refused, and its program ends of it. What that program had is
/// far more than the other one wants, so nobody else is refused.
///
/// `fills` is what the first program does.
fn nobody_else_is_refused(name: &str, wants: &[u64], fills: impl FnOnce(&mut Family) -> Begin) {
    everybody_wants(name, Takes::AtFirst, wants, 0, fills)
}
/// When a thief takes the memory away.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Takes {
    AtFirst,
    /// Once all are there.
    Late,
}
fn everybody_wants(
    name: &str,
    takes: Takes,
    wants: &[u64],
    end_of_the_other: u64,
    fills: impl FnOnce(&mut Family) -> Begin,
) {
    let mut all = Family::new();
    let ends = all.here();
    all.ends();
    let wants_some = all.here();
    all.comes_to(ANOTHER_WANTS);
    touches(&mut all, 0..SOME);
    all.ends();
    let fills = fills(&mut all);
    let begins = all.here();
    all.maps([PLACE, (MANY + 1) * LEN], 3, 0, true);
    all.forks(ends, GONE);
    all.comes_to(BEGINS);
    all.forks(wants_some, OTHER);
    all.forks(fills, ITS);
    // From here on that page is its own, and the wait needs no memory for it.
    all.0.push(Step::Store(MINE, 0));
    all.asks([WAIT4, GONE.into(), IN_THE_MIDDLE], Pid::new(GONE).into());
    all.waits_for_one_that(ITS, SIGKILL);
    all.waits_for_one_that(OTHER, end_of_the_other);
    all.ends();
    let program = program(&all.0, begins.0);
    alone(name, || {
        let (mut host, mut slow) = (with_a_thief(5), Slow::new(PAGE));
        host.stop_the_clock();
        let is_late = takes == Takes::Late;
        let steps = match takes {
            Takes::AtFirst => vec![Step::Call([TAKE_AWAY, FRAMES, 0])],
            Takes::Late => vec![Step::Load(HERE), Step::Call([TAKE_AWAY, LEFT, 0])],
        };
        if is_late {
            host.hold(HERE)
        }
        launch(&mut host, 1, [0; 3], &code(&steps));
        slow.serve(&mut host, |_, _| ());
        let before = host.out();
        let holds = [BEGINS, IN_THE_MIDDLE]
            .into_iter()
            .chain(wants.iter().copied());
        holds.for_each(|at| host.hold(at));
        launch_linux(&mut host, 2, [0; 3], &program);
        slow.serve(&mut host, |_, _| ());
        host.let_go(BEGINS);
        slow.serve(&mut host, |_, _| ());
        if is_late {
            host.let_go(HERE);
            slow.serve(&mut host, |_, _| ())
        }
        let all = wants.len() + 1;
        assert_eq!(host.held().len(), all, "all are there: {:x?}", host.held());
        // One after the other, and each stands in line before the next one comes.
        for (n, at) in wants.iter().enumerate() {
            host.let_go(*at);
            slow.serve(&mut host, |_, _| ());
            let left = wants.len() - n;
            assert_eq!(host.held().len(), left, "it sleeps: {:x?}", host.held())
        }
        only_one_is_at(&host, IN_THE_MIDDLE);
        assert!(!slow.news.contains(&(2, EXITED)), "{:?}", slow.news);
        host.let_go(IN_THE_MIDDLE);
        slow.serve(&mut host, |_, _| ());
        assert!(
            slow.news.contains(&(2, EXITED)),
            "another program is refused although a program's memory is on its way back"
        );
        if !is_late {
            assert_eq!(host.out(), before, "all of its memory is back")
        }
        launch(&mut host, 3, [0; 3], &code_of_a_gift());
        slow.serve(&mut host, |_, _| ());
        stop(host)
    })
}

/// The first program has a second thread, which wants memory too, with this.
fn a_second_thread(name: &str, wants_one: impl FnOnce(&mut Family)) {
    nobody_else_is_refused(name, &[FILLS, ANOTHER_WANTS, ITS_SECOND_WANTS], |all| {
        let second = all.here();
        all.comes_to(ITS_SECOND_WANTS);
        wants_one(all);
        all.ends();
        let fills = all.here();
        all.adds(second, ITS_SECOND, NUMBER);
        all.comes_to(FILLS);
        touches(all, 0..MANY);
        all.ends();
        fills
    })
}
/// The first program's second thread comes behind the other program, and still has all of the first one's memory.
#[test]
fn a_program_ends_with_all_its_threads_before_anybody_else() {
    a_second_thread(
        "in_line::a_program_ends_with_all_its_threads_before_anybody_else",
        |all| touches(all, MANY..MANY + 1),
    )
}
/// The same, and the second thread wants its page in a call. That was refused nothing, so it's no mistake if it asks.
#[test]
fn a_call_of_a_sibling_ends_with_its_program() {
    a_second_thread(
        "in_line::a_call_of_a_sibling_ends_with_its_program",
        |all| all.does([RT_SIGPENDING, page(MANY), SET.into()]),
    )
}
/// The same with a program that has only one thread.
#[test]
fn a_program_that_ends_at_a_page_ends_before_anybody_else() {
    nobody_else_is_refused(
        "in_line::a_program_that_ends_at_a_page_ends_before_anybody_else",
        &[FILLS, ANOTHER_WANTS],
        |all| {
            let fills = all.here();
            all.comes_to(FILLS);
            touches(all, 0..MANY);
            all.ends();
            fills
        },
    )
}
/// The first program has two threads, and the one that is refused goes first. The other one was in the middle of its program, so it lets go
/// of the space. A CPU still has that, and all memory of the program is there.
#[test]
fn its_memory_goes_with_a_sibling() {
    a_cpu_still_has_the_space("in_line::its_memory_goes_with_a_sibling", Goes::ASibling)
}
/// A child has the first program's memory. So when all threads of that have gone, only their stacks are back, and that isn't enough for the
/// other program. It is refused then, and nobody waits for the memory that stays.
#[test]
fn a_memory_that_a_child_has_isnt_waited_for() {
    everybody_wants(
        "in_line::a_memory_that_a_child_has_isnt_waited_for",
        Takes::AtFirst,
        &[FILLS, ANOTHER_WANTS, ITS_SECOND_WANTS],
        SIGKILL,
        |all| {
            let child = all.here();
            all.does(futex(MINE as u32, WAIT, 0));
            all.ends();
            let second = all.here();
            all.comes_to(ITS_SECOND_WANTS);
            touches(all, MANY..MANY + 1);
            all.ends();
            let fills = all.here();
            all.0.push(Step::Store(MINE, 0));
            all.lends([CLONE, CLONE_VM | SIGCHLD, 0], child, ITS_SECOND);
            all.adds(second, ITS_SECOND + 1, NUMBER);
            all.comes_to(FILLS);
            touches(all, 0..MANY);
            all.ends();
            fills
        },
    )
}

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
/// Here all are there, and nobody has anything on its way back yet.
const ALL_ARE_THERE: u64 = ITS_SECOND_WANTS + 8;
const MINE: u64 = ALL_ARE_THERE + 8;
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
    // By the end of a call its CPU has given the old page back.
    all.0.push(Step::Call([GETPID, 0, 0]));
    all.comes_to(ALL_ARE_THERE);
    all.asks([WAIT4, GONE.into(), IN_THE_MIDDLE], Pid::new(GONE).into());
    all.waits_for_one_that(ITS, SIGKILL);
    all.waits_for_one_that(OTHER, end_of_the_other);
    all.ends();
    let program = program(&all.0, begins.0);
    alone(name, || {
        let (mut host, mut slow) = (with_a_thief(5), Slow::new(PAGE));
        host.stop_the_clock();
        let is_late = takes == Takes::Late;
        if !is_late {
            launch(
                &mut host,
                1,
                [0; 3],
                &code(&[Step::Call([TAKE_AWAY, FRAMES, 0])]),
            );
            slow.serve(&mut host, |_, _| ());
        }
        let before = host.out();
        let holds = [BEGINS, ALL_ARE_THERE, IN_THE_MIDDLE, HERE]
            .into_iter()
            .chain(wants.iter().copied());
        holds.for_each(|at| host.hold(at));
        launch_linux(&mut host, 2, [0; 3], &program);
        slow.serve(&mut host, |_, _| ());
        if is_late {
            // It comes after the program has. While it's held, nobody hears of another job.
            let steps = [Step::Load(HERE), Step::Call([TAKE_AWAY, LEFT, 0])];
            launch(&mut host, 1, [0; 3], &code(&steps));
            slow.serve(&mut host, |_, _| ());
        }
        host.let_go(BEGINS);
        slow.serve(&mut host, |_, _| ());
        if is_late {
            let stacks = host.out().stacks;
            host.let_go(HERE);
            slow.serve(&mut host, |_, _| ());
            // Its end may not be told yet: a CPU that is held may be the one that has to hear of the report before.
            assert_eq!(host.out().stacks + 1, stacks, "the thief has gone")
        }
        host.let_go(ALL_ARE_THERE);
        slow.serve(&mut host, |_, _| ());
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
/// A thousand threads of one program want a page. One of them stands in line for all, and behind it another program does. All thousand
/// have to go before anybody else is refused. No hold of a lock may be too long for the kernel meanwhile.
#[test]
fn a_thousand_threads_have_one_place_in_line() {
    const THREADS: u32 = 1_000;
    /// They sleep here, and beside it is the number of the newest one.
    const GATE: u32 = MINE as u32 + 8;
    const NEWEST: u32 = GATE + 8;
    everybody_wants(
        "in_line::a_thousand_threads_have_one_place_in_line",
        Takes::Late,
        &[FILLS, ANOTHER_WANTS],
        0,
        |all| {
            let thread = all.here();
            all.does(futex(GATE, WAIT | PRIVATELY, 0));
            touches(all, 0..MANY);
            all.ends();
            let fills = all.here();
            all.0.push(Step::Store(GATE.into(), 0));
            let adds = all.here();
            let makes = with_a_third(A_THREAD | TELLS_PARENT, NEWEST);
            all.0.push(Step::Call([CLONE, makes, 0]));
            all.0.push(Step::Call([GETTID, 0, 0]));
            all.back(thread, ITS);
            all.0.push(Step::Load(NEWEST.into()));
            all.back(adds, ITS + THREADS);
            all.comes_to(FILLS);
            all.0.push(Step::Store(GATE.into(), 1));
            all.asks(futex(GATE, WAKE | PRIVATELY, THREADS), so_many(THREADS));
            all.does(futex(NEWEST, WAIT | PRIVATELY, ITS + THREADS));
            all.ends();
            fills
        },
    )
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
/// The first program has two threads, and another program is in its memory. One thread is refused a page. Then the other program forks, and
/// there are only so many pages that it finds none in the middle of it. The second thread has been killed by then, and has two things to say:
/// its word becomes 0, and whoever wants its mutex hears that the owner has died. Both are in pages that it can't write to before the fork is
/// over. So the fork has to hear ENOMEM, or both wait for ever. The program that goes on looks at both.
#[test]
fn a_farewell_and_a_fork_dont_wait_for_each_other() {
    const FORKS: u64 = ITS_SECOND_WANTS;
    const LEAVES: u64 = ANOTHER_WANTS;
    const GIVES_SOME: u64 = ALL_ARE_THERE;
    const FIRST_ONE: u32 = 2;
    const SECOND_THREAD: u32 = 3;
    const BEFORE: u32 = 4;
    const IN_ITS_MEMORY: u32 = 5;
    /// A robust list with one mutex.
    const LIST: u64 = FAR;
    const MUTEX: u64 = LIST + 0x40;
    const OWNER: u64 = MUTEX + 8;
    const OWNER_DIED: u64 = 1 << 30;
    const LIST_LEN: u64 = 24;
    let mut all = Family::new();
    let ends = all.here();
    all.ends();
    let second = all.here();
    all.does([SET_ROBUST_LIST, LIST, LIST_LEN]);
    all.comes_to(LEAVES);
    all.ends();
    let forks = all.here();
    all.comes_to(FORKS);
    all.asks([CLONE, SIGCHLD, 0], Errno::ENOMEM.into());
    all.comes_to(IN_THE_MIDDLE);
    all.finds_at(NUMBER.into(), 0);
    all.finds_at(OWNER, OWNER_DIED);
    all.ends();
    let fills = all.here();
    all.maps([PLACE, MANY * LEN], 3, 0, true);
    // The copies of these need more memory than there is.
    very_many_mappings(&mut all, 600);
    let owner = SECOND_THREAD.into();
    for (at, word) in [
        (LIST, MUTEX),
        (LIST + 8, 8),
        (LIST + 16, 0),
        (MUTEX, LIST),
        (OWNER, owner),
    ] {
        all.0.push(Step::Store(at, word))
    }
    all.adds(second, SECOND_THREAD, NUMBER);
    // From here on nobody may write to its pages. Whoever does so next gets that right back, and needs no memory for it.
    all.forks(ends, BEFORE);
    all.waits(BEFORE, BEFORE);
    all.lends([CLONE, CLONE_VM | SIGCHLD, 0], forks, IN_ITS_MEMORY);
    all.comes_to(FILLS);
    touches(&mut all, 0..MANY);
    all.ends();
    let begins = all.here();
    all.comes_to(BEGINS);
    all.forks(fills, FIRST_ONE);
    all.maps([PLACE, SOME * LEN], 3, 0, true);
    touches(&mut all, 0..SOME);
    // From here on that page is its own, and the wait needs no memory for it.
    all.0.push(Step::Store(OWN, 0));
    all.comes_to(GIVES_SOME);
    all.does([MUNMAP, PLACE.into(), (SOME * LEN).into()]);
    all.waits_for_one_that(FIRST_ONE, SIGKILL);
    all.waits_for_one_that(IN_ITS_MEMORY, 0);
    all.ends();
    let program = program(&all.0, begins.0);
    alone(
        "in_line::a_farewell_and_a_fork_dont_wait_for_each_other",
        || {
            let (mut host, mut slow) = (with_a_thief(5), Slow::new(PAGE));
            host.stop_the_clock();
            let are_at = |host: &Host, mut places: Vec<u64>, what: &str| {
                let mut held: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
                held.sort();
                places.sort();
                assert_eq!(held, places, "{what}")
            };
            for at in [
                BEGINS,
                HERE,
                FILLS,
                GIVES_SOME,
                FORKS,
                LEAVES,
                IN_THE_MIDDLE,
            ] {
                host.hold(at)
            }
            launch_linux(&mut host, 2, [0; 3], &program);
            slow.serve(&mut host, |_, _| ());
            // While a CPU is held, it may be the one that has to hear of another job. So the thief comes before the others do.
            let steps = [Step::Load(HERE), Step::Call([TAKE_AWAY, LEFT, 0])];
            launch(&mut host, 1, [0; 3], &code(&steps));
            slow.serve(&mut host, |_, _| ());
            host.let_go(BEGINS);
            slow.serve(&mut host, |_, _| ());
            let all_five = vec![HERE, FILLS, GIVES_SOME, FORKS, LEAVES];
            are_at(&host, all_five, "all are there");
            let stacks = host.out().stacks;
            host.let_go(HERE);
            slow.serve(&mut host, |_, _| ());
            assert_eq!(host.out().stacks + 1, stacks, "the thief has gone");
            let stacks = host.out().stacks;
            host.let_go(FILLS);
            slow.serve(&mut host, |_, _| ());
            assert_eq!(host.out().stacks + 1, stacks, "one is refused, and goes");
            host.let_go(GIVES_SOME);
            slow.serve(&mut host, |_, _| ());
            host.hold(Host::IN_FORK);
            host.let_go(FORKS);
            slow.serve(&mut host, |_, _| ());
            are_at(&host, vec![LEAVES, Host::IN_FORK], "it forks");
            host.let_go(LEAVES);
            slow.serve(&mut host, |_, _| ());
            are_at(
                &host,
                vec![Host::IN_FORK],
                "the farewell waits for the fork",
            );
            host.let_go(Host::IN_FORK);
            slow.serve(&mut host, |_, _| ());
            are_at(
                &host,
                vec![IN_THE_MIDDLE],
                "a farewell and a fork wait for each other",
            );
            host.let_go(IN_THE_MIDDLE);
            slow.serve(&mut host, |_, _| ());
            assert!(
                slow.news.contains(&(2, EXITED)),
                "a word or a mutex isn't as the farewell leaves it: {:?}",
                slow.news
            );
            launch(&mut host, 3, [0; 3], &code_of_a_gift());
            slow.serve(&mut host, |_, _| ());
            stop(host)
        },
    )
}

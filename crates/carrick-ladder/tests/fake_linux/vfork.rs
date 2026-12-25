//! `vfork`, and `clone` with the flags that make one: the child has its parent's memory, and the parent sleeps until the child has
//! let go of it. If the parent is killed meanwhile, two programs may be in one memory at the same time. `programs/vforks.rs` asks real
//! Linux.
use super::*;

/// `CLONE_VM`, `CLONE_VFORK` and SIGCHLD: vfork(2). glibc's `posix_spawn` asks for it so.
const LIKE_POSIX_SPAWN: [u64; 3] = [CLONE, 0x4100 | SIGCHLD, 0];
const THIRD: u64 = SECOND + 8;
const FOURTH: u64 = SECOND + 16;
/// A word that everybody in this memory has.
const WORD: u64 = GIVES as u64;

/// The child finds what its parent has written, and the parent finds what the child has. The parent does so at once, without a wait
/// for the child's end: vfork(2).
#[test]
fn a_vfork_has_its_parents_memory() {
    alone("vfork::a_vfork_has_its_parents_memory", || {
        both_have_one_memory(4)
    })
}
#[test]
fn a_vfork_has_its_parents_memory_on_two_cpus() {
    alone("vfork::a_vfork_has_its_parents_memory_on_two_cpus", || {
        both_have_one_memory(2)
    })
}
#[test]
fn a_vfork_has_its_parents_memory_on_one_cpu() {
    alone("vfork::a_vfork_has_its_parents_memory_on_one_cpu", || {
        both_have_one_memory(1)
    })
}
fn both_have_one_memory(cpus: u32) {
    let mut all = Family::new();
    let child = all.here();
    all.finds_at(WORD, 1);
    all.0.push(Step::Store(WORD, 2));
    all.ends();
    let begins = all.here();
    let calls = [VFORK, LIKE_POSIX_SPAWN, VFORK];
    for (number, call) in (2..).zip(calls) {
        all.0.push(Step::Store(WORD, 1));
        all.lends(call, child, number);
        all.finds_at(WORD, 2);
        all.waits_for_a_good_one(number)
    }
    all.waits_for_nobody();
    all.ends();
    let mut one = OneByOne::on(linux_with(cpus));
    assert_eq!(
        one.gaps_of(&all, begins),
        Gaps::NONE,
        "nothing here is unwritten"
    );
    stop(one.host)
}
/// The child is held at a place, and everybody else does what they can meanwhile. The parent can do nothing.
#[test]
fn a_parent_sleeps_while_its_child_has_its_memory() {
    let mut all = Family::new();
    let child = all.here();
    all.0.push(Step::Store(WORD, 1));
    all.comes_to(FIRST);
    all.finds_at(WORD, 1);
    all.ends();
    let begins = all.here();
    all.lends(LIKE_POSIX_SPAWN, child, 2);
    all.0.push(Step::Store(WORD, 2));
    all.waits_for_a_good_one(2);
    all.ends();
    alone(
        "vfork::a_parent_sleeps_while_its_child_has_its_memory",
        || in_this_order(all, begins, &[FIRST]),
    )
}
/// The child wants to become a program that isn't there, and its parent sleeps on. Then it becomes one that is, and the parent goes on
/// beside that, in a memory that is its own again. The child has written there where the name is that it wants next.
#[test]
fn an_execve_gives_the_memory_back() {
    let mut other = Family::new();
    let other_begins = other.here();
    other.comes_to(SECOND);
    other.ends();
    let other = file(&[], &other.0, other_begins.0);

    let mut all = Family::new();
    let child = all.here();
    all.asks([EXECVE, FAR + 1, 0], Errno::ENOENT.into());
    all.comes_to(FIRST);
    all.0.push(Step::Store(WORD, 1));
    all.asks([EXECVE, FAR, 0], ().into());
    let begins = all.here();
    all.0.push(Step::Store(WORD, 7));
    all.lends(VFORK, child, 2);
    all.finds_at(WORD, 1);
    all.comes_to(THIRD);
    all.waits_for_a_good_one(2);
    all.ends();
    let first = file(b"/other\0", &all.0, begins.0);
    let other = File {
        path: c"/other",
        ..File::unnamed(&other)
    };
    let payload = linux_files(Features::default(), &[File::unnamed(&first), other]);
    alone("vfork::an_execve_gives_the_memory_back", || {
        let (mut host, mut slow) = (linux(), Slow::new(PAGE));
        [FIRST, SECOND, THIRD]
            .into_iter()
            .for_each(|at| host.hold(at));
        launch_as(&mut host, LINUX, 1, [0; 3], &payload);
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, FIRST);
        host.let_go(FIRST);
        slow.serve(&mut host, |_, _| ());
        let mut places: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
        places.sort();
        assert_eq!(
            places,
            [SECOND, THIRD],
            "the new program and its parent run beside each other"
        );
        host.let_go(THIRD);
        host.let_go(SECOND);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how the parent ended");
        stop(host)
    })
}
/// The parent is killed while it sleeps. It ends at once, and the child goes on in the memory, which is its own now. Later it gives back
/// what nobody waits for.
///
/// SIGQUIT may write a core file, so the parent takes that itself, and it can't before its child is through.
#[test]
fn a_killed_parent_leaves_its_memory() {
    let killed = |signal| {
        let at_once = signal != SIGQUIT;
        let mut all = Family::new();
        let child = all.here();
        all.0.push(Step::Store(WORD, 1));
        all.comes_to(FIRST);
        all.finds_at(WORD, 1);
        // Its parent has gone, or it hasn't.
        all.is_told(GETPPID, if at_once { 1 } else { 2 });
        all.ends();
        let parent = all.here();
        all.lends(VFORK, child, 3);
        all.0.push(Step::Call([EXIT_GROUP, 4, 0]));
        let begins = all.here();
        all.forks(parent, 2);
        all.comes_to(SECOND);
        all.does([KILL, 2, signal]);
        all.waits_for_one_that(2, signal);
        all.comes_to(THIRD);
        all.waits_for_a_good_one(3);
        all.waits_for_nobody();
        all.ends();
        let places = if at_once {
            [SECOND, THIRD, FIRST]
        } else {
            [SECOND, FIRST, THIRD]
        };
        (all, begins, places)
    };
    alone("vfork::a_killed_parent_leaves_its_memory", || {
        let mut one = OneByOne::new();
        for signal in [SIGKILL, SIGTERM, SIGQUIT] {
            let (all, begins, places) = killed(signal);
            let (end, _) = one.goes_through(&all, begins, &places);
            assert_eq!(end, EXITED, "how the first one ended, with {signal}")
        }
        stop(one.host)
    })
}
/// The first process has lent its memory to the second child, and that to its own one. Another child kills the one in the middle. So the
/// first process goes on, and the last one is still in the same memory: each finds what the other writes. Real Linux does so.
#[test]
fn two_go_on_in_one_memory() {
    let mut all = Family::new();
    let last = all.here();
    all.comes_to(FIRST);
    all.finds_at(WORD, 1);
    all.0.push(Step::Store(WORD, 2));
    all.comes_to(FOURTH);
    all.ends();
    let middle = all.here();
    all.lends(LIKE_POSIX_SPAWN, last, 4);
    all.0.push(Step::Call([EXIT_GROUP, 4, 0]));
    let killer = all.here();
    all.comes_to(SECOND);
    all.does([KILL, 3, SIGKILL]);
    all.ends();
    let begins = all.here();
    all.forks(killer, 2);
    all.lends(VFORK, middle, 3);
    all.0.push(Step::Store(WORD, 1));
    all.waits_for_one_that(3, SIGKILL);
    all.waits_for_a_good_one(2);
    all.comes_to(THIRD);
    all.finds_at(WORD, 2);
    all.waits_for_a_good_one(4);
    all.waits_for_nobody();
    all.ends();
    alone("vfork::two_go_on_in_one_memory", || {
        in_this_order(all, begins, &[SECOND, FIRST, THIRD, FOURTH])
    })
}
/// The host kills a container whose three processes are in one memory: two of them sleep, and the last one computes for ever. Nothing is
/// left: the machine looks.
#[test]
fn a_container_ends_while_its_memory_is_lent() {
    alone("vfork::a_container_ends_while_its_memory_is_lent", || {
        ends_while_it_is_lent(2)
    })
}
#[test]
fn a_container_ends_while_its_memory_is_lent_on_one_cpu() {
    alone(
        "vfork::a_container_ends_while_its_memory_is_lent_on_one_cpu",
        || ends_while_it_is_lent(1),
    )
}
fn ends_while_it_is_lent(cpus: u32) {
    let mut all = Family::new();
    let last = all.here();
    all.comes_to(FIRST);
    all.0.push(Step::Call([GETPID, 0, 0]));
    // It has another number than that.
    all.0.push(Step::Until { back: 1, n: 0 });
    let middle = all.here();
    all.lends(VFORK, last, 3);
    all.ends();
    let begins = all.here();
    all.lends(VFORK, middle, 2);
    all.ends();
    let (mut host, mut slow) = (linux_with(cpus), Slow::new(PAGE));
    host.hold(FIRST);
    launch_as(&mut host, LINUX, 1, [0; 3], &program(&all.0, begins.0));
    slow.serve(&mut host, |_, _| ());
    only_one_is_at(&host, FIRST);
    host.let_go(FIRST);
    kill(&mut host, 1);
    slow.serve_until(&mut host, 1, KILLED);
    slow.serve(&mut host, |_, _| ());
    stop(host)
}
/// There is no memory for a child that needs none of its own: the parent hears ENOMEM each time, and doesn't sleep. In the end there is
/// enough. It needs less than a fork's child, because nobody copies a mapping or a page table.
#[test]
fn a_vfork_without_memory_is_refused() {
    let mut all = Family::new();
    let child = all.here();
    all.ends();
    let begins = all.here();
    all.lends(LIKE_POSIX_SPAWN, child, 2);
    all.waits(ANY, 2);
    all.waits_for_nobody();
    all.ends();
    alone("vfork::a_vfork_without_memory_is_refused", || {
        let mut host = short::<false>();
        let mut slow = Slow::new(PAGE);
        launch_as(&mut host, LINUX, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how the parent ended");
        stop(host)
    })
}

/// What each of two programs does again and again in the one memory that they have, while the other one does something else there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Does {
    /// Writes to each page. So it takes a fault wherever the other one has just been.
    Touches,
    /// The kernel writes there for it.
    HasBytesPut,
    /// Maps new pages over the old ones.
    MapsOver,
    /// Takes the pages away, and maps new ones there.
    Unmaps,
    /// Nobody may write there for a while.
    Protects,
    /// Its heap grows and shrinks. It's the other one's heap too.
    MovesItsHeap,
    /// It makes a child with a copy of the memory, while the other one changes that. The child writes there too.
    Forks,
    /// It lends the memory to one more.
    Lends,
}
use Does::*;
const HERE: u32 = 0x5000_0000;
const SO_LONG: u32 = 4 * PAGE as u32;
const NONE: u32 = 0;
const READS: u32 = 1;
const WRITES: u32 = 3;
impl Does {
    /// While the other one does this, a page may be missing, or closed for writing. Whoever writes there then is killed, as on Linux.
    fn takes_pages(self) -> bool {
        matches!(self, Unmaps | Protects)
    }
    /// Its own steps, without a look at any answer: that depends on the other one.
    fn steps(self) -> Vec<Step> {
        const PRIVATE_ANONYMOUS: u32 = 0x22;
        let map = |flags| {
            let len = with_a_fourth(SO_LONG, PRIVATE_ANONYMOUS | flags);
            Step::Call([MMAP, with_a_third(HERE, WRITES), len])
        };
        let allow = |may| Step::Call([MPROTECT, with_a_third(HERE, may), SO_LONG.into()]);
        const FIXED: u32 = 0x10;
        match self {
            Touches => (0..4)
                .map(|page| Step::Store(u64::from(HERE) + page * PAGE as u64, page))
                .collect(),
            HasBytesPut => vec![Step::Call([GETRANDOM, HERE.into(), SO_LONG.into()])],
            MapsOver => vec![map(FIXED)],
            Unmaps => vec![
                Step::Call([MUNMAP, HERE.into(), SO_LONG.into()]),
                map(FIXED),
            ],
            Protects => vec![allow(NONE), allow(READS), allow(WRITES)],
            MovesItsHeap => vec![
                Step::Call([BRK, HEAP + 3 * PAGE as u64, 0]),
                Step::Call([BRK, HEAP, 0]),
            ],
            Forks | Lends => unreachable!("it needs its child's number"),
        }
    }
}
/// Behind the far pages, whose end is the program's first heap.
const HEAP: u64 = FAR + (MOST + 2 * PAGE) as u64;
/// The two programs of [`two_go_on_in_one_memory`], and both are free at the same time. Each pair of what they can do meets. No more is
/// asked of the kernel than that it goes on, that nothing is left, and that nobody is killed who hasn't asked for it. What they find in
/// their memory is their own affair.
#[test]
fn two_programs_do_what_they_want_in_one_memory() {
    const TIMES: u64 = if cfg!(miri) { 2 } else { 60 };
    const CHILDREN: u32 = if cfg!(miri) { 1 } else { 4 };
    let last_ones = [
        Touches,
        HasBytesPut,
        MapsOver,
        Unmaps,
        Protects,
        MovesItsHeap,
    ];
    let first_ones = last_ones.into_iter().chain([Forks, Lends]);
    let both = move |one: Does, other: Does| {
        let mut all = Family::new();
        let again = |all: &mut Family, does: Does| {
            let steps = does.steps();
            let back = steps.len() as u64;
            all.0.extend(steps);
            all.0.push(Step::Repeat { back, times: TIMES })
        };
        let child = all.here();
        if !other.takes_pages() {
            all.0.extend(Touches.steps())
        }
        all.ends();
        let last = all.here();
        all.comes_to(FIRST);
        again(&mut all, other);
        all.ends();
        let middle = all.here();
        all.lends(VFORK, last, 5);
        all.ends();
        let killer = all.here();
        all.comes_to(SECOND);
        all.does([KILL, 4, SIGKILL]);
        all.ends();
        // This one lends its memory to the one in the middle, and that to the last one.
        let lender = all.here();
        all.maps([HERE, SO_LONG], WRITES, 0, true);
        all.lends(VFORK, middle, 4);
        all.comes_to(THIRD);
        if matches!(one, Forks | Lends) {
            for number in 6..6 + CHILDREN {
                if one == Forks {
                    all.forks(child, number)
                } else {
                    all.lends(VFORK, child, number)
                }
                all.waits_for_a_good_one(number)
            }
        } else {
            again(&mut all, one)
        }
        all.waits_for_one_that(4, SIGKILL);
        all.ends();
        let begins = all.here();
        all.forks(killer, 2);
        all.forks(lender, 3);
        all.waits_for_a_good_one(2);
        all.waits_for_a_good_one(3);
        // The first process gets it, whoever of the two ends first.
        all.waits_for_a_good_one(5);
        all.waits_for_nobody();
        all.ends();
        (all, begins)
    };
    alone(
        "vfork::two_programs_do_what_they_want_in_one_memory",
        move || {
            let (mut host, mut slow, mut job) = (linux(), Slow::new(PAGE), 0);
            for one in first_ones.clone() {
                for other in last_ones {
                    if one == Touches && other.takes_pages()
                        || other == Touches && one.takes_pages()
                    {
                        continue;
                    }
                    let (all, begins) = both(one, other);
                    [FIRST, SECOND, THIRD]
                        .into_iter()
                        .for_each(|at| host.hold(at));
                    job += 1;
                    launch_as(&mut host, LINUX, job, [0; 3], &program(&all.0, begins.0));
                    slow.serve(&mut host, |_, _| ());
                    host.let_go(SECOND);
                    slow.serve(&mut host, |_, _| ());
                    let mut places: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
                    places.sort();
                    assert_eq!(places, [FIRST, THIRD], "{one:?} beside {other:?}");
                    host.let_go(FIRST);
                    host.let_go(THIRD);
                    slow.serve(&mut host, |_, _| ());
                    let last = slow.news.last();
                    assert_eq!(last, Some(&(job, EXITED)), "{one:?} beside {other:?}")
                }
            }
            stop(host)
        },
    )
}

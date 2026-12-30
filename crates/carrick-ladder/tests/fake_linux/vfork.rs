//! `vfork`, and `clone` with the flags that make one: the child has its parent's memory, and the parent sleeps until the child has
//! let go of it. If the parent is killed meanwhile, two programs may be in one memory at the same time. `programs/vforks.rs` asks real
//! Linux.
use super::*;

/// `CLONE_VM`, `CLONE_VFORK` and SIGCHLD: vfork(2). glibc's `posix_spawn` asks for it so.
const LIKE_POSIX_SPAWN: [u64; 3] = [CLONE, 0x4100 | SIGCHLD, 0];
/// Each of the two flags alone, and SIGCHLD.
const VM_ALONE: [u64; 3] = [CLONE, CLONE_VM | SIGCHLD, 0];
const VFORK_ALONE: [u64; 3] = [CLONE, 0x4000 | SIGCHLD, 0];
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
/// The child is held at a place, and everybody else does what they can meanwhile. The parent can do nothing. If it went on, the child
/// would find what it wrote, also if that was before the child began.
#[test]
fn a_parent_sleeps_while_its_child_has_its_memory() {
    let mut all = Family::new();
    let child = all.here();
    all.comes_to(FIRST);
    all.finds_at(WORD, 1);
    all.ends();
    let begins = all.here();
    all.0.push(Step::Store(WORD, 1));
    all.lends(LIKE_POSIX_SPAWN, child, 2);
    all.0.push(Step::Store(WORD, 2));
    all.waits_for_a_good_one(2);
    all.ends();
    alone(
        "vfork::a_parent_sleeps_while_its_child_has_its_memory",
        || in_this_order(all, begins, &[FIRST]),
    )
}
/// Who is somewhere just now, in order.
fn are_at(host: &Host) -> Vec<u64> {
    let mut places: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
    places.sort();
    places
}
/// `CLONE_VM` alone: the child is in its parent's memory, and the two run beside each other. The child is held at a place, and its parent
/// comes to the next one all the same. Each finds what the other one has written meanwhile (`clone lends`, `lent`).
#[test]
fn two_run_in_one_memory() {
    let mut all = Family::new();
    let child = all.here();
    all.comes_to(FIRST);
    all.finds_at(WORD, 1);
    all.0.push(Step::Store(WORD, 2));
    all.comes_to(THIRD);
    all.finds_at(WORD, 3);
    all.ends();
    let begins = all.here();
    all.0.push(Step::Store(WORD, 1));
    all.lends(VM_ALONE, child, 2);
    all.comes_to(SECOND);
    all.finds_at(WORD, 2);
    all.0.push(Step::Store(WORD, 3));
    all.waits_for_a_good_one(2);
    all.waits_for_nobody();
    all.ends();
    alone("vfork::two_run_in_one_memory", || {
        both_are_at(
            all,
            begins,
            &[FIRST, SECOND],
            &[(FIRST, &[SECOND, THIRD]), (SECOND, &[THIRD]), (THIRD, &[])],
        )
    })
}
/// The same two, and the parent's program ends first. It isn't the container's first process, so the child goes on, and finds what was
/// there last (`lent`).
#[test]
fn a_memory_outlives_whoever_made_the_child() {
    let mut all = Family::new();
    let child = all.here();
    all.comes_to(FIRST);
    all.finds_at(WORD, 3);
    all.is_told(GETPPID, 1);
    all.ends();
    let parent = all.here();
    all.0.push(Step::Store(WORD, 1));
    all.lends(VM_ALONE, child, 3);
    all.comes_to(SECOND);
    all.0.push(Step::Store(WORD, 3));
    all.ends();
    let begins = all.here();
    all.forks(parent, 2);
    all.waits_for_a_good_one(2);
    all.comes_to(THIRD);
    all.waits_for_a_good_one(3);
    all.waits_for_nobody();
    all.ends();
    alone("vfork::a_memory_outlives_whoever_made_the_child", || {
        both_are_at(
            all,
            begins,
            &[FIRST, SECOND],
            &[(SECOND, &[FIRST, THIRD]), (FIRST, &[THIRD]), (THIRD, &[])],
        )
    })
}
/// `CLONE_VFORK` alone: the child has a copy, and its parent waits all the same, though it would disturb nobody. Neither finds what the
/// other one writes (`clone lends`, `clone vfork`).
#[test]
fn a_parent_waits_for_a_copy() {
    let mut all = Family::new();
    let child = all.here();
    all.comes_to(FIRST);
    all.finds_at(WORD, 1);
    all.0.push(Step::Store(WORD, 2));
    all.ends();
    let begins = all.here();
    all.0.push(Step::Store(WORD, 1));
    all.lends(VFORK_ALONE, child, 2);
    all.comes_to(SECOND);
    all.finds_at(WORD, 1);
    all.waits_for_a_good_one(2);
    all.waits_for_nobody();
    all.ends();
    alone("vfork::a_parent_waits_for_a_copy", || {
        both_are_at(all, begins, &[FIRST], &[(FIRST, &[SECOND]), (SECOND, &[])])
    })
}
/// The same, and both want the child's number. The parent has it before the child runs, and only then goes to sleep. So neither waits for
/// the other. Each has it in its own memory.
#[test]
fn a_waiting_parent_has_the_number_of_a_copy() {
    /// Beside the parent's word.
    const CHILDS: u32 = GIVES + 8;
    let mut all = Family::new();
    let child = all.here();
    all.finds_at(CHILDS.into(), 2);
    all.comes_to(FIRST);
    all.ends();
    let begins = all.here();
    let flags = VFORK_ALONE[1] as u32 | CLEARS | TELLS_CHILD;
    all.asks_for_the_number(flags, child, 2, [GIVES, CHILDS]);
    all.comes_to(SECOND);
    all.finds_at(WORD, 2);
    all.finds_at(CHILDS.into(), 0);
    all.waits_for_a_good_one(2);
    all.ends();
    alone("vfork::a_waiting_parent_has_the_number_of_a_copy", || {
        both_are_at(all, begins, &[FIRST], &[(FIRST, &[SECOND]), (SECOND, &[])])
    })
}
/// There is only one memory, so both places are in it. The child finds both numbers at its first look, and so does its parent at its own,
/// whether it has waited or not (`lent numbers`).
#[test]
fn both_find_the_numbers_in_one_memory() {
    alone("vfork::both_find_the_numbers_in_one_memory", || {
        both_find_the_numbers(VM_ALONE, &[FIRST, SECOND])
    })
}
/// Two that run in one memory meet at a number there: one sleeps until the other wakes it, and then the other way round. It's the same with
/// `FUTEX_PRIVATE_FLAG` (`lent wakes`).
#[test]
fn two_in_one_memory_wake_each_other() {
    alone("vfork::two_in_one_memory_wake_each_other", || {
        wake_each_other(FUTEX_PRIVATELY)
    })
}
#[test]
fn two_in_one_memory_wake_each_other_without_the_flag() {
    alone(
        "vfork::two_in_one_memory_wake_each_other_without_the_flag",
        || wake_each_other(0),
    )
}
const FUTEX_PRIVATELY: u32 = 128;
fn wake_each_other(flag: u32) {
    const FUTEX: u64 = 202;
    const WAKE: u32 = 1;
    let sleeps = [FUTEX, WORD, with_a_fourth(flag, 0)];
    let wakes = [FUTEX, with_a_third(GIVES, 1), with_a_fourth(WAKE | flag, 0)];
    let woken = |n| carrick_linux_abi::FutexFound(n).into();
    let mut all = Family::new();
    let child = all.here();
    all.asks(sleeps, woken(0));
    all.comes_to(FIRST);
    all.asks(wakes, woken(1));
    all.ends();
    let begins = all.here();
    all.lends(VM_ALONE, child, 2);
    all.comes_to(SECOND);
    all.asks(wakes, woken(1));
    all.asks(sleeps, woken(0));
    all.waits_for_a_good_one(2);
    all.ends();
    // Whoever is at no place sleeps at the number.
    both_are_at(all, begins, &[SECOND], &[(SECOND, &[FIRST]), (FIRST, &[])])
}
#[test]
fn both_find_the_numbers_of_a_vfork() {
    alone("vfork::both_find_the_numbers_of_a_vfork", || {
        both_find_the_numbers(LIKE_POSIX_SPAWN, &[FIRST])
    })
}
/// The child's number becomes 0 as it ends, in the memory of both. A parent that has waited finds that at its first look (`lent zero`).
#[test]
fn a_waiting_parent_finds_the_zero() {
    alone("vfork::a_waiting_parent_finds_the_zero", || {
        finds_the_zero(LIKE_POSIX_SPAWN, false)
    })
}
/// One that has gone on sleeps at the number, and is woken.
#[test]
fn a_parent_is_woken_at_the_number() {
    alone("vfork::a_parent_is_woken_at_the_number", || {
        finds_the_zero(VM_ALONE, true)
    })
}
fn finds_the_zero([_, flags, _]: [u64; 3], sleeps_there: bool) {
    const FUTEX: u64 = 202;
    /// Beside the parent's word.
    const CHILDS: u32 = GIVES + 8;
    let mut all = Family::new();
    let child = all.here();
    all.finds_at(CHILDS.into(), 2);
    all.comes_to(FIRST);
    all.ends();
    let begins = all.here();
    let flags = flags as u32 | TELLS_CHILD | CLEARS;
    all.asks_for_the_number(flags, child, 2, [GIVES, CHILDS]);
    if sleeps_there {
        // The child has written its number before it's held.
        all.comes_to(THIRD);
        let woken = carrick_linux_abi::FutexFound(0).into();
        all.asks([FUTEX, with_a_third(CHILDS, 2), 0], woken)
    }
    all.finds_at(CHILDS.into(), 0);
    all.comes_to(SECOND);
    all.waits_for_a_good_one(2);
    all.ends();
    if sleeps_there {
        let then: [(u64, &[u64]); 3] = [(THIRD, &[FIRST]), (FIRST, &[SECOND]), (SECOND, &[])];
        both_are_at(all, begins, &[FIRST, THIRD], &then)
    } else {
        both_are_at(all, begins, &[FIRST], &[(FIRST, &[SECOND]), (SECOND, &[])])
    }
}
/// These are somewhere while the child is held.
fn both_find_the_numbers([_, flags, _]: [u64; 3], meanwhile: &[u64]) {
    /// Beside the parent's word.
    const CHILDS: u32 = GIVES + 8;
    let mut all = Family::new();
    let child = all.here();
    all.finds_at(WORD, 2);
    all.finds_at(CHILDS.into(), 2);
    all.comes_to(FIRST);
    all.ends();
    let begins = all.here();
    all.asks_for_the_number(flags as u32 | TELLS_CHILD, child, 2, [GIVES, CHILDS]);
    all.finds_at(WORD, 2);
    all.comes_to(SECOND);
    all.finds_at(CHILDS.into(), 2);
    all.waits_for_a_good_one(2);
    all.ends();
    let then: [(u64, &[u64]); 2] = [(FIRST, &[SECOND]), (SECOND, &[])];
    both_are_at(all, begins, meanwhile, &then)
}
/// Who is where once everybody has done what they can. Then one after the other goes on alone, and these are somewhere after that.
fn both_are_at(all: Family, begins: Begin, first: &[u64], then: &[(u64, &[u64])]) {
    let (mut host, mut slow) = (linux(), Slow::new(PAGE));
    [FIRST, SECOND, THIRD]
        .into_iter()
        .for_each(|at| host.hold(at));
    launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
    slow.serve(&mut host, |_, _| ());
    assert_eq!(are_at(&host), first, "who runs beside whom");
    for (goes, rest) in then {
        host.let_go(*goes);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(are_at(&host), *rest, "who is where after {goes:#x}")
    }
    assert_eq!(
        slow.news.last(),
        Some(&(1, EXITED)),
        "how the first one ended"
    );
    stop(host)
}
/// The child has a second thread, and each of the two stops at a place. Whoever is at `goes` goes on alone, and then these are where.
fn one_of_a_borrowers_threads_leaves(goes: u64, then: &[u64], rest: &[u64]) {
    let mut all = Family::new();
    let second = all.here();
    all.comes_to(SECOND);
    all.leaves();
    let child = all.here();
    all.adds(second, 3, threads::NUMBER);
    all.comes_to(FIRST);
    all.leaves();
    let begins = all.here();
    all.lends(VFORK, child, 2);
    all.comes_to(THIRD);
    all.waits_for_a_good_one(2);
    all.waits_for_nobody();
    all.ends();
    let (mut host, mut slow) = (linux_with(4), Slow::new(PAGE));
    [FIRST, SECOND, THIRD]
        .into_iter()
        .for_each(|at| host.hold(at));
    launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
    slow.serve(&mut host, |_, _| ());
    assert_eq!(are_at(&host), [FIRST, SECOND], "the parent sleeps");
    host.let_go(goes);
    slow.serve(&mut host, |_, _| ());
    assert_eq!(
        are_at(&host),
        then,
        "who is where once one of them has left"
    );
    for at in rest {
        host.let_go(*at);
        slow.serve(&mut host, |_, _| ())
    }
    slow.serve_until(&mut host, 1, EXITED);
    stop(host)
}
/// Its first thread leaves. The parent goes on beside the other one, in the same memory. Real Linux does so (`clone vfork`).
#[test]
fn a_borrowers_first_thread_leaves() {
    alone("vfork::a_borrowers_first_thread_leaves", || {
        one_of_a_borrowers_threads_leaves(FIRST, &[SECOND, THIRD], &[SECOND, THIRD])
    })
}
/// The other one leaves, and that changes nothing for the parent (`clone vfork`).
#[test]
fn a_borrowers_second_one_leaves() {
    alone("vfork::a_borrowers_second_one_leaves", || {
        one_of_a_borrowers_threads_leaves(SECOND, &[FIRST], &[FIRST, THIRD])
    })
}
/// The child wants to become a program that isn't there, and its parent sleeps on. Then it becomes one that is, and the parent goes on
/// beside that, in a memory that is its own again. The child has written there where the name is that it wants next.
#[test]
fn an_execve_gives_the_memory_back() {
    /// Its name, and behind it one that nobody has.
    const OTHER: &[u8] = b"/other\0";
    const BOTH: &[u8] = b"/other\0/nobody\0";
    let mut other = Family::new();
    let other_begins = other.here();
    other.comes_to(SECOND);
    other.ends();
    let other = file(&[], &other.0, other_begins.0);

    let mut all = Family::new();
    let child = all.here();
    all.asks([EXECVE, FAR + OTHER.len() as u64, 0], Errno::ENOENT.into());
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
    let first = file(BOTH, &all.0, begins.0);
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
        launch_linux(&mut host, 1, [0; 3], &payload);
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
/// A process forks in its parent's memory and wants its child's number there: `CLONE_PARENT_SETTID`. It's killed while it stands at that
/// word. Its parent goes on, and finds the number, and there is a child. Real Linux has never left a number without one: 1,455 numbers
/// after 3,300 kills in the middle of a `clone`, each of somebody who was there (6.12, x86-64).
///
/// It's the same if the child is in that memory too, and if it's to wait for the child: nobody waits for that one any more, and it runs.
#[test]
fn a_number_is_of_somebody_who_is_there() {
    alone("vfork::a_number_is_of_somebody_who_is_there", || {
        is_there_after_a_kill(SIGCHLD as u32 | CLEARS | TELLS_CHILD)
    })
}
#[test]
fn a_number_is_of_somebody_in_this_memory() {
    alone("vfork::a_number_is_of_somebody_in_this_memory", || {
        is_there_after_a_kill(VM_ALONE[1] as u32)
    })
}
#[test]
fn a_child_begins_though_its_lender_is_killed() {
    alone("vfork::a_child_begins_though_its_lender_is_killed", || {
        is_there_after_a_kill(LIKE_POSIX_SPAWN[1] as u32)
    })
}
fn is_there_after_a_kill(flags: u32) {
    let mut all = Family::new();
    let child = all.here();
    all.comes_to(FOURTH);
    all.ends();
    let borrower = all.here();
    all.asks_for_the_number(flags, child, 4, [GIVES, 0]);
    all.ends();
    let killer = all.here();
    all.comes_to(SECOND);
    all.does([KILL, 3, SIGKILL]);
    all.ends();
    let begins = all.here();
    all.forks(killer, 2);
    all.lends(VFORK, borrower, 3);
    all.waits_for_one_that(3, SIGKILL);
    all.comes_to(THIRD);
    all.finds_at(WORD, 4);
    all.waits_for_a_good_one(2);
    all.waits_for_a_good_one(4);
    all.waits_for_nobody();
    all.ends();
    let (mut host, mut slow) = (linux(), Slow::new(PAGE));
    let places = [SECOND, THIRD, FOURTH, WORD];
    places.into_iter().for_each(|at| host.hold(at));
    launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
    slow.serve(&mut host, |_, _| ());
    host.let_go(SECOND);
    slow.serve(&mut host, |_, _| ());
    only_one_is_at(&host, WORD);
    host.let_go(WORD);
    slow.serve(&mut host, |_, _| ());
    let mut held: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
    held.sort();
    assert_eq!(
        held,
        [THIRD, FOURTH],
        "its parent finds a number, and nobody has it"
    );
    host.let_go(FOURTH);
    host.let_go(THIRD);
    slow.serve_until(&mut host, 1, EXITED);
    stop(host)
}
/// SIGTSTP comes to a parent in `vfork`, and its second thread would take it. The parent hears of it and doesn't pass it on, so nobody stops
/// until the child has let go: that one finds what the second thread wrote after the signal. Real Linux does so: `stop_short`.
#[test]
fn a_stop_waits_until_the_memory_is_back() {
    const CHILD: u32 = 4;
    let tstp = Signal::SIGTSTP;
    let mut all = Family::new();
    let child = all.here();
    all.comes_to(FIRST);
    all.finds_at(WORD, 1);
    all.ends();
    let second = all.here();
    all.comes_to(SECOND);
    all.does([KILL, 2, tstp.get().into()]);
    // The parent has heard of it by now. Whoever has to stand does so on the way out of this call.
    all.comes_to(THIRD);
    all.does([RT_SIGPENDING, OWN, SET.into()]);
    all.0.push(Step::Store(WORD, 1));
    all.0.push(Step::Call(threads::futex(WORD as u32, 128, 1)));
    let parent = all.here();
    // Or its group would have no tie to the session, and SIGTSTP would do nothing.
    all.does([SETPGID, 0, 0]);
    all.adds(second, 3, (WORD + 8) as u32);
    all.lends(VFORK, child, CHILD);
    all.waits_for_a_good_one(CHILD);
    all.ends();
    let begins = all.here();
    all.forks(parent, 2);
    all.waits_for_a_stop(2, stopped_by(tstp));
    all.does([KILL, 2, Signal::SIGCONT.get().into()]);
    all.waits_for_a_good_one(2);
    all.ends();
    alone("vfork::a_stop_waits_until_the_memory_is_back", || {
        let mut one = OneByOne::new();
        let (end, gaps) = one.goes_through(&all, begins, &[SECOND, THIRD, FIRST]);
        assert_eq!(
            end, EXITED,
            "whether it stopped before the child had let go"
        );
        assert_eq!(gaps, Gaps::NONE, "all of it is written");
        stop(one.host)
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
    launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
    slow.serve(&mut host, |_, _| ());
    only_one_is_at(&host, FIRST);
    host.let_go(FIRST);
    kill(&mut host, 1);
    slow.serve_until(&mut host, 1, KILLED);
    slow.serve(&mut host, |_, _| ());
    stop(host)
}
/// Three programs are in one memory. The first sleeps in `vfork`, and its child forks, which takes more than one piece. In the middle
/// of that others get its CPU, and just then the third one writes to two pages that nobody has touched: the first where the fork has
/// been already, the second where it comes only later.
///
/// On Linux a child has the memory as it was at one moment. So it never has the second write without the first. Here the writer waits
/// until the fork is over, and the child has neither. It goes on after that, though the forking one still has the first one's memory.
/// And the first one sleeps until that is given back, and then has both writes.
#[test]
fn a_long_fork_in_a_lent_memory_gives_way() {
    const SET_AFFINITY: u64 = 203;
    const WRITER: u64 = SECOND;
    const FORKS: u64 = SECOND + 8;
    const GETS_THE_CPU: u64 = SECOND + 16;
    const HAS_FORKED: u64 = SECOND + 24;
    const HAS_WRITTEN: u64 = SECOND + 32;
    const GOES_ON: u64 = SECOND + 40;
    const BEFORE_COPY: u64 = SECOND + 48;
    const WRITER_READY: u64 = SECOND + 56;
    const WRITER_ARM: u64 = SECOND + 64;
    // A piece of a fork has 64 steps. First each mapping takes one: the program has about 50. Then a child gets the pages of each block
    // in one step. So the first block goes with the first piece, and the last with the second.
    const PAIRS: u64 = 22;
    const BLOCKS: u32 = 20;
    const BLOCK: u32 = 2 << 20;
    const MANY: u32 = 0x9000_0000;
    let block = |n: u32| u64::from(MANY + n * BLOCK);
    let [early, late] = [0, BLOCKS - 1].map(|n| block(n) + PAGE as u64);
    let mut all = Family::new();
    let waits_for_a_cpu = all.here();
    all.comes_to(GETS_THE_CPU);
    all.ends();
    let copy = all.here();
    all.finds_at(early, 0);
    all.finds_at(late, 0);
    all.ends();
    let forks = all.here();
    all.comes_to(FORKS);
    all.waits_for_nobody();
    all.forks(waits_for_a_cpu, 6);
    all.comes_to(BEFORE_COPY);
    all.forks(copy, 7);
    all.comes_to(HAS_FORKED);
    all.waits_for_a_good_one(6);
    all.waits_for_a_good_one(7);
    all.ends();
    let writes = all.here();
    // Pin WRITER to CPU 0 before WRITER_READY while killer is pinned to CPU 1 at FIRST.
    all.0.push(Step::Store(OWN + 8, 1));
    all.asks(
        [SET_AFFINITY, with_a_third(0, (OWN + 8) as u32), 8],
        ().into(),
    );
    all.comes_to(WRITER_READY);
    // Yield on CPU 0 so killer (now pinned to CPU 0) runs READ(3, 1) and sleeps, clearing any stale slice.
    all.0.push(Step::Call([SCHED_YIELD, 0, 0]));
    all.comes_to(WRITER_ARM);
    // Wake the sleeping killer (pinned to CPU 0) at t0 + SLICE/2 so CPU 0 arms its slice later than CPU 1.
    all.moves(WRITE, [4, 1], OWN, bytes(1));
    // Allow WRITER on both CPUs again so it can run on CPU 1 once GETS_THE_CPU finishes.
    all.0.push(Step::Store(OWN + 8, 3));
    all.asks(
        [SET_AFFINITY, with_a_third(0, (OWN + 8) as u32), 8],
        ().into(),
    );
    all.comes_to(WRITER);
    all.0.push(Step::Store(early, 1));
    all.0.push(Step::Store(late, 1));
    all.comes_to(HAS_WRITTEN);
    all.ends();
    let middle = all.here();
    all.lends(VFORK, writes, 4);
    all.ends();
    let killer = all.here();
    // Pin killer to CPU 1 before FIRST so WRITER can take CPU 0 without blocking killer.
    all.0.push(Step::Store(OWN + 16, 2));
    all.asks(
        [SET_AFFINITY, with_a_third(0, (OWN + 16) as u32), 8],
        ().into(),
    );
    all.comes_to(FIRST);
    all.does([KILL, 3, SIGKILL]);
    // Move killer to CPU 0 before sleeping so waking it later arms CPU 0's slice.
    all.0.push(Step::Store(OWN + 16, 1));
    all.asks(
        [SET_AFFINITY, with_a_third(0, (OWN + 16) as u32), 8],
        ().into(),
    );
    all.moves(READ, [3, 1], OWN, bytes(1));
    all.ends();
    let begins = all.here();
    all.pipes(OWN, 0, [3, 4]);
    all.forks(killer, 2);
    all.maps([MANY, BLOCKS * BLOCK], WRITES, 0, true);
    (0..BLOCKS).for_each(|n| all.0.push(Step::Store(block(n), 1)));
    // Anywhere, and each with other rights than its neighbours, or they would be one.
    for may in [READS, WRITES] {
        const PRIVATE_ANONYMOUS: u32 = 0x22;
        let len = with_a_fourth(PAGE as u32, PRIVATE_ANONYMOUS);
        all.0.push(Step::Call([MMAP, with_a_third(0, may), len]))
    }
    let times = PAIRS - 1;
    all.0.push(Step::Repeat { back: 2, times });
    // Whoever kills the one in the middle leaves this one and the writer in one memory.
    all.lends(VFORK, middle, 3);
    all.lends(VFORK, forks, 5);
    all.comes_to(GOES_ON);
    all.finds_at(early, 1);
    all.finds_at(late, 1);
    all.waits_for_one_that(3, SIGKILL);
    for child in [2, 4, 5] {
        all.waits_for_a_good_one(child)
    }
    all.waits_for_nobody();
    all.ends();
    // Lets go of the first, and then both CPUs are held at these.
    let steps = [
        (FIRST, vec![FORKS, WRITER_READY]),
        (WRITER_READY, vec![FORKS, WRITER_ARM]),
        (FORKS, vec![BEFORE_COPY, WRITER_ARM]),
        (WRITER_ARM, vec![WRITER, BEFORE_COPY]),
        // The fork isn't over, or it would be the forking one that is held.
        (BEFORE_COPY, vec![WRITER, GETS_THE_CPU]),
        // The writer waits, and that lets the fork go on.
        (WRITER, vec![GETS_THE_CPU, HAS_FORKED]),
        (GETS_THE_CPU, vec![HAS_FORKED, HAS_WRITTEN]),
        (HAS_FORKED, vec![HAS_WRITTEN, GOES_ON]),
        (HAS_WRITTEN, vec![GOES_ON]),
        (GOES_ON, vec![]),
    ];
    alone("vfork::a_long_fork_in_a_lent_memory_gives_way", || {
        const SLICE: Ticks = Ticks(3 * FakeCpu::HZ / 1000);
        let (mut host, mut slow) = (linux_then(2), Slow::new(PAGE));
        let places = [
            FIRST,
            WRITER_READY,
            WRITER_ARM,
            WRITER,
            FORKS,
            BEFORE_COPY,
            GETS_THE_CPU,
            HAS_FORKED,
            HAS_WRITTEN,
            GOES_ON,
        ];
        places.iter().for_each(|&at| host.hold(at));
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        for (at, then) in steps {
            if at == WRITER_READY {
                // Queue is empty: advance one slice so WRITER's yield clears any stale slice on its CPU.
                host.time_passes(SLICE);
            } else if at == WRITER_ARM || at == BEFORE_COPY {
                // Stagger the two CPUs' slices by half a slice: FORKS's slice expires at BEFORE_COPY
                // while WRITER's CPU is already sliced with half a slice left, so WRITER is not preempted
                // before touching `early` and `late`.
                host.time_passes(Ticks(SLICE.0 / 2));
            }
            host.let_go(at);
            slow.serve(&mut host, |_, _| ());
            let mut held: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
            held.sort();
            let mut expected = then;
            expected.sort();
            assert_eq!(held, expected, "who has a CPU after {at:#x}")
        }
        assert_eq!(
            slow.news.last(),
            Some(&(1, EXITED)),
            "how the first one ended"
        );
        stop(host)
    })
}
/// There is no memory for a child that needs none of its own: the parent hears ENOMEM each time, and doesn't sleep. In the end there is
/// enough. It needs less than a fork's child, because nobody copies a mapping or a page table.
#[test]
fn a_vfork_without_memory_is_refused() {
    alone("vfork::a_vfork_without_memory_is_refused", || {
        refused_without_memory(LIKE_POSIX_SPAWN)
    })
}
/// The same if the parent goes on beside the child.
#[test]
fn a_child_beside_its_parent_without_memory_is_refused() {
    alone(
        "vfork::a_child_beside_its_parent_without_memory_is_refused",
        || refused_without_memory(VM_ALONE),
    )
}
/// And if it waits for a child that needs a copy.
#[test]
fn a_copy_without_memory_leaves_nobody_waiting() {
    alone("vfork::a_copy_without_memory_leaves_nobody_waiting", || {
        refused_without_memory(VFORK_ALONE)
    })
}
fn refused_without_memory(call: [u64; 3]) {
    let mut all = Family::new();
    let child = all.here();
    all.ends();
    let begins = all.here();
    all.lends(call, child, 2);
    all.waits(ANY, 2);
    all.waits_for_nobody();
    all.ends();
    let mut host = short::<false>();
    let mut slow = Slow::new(PAGE);
    launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
    slow.serve(&mut host, |_, _| ());
    assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how the parent ended");
    stop(host)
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
                    launch_linux(&mut host, job, [0; 3], &program(&all.0, begins.0));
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
/// The child is about to fill memory, and somebody else to want some.
const FILLS: u64 = FIRST;
const WANTS: u64 = SECOND;
/// The parent has found all as it has to be.
const GOES_ON: u64 = THIRD;
/// The first process begins with these two: [`beside_a_refused_borrower`].
const BEGINS: u64 = SECOND + 40;
const NOW: u64 = SECOND + 48;
/// Where the child's pages are, and how many frames there are when it begins. It wants more. The first page has a mark.
const PLACE: u32 = 0x1000_0000;
const LEN: u32 = PAGE as u32;
const FRAMES: u64 = 20;
const MANY: Range<u32> = IN_THE_PIPE..IN_THE_PIPE + 40;
const MARK: u64 = 77;
/// So many pages somebody else wants, and so many has the child's pipe.
const SOME: u32 = 10;
const IN_THE_PIPE: u32 = 16;
fn touches(all: &mut Family, pages: Range<u32>) {
    let steps = pages.map(|n| Step::Store(u64::from(PLACE + n * LEN), 1));
    all.0.extend(steps)
}
/// A child that has its parent's memory, and fills the machine's.
fn fills_memory(all: &mut Family, has_a_pipe: bool) -> Begin {
    let child = all.here();
    if has_a_pipe {
        all.pipes(OWN, 0, [3, 4]);
        let len = IN_THE_PIPE * LEN;
        all.moves(WRITE, [4, len], PLACE.into(), bytes(len as usize))
    }
    all.0.push(Step::Store(PLACE.into(), MARK));
    all.comes_to(FILLS);
    touches(all, MANY);
    all.ends();
    child
}
/// The first process begins, and has room for those pages.
fn has_the_pages(all: &mut Family) -> Begin {
    let begins = all.here();
    // It stops twice before it does anything. It may be its CPU that hears of the thief, and only between the two.
    all.comes_to(BEGINS);
    all.comes_to(NOW);
    all.maps([PLACE, MANY.end * LEN], WRITES, 0, true);
    begins
}
/// Memory is full, and the child of a `vfork` wants one page more. It is refused that, and ends of it. Somebody else needs memory just
/// then, and is next in line. That one has to wait until all is back that comes back with the child, and no longer: the memory itself
/// lives on with whoever else has it.
///
/// When the child wants its last page, a piece of the heap is on its way on another CPU, so the child waits for that. It's no page, so
/// the child is refused. But its CPU, which has been woken, doesn't come, as if a program there computed for ever. So the other one
/// gets in line first, and then its CPU has nobody else to run than the child.
///
/// Before all that somebody may be at a place for a while, and somebody else isn't there yet.
fn beside_a_refused_borrower(
    name: &str,
    all: &Family,
    begins: Begin,
    before: Option<(u64, &[u64])>,
) {
    /// The size of the piece: 1,024 bytes. Nobody here wants one.
    const SIZE: u64 = 4;
    let its = super::HERE;
    let thief = [
        Step::Load(its),
        Step::Call([DROP_ONE, FRAMES, SIZE]),
        Step::Load(THERE),
        Step::Call([GIVE, 0, 0]),
    ];
    alone(name, || {
        let (mut host, mut slow) = (at_that_time(with_a_thief(5)), Slow::new(PAGE));
        let are_at = |host: &mut Host, slow: &mut Slow, want: &[u64], what| {
            slow.serve(host, |_, _| ());
            let mut places: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
            let mut want = want.to_vec();
            places.sort();
            want.sort();
            assert_eq!(places, want, "{what}")
        };
        let first = before.map(|(first, _)| first);
        let holds = [BEGINS, NOW, WANTS, FILLS, GOES_ON, its, HAS_DROPPED, THERE];
        let all_places = holds.into_iter().chain(first);
        all_places.for_each(|at| host.hold(at));
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        are_at(&mut host, &mut slow, &[BEGINS], "nobody else is there");
        launch(&mut host, 2, [0; 3], &code(&thief));
        slow.serve(&mut host, |_, _| ());
        host.let_go(BEGINS);
        are_at(&mut host, &mut slow, &[NOW, its], "the thief is there");
        host.let_go(NOW);
        if let Some((first, others)) = before {
            let want = [&[its, first], others].concat();
            are_at(&mut host, &mut slow, &want, "before all that");
            host.let_go(first)
        }
        let want = [its, WANTS, FILLS];
        are_at(&mut host, &mut slow, &want, "all are there");
        let held = host.held();
        let own = held.iter().find(|(_, at)| *at == FILLS);
        let (own, _) = *own.expect("that was just now");
        let woken = Host::WOKEN + u64::from(own.0);
        // Lets go of the first, and then these are held.
        let steps = [
            (its, vec![HAS_DROPPED, WANTS, FILLS], "memory is taken"),
            (FILLS, vec![HAS_DROPPED, WANTS], "the child waits"),
            (
                HAS_DROPPED,
                vec![THERE, WANTS, woken],
                "its CPU doesn't come",
            ),
            // The other one waits, and leaves its CPU to the child.
            (WANTS, vec![THERE, woken, GOES_ON], "the parent goes on"),
            (woken, vec![THERE, GOES_ON], "nobody was there"),
            (GOES_ON, vec![THERE], "all have ended"),
        ];
        for (at, then, what) in steps {
            if at == HAS_DROPPED {
                host.hold_woken(own)
            }
            host.let_go(at);
            are_at(&mut host, &mut slow, &then, what)
        }
        assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how the first ended");
        host.let_go(THERE);
        slow.serve(&mut host, |_, _| ());
        stop(host)
    })
}
/// What comes back with the child.
#[derive(Clone, Copy, Debug, PartialEq)]
enum GivesBack {
    /// The pages of a pipe that nobody else has.
    APipe,
    /// The kernel keeps up to 15 stacks that nobody uses. The child's is the 16th, and then the frames of eight go back.
    Stacks,
    /// Less than a page.
    Nothing,
}
/// Another program is the next in line. The parent finds in its memory what the child has written.
fn another_program_is_next(name: &str, gives: GivesBack) {
    /// So many programs have a stack each, and are all there at once.
    const HAVE_STACKS: u64 = FOURTH;
    const STACKS: u32 = 15;
    const OTHER: u32 = 2;
    const FIRST_OF_THEM: u32 = 3;
    let has_stacks = gives == GivesBack::Stacks;
    let mut all = Family::new();
    let other = all.here();
    all.comes_to(WANTS);
    touches(&mut all, MANY.start..MANY.start + SOME);
    all.ends();
    let child = fills_memory(&mut all, gives == GivesBack::APipe);
    // One in the memory of the other, and each sleeps until the next one has ended.
    let ends = all.here();
    all.ends();
    let have_stacks = all.here();
    all.0.push(Step::Call(VFORK));
    all.back(ends, 0);
    let times = (STACKS - 2).into();
    all.0.push(Step::Repeat { back: 2, times });
    all.moves(WRITE, [4, 8], WORD, bytes(8));
    all.comes_to(HAVE_STACKS);
    all.ends();
    let begins = has_the_pages(&mut all);
    all.forks(other, OTHER);
    let number = if has_stacks {
        all.pipes(OWN, 0, [3, 4]);
        all.forks(have_stacks, FIRST_OF_THEM);
        // Then those are all there, and the next number is the child's.
        all.moves(READ, [3, 8], WORD, bytes(8));
        FIRST_OF_THEM + STACKS
    } else {
        OTHER + 1
    };
    // From here on that page is its own, and a wait needs no memory for it.
    all.0.push(Step::Store(WORD, 0));
    all.lends(LIKE_POSIX_SPAWN, child, number);
    all.finds_at(PLACE.into(), MARK);
    all.waits_for_one_that(number, SIGKILL);
    all.comes_to(GOES_ON);
    let end_of_the_other = match gives {
        GivesBack::Nothing => SIGKILL,
        GivesBack::APipe | GivesBack::Stacks => 0,
    };
    all.waits_for_one_that(OTHER, end_of_the_other);
    // Until nobody is left.
    all.0.push(Step::Call([WAIT4, ANY.into(), 0]));
    let n = Answer::from(Errno::ECHILD).register();
    all.0.push(Step::Until { back: 1, n });
    all.ends();
    let before = has_stacks.then_some((HAVE_STACKS, &[WANTS, FILLS][..]));
    beside_a_refused_borrower(name, &all, begins, before)
}
#[test]
fn a_refused_borrowers_pipe_is_for_the_next() {
    another_program_is_next(
        "vfork::a_refused_borrowers_pipe_is_for_the_next",
        GivesBack::APipe,
    )
}
#[test]
fn a_refused_borrowers_stack_is_for_the_next() {
    another_program_is_next(
        "vfork::a_refused_borrowers_stack_is_for_the_next",
        GivesBack::Stacks,
    )
}
/// Then the next one is refused too. That shows that the other two tests are about what comes back.
#[test]
fn nobody_waits_for_a_memory_that_lives_on() {
    another_program_is_next(
        "vfork::nobody_waits_for_a_memory_that_lives_on",
        GivesBack::Nothing,
    )
}
/// The next in line is in the same memory. A program had lent it to one that had lent it on, and the one in the middle has been killed.
/// So both run at the same time, and only one of them was refused.
#[test]
fn a_refused_borrower_ends_alone() {
    const KILLS: u64 = FOURTH;
    let mut all = Family::new();
    let child = fills_memory(&mut all, true);
    let middle = all.here();
    all.lends(LIKE_POSIX_SPAWN, child, 4);
    all.ends();
    let killer = all.here();
    all.comes_to(KILLS);
    all.does([KILL, 3, SIGKILL]);
    all.ends();
    let begins = has_the_pages(&mut all);
    all.forks(killer, 2);
    // From here on that page is its own, and a wait needs no memory for it.
    all.0.push(Step::Store(WORD, 0));
    all.lends(VFORK, middle, 3);
    all.comes_to(WANTS);
    // The child never comes so far.
    touches(&mut all, MANY.end - SOME..MANY.end);
    all.finds_at(PLACE.into(), MARK);
    all.waits_for_a_good_one(2);
    all.waits_for_one_that(3, SIGKILL);
    all.waits_for_one_that(4, SIGKILL);
    all.waits_for_nobody();
    all.comes_to(GOES_ON);
    all.ends();
    let before = Some((KILLS, &[FILLS][..]));
    beside_a_refused_borrower("vfork::a_refused_borrower_ends_alone", &all, begins, before)
}
/// After `vfork` and `execve`, the parent finds every close-on-exec descriptor already closed. With more than one stretch
/// of descriptors (`IN_ONE_STRETCH == 128`), `close_for_exec` gives way in the middle on one CPU, and the parent must not
/// have been woken yet.
#[test]
fn an_execve_closes_its_descriptors_before_its_parent_goes_on() {
    const OTHER: &[u8] = b"/other\0";
    const CLOSES_ON_EXEC: u32 = 0o2_000_000;
    const DUP_AND_MARK: u64 = 1030; // F_DUPFD_CLOEXEC
    let mut other = Family::new();
    let other_begins = other.here();
    other.ends();
    let other = file(&[], &other.0, other_begins.0);

    let mut all = Family::new();
    let dummy = all.here();
    all.moves(READ, [3, 1], OWN, bytes(1));
    all.comes_to(SECOND);
    all.ends();
    let child = all.here();
    // Wake the sleeping sibling so it enters the run queue and arms the slice before execve.
    all.moves(WRITE, [4, 1], OWN, bytes(1));
    all.comes_to(SECOND + 8);
    all.asks([EXECVE, FAR, 0], ().into());
    let begins = all.here();
    all.pipes(OWN, CLOSES_ON_EXEC.into(), [3, 4]);
    all.0
        .push(Step::Call([FCNTL, with_a_third(1, 5), DUP_AND_MARK]));
    all.0.push(Step::Until { back: 1, n: 134 });
    all.pipes(OWN, (CLOSES_ON_EXEC | NONBLOCK).into(), [135, 136]);
    // Pre-fault the page containing SECOND before holding at SECOND + 8.
    all.0.push(Step::Store(SECOND + 16, 0));
    alone_with_its_cpu(&mut all);
    all.forks(dummy, 2);
    all.lends(VFORK, child, 3);
    all.asks([CLOSE, 136, 0], ().into());
    all.moves(READ, [135, 1], WORD, bytes(0));
    all.waits_for_a_good_one(2);
    all.waits_for_a_good_one(3);
    all.waits_for_nobody();
    all.ends();

    let first = file(OTHER, &all.0, begins.0);
    let other = File {
        path: c"/other",
        ..File::unnamed(&other)
    };
    let payload = linux_files(Features::default(), &[File::unnamed(&first), other]);
    alone(
        "vfork::an_execve_closes_its_descriptors_before_its_parent_goes_on",
        || {
            const SLICE: Ticks = Ticks(3 * FakeCpu::HZ / 1000);
            let (mut host, mut slow) = (linux_then(1), Slow::new(PAGE));
            host.hold(FIRST);
            host.hold(SECOND);
            host.hold(SECOND + 8);
            launch_linux(&mut host, 1, [0; 3], &payload);
            slow.serve(&mut host, |_, _| ());
            only_one_is_at(&host, FIRST);
            host.let_go(FIRST);
            slow.serve(&mut host, |_, _| ());
            only_one_is_at(&host, SECOND + 8);
            host.time_passes(SLICE);
            host.let_go(SECOND + 8);
            host.let_go(SECOND);
            slow.serve(&mut host, |_, _| ());
            assert_eq!(
                slow.news.last(),
                Some(&(1, EXITED)),
                "the parent finds its close-on-exec pipe still open: {:?}",
                slow.news
            );
            stop(host)
        },
    )
}
/// Even a single close-on-exec pipe whose last write end is the child's must be drained before `execve` wakes its `vfork`
/// parent. The child's CPU stops as it wakes the parent; a brother ends so the parent runs on that CPU and signals a reader
/// that checks the pipe without waiting.
#[test]
fn an_execve_drains_its_closed_pipes_before_its_parent_goes_on() {
    const OTHER: &[u8] = b"/other\0";
    const CLOSES_ON_EXEC: u32 = 0o2_000_000;
    let mut other = Family::new();
    let other_begins = other.here();
    other.waits_for_a_good_one(4);
    other.ends();
    let other = file(&[], &other.0, other_begins.0);

    let mut all = Family::new();
    let brother = all.here();
    all.comes_to(SECOND);
    all.ends();
    let reader = all.here();
    all.asks([CLOSE, 4, 0], ().into());
    all.asks([CLOSE, 6, 0], ().into());
    all.moves(READ, [3, 1], WORD, bytes(1));
    all.moves(READ, [5, 1], WORD, bytes(0));
    all.ends();
    let child = all.here();
    all.pipes(OWN, (CLOSES_ON_EXEC | NONBLOCK).into(), [5, 6]);
    all.forks(reader, 4);
    all.asks([CLOSE, 3, 0], ().into());
    all.asks([CLOSE, 4, 0], ().into());
    all.asks([CLOSE, 5, 0], ().into());
    all.comes_to(FIRST);
    all.asks([EXECVE, FAR, 0], ().into());
    let begins = all.here();
    all.forks(brother, 2);
    all.pipes(OWN, 0, [3, 4]);
    all.lends(VFORK, child, 3);
    all.moves(WRITE, [4, 1], WORD, bytes(1));
    all.waits_for_a_good_one(2);
    all.waits_for_a_good_one(3);
    all.waits_for_nobody();
    all.ends();

    let first = file(OTHER, &all.0, begins.0);
    let other = File {
        path: c"/other",
        ..File::unnamed(&other)
    };
    let payload = linux_files(Features::default(), &[File::unnamed(&first), other]);
    alone(
        "vfork::an_execve_drains_its_closed_pipes_before_its_parent_goes_on",
        || {
            let (mut host, mut slow) = (linux(), Slow::new(PAGE));
            [FIRST, SECOND].into_iter().for_each(|at| host.hold(at));
            launch_linux(&mut host, 1, [0; 3], &payload);
            slow.serve(&mut host, |_, _| ());
            let held = host.held();
            let at = |place| {
                held.iter()
                    .find(|(_, at)| *at == place)
                    .map(|(cpu, _)| *cpu)
            };
            let childs = at(FIRST).expect("the child");
            let _ = at(SECOND).expect("its brother");
            host.hold_waker(childs);
            host.let_go(FIRST);
            slow.serve(&mut host, |_, _| ());
            let wakes = host
                .held()
                .iter()
                .any(|(cpu, at)| *cpu == childs && *at != SECOND);
            assert!(
                wakes,
                "the child is about to wake its parent: {:?}",
                host.held()
            );
            host.let_go(SECOND);
            slow.serve(&mut host, |_, _| ());
            host.let_go_waker(childs);
            slow.serve(&mut host, |_, _| ());
            assert_eq!(
                slow.news.last(),
                Some(&(1, EXITED)),
                "the closed pipe wasn't drained before the parent went on: {:?}",
                slow.news
            );
            stop(host)
        },
    )
}
/// Two processes share `OfTheMemory` after a middle `vfork` borrower is killed. Process 1 runs `execve` on an ELF with a
/// writable+executable segment while Process 4 sets `PR_SET_MDWE` on the shared memory.
///
/// Holding Process 1's CPU at `FakeCpu::activate` stops it inside `cx.commit_space` (`ActiveSpace::enter` ->
/// `ThisCpu::enter` -> `Arch::activate`), which is strictly after `memory::has_only_old_code` has checked the MDWE rule
/// and strictly before `me.begin_again` commits the new program's `OfTheMemory` rules (with no kernel locks held). Letting
/// Process 4 call `PR_SET_MDWE` right then must not let the RWX binary start with `PR_GET_MDWE == 1`: `execve` reads the
/// memory's rules once before the check and commits that same snapshot.
#[test]
fn an_execve_reads_the_mdwe_rule_once() {
    const SET_MDWE: u64 = 65;
    const GET_MDWE: u64 = 66;
    let mut bad = Family::new();
    let bad_begins = bad.here();
    bad.asks([PRCTL, GET_MDWE, 0], NewCode::May.into());
    bad.waits_for_a_good_one(4);
    bad.waits_for_nobody();
    bad.ends();
    let bad_code = code(&bad.0);
    let bad = linux_file(
        &[
            Part {
                at: AT,
                may: SegmentFlags(SegmentFlags::WRITE.0 | SegmentFlags::EXECUTE.0),
                bytes: &bad_code,
                len: PAGE,
            },
            Part {
                at: OWN,
                may: SegmentFlags::WRITE,
                bytes: &[],
                len: PAGE,
            },
        ],
        AT + bad_begins.0 * Step::LEN,
    );

    let mut all = Family::new();
    let last = all.here();
    all.comes_to(SECOND);
    all.asks([PRCTL, SET_MDWE, 1], ().into());
    all.comes_to(FOURTH);
    all.ends();
    let middle = all.here();
    all.lends(LIKE_POSIX_SPAWN, last, 4);
    all.0.push(Step::Call([EXIT_GROUP, 4, 0]));
    let killer = all.here();
    all.comes_to(FIRST);
    all.does([KILL, 3, SIGKILL]);
    all.ends();
    let begins = all.here();
    all.forks(killer, 2);
    all.lends(VFORK, middle, 3);
    all.waits_for_one_that(3, SIGKILL);
    all.waits_for_a_good_one(2);
    all.comes_to(THIRD);
    all.asks([EXECVE, FAR, 0], ().into());

    let first = file(b"/bad\0", &all.0, begins.0);
    let files = [
        File::unnamed(&first),
        File {
            path: c"/bad",
            ..File::unnamed(&bad)
        },
    ];
    let payload = linux_files(Features::default(), &files);
    alone("vfork::an_execve_reads_the_mdwe_rule_once", || {
        let (mut host, mut slow) = (linux_with(2), Slow::new(PAGE));
        [FIRST, SECOND, THIRD, FOURTH]
            .into_iter()
            .for_each(|at| host.hold(at));
        launch_linux(&mut host, 1, [0; 3], &payload);
        slow.serve(&mut host, |_, _| ());
        host.let_go(FIRST);
        slow.serve(&mut host, |_, _| ());
        let held = host.held();
        let at = |place| {
            held.iter()
                .find(|(_, at)| *at == place)
                .map(|(cpu, _)| *cpu)
        };
        let exec_cpu = at(THIRD).expect("process 1 before execve");
        let _ = at(SECOND).expect("process 4 before PR_SET_MDWE");
        host.hold_activates(exec_cpu);
        host.let_go(THIRD);
        slow.serve(&mut host, |_, _| ());
        let held = host.held();
        let activating = held
            .iter()
            .any(|(cpu, at)| *cpu == exec_cpu && *at != THIRD && *at != SECOND);
        assert!(
            activating,
            "process 1 should stop at space activation between check and commit: {held:x?}"
        );
        host.let_go(SECOND);
        slow.serve(&mut host, |_, _| ());
        assert!(
            host.held().iter().any(|(_, at)| *at == FOURTH),
            "process 4 should have set PR_SET_MDWE while process 1 is held: {:x?}",
            host.held()
        );
        host.let_go_activates(exec_cpu);
        host.let_go(FOURTH);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(
            slow.news.last(),
            Some(&(1, EXITED)),
            "the RWX program ran with PR_GET_MDWE set: {:?}",
            slow.news
        );
        stop(host)
    })
}

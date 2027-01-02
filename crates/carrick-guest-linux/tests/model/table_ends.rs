//! Who closes a table of descriptors: the last two threads of a process at once, beside another process that has the same table, and a new thread that may be
//! refused (#5819).
//!
//! **It runs the library's own `table.rs`,** and the hold that says who is the last is the family's own. Of the kernel there is one rule: whoever retires as the
//! last does the process's end. That may be another thread than the one that the family calls the last.
//!
//! **Somebody who only looks has the table until the files are to be closed.** Without that, they would go with the table, and a count that is wrong would
//! look right.
use super::{
    family::{Its, all_but_leave, holds_back, leaves, leaves_now, runs, who_is},
    linux_family::{Begins, Called, Goes, Member},
    machine::{beside, join_all, run_the_last, run_the_next},
    open_files::{
        Closing, FILES, Files, are_closed, copy_of, fd,
        table::{Going, LastTable, Table, Uses},
        with_two_files,
    },
    platform::{Loom, drain, top, whole},
    signal::Nth,
};
use carrick_kernel::{Cx, Kill};
use carrick_linux_abi::{AtItsParentsEnd, ExitCode, Pid, Signal, Status};
use carrick_mem::{Pool, Ref};
use carrick_sync::Drain;
use loom::sync::atomic::{AtomicUsize, Ordering};
use std::{boxed::Box, cell::Cell, rc::Rc};

carrick_kernel::scenarios! {
    the_last_two_go = the_last_two_go::<false, SHIPS>, Some(4);
    the_last_two_go_beside_another_process = the_last_two_go::<true, SHIPS>, Some(3);
    the_last_two_have_children = the_last_two_have_children::<SHIPS>, Some(3);
    an_execve_beside_the_other_ones_end = an_execve_beside_an_end::<SHIPS>, None;
    a_close_range_beside_the_other_ones_end = a_close_range_beside_an_end::<SHIPS>, Some(3);
    a_new_one_goes_at_once = a_new_one_goes_at_once::<SHIPS>, Some(2);
    a_new_one_beside_a_kill = a_new_one_beside_a_kill::<SHIPS>, Some(4);
}

type Cpu<'a, 'b, const SHIPS: bool> = &'a mut Cx<'b, Loom<SHIPS>>;
type Tables<const SHIPS: bool> = Pool<Table<Loom<SHIPS>>>;
type ATable<const SHIPS: bool> = Ref<Table<Loom<SHIPS>>>;
std::thread_local! {
    /// What a new thread does. Its maker says so before it's there.
    static WHAT_IT_DOES: Cell<Option<Box<dyn FnOnce()>>> = const { Cell::new(None) };
}
const AT_ITS_END: Signal = Signal::SIGUSR2;

/// What a process has of its table, and how many of its threads haven't retired.
struct Process<const SHIPS: bool> {
    last: LastTable<Loom<SHIPS>>,
    threads: AtomicUsize,
}
impl<const SHIPS: bool> Process<SHIPS> {
    fn of(threads: usize) -> Rc<Self> {
        Rc::new(Process {
            last: LastTable::new(),
            threads: AtomicUsize::new(threads),
        })
    }
    /// All that a thread does on its way out, as in `linux.rs`.
    fn thread_goes(
        &self,
        member: &Member<Loom<SHIPS>>,
        called: &Called<Loom<SHIPS>>,
        table: ATable<SHIPS>,
    ) {
        let mut at = top();
        let at = &mut at.lend();
        member.takes_no_more(at, called.nth());
        let mut going = Going::new(&table, &self.last);
        while let Err(before) =
            member.thread_goes_with(at, called, Goes::ItAlone, &mut None, |at| {
                going.is_the_last(at)
            })
        {
            while !member.sorts(at, before) {}
        }
        closes(going.closes(at));
        while !member.sorts(at, called.row()) {}
        drop(table);
        drain();
        if self.threads.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.ends()
        }
    }
    /// The process's end, up to where its parent hears of it.
    fn ends(&self) {
        let mut at = top();
        let at = &mut at.lend::<Drain>();
        let table = self.last.take(at);
        closes(table.one_less(at));
        drop(table);
        drain()
    }
}
/// In parts, if this was the last user.
fn closes<const SHIPS: bool>(what: Option<Closing<Loom<SHIPS>>>) {
    if let Some(mut closing) = what {
        while closing.goes_on() {}
    }
}
/// It's used by a first thread.
fn a_table<const SHIPS: bool>(cx: Cpu<'_, '_, SHIPS>) -> ATable<SHIPS> {
    let files = with_two_files(&mut cx.at);
    a_table_with(cx, tables(), files)
}
/// It stays until the next order has begun, as the machine does.
fn tables<const SHIPS: bool>() -> &'static Tables<SHIPS> {
    Box::leak(Box::new(Pool::new::<Loom<SHIPS>>()))
}
fn a_table_with<const SHIPS: bool>(
    cx: Cpu<'_, '_, SHIPS>,
    pool: &'static Tables<SHIPS>,
    files: Files<Loom<SHIPS>>,
) -> ATable<SHIPS> {
    let table = Table::of_one(files);
    Ref::new(&mut cx.at, pool, table).expect("there is memory")
}
/// For whoever still uses the table.
fn both_are_open<const SHIPS: bool>(table: &Table<Loom<SHIPS>>) {
    are_open(table, "a file is closed, and somebody uses the table")
}
fn are_open<const SHIPS: bool>(table: &Table<Loom<SHIPS>>, otherwise: &str) {
    for n in 0..FILES {
        assert!(table.open.get(&mut top(), fd(n)).is_ok(), "{otherwise}")
    }
    drain()
}
fn have_been_closed() {
    assert_eq!(
        are_closed(),
        [true; FILES],
        "a process has ended, and its files are open"
    )
}
/// It ends as soon as it runs, and that is last of all.
fn ends_at_once<const SHIPS: bool>(cx: Cpu<'_, '_, SHIPS>, _: &Its<Loom<SHIPS>>) {
    let code = ExitCode::new(0).expect("a small one");
    cx.end_thread(Status::Exited(code).into())
}
/// What the maker has told it, and then as above.
fn does_as_told<const SHIPS: bool>(cx: Cpu<'_, '_, SHIPS>, its: &Its<Loom<SHIPS>>) {
    WHAT_IT_DOES.take().expect("its maker has told it")();
    ends_at_once(cx, its)
}
/// Another thread of this process, which uses the table too.
fn has_another<const SHIPS: bool>(
    cx: Cpu<'_, '_, SHIPS>,
    its: &Its<Loom<SHIPS>>,
    table: &ATable<SHIPS>,
) -> Result<Called<Loom<SHIPS>>, ()> {
    let member = its.member();
    let new = member.expects_a_thread(&mut cx.at, Begins::AtOnce);
    let (new, its_own) = new.ok().expect("there is memory");
    let ready = its.sibling(cx, ends_at_once);
    let done = table.has_one_more(&mut cx.at, |at| {
        member.has_a_thread(at, Nth::FIRST, ready, new)
    });
    done.map(|_| its_own).map_err(|_| ())
}
/// The last two threads of a process go at once. The files are closed once, by the process's end, and before anybody hears of it. If another process has the same
/// table (`TWO`), its only thread goes beside them, and the files are closed by whichever process ends last.
fn the_last_two_go<const TWO: bool, const SHIPS: bool>() {
    runs::<SHIPS>(|cx, its| {
        let (pool, files) = (tables(), with_two_files(&mut cx.at));
        let table = a_table_with(cx, pool, files);
        let looks = table.clone();
        let other = has_another(cx, its, &table).expect("nobody ends it");
        let us = Process::of(2);
        if TWO {
            let one_more = table.has_one_more(&mut cx.at, |_| Ok::<_, ()>(table.clone()));
            let its_table = one_more.expect("nobody refuses it");
            beside::<SHIPS>(move || {
                both_are_open(&its_table);
                // Nobody else is in that process, and no model is needed for that. So this is its end.
                closes(its_table.one_less(&mut top()));
                drop(its_table);
                drain()
            })
        } else {
            // A new one is refused between the count and the moment in which it would be there.
            let refused = table.has_one_more(&mut cx.at, |_| Err::<(), _>(()));
            assert_eq!(refused, Err(()))
        }
        let (member, process, its_table) = (its.member().clone(), us.clone(), table.clone());
        beside::<SHIPS>(move || process.thread_goes(&member, &other, its_table));
        us.thread_goes(its.member(), &Called::as_the_first(Pid::FIRST), table);
        join_all::<SHIPS>();
        have_been_closed();
        drop(looks);
        drain();
        assert_eq!(pool.live(), 0, "a process that has ended keeps its table");
        drop(us);
        run_the_last::<SHIPS>();
        leaves(cx, its)
    })
}
/// The same two threads, and each has a child that wants a signal at its end. So a thread has handed its children over, and is still to be found until they have
/// heard. And whoever comes second may have to sort the other one's children first, and asks again.
fn the_last_two_have_children<const SHIPS: bool>() {
    runs::<SHIPS>(|cx, its| {
        let table = a_table(cx);
        let looks = table.clone();
        let other = has_another(cx, its, &table).expect("nobody ends it");
        for maker in [Nth::FIRST, other.nth()] {
            its.forks_as(cx, maker, |cx, its| {
                holds_back(cx, its, AT_ITS_END);
                leaves(cx, its)
            });
        }
        let ends = all_but_leave::<SHIPS>();
        let (member, us) = (its.member().clone(), Process::of(2));
        // The other thread has the number before these.
        for number in [3, 4] {
            let child = who_is(&member, Pid::new(number).expect("a number"));
            let wants = AtItsParentsEnd(Some(AT_ITS_END));
            child.hears_of_its_parent(&mut cx.at, Nth::FIRST, wants)
        }
        drain();
        let (process, its_table) = (us.clone(), table.clone());
        let its_member = member.clone();
        beside::<SHIPS>(move || process.thread_goes(&its_member, &other, its_table));
        us.thread_goes(&member, &Called::as_the_first(Pid::FIRST), table);
        join_all::<SHIPS>();
        have_been_closed();
        drop((looks, member));
        ends.into_iter().map(leaves_now).for_each(drop);
        leaves(cx, its)
    })
}
/// Two processes have one table. One becomes another program and closes a file there, and the other one still has both until it ends. The new program has a copy,
/// or the table itself if the other one has ended by then. Whoever is the last at the old one closes that, and it may be the new program.
fn an_execve_beside_an_end<const SHIPS: bool>() {
    runs::<SHIPS>(|cx, its| {
        let table = a_table(cx);
        let looks = table.clone();
        let one_more = table.has_one_more(&mut cx.at, |_| Ok::<_, ()>(table.clone()));
        let its_table = one_more.expect("nobody refuses it");
        let has_ended = Rc::new(AtomicUsize::new(0));
        let ends = has_ended.clone();
        beside::<SHIPS>(move || {
            are_open(
                &its_table,
                "an execve has closed a file for another process",
            );
            closes(its_table.one_less(&mut top()));
            ends.store(1, Ordering::Release);
            drop(its_table);
            drain()
        });
        let uses = Uses::new(table);
        let (ended_before, now) = (has_ended.load(Ordering::Acquire), uses.now(&mut cx.at));
        if !now.is_only_mine(&mut cx.at) {
            assert_eq!(ended_before, 0, "a copy, and nobody else has the table");
            let own = copy_of(&mut cx.at, &now.open);
            let own = a_table_with(cx, tables(), own);
            closes(uses.goes_over_to(&mut cx.at, own))
        }
        drop(now);
        let now = uses.now(&mut cx.at);
        now.open
            .close(&mut cx.at, fd(1))
            .expect("nobody else closes it");
        let first = now.open.get(&mut cx.at, fd(0)).map(drop);
        first.expect("the new program still has it");
        drain();
        join_all::<SHIPS>();
        closes(now.one_less(&mut cx.at));
        drop(now);
        drain();
        have_been_closed();
        drop((looks, uses));
        drain();
        leaves(cx, its)
    })
}
/// Of two threads that have one table, one wants its own (`CLOSE_RANGE_UNSHARE`), and the other one goes. Whoever is the last at the old one closes that: the first
/// one as it goes over, or the other one, whose process still goes on. The first one then goes with the table that it has by then.
fn a_close_range_beside_an_end<const SHIPS: bool>() {
    runs::<SHIPS>(|cx, its| {
        let (pool, files) = (tables(), with_two_files(&mut cx.at));
        let table = a_table_with(cx, pool, files);
        let other = has_another(cx, its, &table).expect("nobody ends it");
        let us = Process::of(2);
        let (member, process, its_table) = (its.member().clone(), us.clone(), table.clone());
        beside::<SHIPS>(move || process.thread_goes(&member, &other, its_table));
        let uses = Uses::new(table);
        let now = uses.now(&mut cx.at);
        if !now.is_only_mine(&mut cx.at) {
            let own = copy_of(&mut cx.at, &now.open);
            let own = a_table_with(cx, pool, own);
            closes(uses.goes_over_to(&mut cx.at, own))
        }
        drop(now);
        let now = uses.now(&mut cx.at);
        both_are_open(&now);
        drop(uses);
        us.thread_goes(its.member(), &Called::as_the_first(Pid::FIRST), now);
        join_all::<SHIPS>();
        have_been_closed();
        drain();
        assert_eq!(pool.live(), 0, "a process that has ended keeps its table");
        drop(us);
        run_the_last::<SHIPS>();
        leaves(cx, its)
    })
}
/// A new thread goes as soon as it's there, and its maker is still in the call that makes it. The new one uses the table by then, and so does its maker.
fn a_new_one_goes_at_once<const SHIPS: bool>() {
    runs::<SHIPS>(|cx, its| {
        let (table, us) = (a_table(cx), Process::of(2));
        let looks = table.clone();
        let member = its.member();
        let new = member.expects_a_thread(&mut cx.at, Begins::AtOnce);
        let (new, its_own) = new.ok().expect("there is memory");
        let ready = its.sibling(cx, does_as_told);
        let (process, its_member, its_table) = (us.clone(), member.clone(), table.clone());
        WHAT_IT_DOES.set(Some(Box::new(move || {
            process.thread_goes(&its_member, &its_own, its_table)
        })));
        beside::<SHIPS>(run_the_next::<SHIPS>);
        let done = table.has_one_more(&mut cx.at, |at| {
            member.has_a_thread(at, Nth::FIRST, ready, new)
        });
        assert!(done.is_ok(), "nobody ends it");
        both_are_open(&table);
        us.thread_goes(member, &Called::as_the_first(Pid::FIRST), table);
        join_all::<SHIPS>();
        have_been_closed();
        drop(looks);
        drain();
        leaves(cx, its)
    })
}
/// A thread makes another one just as somebody ends the process. The new one is there and uses the table, or it's refused and never counts. So its maker knows
/// whether it's the last.
fn a_new_one_beside_a_kill<const SHIPS: bool>() {
    runs::<SHIPS>(|cx, its| {
        let table = a_table(cx);
        let looks = table.clone();
        let process = cx.process().clone();
        beside::<SHIPS>(move || process.end(&mut top(), Kill::Asked));
        let other = has_another(cx, its, &table);
        join_all::<SHIPS>();
        both_are_open(&table);
        let first = Called::as_the_first(Pid::FIRST);
        match other {
            Ok(other) => {
                let us = Process::of(2);
                us.thread_goes(its.member(), &other, table.clone());
                both_are_open(&table);
                us.thread_goes(its.member(), &first, table);
                run_the_last::<SHIPS>()
            }
            Err(()) => Process::of(1).thread_goes(its.member(), &first, table),
        }
        have_been_closed();
        drop(looks);
        drain()
    })
}

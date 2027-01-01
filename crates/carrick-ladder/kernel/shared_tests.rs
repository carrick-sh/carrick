//! The tests of `kernel/memory.rs` about pages that two spaces share, from a fork until one of them writes.
use crate::{
    cx::Cx,
    memory_tests::out,
    object_tests::share,
    space_tests::{
        Active, READ, Space, WRITE, from_the_first, get, map, protect, put, range, relocate, touch,
        unmap, va,
    },
};
use carrick_arch::{Access, Arch, PAGE, Rights, UserOp, UserVa};
use carrick_bare::{Comes, Meeting, Stays};
use carrick_ladder::{
    old_entries,
    one_each::{Cpu, OneEach, Place},
};
use carrick_mem::{Allowed, Goes, Leaves, MapError, NoFork, Ref, Refusal, Sys, TouchError};
use carrick_wire::Count;
use core::{
    array,
    cell::Cell,
    iter,
    sync::atomic::{
        AtomicU32,
        Ordering::{Acquire, Relaxed, SeqCst},
        fence,
    },
};

/// False if `test` isn't in this file.
pub fn row(cx: &mut Cx, test: &str) -> bool {
    match test {
        "a_child_sees_what_was_there" => a_child_sees_what_was_there(cx),
        "both_write_and_neither_sees_it" => both_write_and_neither_sees_it(cx),
        "each_step_costs_what_it_must" => alone(cx, each_step_costs_what_it_must),
        "the_last_one_keeps_the_page" => the_last_one_keeps_the_page(cx),
        "a_writer_beside_forks_flushes_for_copies_only" => {
            alone(cx, a_writer_beside_forks_flushes_for_copies_only)
        }
        "an_old_entry_comes_back" => alone(cx, an_old_entry_comes_back),
        "a_fault_ends_on_another_cpu" => a_fault_ends_on_another_cpu(cx),
        "an_old_entry_does_no_harm" => an_old_entry_does_no_harm(cx),
        "a_right_never_opens_a_shared_page" => a_right_never_opens_a_shared_page(cx),
        "a_child_opens_what_it_never_touched" => a_child_opens_what_it_never_touched(cx),
        "a_child_has_the_highest_pages" => a_child_has_the_highest_pages(cx),
        "a_cut_mapping_forks_its_pages_once" => alone(cx, a_cut_mapping_forks_its_pages_once),
        "a_fork_gives_back_every_frame" => a_fork_gives_back_every_frame(cx),
        "a_child_writes_from_a_page_it_never_touched" => {
            a_child_writes_from_a_page_it_never_touched(cx)
        }
        "a_status_goes_into_a_shared_page" => a_status_goes_into_a_shared_page(cx),
        "a_fork_beside_a_writer" => a_fork_beside_a_writer(cx),
        "two_forks_of_one_space" => two_forks_of_one_space(cx),
        "two_cpus_break_one_page" => two_cpus_break_one_page(cx),
        "a_reader_never_sees_the_old_page" => a_reader_never_sees_the_old_page(cx),
        "an_old_page_goes_after_the_flush" => an_old_page_goes_after_the_flush(cx),
        "parent_and_child_write_at_once" => parent_and_child_write_at_once(cx),
        "whoever_writes_first_copies" => whoever_writes_first_copies(cx),
        "a_fork_beside_a_copy" => a_fork_beside_a_copy(cx),
        "a_copy_finds_what_another_cpu_has_mapped" => a_copy_finds_what_another_cpu_has_mapped(cx),
        "a_child_touches_what_its_parent_never_had" => {
            alone(cx, a_child_touches_what_its_parent_never_had)
        }
        "parent_and_child_touch_a_new_page_at_once" => {
            parent_and_child_touch_a_new_page_at_once(cx)
        }
        "a_fork_in_the_middle_of_a_touch" => a_fork_in_the_middle_of_a_touch(cx),
        "a_touch_waits_for_a_fork" => a_touch_waits_for_a_fork(cx),
        "a_touch_comes_between_two_pieces" => a_touch_comes_between_two_pieces(cx),
        "a_child_sees_one_moment" => a_child_sees_one_moment(cx),
        "a_write_comes_before_the_flush" => a_write_comes_before_the_flush(cx),
        "a_fork_finds_each_open_page" => a_fork_finds_each_open_page(cx),
        "what_goes_in_one_stays_in_the_other" => alone(cx, what_goes_in_one_stays_in_the_other),
        "two_that_leave_one_list_at_once" => two_that_leave_one_list_at_once(cx),
        "two_neighbours_change_one_list_at_once" => two_neighbours_change_one_list_at_once(cx),
        "a_child_reads_before_it_has_flushed" => a_child_reads_before_it_has_flushed(cx),
        "three_generations_in_any_order" => alone(cx, three_generations_in_any_order),
        "a_family_does_anything" => a_family_does_anything(cx),
        "a_read_brings_what_is_there" => alone(cx, a_read_brings_what_is_there),
        "nobody_writes_through_what_a_read_brought" => {
            alone(cx, nobody_writes_through_what_a_read_brought)
        }
        "a_fork_finds_what_a_read_brought" => alone(cx, a_fork_finds_what_a_read_brought),
        "a_read_stays_in_its_mapping" => alone(cx, a_read_stays_in_its_mapping),
        "a_read_leaves_what_has_an_entry" => alone(cx, a_read_leaves_what_has_an_entry),
        "a_read_beside_a_read" => a_read_beside_a_read(cx),
        _ => return false,
    }
    true
}
/// Only the first CPU does `test`, once in each round. So whatever is counted meanwhile is of its doing.
pub fn alone(cx: &mut Cx, test: fn(&mut Cx)) {
    for _ in 0..cx.rounds() {
        if cx.cpu.0 == 0 {
            test(cx)
        }
        cx.drain();
        cx.meet();
        cx.round_done()
    }
}

/// Where the tests have their pages.
const HERE: u64 = 1 << 21;
/// More than one hold of the lock changes.
const MANY: usize = 70;
fn place(page: usize) -> UserVa {
    va(HERE + (page * PAGE) as u64)
}
pub fn fork(cx: &mut Cx, space: &Space) -> Ref<Space> {
    match space.duplicate(&mut cx.at, &cx.me, |_| Goes::Too) {
        Ok(new) => new,
        Err(NoFork::NoMemory) => panic!("there is enough"),
        Err(NoFork::TooMany) => unreachable!("there is no limit"),
        Err(NoFork::Killed(_)) => panic!("nobody kills anybody here"),
    }
}
/// Uses the byte at `at` as a program does: whenever the CPU refuses, the kernel repairs the page, and the CPU tries
/// again. `cpu` says how much it hasn't done. Returns how often it refused.
fn as_program(
    cx: &mut Cx,
    space: &Space,
    at: UserVa,
    access: Access,
    mut cpu: impl FnMut() -> usize,
) -> Result<u64, TouchError> {
    for faults in 0..100 {
        if cpu() == 0 {
            return Ok(faults);
        }
        match space.resolve(&mut cx.at, &cx.me, at, access)? {
            Refusal::Repaired => {}
            Refusal::OldEntry => <OneEach as Sys>::count(Count::StaleRefusal),
        }
        // A program comes back through the end of a trap, and then its CPU looks at the page tables again.
        Cpu::publish_entries()
    }
    panic!("a fault that never ends")
}
/// What is there, and how many faults that took.
pub fn read(cx: &mut Cx, space: &Space, at: UserVa) -> Result<(u8, u64), TouchError> {
    let mut byte = 0;
    // SAFETY: one byte of ours, and the space is active.
    let cpu = || unsafe { Cpu::read_user(&raw mut byte, at, 1) };
    let faults = as_program(cx, space, at, Access::Read, cpu)?;
    Ok((byte, faults))
}
/// How many faults it took.
pub fn write(cx: &mut Cx, space: &Space, at: UserVa, mut byte: u8) -> Result<u64, TouchError> {
    // SAFETY: as above.
    let cpu = || unsafe { Cpu::write_user(at, &raw mut byte, 1) };
    as_program(cx, space, at, Access::Write, cpu)
}
/// What each of these pages has at its beginning.
fn see<const N: usize>(cx: &mut Cx, space: &Space, pages: [usize; N]) -> [u8; N] {
    pages.map(|page| read(cx, space, place(page)).expect("it may be read").0)
}

/// Whether this CPU may refuse one write twice after a page has got its right back: [`old_entries`]. The fake one could, but it never looks
/// at an entry before somebody uses it.
const REFUSES_TWICE: bool = cfg!(all(target_os = "none", target_arch = "x86_64"));
/// In that order: faults, flushes, copied pages, copied lists. A refusal by an old entry that has come back is no fault here.
pub type Cost = [u64; 4];
pub fn cost(cx: &mut Cx, step: impl FnOnce(&mut Cx) -> u64) -> Cost {
    cost_if(cx, REFUSES_TWICE, step)
}
fn cost_if(cx: &mut Cx, refuses_twice: bool, step: impl FnOnce(&mut Cx) -> u64) -> Cost {
    let before = OneEach::counts();
    let mut pauses = 0;
    let more = || {
        pauses += 1;
        false
    };
    let faults = OneEach::during_if(Place::Pauses, more, || step(cx));
    assert_eq!(pauses, 0, "a small step gives its CPU away");
    let after = OneEach::counts();
    let more = |what: Count| after[what as usize] - before[what as usize];
    let copies = [Count::PageCopied, Count::ListCopied].map(more);
    let old = old_entries::so_many(more, refuses_twice);
    // The host says them, also if all is well: `tests/shared.rs`.
    let [.., by_old_entries, rights] = &cx.shared.out;
    by_old_entries.fetch_add(old, Relaxed);
    rights.fetch_add(more(Count::RightBack), Relaxed);
    let faults = faults - old;
    [faults, more(Count::Flush), copies[0], copies[1]]
}

/// Every page has the same bytes in both, and every mapping the same rights. What wasn't mapped isn't.
pub fn a_child_sees_what_was_there(cx: &mut Cx) {
    for round in 0..cx.rounds() {
        let parent = Active::own(cx);
        map(cx, &parent, Some(place(0)), MANY, WRITE).expect("room");
        map(cx, &parent, Some(place(MANY + 1)), 2, WRITE).expect("room");
        let mark = |page: usize| (page + round as usize) as u8 | 1;
        let there = (0..MANY).chain([MANY + 1, MANY + 2]);
        for page in there.clone() {
            write(cx, &parent, place(page), mark(page)).expect("it may be written");
        }
        protect(cx, &parent, range(place(MANY + 1), 1), Some(READ)).expect("it's mapped");
        protect(cx, &parent, range(place(MANY + 2), 1), None).expect("it's mapped");

        let child = Active::new(fork(cx, &parent));
        for page in 0..MANY + 4 {
            let was = read(cx, &child, place(page)).ok().map(|(byte, _)| byte);
            let want = (page < MANY || page == MANY + 1).then(|| mark(page));
            assert_eq!(was, want, "what the child has in page {page}");
            let writes = write(cx, &child, place(page), 0).is_ok();
            assert_eq!(writes, page < MANY, "a right of the child's in page {page}")
        }
        // Its rights are its own from now on, and it finds behind them what was there.
        protect(cx, &child, range(place(MANY + 2), 1), Some(READ)).expect("it's mapped");
        assert_eq!(see(cx, &child, [MANY + 2]), [mark(MANY + 2)]);
        drop((child, parent));
        cx.drain();
        cx.round_done()
    }
}
/// Piece `n` of a page that is full of marks. No two of them are alike, and none begins with a small number.
fn marks(n: usize) -> [u8; 256] {
    array::from_fn(|byte| (100 + n + byte) as u8)
}
const PIECES: usize = PAGE / 256;
fn piece_of(page: usize, n: usize) -> u64 {
    place(page).get() + (n * 256) as u64
}
/// First the parent writes and then the child, or the other way round. Each keeps all other bytes of the page, and both
/// still share what nobody has written to.
pub fn both_write_and_neither_sees_it(cx: &mut Cx) {
    const PAGES: [usize; 3] = [0, 1, 2];
    let [mark, ..] = marks(0);
    let look = |cx: &mut Cx, space: &Space, wrote: u8| {
        let was = see(cx, space, PAGES);
        let want = [wrote, mark, mark];
        assert_eq!(was, want, "one of them sees what the other wrote");
        for (page, first) in PAGES.into_iter().zip(want) {
            for n in 0..PIECES {
                let (mut was, mut want) = ([0; 256], marks(n));
                get(cx, space, piece_of(page, n), &mut was).expect("it may be read");
                if n == 0 {
                    want[0] = first
                }
                assert!(was == want, "bytes of page {page} got lost, in piece {n}")
            }
        }
    };
    for round in 0..cx.rounds() {
        let parent = Active::own(cx).leave();
        let child = Active::with(cx, &parent, |cx, space| {
            map(cx, space, Some(place(0)), PAGES.len(), WRITE).expect("room");
            for page in PAGES {
                for n in 0..PIECES {
                    put(cx, space, piece_of(page, n), &mut marks(n)).expect("it may be written")
                }
            }
            fork(cx, space)
        });
        let mut turns = [(&parent, 2), (&child, 3)];
        if round % 2 == 1 {
            turns.reverse()
        }
        for (space, byte) in turns {
            Active::with(cx, space, |cx, space| {
                write(cx, space, place(0), byte).expect("it may be written");
                look(cx, space, byte)
            })
        }
        for (space, byte) in turns {
            Active::with(cx, space, |cx, space| look(cx, space, byte))
        }
        drop((parent, child));
        cx.drain();
        cx.round_done()
    }
}
/// Every way to a page after a fork, and exactly what each costs.
fn each_step_costs_what_it_must(cx: &mut Cx) {
    enum Does {
        Read,
        Write,
    }
    use Does::{Read, Write};
    let parent = Active::own(cx).leave();
    let on = |cx: &mut Cx, space: &Ref<Space>, does: Does, page: usize| {
        Active::with(cx, space, |cx, space| {
            cost(cx, |cx| match does {
                Does::Read => read(cx, space, place(page)).expect("it may be read").1,
                Does::Write => write(cx, space, place(page), 7).expect("it may be written"),
            })
        })
    };
    let fork = |cx: &mut Cx| {
        let mut child = None;
        let cost = cost(cx, |cx| {
            child = Some(fork(cx, &parent));
            0
        });
        (child.expect("it was made just now"), cost)
    };
    Active::with(cx, &parent, |cx, space| {
        map(cx, space, Some(place(0)), MANY, WRITE).expect("room")
    });
    for page in 0..MANY {
        // As many come at once as lie before the first one of them: 1, 1, 2, 4, 8 and so on. The last 6 come as 4 and 2.
        let first = u64::from([0, 1, 2, 4, 8, 16, 32, 64, 68].contains(&page));
        let cost = on(cx, &parent, Write, page);
        assert_eq!(cost, [first, 0, 0, 0], "new page {page}");
        assert_eq!(on(cx, &parent, Write, page), [0, 0, 0, 0], "it was there");
    }
    let (child, first) = fork(cx);
    assert_eq!(first, [0, 1, 0, 0], "a fork");
    // Nobody can write any more, so nobody can remember that they could.
    let (other, second) = fork(cx);
    assert_eq!(second, [0, 0, 0, 0], "a second fork");
    drop(other);
    cx.drain();
    // Every entry stays as it is.
    let same = Active::with(cx, &parent, |cx, space| {
        cost(cx, |cx| {
            protect(cx, space, range(place(0), MANY), Some(WRITE)).expect("it's mapped");
            0
        })
    });
    assert_eq!(same, [0, 0, 0, 0], "a right that it has");

    assert_eq!(on(cx, &parent, Read, 0), [0, 0, 0, 0], "the parent reads");
    // The first one that writes in these 2 MiB needs a list of its own for them, and then the child has the old one alone.
    assert_eq!(on(cx, &parent, Write, 0), [1, 1, 1, 1], "the parent writes");
    assert_eq!(on(cx, &parent, Write, 0), [0, 0, 0, 0], "and once more");
    let last = "the last one writes, and has no entry";
    assert_eq!(on(cx, &child, Write, 0), [1, 0, 0, 0], "{last}");

    let first = "the child's first touch";
    assert_eq!(on(cx, &child, Write, 1), [1, 0, 1, 0], "{first} is a write");
    let last = "the last one writes, and has an entry only to read";
    let wants = [1, FOR_A_RIGHT, 0, 0];
    assert_eq!(on(cx, &parent, Write, 1), wants, "{last}");
    assert_eq!(on(cx, &child, Read, 2), [1, 0, 0, 0], "{first} is a read");
    assert_eq!(on(cx, &child, Write, 2), [1, 1, 1, 0], "then it writes");

    // Whoever is alone again keeps every page, and nobody copies.
    drop(child);
    cx.drain();
    for page in 3..MANY {
        assert_eq!(on(cx, &parent, Write, page), wants, "{last}");
    }
    let (_child, again) = fork(cx);
    assert_eq!(
        again,
        [0, 1, 0, 0],
        "a fork of pages that were written again"
    );

    // A change of so little never gives its CPU away, which `cost` looks at each time.
    let more = range(place(MANY), MANY);
    Active::with(cx, &parent, |cx, space| {
        map(cx, space, Some(more.start), MANY, WRITE).expect("room");
        for page in MANY..2 * MANY {
            write(cx, space, place(page), 7).expect("it may be written");
        }
        let less = cost(cx, |cx| {
            protect(cx, space, more, Some(READ)).expect("it's mapped");
            0
        });
        assert_eq!(less, [0, 1, 0, 0], "a right less");
        let gone = cost(cx, |cx| {
            unmap(cx, space, more).expect("it's mapped");
            0
        });
        // At most 64 pages wait for one flush.
        assert_eq!(gone, [0, 2, 0, 0], "a small mapping goes")
    });
}
/// So many flushes there are if a program gets its right to write to one page back. An x86-64 CPU finds that out by itself, and so does a
/// fake one. An arm64 CPU has to be told.
pub const FOR_A_RIGHT: u64 = if cfg!(all(target_os = "none", target_arch = "aarch64")) {
    1
} else {
    0
};
/// All CPUs run threads of the same program, and remember that they may only read. Its child has gone. Then all write
/// at once. Each gets there, and nobody copies. No CPU hears of it from another one ([`FOR_A_RIGHT`]), so each of the fake ones faults
/// exactly once. A real one may look at the tables again by itself.
pub fn the_last_one_keeps_the_page(cx: &mut Cx) {
    let space = Active::shared(cx);
    let own = u64::from(cx.cpu.0);
    let mine = va(place(0).get() + own);
    for round in 0..cx.rounds() {
        let [old, new] = [round as u8, round as u8 ^ 1];
        if cx.cpu.0 == 0 {
            map(cx, &space, Some(place(0)), 1, WRITE).expect("room");
            put(cx, &space, place(0).get(), &mut [old; 8]).expect("it may be written");
            drop(fork(cx, &space));
            cx.drain()
        }
        cx.meet();
        assert_eq!(read(cx, &space, mine).expect("it may be read").0, old);
        cx.meet();
        let before = OneEach::counts();
        cx.meet();
        let faults = write(cx, &space, mine, new).expect("it may be written");
        cx.meet();
        let after = OneEach::counts();
        let more = |what: Count| after[what as usize] - before[what as usize];
        assert_eq!(more(Count::PageCopied), 0, "it was the last one's");
        assert_eq!(
            more(Count::Flush),
            FOR_A_RIGHT,
            "flushes for a right that comes back"
        );
        if cfg!(not(target_os = "none")) {
            assert_eq!(faults, 1, "a CPU with the old entry faults once")
        }
        cx.meet();
        let mut all = [0; 8];
        get(cx, &space, place(0).get(), &mut all).expect("it may be read");
        for (cpu, byte) in (0..cx.cpus).zip(all) {
            assert_eq!(byte, new, "what CPU {cpu} wrote is lost")
        }
        cx.meet();
        cx.round_done()
    }
}
/// A program has 64 pages and forks. Then it writes to each of them. That's a flush for each page that has to be copied, because its
/// child still has it. If the child has gone, there is none, but where a CPU has to be told of a right.
fn a_writer_beside_forks_flushes_for_copies_only(cx: &mut Cx) {
    const PAGES: usize = 64;
    let space = Active::own(cx);
    map(cx, &space, Some(place(0)), PAGES, WRITE).expect("room");
    let writes = |cx: &mut Cx, byte: u8| {
        let one = |page| write(cx, &space, place(page), byte).expect("it may be written");
        (0..PAGES).map(one).sum()
    };
    writes(cx, 1);
    let mut child = None;
    let forks = |cx: &mut Cx| {
        child = Some(fork(cx, &space));
        0
    };
    assert_eq!(cost(cx, forks), [0, 1, 0, 0], "a fork flushes once");
    let all = PAGES as u64;
    // A list of its own comes with the first page.
    let wants = [all, all, all, 1];
    assert_eq!(cost(cx, |cx| writes(cx, 2)), wants, "its child is there");
    drop(child);
    cx.drain();
    drop(fork(cx, &space));
    cx.drain();
    let wants = [all, all * FOR_A_RIGHT, 0, 0];
    assert_eq!(cost(cx, |cx| writes(cx, 3)), wants, "its child has gone")
}
/// A CPU refuses a write and forgets the entry. Before the kernel has written the new one, it has the old one again. Here it reads the
/// page, and a real one may also look by itself. So it refuses the same write once more, by an entry that is right by then, and that is
/// no fault of the kernel's (#5362).
fn an_old_entry_comes_back(cx: &mut Cx) {
    let space = Active::own(cx);
    let at = place(0);
    map(cx, &space, Some(at), 1, WRITE).expect("room");
    write(cx, &space, at, 1).expect("it may be written");
    drop(fork(cx, &space));
    cx.drain();
    let is_fake = cfg!(not(target_os = "none"));
    let before = OneEach::counts()[Count::StaleRefusal as usize];
    let wrote = cost_if(cx, is_fake || REFUSES_TWICE, |cx| {
        assert!(!dares(at, 9), "nobody may write there yet");
        assert_eq!(glances(at), Some(1), "one may read there");
        space
            .resolve(&mut cx.at, &cx.me, at, Access::Write)
            .expect("it may be written");
        Cpu::publish_entries();
        1 + write(cx, &space, at, 2).expect("it may be written")
    });
    assert_eq!(wrote, [1, FOR_A_RIGHT, 0, 0], "an old entry came back");
    if is_fake {
        let twice = OneEach::counts()[Count::StaleRefusal as usize] - before;
        assert_eq!(twice, 1, "refusals by the old entry")
    }
    let again = cost(cx, |cx| {
        write(cx, &space, at, 3).expect("it may be written")
    });
    assert_eq!(again, [0; 4], "it has the new one now")
}
/// All CPUs know that they may only read. A thread faults on the first one, and goes on elsewhere before the kernel has seen to that. So
/// one CPU after the other gives the program its right, or finds that it has it. Each of them has its own old entry still, and gets past
/// that by itself.
fn a_fault_ends_on_another_cpu(cx: &mut Cx) {
    let space = Active::shared(cx);
    let at = place(0);
    for round in 0..cx.rounds() {
        if cx.cpu.0 == 0 {
            map(cx, &space, Some(at), 1, WRITE).expect("room");
            write(cx, &space, at, 1).expect("it may be written");
            drop(fork(cx, &space));
            cx.drain()
        }
        cx.meet();
        assert_eq!(see(cx, &space, [0]), [1]);
        cx.meet();
        if cx.cpu.0 == 0 {
            assert!(!dares(at, 9), "nobody may write there yet")
        }
        cx.meet();
        for cpu in (0..cx.cpus).rev() {
            if cx.cpu.0 == cpu {
                space
                    .resolve(&mut cx.at, &cx.me, at, Access::Write)
                    .expect("it may be written");
                Cpu::publish_entries();
                let new = (round + cpu) as u8 | 1;
                let faults = write(cx, &space, at, new).expect("it may be written");
                // The first one has refused already, and so it has forgotten its entry.
                let wants = u64::from(cpu != 0);
                if cfg!(not(target_os = "none")) {
                    assert_eq!(faults, wants, "faults of CPU {cpu}")
                }
                assert_eq!(see(cx, &space, [0]), [new], "a write got lost")
            }
            cx.meet()
        }
        if cx.cpu.0 == 0 {
            unmap(cx, &space, range(at, 1)).expect("it's mapped")
        }
        cx.meet();
        cx.round_done()
    }
}
/// What happens to a page while a CPU still has its old entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Beside {
    /// The right to write goes away again, and the child keeps the page.
    AFork,
    /// The same, and then it's copied for whoever writes.
    ACopy,
    /// Another page comes to the same place.
    ANewMapping,
    /// It's elsewhere from now on, and nothing is here.
    AMove,
    /// Nobody may write to it any more.
    ReadOnly,
    /// A word that several threads change in one step.
    AWord,
}
/// Every CPU has read a page, and knows that nobody may write there. The last one says nothing more. The first one gets its right to write
/// back, and so does the one in between, if there is one. Then something happens to the page. Only now the last one goes on, with an
/// entry that is two changes old, and finds what is right.
fn an_old_entry_does_no_harm(cx: &mut Cx) {
    use Beside::*;
    const ALL: [Beside; 6] = [AFork, ACopy, ANewMapping, AMove, ReadOnly, AWord];
    /// In the same block, where nothing is.
    const ELSEWHERE: usize = 9;
    let space = Active::shared(cx);
    let (at, to) = (place(0), place(ELSEWHERE));
    let last = cx.cpus - 1;
    for round in 0..cx.rounds() as usize {
        let what = ALL[round % ALL.len()];
        let is = |cx: &Cx, cpu: u32| cx.cpu.0 == cpu;
        if is(cx, 0) {
            map(cx, &space, Some(at), 1, WRITE).expect("room");
            put(cx, &space, at.get(), &mut [1; 8]).expect("it may be written");
            drop(fork(cx, &space));
            cx.drain()
        }
        cx.meet();
        assert_eq!(see(cx, &space, [0]), [1]);
        cx.meet();
        let mut value = 1;
        for cpu in 0..last.max(1) {
            value += 1;
            if is(cx, cpu) {
                write(cx, &space, at, value).expect("it may be written");
            }
            cx.meet()
        }
        // The first one does it, and says what the page has now.
        let mut child = None;
        if is(cx, 0) {
            match what {
                AFork | ACopy => child = Some(fork(cx, &space)),
                ANewMapping => map(cx, &space, Some(at), 1, WRITE)
                    .map(|_| ())
                    .expect("room"),
                AMove => {
                    relocate(cx, &space, range(at, 1), range(to, 1), Leaves::Nothing).expect("room")
                }
                ReadOnly => protect(cx, &space, range(at, 1), Some(READ)).expect("it's mapped"),
                AWord => {}
            }
            if what == ACopy {
                write(cx, &space, at, 7).expect("it may be written");
            }
        }
        cx.meet();
        let before = value;
        match what {
            ACopy => value = 7,
            ANewMapping => value = 0,
            AFork | AMove | ReadOnly | AWord => {}
        }
        if is(cx, last) {
            match what {
                AMove => {
                    assert_eq!(glances(at), None, "{what:?}: a page that has gone");
                    assert!(!dares(at, 9), "{what:?}: a page that has gone");
                    let moved = read(cx, &space, to).expect("it may be read").0;
                    assert_eq!(moved, value, "{what:?}")
                }
                ReadOnly => {
                    assert_eq!(see(cx, &space, [0]), [value], "{what:?}");
                    let no = write(cx, &space, at, 9);
                    assert!(matches!(no, Err(TouchError::Fault(_))), "{what:?}: {no:?}")
                }
                AWord => {
                    // The byte that everybody writes, and three from the start.
                    let old = 0x0101_0100 + u32::from(value);
                    let (new, mut was) = (old + 256, None);
                    as_program(cx, &space, at, Access::Write, || {
                        was = Cpu::user_u32(at, UserOp::CompareAndSwap { old, new }).ok();
                        was.is_none().into()
                    })
                    .expect("it may be written");
                    assert_eq!(was, Some(old), "{what:?}")
                }
                AFork | ACopy | ANewMapping => {
                    assert_eq!(see(cx, &space, [0]), [value], "{what:?}: it reads");
                    write(cx, &space, at, 8).expect("it may be written");
                }
            }
        }
        cx.meet();
        // Everybody who had the new entry has forgotten it, if that is over.
        if what == ReadOnly {
            assert!(!dares(at, 9), "{what:?}: CPU {} still writes", cx.cpu.0)
        }
        cx.meet();
        if let Some(child) = child {
            assert_eq!(
                eight(cx, &child)[0],
                before,
                "{what:?}: the child sees what came after the fork"
            );
            // That made another space active here.
            // SAFETY: `space` drops before its last count goes.
            unsafe { space.activate() }
        }
        if is(cx, 0) {
            for gone in [at, to] {
                unmap(cx, &space, range(gone, 1)).expect("nothing may be there")
            }
        }
        cx.drain();
        cx.meet();
        cx.round_done()
    }
}
/// Whatever rights a mapping gets, and in whichever way, a write goes only to one's own page. The old carrick let a
/// child write into its parent's (#3121).
pub fn a_right_never_opens_a_shared_page(cx: &mut Cx) {
    // Before the fork, and on the way to being written.
    const WAYS: [(Rights, &[Option<Rights>]); 4] = [
        (READ, &[Some(WRITE)]),
        (WRITE, &[Some(READ), Some(WRITE)]),
        (WRITE, &[None, Some(WRITE)]),
        (READ, &[None, Some(READ), Some(WRITE)]),
    ];
    const PAGES: usize = 5;
    for round in 0..cx.rounds() as usize {
        let (before, way) = WAYS[round % WAYS.len()];
        // In the middle of a mapping, or all of it.
        let (first, pages) = [(1, 3), (0, PAGES)][round / 4 % 2];
        let parent = Active::own(cx).leave();
        let child = Active::with(cx, &parent, |cx, space| {
            map(cx, space, Some(place(0)), PAGES, WRITE).expect("room");
            for page in 0..PAGES {
                write(cx, space, place(page), 1).expect("it may be written");
            }
            protect(cx, space, range(place(0), PAGES), Some(before)).expect("it's mapped");
            fork(cx, space)
        });
        let mut both = [&parent, &child];
        if round / 8 % 2 == 1 {
            both.reverse()
        }
        let [writes, reads] = both;
        Active::with(cx, writes, |cx, space| {
            // So there is an entry for each, which a right could open.
            assert_eq!(see(cx, space, [0, 1, 2, 3, 4]), [1; PAGES]);
            for to in way {
                protect(cx, space, range(place(first), pages), *to).expect("it's mapped")
            }
            for page in first..first + pages {
                write(cx, space, place(page), 2).expect("it may be written");
            }
        });
        let was = Active::with(cx, reads, |cx, space| see(cx, space, [0, 1, 2, 3, 4]));
        assert_eq!(was, [1; PAGES], "a right opened somebody else's page");
        drop((parent, child));
        cx.drain();
        cx.round_done()
    }
}
/// Nobody may do anything with some pages, and then a child may. It has touched nothing near them, so it hasn't even page
/// tables there. An allocator does this that reserves its memory first, and opens it piece by piece.
pub fn a_child_opens_what_it_never_touched(cx: &mut Cx) {
    // The last two pages of one page table, and the first two of the next. Before them is one more.
    const PAGES: [usize; 4] = [510, 511, 512, 513];
    const BEFORE: usize = 509;
    let mark = |page: usize| (page - BEFORE) as u8;
    let all = range(place(PAGES[0]), PAGES.len());
    for round in 0..cx.rounds() {
        let [by_itself, in_its_child, has_a_table] = [1, 2, 4].map(|bit| round & bit != 0);
        let parent = Active::own(cx).leave();
        let mut child = Active::with(cx, &parent, |cx, space| {
            map(cx, space, Some(place(BEFORE)), 1, WRITE).expect("room");
            map(cx, space, Some(place(PAGES[0])), PAGES.len(), WRITE).expect("room");
            for page in PAGES {
                write(cx, space, place(page), mark(page)).expect("it may be written");
            }
            if !by_itself {
                protect(cx, space, all, None).expect("it's mapped")
            }
            fork(cx, space)
        });
        if in_its_child {
            child = Active::with(cx, &child, fork)
        }
        Active::with(cx, &child, |cx, space| {
            if has_a_table {
                see(cx, space, [BEFORE]);
            }
            if by_itself {
                protect(cx, space, all, None).expect("it's mapped")
            }
            protect(cx, space, all, Some(WRITE)).expect("it's mapped");
            for page in PAGES {
                // What can have an entry has one at once. The first read in each 2 MiB makes all others.
                let faults = u64::from(page == 512 || page == 510 && !has_a_table);
                let was = read(cx, space, place(page)).expect("it may be read");
                assert_eq!(was, (mark(page), faults), "page {page} in the child");
                write(cx, space, place(page), 9).expect("it may be written");
            }
        });
        Active::with(cx, &parent, |cx, space| {
            protect(cx, space, all, Some(WRITE)).expect("it's mapped");
            for page in PAGES {
                let was = read(cx, space, place(page)).expect("it may be read");
                assert_eq!(was, (mark(page), 0), "page {page} in the parent")
            }
        });
        drop((parent, child));
        cx.drain();
        cx.round_done()
    }
}
/// A space has one set of pages, however its mappings are cut, and so has the child. If each part had a set of its own,
/// the child would count a page more than once, and never be the last one.
fn a_cut_mapping_forks_its_pages_once(cx: &mut Cx) {
    let parent = Active::own(cx);
    map(cx, &parent, Some(place(0)), 9, WRITE).expect("room");
    for page in 0..9 {
        write(cx, &parent, place(page), 1).expect("it may be written");
    }
    for page in [2, 5] {
        unmap(cx, &parent, range(place(page), 1)).expect("room");
    }
    let frames = |cx: &mut Cx| {
        cx.drain();
        out(Count::FrameOut, Count::FrameBack)
    };
    let before = frames(cx);
    let child = fork(cx, &parent);
    // Its first page table. The list of its pages is its parent's too.
    assert_eq!(
        frames(cx) - before,
        1,
        "frames for three parts of one mapping"
    );
    drop(parent);
    cx.drain();
    let child = Active::new(child);
    for page in [0, 1, 3, 4, 6, 7, 8] {
        let cost = cost(cx, |cx| {
            write(cx, &child, place(page), 1).expect("it may be written")
        });
        assert_eq!(cost, [1, 0, 0, 0], "it's the only one that has page {page}");
    }
}
/// The kernel picks the place, and that is right below the end of the user half, where a program has its stack too. The last
/// 2 MiB there have one page less than all others.
pub fn a_child_has_the_highest_pages(cx: &mut Cx) {
    const PAGES: usize = 600;
    // The first and the last of both page tables.
    const TOUCHED: [usize; 4] = [0, 88, 89, 599];
    for _ in 0..cx.rounds() {
        let parent = Active::own(cx);
        let start = map(cx, &parent, None, PAGES, WRITE).expect("room");
        let all = range(start, PAGES);
        assert_eq!(all.end(), UserVa::END, "the highest place");
        let page = |n: usize| va(start.get() + (n * PAGE) as u64);
        assert!(page(89).get().is_multiple_of(1 << 21));
        for n in TOUCHED {
            write(cx, &parent, page(n), n as u8 | 1).expect("it may be written");
        }
        let child = fork(cx, &parent);
        drop(parent);
        let child = Active::new(child);
        for n in TOUCHED {
            let was = read(cx, &child, page(n)).expect("it may be read");
            // The first read in each page table brings the other page there.
            let faults = u64::from([0, 89].contains(&n));
            assert_eq!(was, (n as u8 | 1, faults), "page {n} in the child")
        }
        drop(child);
        cx.drain();
        cx.meet();
        assert_eq!(out(Count::FrameOut, Count::FrameBack), 0, "frames left");
        cx.meet();
        cx.round_done()
    }
}
/// Families of three, in which anybody writes anywhere and they go in any order. In the end nothing is left.
pub fn a_fork_gives_back_every_frame(cx: &mut Cx) {
    const PAGES: usize = 12;
    for round in 0..cx.rounds() {
        let first = Active::own(cx).leave();
        let mut family = [Some((first, [0_u8; PAGES])), None, None];
        Active::with(
            cx,
            &family[0].as_ref().expect("the first").0,
            |cx, space| map(cx, space, Some(place(0)), PAGES, WRITE).expect("room"),
        );
        for step in 1..=40 {
            let who = cx.below(family.len());
            let Some((space, mut bytes)) = family[who].take() else {
                continue;
            };
            let new = cx.below(family.len());
            let made = Active::with(cx, &space, |cx, space| {
                for _ in 0..cx.below(5) {
                    let page = cx.below(PAGES);
                    assert_eq!(
                        see(cx, space, [page]),
                        [bytes[page]],
                        "somebody else's page"
                    );
                    write(cx, space, place(page), step).expect("it may be written");
                    bytes[page] = step
                }
                (new != who).then(|| fork(cx, space))
            });
            family[who] = Some((space, bytes));
            if let Some(made) = made {
                family[new] = Some((made, bytes))
            }
        }
        drop(family);
        cx.drain();
        cx.meet();
        let left = out(Count::FrameOut, Count::FrameBack);
        assert_eq!(left, 0, "a frame stayed behind in round {round}");
        assert_eq!(out(Count::PieceOut, Count::PieceBack), 0);
        cx.meet();
        cx.round_done()
    }
}
/// The kernel takes bytes from a child that hasn't touched them yet. No page is there, and that's not the child's mistake.
pub fn a_child_writes_from_a_page_it_never_touched(cx: &mut Cx) {
    const LEN: usize = 2 * PAGE + 100;
    let parent = Active::own(cx);
    let at = place(1).get() - 50;
    map(cx, &parent, Some(place(0)), 4, WRITE).expect("room");
    let mut marks = [0; 256];
    for (n, byte) in marks.iter_mut().enumerate() {
        *byte = n as u8
    }
    let piece = |n: usize| {
        (
            at + (n * marks.len()) as u64,
            marks.len().min(LEN - n * marks.len()),
        )
    };
    let pieces = LEN.div_ceil(marks.len());
    touch(cx, &parent, range(place(0), 4));
    for n in 0..pieces {
        let (at, len) = piece(n);
        let mut bytes = marks;
        put(cx, &parent, at, &mut bytes[..len]).expect("it may be written")
    }
    for _ in 0..cx.rounds() {
        let child = Active::new(fork(cx, &parent));
        for n in 0..pieces {
            let (at, len) = piece(n);
            let mut was = [0; 256];
            assert_eq!(
                get(cx, &child, at, &mut was[..len]),
                Ok(()),
                "a page it never touched"
            );
            assert_eq!(was[..len], marks[..len], "other bytes")
        }
        // It ends where the mapping does, and says so.
        let mut was = [0; 256];
        let end = place(4).get() - 100;
        assert_eq!(get(cx, &child, end, &mut was), Err(100));
        drop(child);
        cx.drain();
        cx.round_done()
    }
}
/// The kernel puts bytes into two pages that are still shared. They arrive, and the other one still has what was there.
pub fn a_status_goes_into_a_shared_page(cx: &mut Cx) {
    for round in 0..cx.rounds() {
        let parent = Active::own(cx).leave();
        let at = place(1).get() - 4;
        let child = Active::with(cx, &parent, |cx, space| {
            map(cx, space, Some(place(0)), 2, WRITE).expect("room");
            touch(cx, space, range(place(0), 2));
            put(cx, space, at, &mut [1; 8]).expect("it may be written");
            fork(cx, space)
        });
        let mut both = [&parent, &child];
        if round % 2 == 1 {
            both.reverse()
        }
        let look = |cx: &mut Cx, space: &Space| {
            let mut was = [0; 8];
            get(cx, space, at, &mut was).expect("it may be read");
            was
        };
        Active::with(cx, both[0], |cx, space| {
            assert_eq!(put(cx, space, at, &mut [2; 8]), Ok(()), "a shared page");
            assert_eq!(look(cx, space), [2; 8], "a status got lost");
            // Not all of it fits.
            assert_eq!(put(cx, space, place(2).get() - 3, &mut [3; 8]), Err(3));
        });
        let was = Active::with(cx, both[1], look);
        assert_eq!(was, [1; 8], "the kernel wrote into somebody else's page");
        drop((parent, child));
        cx.drain();
        cx.round_done()
    }
}

/// The CPU's own try, with no kernel that helps if it refuses.
pub fn dares(at: UserVa, mut byte: u8) -> bool {
    // SAFETY: one byte of ours, and the caller's space is active.
    unsafe { Cpu::write_user(at, &raw mut byte, 1) == 0 }
}
pub fn glances(at: UserVa) -> Option<u8> {
    let mut byte = 0;
    // SAFETY: as above.
    let left = unsafe { Cpu::read_user(&raw mut byte, at, 1) };
    (left == 0).then_some(byte)
}
/// A page of everybody's space, written by the first CPU. Returns the child that has it too.
fn shared_page(cx: &mut Cx, space: &Ref<Space>, byte: u8) -> Ref<Space> {
    Active::with(cx, space, |cx, space| {
        map(cx, space, Some(place(0)), 1, WRITE).expect("room");
        put(cx, space, place(0).get(), &mut [byte; 8]).expect("it may be written");
        fork(cx, space)
    })
}
fn eight(cx: &mut Cx, space: &Ref<Space>) -> [u8; 8] {
    Active::with(cx, space, |cx, space| {
        let mut was = [0; 8];
        get(cx, space, place(0).get(), &mut was).expect("it may be read");
        was
    })
}
/// One thread forks, and another one of the same program writes until the very moment of the flush. The child has
/// what was there then, and nothing that came later. No write of the parent's is lost.
fn a_fork_beside_a_writer(cx: &mut Cx) {
    static FLUSH: Meeting = Meeting::new("a CPU writes while a fork is about to flush");
    static CAME: AtomicU32 = AtomicU32::new(0);
    let space = Active::shared(cx);
    let at = place(0);
    if cx.cpu.0 == 1 {
        let mut flush = FLUSH.comes(cx.rounds());
        for _ in 0..cx.rounds() {
            cx.meet();
            // So it remembers that it may.
            write(cx, &space, at, 2).expect("it may be written");
            cx.meet();
            flush.wait();
            let came = if dares(at, 3) { 3 } else { 2 };
            CAME.store(came, SeqCst);
            flush.come();
            cx.meet();
            // The child has looked.
            write(cx, &space, at, 4).expect("it may be written");
            cx.meet();
            cx.round_done()
        }
        return;
    }
    let space = space.leave();
    let mut flush = FLUSH.stays(cx.rounds());
    for _ in 0..cx.rounds() {
        Active::with(cx, &space, |cx, space| {
            map(cx, space, Some(at), 1, WRITE).expect("room")
        });
        cx.meet();
        cx.meet();
        let there = Place::Counts(Count::Flush);
        let child = OneEach::during(there, &mut || flush.stay(), || fork(cx, &space));
        let see = |cx: &mut Cx, space| Active::with(cx, space, |cx, space| see(cx, space, [0])[0]);
        let first = see(cx, &child);
        assert_eq!(u32::from(first), CAME.load(SeqCst), "a write got lost");
        cx.meet();
        cx.meet();
        assert_eq!(
            see(cx, &child),
            first,
            "the child sees what came after the fork"
        );
        assert_eq!(see(cx, &space), 4, "a write got lost");
        drop(child);
        cx.drain();
        cx.round_done()
    }
}
/// Two threads of one program fork at once. When the second one comes, the first has taken away everybody's right to
/// write, and is only about to flush. So the second finds nothing to flush, but its own CPU may still write. It has to
/// wait.
fn two_forks_of_one_space(cx: &mut Cx) {
    static FLUSH: Meeting = Meeting::new("a second fork comes when the first is about to flush");
    assert_eq!(cx.cpus, 2, "each has a part of its own");
    let space = Active::shared(cx).leave();
    let at = place(0);
    let mut stays = (cx.cpu.0 == 0).then(|| FLUSH.stays(cx.rounds()));
    let mut comes = (cx.cpu.0 == 1).then(|| FLUSH.comes(cx.rounds()));
    for _ in 0..cx.rounds() {
        let child = Active::with(cx, &space, |cx, space| {
            if stays.is_some() {
                map(cx, space, Some(at), 1, WRITE).expect("room");
            }
            cx.meet();
            if comes.is_some() {
                // So it remembers that it may.
                write(cx, space, at, 1).expect("it may be written");
            }
            cx.meet();
            let mut child = None;
            if let Some(flush) = &mut stays {
                let there = Place::Counts(Count::Flush);
                child = OneEach::during(there, &mut || flush.stay(), || Some(fork(cx, space)))
            }
            if let Some(flush) = &mut comes {
                flush.wait();
                let mut waited = false;
                let mut come = || {
                    waited = true;
                    flush.come()
                };
                child = OneEach::during(Place::HasToWait, &mut come, || Some(fork(cx, space)));
                let dared = dares(at, 2);
                assert!(!dared, "a thread writes to a page that its child has");
                assert!(waited, "a fork begins when another one is about to flush")
            }
            cx.meet();
            write(cx, space, at, 3).expect("it may be written");
            cx.meet();
            child.expect("each has forked")
        });
        let was = eight(cx, &child)[0];
        assert_eq!(was, 1, "a child sees what came after the fork");
        assert_eq!(eight(cx, &space)[0], 3, "a write got lost");
        drop(child);
        cx.drain();
        cx.meet();
        cx.round_done()
    }
}
/// A thread forks a program with pages in so many places that it takes several pieces. Between the first two, another thread writes
/// to the lowest page and to the highest. The fork has come to one of them, and not to the other.
///
/// Linux has the child's memory as it was at one moment. So the child never has the second write without the first. Whoever needs
/// another entry waits until the fork is over, and whoever doesn't goes on.
///
/// The kernel's own writes into a space that no CPU has go by the page tables alone, so there it's exact. A program's CPU may still
/// remember the right that a fork has just taken. Then both writes come before the end of the fork, and the child has both.
fn a_child_sees_one_moment(cx: &mut Cx) {
    static MIDDLE: Meeting = Meeting::new("a thread writes twice in the middle of a fork");
    // The fork first counts what these six lists name, eight steps for each. It pauses once it has gone over the first one's entries too.
    const LAST: usize = 5 * 512;
    let mut forks = (cx.cpu.0 == 0).then(|| MIDDLE.stays(cx.rounds()));
    let mut writes = (cx.cpu.0 == 1).then(|| MIDDLE.comes(cx.rounds()));
    let space = Active::shared(cx).leave();
    for round in 0..cx.rounds() {
        let (up, by_the_kernel) = (round % 2 == 0, round % 4 < 2);
        let (first, second) = if up { (0, LAST) } else { (LAST, 0) };
        if forks.is_some() {
            Active::with(cx, &space, |cx, space| {
                map(cx, space, Some(place(0)), LAST + 512, WRITE).expect("room");
                for page in (0..=LAST).step_by(512) {
                    write(cx, space, place(page), 1).expect("it may be written");
                }
            })
        }
        cx.meet();
        if let Some(middle) = &mut forks {
            let mut has_stayed = false;
            let stays = || {
                middle.stay();
                has_stayed = true
            };
            let child = OneEach::during(Place::Pauses, stays, || fork(cx, &space));
            assert!(has_stayed, "a fork of so many pages is one piece");
            let was = Active::with(cx, &child, |cx, space| see(cx, space, [first, second]));
            assert_ne!(
                was,
                [1, 2],
                "a child sees a write without the one before it"
            );
            if by_the_kernel {
                let want = if up { [1, 1] } else { [2, 1] };
                assert_eq!(was, want, "what a child sees of two writes")
            }
            cx.meet()
        } else if let Some(middle) = &mut writes {
            middle.wait();
            let mut waited = false;
            let mut come = || {
                if !core::mem::replace(&mut waited, true) {
                    middle.come()
                }
            };
            for page in [first, second] {
                let at = place(page);
                OneEach::during(Place::FallsAsleep, &mut come, || {
                    if by_the_kernel {
                        put(cx, &space, at.get(), &mut [2]).expect("it may be written")
                    } else {
                        Active::with(cx, &space, |cx, space| {
                            write(cx, space, at, 2).expect("it may be written");
                        })
                    }
                })
            }
            if !waited {
                middle.come()
            }
            cx.meet()
        } else {
            cx.meet()
        }
        cx.meet();
        let was = Active::with(cx, &space, |cx, space| see(cx, space, [first, second]));
        assert_eq!(was, [2, 2], "a write got lost");
        cx.drain();
        cx.meet();
        cx.round_done()
    }
}
/// Two threads of one program write to the same shared page. The second comes when the first has copied it, but
/// hasn't changed anything yet. There is one copy, and both have written to it.
fn two_cpus_break_one_page(cx: &mut Cx) {
    static BOTH: Meeting = Meeting::new("two CPUs repair one page");
    let space = Active::shared(cx).leave();
    let mine = va(place(0).get() + u64::from(cx.cpu.0));
    let mut stays = (cx.cpu.0 == 0).then(|| BOTH.stays(cx.rounds()));
    let mut comes = (cx.cpu.0 == 1).then(|| BOTH.comes(cx.rounds()));
    for _ in 0..cx.rounds() {
        let child = (cx.cpu.0 == 0).then(|| shared_page(cx, &space, 1));
        cx.meet();
        let before = OneEach::counts();
        cx.meet();
        Active::with(cx, &space, |cx, space| {
            assert_eq!(see(cx, space, [0]), [1]);
            let copied = Place::Counts(Count::PageCopied);
            let wrote = if let Some(both) = &mut stays {
                OneEach::during(copied, &mut || both.stay(), || write(cx, space, mine, 2))
            } else if let Some(both) = &mut comes {
                both.wait();
                OneEach::during(Place::HasToWait, &mut || both.come(), || {
                    write(cx, space, mine, 2)
                })
            } else {
                Ok(0)
            };
            wrote.expect("it may be written")
        });
        cx.meet();
        let after = OneEach::counts();
        let more = |what: Count| after[what as usize] - before[what as usize];
        assert_eq!(more(Count::PageCopied), 1, "copies of one page");
        assert_eq!(more(Count::Flush), 1, "flushes for one page");
        cx.meet();
        assert_eq!(
            eight(cx, &space),
            [2, 2, 1, 1, 1, 1, 1, 1],
            "a write got lost"
        );
        if let Some(child) = child {
            assert_eq!(eight(cx, &child), [1; 8], "the child sees it")
        }
        cx.drain();
        cx.meet();
        cx.round_done()
    }
}
/// A thread reads a shared page all the time, so its CPU remembers it. Another one of the same program writes there,
/// which makes it another page, and says so. From then on nobody reads the old one.
fn a_reader_never_sees_the_old_page(cx: &mut Cx) {
    static SAID: AtomicU32 = AtomicU32::new(0);
    let space = Active::shared(cx);
    let at = place(0);
    if cx.cpu.0 == 1 {
        for round in 1..=cx.rounds() {
            cx.meet();
            assert_eq!(read(cx, &space, at).expect("it may be read").0, 1);
            assert_eq!(glances(at), Some(1), "it remembers the page");
            cx.meet();
            loop {
                let said = SAID.load(SeqCst);
                let now = read(cx, &space, at).expect("it may be read").0;
                if said == round {
                    assert_eq!(now, 2, "it reads the old page");
                    break;
                }
                assert!(now == 1 || now == 2)
            }
            cx.meet();
            cx.round_done()
        }
        return;
    }
    let space = space.leave();
    for round in 1..=cx.rounds() {
        let child = shared_page(cx, &space, 1);
        cx.meet();
        cx.meet();
        Active::with(cx, &space, |cx, space| {
            write(cx, space, at, 2).expect("it may be written")
        });
        SAID.store(round, SeqCst);
        cx.meet();
        drop(child);
        cx.drain();
        cx.round_done()
    }
}
/// The first CPU writes to a shared page, and is about to flush. The second one runs the same program, and still
/// remembers the old page. Now the third, in the child, writes to it. It mustn't take the page for its own yet.
fn an_old_page_goes_after_the_flush(cx: &mut Cx) {
    static FLUSH: Meeting = Meeting::new("a child writes while its parent is about to flush");
    static LOOK: Meeting = Meeting::new("a CPU looks at the old page after that");
    assert_eq!(cx.cpus, 3, "each has a part of its own");
    let (at, rounds) = (place(0), cx.rounds());
    let space = Active::shared(cx).leave();
    let mut writes = (cx.cpu.0 == 0).then(|| FLUSH.stays(rounds));
    let mut looks = (cx.cpu.0 == 1).then(|| LOOK.comes(rounds));
    let mut comes = (cx.cpu.0 == 2).then(|| (FLUSH.comes(rounds), LOOK.stays(rounds)));
    for _ in 0..rounds {
        let made = (cx.cpu.0 == 0).then(|| shared_page(cx, &space, 1));
        let child = from_the_first(cx, made);
        let mine = if cx.cpu.0 == 2 { &child } else { &space };
        Active::with(cx, mine, |cx, space| {
            assert_eq!(see(cx, space, [0]), [1]);
            cx.meet();
            if let Some(flush) = &mut writes {
                let there = Place::Counts(Count::Flush);
                OneEach::during(there, &mut || flush.stay(), || write(cx, space, at, 2))
                    .expect("it may be written");
            } else if let Some(look) = &mut looks {
                look.wait();
                fence(Acquire);
                let was = glances(at);
                look.come();
                let old = was.is_none_or(|was| was == 1);
                assert!(old, "the parent reads what its child wrote")
            } else if let Some((flush, look)) = &mut comes {
                flush.wait();
                fence(Acquire);
                write(cx, space, at, 3).expect("it may be written");
                fence(SeqCst);
                look.stay();
                flush.come()
            }
            cx.meet();
            let want = if cx.cpu.0 == 2 { 3 } else { 2 };
            assert_eq!(see(cx, space, [0]), [want], "a write got lost");
        });
        drop(child);
        cx.drain();
        cx.meet();
        cx.round_done()
    }
}
/// The child writes when its parent has copied the page, but not let go of the old one. So both see that somebody else has
/// it, and both copy. That's one copy too many, and right: nobody has the old page any more, and it comes back.
fn parent_and_child_write_at_once(cx: &mut Cx) {
    static BOTH: Meeting = Meeting::new("parent and child copy one page");
    let space = Active::shared(cx).leave();
    let at = place(0);
    let mut stays = (cx.cpu.0 == 0).then(|| BOTH.stays(cx.rounds()));
    let mut comes = (cx.cpu.0 == 1).then(|| BOTH.comes(cx.rounds()));
    for _ in 0..cx.rounds() {
        let made = (cx.cpu.0 == 0).then(|| shared_page(cx, &space, 1));
        let child = from_the_first(cx, made);
        let out = |cx: &mut Cx| {
            cx.drain();
            cx.meet();
            let out = out(Count::FrameOut, Count::FrameBack);
            cx.meet();
            out
        };
        let before = out(cx);
        if let Some(both) = &mut stays {
            let copied = Place::Counts(Count::PageCopied);
            Active::with(cx, &space, |cx, space| {
                OneEach::during(copied, &mut || both.stay(), || write(cx, space, at, 2))
                    .expect("it may be written");
                assert_eq!(see(cx, space, [0]), [2])
            })
        }
        if let Some(both) = &mut comes {
            both.wait();
            Active::with(cx, &child, |cx, space| {
                write(cx, space, at, 3).expect("it may be written");
                both.come();
                assert_eq!(see(cx, space, [0]), [3])
            })
        }
        // Each has a page and a list now, and the child has three page tables.
        assert_eq!(out(cx) - before, 2 + 3, "frames that are out");
        drop(child);
        cx.drain();
        cx.meet();
        cx.round_done()
    }
}
/// When the parent writes to a page that its child writes to as well.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Order {
    /// The child is the last one who has the page then, and keeps it.
    ParentFirst,
    /// The same for the parent.
    ChildFirst,
    /// The child has seen that others have the page too, and has taken frames for a copy and for a list. When it looks again,
    /// it's the last one that has either. So it keeps both, and the frames go back unused.
    ParentBetween,
    /// The child has a list of its own, and copies the page. So the parent keeps the old list, but copies the page too, and the
    /// old page has nobody.
    BothCopy,
    /// The child is still filling its list. So the parent needs one too, and the old list has nobody, nor has the page.
    BothLists,
}
/// What one shared page costs depends on who comes when, and there are four costs. Each is exact, so whoever counts a
/// whole program on two CPUs can say what it may cost: `Work` in `tests/children.rs`.
fn whoever_writes_first_copies(cx: &mut Cx) {
    static MIDDLE: Meeting = Meeting::new("the parent writes in the middle of the child's write");
    const TIMES: u32 = 3;
    let space = Active::shared(cx).leave();
    let at = place(0);
    let is_child = cx.cpu.0 == 0;
    let mut stays = is_child.then(|| MIDDLE.stays(TIMES * cx.rounds()));
    let mut comes = (!is_child).then(|| MIDDLE.comes(TIMES * cx.rounds()));
    for _ in 0..cx.rounds() {
        for (order, cost) in [
            // The child needs three page tables too, whatever happens. All else is pages and lists.
            (Order::ParentFirst, [2 + 3, 0, 1, 1]),
            (Order::ChildFirst, [2 + 3, 0, 1, 1]),
            (Order::ParentBetween, [4 + 3, 2, 1, 1]),
            (Order::BothCopy, [3 + 3, 0, 2, 1]),
            (Order::BothLists, [4 + 3, 0, 2, 2]),
        ] {
            let made = is_child.then(|| shared_page(cx, &space, 1));
            let child = from_the_first(cx, made);
            cx.drain();
            cx.meet();
            let before = OneEach::counts();
            cx.meet();
            if order == Order::ChildFirst && !is_child {
                cx.meet()
            }
            if order == Order::ParentFirst && is_child {
                cx.meet()
            }
            if let Some(middle) = &mut stays {
                let there = match order {
                    Order::ParentFirst | Order::ChildFirst => None,
                    // Of all that it takes, the page comes first.
                    Order::ParentBetween => Some(Count::FrameOut),
                    Order::BothCopy => Some(Count::PageCopied),
                    Order::BothLists => Some(Count::ListCopied),
                };
                Active::with(cx, &child, |cx, space| {
                    let wrote = match there {
                        None => write(cx, space, at, 3),
                        Some(there) => {
                            OneEach::during(Place::Counts(there), &mut || middle.stay(), || {
                                write(cx, space, at, 3)
                            })
                        }
                    };
                    wrote.expect("it may be written");
                    assert_eq!(see(cx, space, [0]), [3], "what the child has")
                })
            }
            if let Some(middle) = &mut comes {
                let meets = !matches!(order, Order::ParentFirst | Order::ChildFirst);
                if meets {
                    middle.wait()
                }
                Active::with(cx, &space, |cx, space| {
                    write(cx, space, at, 2).expect("it may be written");
                    if meets {
                        middle.come()
                    }
                    assert_eq!(see(cx, space, [0]), [2], "what the parent has")
                })
            }
            if order == Order::ParentFirst && !is_child {
                cx.meet()
            }
            if order == Order::ChildFirst && is_child {
                cx.meet()
            }
            cx.drain();
            cx.meet();
            let after = OneEach::counts();
            let more = [
                Count::FrameOut,
                Count::FrameUnused,
                Count::PageCopied,
                Count::ListCopied,
            ]
            .map(|what| after[what as usize] - before[what as usize]);
            assert_eq!(more, cost, "{order:?}: frames, unused ones, copies, lists");
            cx.meet();
            drop(child);
            cx.drain();
            cx.meet()
        }
        cx.round_done()
    }
}
/// The kernel writes into two shared pages, and another thread wants to fork when the first one is copied. It has to
/// wait until the bytes are there. So each page is copied once, however often somebody forks.
///
/// The fork is over before the CPU goes on copying. If the bytes of the first page weren't there yet, that page would have two owners
/// again by then, and the kernel would have to copy it once more. A real CPU doesn't say when it begins, so there the fork may
/// come later.
fn a_fork_beside_a_copy(cx: &mut Cx) {
    static FORK: Meeting = Meeting::new("a fork waits while the kernel repairs a page for a copy");
    static OVER: Meeting = Meeting::new("the fork is over, and the copy goes on");
    /// In the first page.
    const FIRST: usize = 1024;
    const LEN: usize = FIRST + 100;
    let space = Active::shared(cx).leave();
    let at = place(1).get() - FIRST as u64;
    let mut forks = (cx.cpu.0 == 0).then(|| [&FORK, &OVER].map(|one| one.comes(cx.rounds())));
    let mut copies = (cx.cpu.0 == 1).then(|| [&FORK, &OVER].map(|one| one.stays(cx.rounds())));
    for _ in 0..cx.rounds() {
        if let Some([waits, over]) = &mut forks {
            let first = Active::with(cx, &space, |cx, space| {
                map(cx, space, Some(place(0)), 2, WRITE).expect("room");
                put(cx, space, at, &mut [1; LEN]).expect("it may be written");
                fork(cx, space)
            });
            cx.meet();
            waits.wait();
            let has_to = Place::HasToWait;
            let second = OneEach::during(has_to, &mut || waits.come(), || fork(cx, &space));
            over.come();
            cx.meet();
            for (child, new) in [(first, false), (second, true)] {
                let mut was = [0; LEN];
                Active::with(cx, &child, |cx, space| get(cx, space, at, &mut was))
                    .expect("it may be read");
                let (in_first, _) = was.split_at(FIRST);
                let want = if new { 2 } else { 1 };
                assert!(
                    in_first.iter().all(|byte| *byte == want),
                    "a child has half of a copy"
                )
            }
        }
        if let Some([waits, over]) = &mut copies {
            cx.meet();
            let before = OneEach::counts()[Count::PageCopied as usize];
            Active::with(cx, &space, |cx, space| {
                let copied = Place::Counts(Count::PageCopied);
                let [has_copied, is_over] = [const { Cell::new(false) }; 2];
                let stays = || {
                    waits.stay();
                    has_copied.set(true)
                };
                // Not when it begins for the first time, before the kernel has repaired anything.
                let mut goes_on = || {
                    if has_copied.get() {
                        over.stay();
                        is_over.set(true)
                    }
                    is_over.get()
                };
                let done = OneEach::during(copied, stays, || {
                    OneEach::during_if(Place::Copies, &mut goes_on, || {
                        put(cx, space, at, &mut [2; LEN])
                    })
                });
                if cfg!(target_os = "none") {
                    goes_on();
                }
                assert!(is_over.get(), "a fake CPU says when it begins to copy");
                assert_eq!(done, Ok(()));
                let after = OneEach::counts()[Count::PageCopied as usize];
                assert_eq!(after - before, 2, "copies of two pages");
                cx.meet();
                let mut was = [0; LEN];
                get(cx, space, at, &mut was).expect("it may be read");
                assert_eq!(was, [2; LEN], "bytes got lost")
            })
        }
        cx.drain();
        cx.meet();
        cx.round_done()
    }
}
/// All CPUs run a new child, which has no entries yet. Each has just found nothing at a page when the first one repairs
/// it. The kernel's own copies on the others find it.
fn a_copy_finds_what_another_cpu_has_mapped(cx: &mut Cx) {
    let parent = Active::shared(cx).leave();
    for _ in 0..cx.rounds() {
        let made = (cx.cpu.0 == 0).then(|| shared_page(cx, &parent, 1));
        let child = from_the_first(cx, made);
        Active::with(cx, &child, |cx, space| {
            assert_eq!(glances(place(0)), None, "a new child has no entries");
            cx.meet();
            for first in [true, false] {
                if first == (cx.cpu.0 == 0) {
                    let mut was = [0; 8];
                    assert_eq!(get(cx, space, place(0).get(), &mut was), Ok(()));
                    assert_eq!(was, [1; 8])
                }
                cx.meet()
            }
        });
        drop(child);
        cx.drain();
        cx.meet();
        cx.round_done()
    }
}

/// Nobody has touched a page when somebody forks. So there is nothing to share, and from then on it's two pages. Each
/// begins with zeros, whoever comes first, and whether anything near it was there or not. None is copied or flushed. If something
/// near it was there, they have that list together, and whoever comes first needs one of its own.
fn a_child_touches_what_its_parent_never_had(cx: &mut Cx) {
    const NEW: usize = 1;
    for (near, child_first) in [(false, false), (false, true), (true, false), (true, true)] {
        let parent = Active::own(cx).leave();
        let child = Active::with(cx, &parent, |cx, space| {
            map(cx, space, Some(place(0)), 3, WRITE).expect("room");
            if near {
                write(cx, space, place(0), 1).expect("it may be written");
            }
            fork(cx, space)
        });
        let mut both = [(&parent, 2), (&child, 3)];
        if child_first {
            both.reverse()
        }
        for (n, (space, byte)) in both.into_iter().enumerate() {
            let cost = Active::with(cx, space, |cx, space| {
                let mut was = [1; 8];
                let cost = cost(cx, |cx| {
                    get(cx, space, place(NEW).get(), &mut was).expect("it may be read");
                    write(cx, space, place(NEW), byte).expect("it may be written")
                });
                assert_eq!(was, [0; 8], "one of them sees what the other wrote");
                cost
            });
            let list = u64::from(near && n == 0);
            assert_eq!(cost, [0, 0, 0, list], "a page that nobody had")
        }
        for (space, byte) in both {
            let was = Active::with(cx, space, |cx, space| see(cx, space, [0, NEW, 2]));
            let want = [u8::from(near), byte, 0];
            assert_eq!(was, want, "one of them sees what the other wrote")
        }
    }
}
/// Parent and child touch the same page for the first time, and nobody had it before the fork. The child comes when its
/// parent has found nothing there and has a frame for it. Each gets a page of its own.
fn parent_and_child_touch_a_new_page_at_once(cx: &mut Cx) {
    static BOTH: Meeting = Meeting::new("parent and child touch one new page");
    let mut stays = (cx.cpu.0 == 0).then(|| BOTH.stays(cx.rounds()));
    let mut comes = (cx.cpu.0 == 1).then(|| BOTH.comes(cx.rounds()));
    let space = Active::shared(cx).leave();
    let at = place(1);
    for round in 0..cx.rounds() {
        let made = (cx.cpu.0 == 0).then(|| {
            Active::with(cx, &space, |cx, space| {
                map(cx, space, Some(place(0)), 2, WRITE).expect("room");
                // Something near it was there, or nothing.
                if round % 2 == 1 {
                    write(cx, space, place(0), 1).expect("it may be written");
                }
                fork(cx, space)
            })
        });
        let child = from_the_first(cx, made);
        if let Some(both) = &mut stays {
            let was = Active::with(cx, &space, |cx, space| {
                let has_a_frame = Place::Counts(Count::FrameOut);
                OneEach::during(has_a_frame, &mut || both.stay(), || write(cx, space, at, 2))
                    .expect("it may be written");
                cx.meet();
                see(cx, space, [1])
            });
            assert_eq!(was, [2], "one of them sees what the other wrote")
        } else if let Some(both) = &mut comes {
            both.wait();
            let was = Active::with(cx, &child, |cx, space| {
                write(cx, space, at, 3).expect("it may be written");
                both.come();
                cx.meet();
                see(cx, space, [1])
            });
            assert_eq!(was, [3], "one of them sees what the other wrote")
        } else {
            cx.meet()
        }
        cx.meet();
        drop(child);
        cx.drain();
        cx.meet();
        cx.round_done()
    }
}
/// A thread touches a page, and has a frame for it, but the page isn't there yet. Meanwhile another one of the same
/// program forks. The touch looks again, and does what is right by then. So nobody loses a write, the child sees only
/// what came before the fork, and a frame that isn't needed any more goes back.
fn a_fork_in_the_middle_of_a_touch(cx: &mut Cx) {
    static FORK: Meeting = Meeting::new("a fork comes in the middle of a touch");
    /// How the page is when the touch looks for the first time, and what comes before the fork.
    #[derive(Clone, Copy)]
    enum Page {
        New,
        /// The one that forks has written to it just before.
        WrittenMeanwhile,
        /// The program has another child already, which has it too.
        Shared,
    }
    const WAYS: [(Page, Access); 5] = [
        (Page::New, Access::Write),
        (Page::New, Access::Read),
        (Page::WrittenMeanwhile, Access::Write),
        (Page::WrittenMeanwhile, Access::Read),
        (Page::Shared, Access::Write),
    ];
    let mut touches = (cx.cpu.0 == 0).then(|| FORK.stays(cx.rounds()));
    let mut forks = (cx.cpu.0 == 1).then(|| FORK.comes(cx.rounds()));
    let (at, others) = (place(0), va(place(0).get() + 1));
    for round in 0..cx.rounds() as usize {
        let (page, access) = WAYS[round % WAYS.len()];
        let writes = matches!(access, Access::Write);
        let was_there = u8::from(!matches!(page, Page::New));
        let space = Active::shared(cx).leave();
        let first = (cx.cpu.0 == 0).then(|| {
            Active::with(cx, &space, |cx, space| {
                map(cx, space, Some(at), 1, WRITE).expect("room");
                matches!(page, Page::Shared).then(|| {
                    write(cx, space, others, 1).expect("it may be written");
                    fork(cx, space)
                })
            })
        });
        cx.meet();
        let before = OneEach::counts()[Count::PageCopied as usize];
        cx.meet();
        let mut second = None;
        if let Some(fork) = &mut touches {
            Active::with(cx, &space, |cx, space| {
                let has_a_frame = Place::Counts(Count::FrameOut);
                OneEach::during(has_a_frame, &mut || fork.stay(), || {
                    if writes {
                        write(cx, space, at, 2).map(drop)
                    } else {
                        read(cx, space, at).map(|(byte, _)| assert_eq!(byte, 0))
                    }
                })
                .expect("it's mapped")
            })
        } else if let Some(touch) = &mut forks {
            touch.wait();
            Active::with(cx, &space, |cx, space| {
                if matches!(page, Page::WrittenMeanwhile) {
                    write(cx, space, others, 1).expect("it may be written");
                }
                second = Some(fork(cx, space))
            });
            touch.come()
        }
        cx.meet();
        let copied = OneEach::counts()[Count::PageCopied as usize] - before;
        cx.meet();
        let [one, other, ..] = eight(cx, &space);
        let want = if writes { 2 } else { 0 };
        assert_eq!([one, other], [want, was_there], "a write got lost");
        // Only what the child has too, and only for a write.
        let want = u64::from(writes) * u64::from(was_there);
        assert_eq!(copied, want, "copies of one page");
        for child in [first.flatten(), second].into_iter().flatten() {
            let [one, other, ..] = eight(cx, &child);
            let want = [0, was_there];
            assert_eq!([one, other], want, "a child sees what came after the fork")
        }
        cx.meet();
        drop(space);
        cx.drain();
        cx.meet();
        let left = out(Count::FrameOut, Count::FrameBack);
        assert_eq!(left, 0, "a frame stayed behind");
        cx.meet();
        cx.round_done()
    }
}
/// A thread forks, and has listed what its child gets. Then another one of the same program touches a page for the first
/// time, where nothing near it was there. It has to wait until the child has everything. Otherwise the fork would come
/// to a page that it knows nothing of, and that somebody may write to.
fn a_touch_waits_for_a_fork(cx: &mut Cx) {
    static FLUSH: Meeting = Meeting::new("a touch comes when a fork is about to flush");
    /// In the next 2 MiB, or beside the page that is there.
    const NEW: [usize; 2] = [512 + 3, 1];
    let mut forks = (cx.cpu.0 == 0).then(|| FLUSH.stays(cx.rounds()));
    let mut touches = (cx.cpu.0 == 1).then(|| FLUSH.comes(cx.rounds()));
    let space = Active::shared(cx).leave();
    for round in 0..cx.rounds() as usize {
        let new = NEW[round % NEW.len()];
        if forks.is_some() {
            Active::with(cx, &space, |cx, space| {
                map(cx, space, Some(place(0)), 2 * 512, WRITE).expect("room");
                write(cx, space, place(0), 1).expect("it may be written");
            })
        }
        cx.meet();
        if let Some(flush) = &mut forks {
            let there = Place::Counts(Count::Flush);
            let child = OneEach::during(there, &mut || flush.stay(), || fork(cx, &space));
            cx.meet();
            let was = Active::with(cx, &child, |cx, space| see(cx, space, [0, new]));
            assert_eq!(was, [1, 0], "a child sees what came after the fork")
        } else if let Some(flush) = &mut touches {
            flush.wait();
            let mut waited = false;
            let mut come = || {
                waited = true;
                flush.come()
            };
            Active::with(cx, &space, |cx, space| {
                OneEach::during(Place::HasToWait, &mut come, || {
                    write(cx, space, place(new), 2)
                })
                .expect("it may be written")
            });
            assert!(waited, "a touch begins when a fork is about to flush");
            cx.meet()
        } else {
            cx.meet()
        }
        cx.meet();
        let was = Active::with(cx, &space, |cx, space| see(cx, space, [0, new]));
        assert_eq!(was, [1, 2], "a write got lost");
        cx.drain();
        cx.meet();
        cx.round_done()
    }
}

/// How a long range changes, and which page another thread touches meanwhile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Long {
    Unmapped,
    /// Another mapping takes its place. The page is outside.
    Replaced,
    /// The same, and it's the first page of the new mapping.
    ReplacedHere,
}
/// One thread changes ten pieces of a long range. When its first piece has changed, and before any CPU has flushed, another
/// thread touches a page. It has to wait for that piece, and then it's next. Where one mapping takes the place of
/// another it never finds a hole.
///
/// It touches a page that only needs its right back, because the child it was shared with is gone. It gets that while it has the
/// list. So nobody else goes on meanwhile, and the flushes until then say how many pieces it has waited for.
fn a_touch_comes_between_two_pieces(cx: &mut Cx) {
    static FIRST: Meeting = Meeting::new("a touch comes in the first piece of a long change");
    const PIECES: usize = 10;
    const PAGES: usize = PIECES * 64;
    /// Behind it, in a block of its own.
    const BESIDE: usize = 1024;
    let mut changes = (cx.cpu.0 == 0).then(|| FIRST.stays(cx.rounds()));
    let mut touches = (cx.cpu.0 == 1).then(|| FIRST.comes(cx.rounds()));
    let flushes = || OneEach::counts()[Count::Flush as usize];
    let space = Active::shared(cx).leave();
    for round in 0..cx.rounds() as usize {
        let how = [Long::Unmapped, Long::Replaced, Long::ReplacedHere][round % 3];
        let all = range(place(0), PAGES);
        if changes.is_some() {
            Active::with(cx, &space, |cx, space| {
                map(cx, space, Some(all.start), PAGES, WRITE).expect("room");
                touch(cx, space, all);
                map(cx, space, Some(place(BESIDE)), 1, WRITE).expect("room");
                write(cx, space, place(BESIDE), 1).expect("it may be written");
                write(cx, space, place(0), 1).expect("it may be written")
            });
            drop(fork(cx, &space));
            cx.drain()
        }
        cx.meet();
        let before = flushes();
        cx.meet();
        if let Some(first) = &mut changes {
            let there = Place::Counts(Count::Flush);
            OneEach::during(
                there,
                || first.stay(),
                || match how {
                    Long::Unmapped => unmap(cx, &space, all),
                    Long::Replaced | Long::ReplacedHere => {
                        map(cx, &space, Some(all.start), PAGES, READ).map(drop)
                    }
                },
            )
            .expect("room")
        } else if let Some(first) = &mut touches {
            first.wait();
            let mut waited = false;
            let come = || {
                waited = true;
                first.come()
            };
            let mut pieces = None;
            let mut has_it = || pieces = Some(flushes() - before);
            let (at, access) = match how {
                Long::Unmapped | Long::Replaced => (place(BESIDE), Access::Write),
                Long::ReplacedHere => (all.start, Access::Read),
            };
            // Not before it is in the line. Otherwise the second piece might come first.
            let done = OneEach::during(Place::FallsAsleep, come, || {
                OneEach::during(Place::Counts(Count::RightBack), &mut has_it, || {
                    space.resolve(&mut cx.at, &cx.me, at, access)
                })
            });
            assert!(
                done.is_ok(),
                "a hole where one mapping takes the place of another: {done:?}"
            );
            assert!(waited, "a touch comes in the middle of a piece");
            if how != Long::ReplacedHere {
                assert_eq!(pieces, Some(1), "pieces that a touch has to wait for")
            }
        }
        cx.meet();
        if changes.is_some() {
            let was = Active::with(cx, &space, |cx, space| {
                [0, PAGES - 1].map(|page| read(cx, space, place(page)).ok().map(|(was, _)| was))
            });
            let new = (how != Long::Unmapped).then_some(0);
            assert_eq!(was, [new; 2], "what is there once all has changed")
        }
        cx.drain();
        cx.meet();
        cx.round_done()
    }
}

/// Where a thread that changes rights is held up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Held {
    /// It is about to flush, after one piece or after two.
    BeforeTheFlush(usize),
    /// The same, after it has met a hole. What is before the hole has its right.
    AtAHole,
    /// In the first of two pieces, and once more in the second.
    InBothPieces,
}
/// One thread gives pages their right to write back. The first page's entry says so already, and no CPU has flushed. At that
/// moment another thread writes there, on a CPU that may remember the old entry. It's refused once at most. It isn't refused again and
/// again until the first thread goes on. So it is with private memory, and with memory that programs share.
fn a_write_comes_before_the_flush(cx: &mut Cx) {
    static HELD: Meeting = Meeting::new("a thread writes before the flush that its right needs");
    use Held::{AtAHole, BeforeTheFlush, InBothPieces};
    const ALL: [Held; 4] = [
        BeforeTheFlush(1),
        BeforeTheFlush(600),
        AtAHole,
        InBothPieces,
    ];
    const TIMES: u32 = 2 * 5;
    let mut changes = (cx.cpu.0 == 0).then(|| HELD.stays(TIMES * cx.rounds()));
    let mut writes = (cx.cpu.0 == 1).then(|| HELD.comes(TIMES * cx.rounds()));
    let space = Active::shared(cx);
    for _ in 0..cx.rounds() {
        let with_each = |is_shared| ALL.map(|held| (is_shared, held));
        for (is_shared, held) in [false, true].into_iter().flat_map(with_each) {
            let (pages, times) = match held {
                BeforeTheFlush(pages) => (pages, 1),
                AtAHole => (1, 1),
                InBothPieces => (600, 2),
            };
            let all = range(place(0), pages);
            if cx.cpu.0 == 0 {
                if is_shared {
                    share(cx, &space, all, WRITE)
                } else {
                    map(cx, &space, Some(all.start), pages, WRITE).expect("room");
                }
                touch(cx, &space, all);
                // What is behind the first piece is another mapping meanwhile, so the change asks once more there.
                let first = range(place(0), pages.min(512));
                protect(cx, &space, first, Some(READ)).expect("it's mapped")
            }
            cx.meet();
            read(cx, &space, all.start).expect("it may be read");
            cx.meet();
            if let Some(there) = &mut changes {
                let mut change = |range| {
                    let change = || protect(cx, &space, range, Some(WRITE));
                    OneEach::during(Place::Counts(Count::Flush), || there.stay(), change)
                };
                let done = match held {
                    BeforeTheFlush(_) => change(all),
                    AtAHole => match change(range(all.start, 2)) {
                        Err(MapError::Refused) => Ok(()),
                        done => panic!("nothing is mapped at the second page: {done:?}"),
                    },
                    InBothPieces => space.change(&mut cx.at, &cx.me, |mapped, at| {
                        mapped.protect(at, &cx.me, all, |part| {
                            there.stay();
                            let (rights, mark) = (Some(WRITE), part.mark);
                            Some(Allowed { rights, mark })
                        })
                    }),
                };
                done.expect("it's mapped")
            } else if let Some(there) = &mut writes {
                there.wait();
                fence(Acquire);
                // It comes when it falls asleep, because it has to wait for the other one.
                let mut came = 0;
                let mut come = || {
                    came += 1;
                    there.come();
                    came == times
                };
                let faults = OneEach::during_if(Place::FallsAsleep, &mut come, || {
                    write(cx, &space, all.start, 1).expect("it may be written")
                });
                while came < times {
                    came += 1;
                    there.come()
                }
                // The fake CPU surely remembers the old entry. A real one may have forgotten it.
                let fewest = if cfg!(target_os = "none") { 0 } else { 1 };
                assert!(
                    (fewest..=1).contains(&faults),
                    "{faults} refusals of a write that is allowed: {held:?}, shared: {is_shared}"
                )
            }
            cx.meet();
            if cx.cpu.0 == 0 {
                unmap(cx, &space, all).expect("room")
            }
            cx.drain();
            cx.meet()
        }
        cx.round_done()
    }
}

/// A page may be written since a first touch, since a repair, or since its mapping got the right, with an entry or without one.
/// Each time a fork finds that, though it goes only over those 2 MiB in which it was told of a write. So the child never sees
/// what its parent writes later, not even through what the parent's CPU remembers.
pub fn a_fork_finds_each_open_page(cx: &mut Cx) {
    /// How a page came to be written, in 2 MiB of its own.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Since {
        FirstTouch,
        Repair,
        Right,
        RightWithoutAnEntry,
    }
    use Since::{FirstTouch, Repair, Right, RightWithoutAnEntry};
    const ALL: [Since; 4] = [FirstTouch, Repair, Right, RightWithoutAnEntry];
    let at = |n: usize| place(n * 512 + 3);
    for round in 0..cx.rounds() {
        let parent = Active::own(cx);
        // Another mapping in the same 2 MiB, written to each time as well.
        let beside = |n: usize| place(n * 512 + 400);
        for (n, since) in ALL.into_iter().enumerate() {
            map(cx, &parent, Some(beside(n)), 1, WRITE).expect("room");
            write(cx, &parent, beside(n), 1).expect("it may be written");
            map(cx, &parent, Some(at(n)), 2, WRITE).expect("room");
            // So the list isn't empty before the first of them.
            write(cx, &parent, va(at(n).get() + PAGE as u64), 1).expect("it may be written");
            if since != FirstTouch {
                write(cx, &parent, at(n), 1).expect("it may be written");
            }
        }
        let first = fork(cx, &parent);
        if round % 2 == 0 {
            drop(first);
            cx.drain()
        }
        for (n, since) in ALL.into_iter().enumerate() {
            let one = range(at(n), 1);
            match since {
                FirstTouch | Repair => {}
                Right => protect(cx, &parent, one, Some(READ)).expect("it's mapped"),
                RightWithoutAnEntry => protect(cx, &parent, one, None).expect("it's mapped"),
            }
            if matches!(since, Right | RightWithoutAnEntry) {
                protect(cx, &parent, one, Some(WRITE)).expect("it's mapped")
            }
            for at in [at(n), beside(n)] {
                write(cx, &parent, at, 2).expect("it may be written");
                assert!(dares(at, 3), "it remembers that it may")
            }
        }
        let child = fork(cx, &parent);
        for (n, since) in ALL.into_iter().enumerate() {
            for at in [at(n), beside(n)] {
                assert!(!dares(at, 4), "a fork has left a page open since {since:?}");
                write(cx, &parent, at, 5).expect("it may be written");
            }
        }
        drop(parent);
        let child = Active::new(child);
        for (n, since) in ALL.into_iter().enumerate() {
            for at in [at(n), beside(n)] {
                let was = read(cx, &child, at).expect("it may be read").0;
                assert_eq!(was, 3, "what the child has since {since:?}")
            }
        }
        drop(child);
        cx.drain();
        cx.round_done()
    }
}
/// One of two spaces takes pages away that both have, and the other one keeps them, with what is in them. It takes them out, or
/// maps something over them, in a part of 2 MiB, in all of it, or in more than that.
///
/// It needs a list of its own only where something stays beside them. What goes whole costs nothing, and gives back its page
/// tables.
fn what_goes_in_one_stays_in_the_other(cx: &mut Cx) {
    #[derive(Debug)]
    #[expect(dead_code, reason = "to say which it was")]
    struct Way {
        first: usize,
        len: usize,
        over: bool,
        in_child: bool,
    }
    /// The first page and the last one of three lists.
    const PAGES: [usize; 7] = [0, 1, 511, 512, 1023, 1024, 1535];
    const ALL: usize = 1536;
    let mark = |page: usize| (page % 251) as u8 | 1;
    let frames = |cx: &mut Cx| {
        cx.drain();
        out(Count::FrameOut, Count::FrameBack)
    };
    let nothing = frames(cx);
    // Where it begins, how long it is, how many lists of its own that takes, and how many page tables go if there are any.
    for (first, len, lists, tables) in [
        (0, 1, 1, 0),
        (1, 511, 1, 0),
        (511, 2, 2, 0),
        (2, 509, 0, 0),
        // A whole one, one with a page on either side, two and a part, and all of them with the tables above theirs.
        (512, 512, 0, 1),
        (511, 514, 2, 1),
        (0, 1025, 1, 2),
        (0, ALL, 0, 5),
    ] {
        for over in [false, true] {
            for in_child in [false, true] {
                let parent = Active::own(cx).leave();
                let child = Active::with(cx, &parent, |cx, space| {
                    map(cx, space, Some(place(0)), ALL, WRITE).expect("room");
                    for page in PAGES {
                        write(cx, space, place(page), mark(page)).expect("it may be written");
                    }
                    fork(cx, space)
                });
                let mut both = [&parent, &child];
                if in_child {
                    both.reverse()
                }
                let [changes, keeps] = both;
                let goes = |page: usize| (first..first + len).contains(&page);
                let name = Way {
                    first,
                    len,
                    over,
                    in_child,
                };
                Active::with(cx, changes, |cx, space| {
                    let gone = range(place(first), len);
                    let there = frames(cx);
                    let copied = OneEach::counts()[Count::ListCopied as usize];
                    if over {
                        map(cx, space, Some(gone.start), len, WRITE).expect("room");
                    } else {
                        unmap(cx, space, gone).expect("room")
                    }
                    let copied = OneEach::counts()[Count::ListCopied as usize] - copied;
                    assert_eq!(copied, lists, "lists of its own: {name:?}");
                    // The child has touched nothing, so it has no tables. All pages are the other one's too.
                    let less = if in_child { 0 } else { tables };
                    assert_eq!(
                        frames(cx) + less,
                        there + lists,
                        "frames for that: {name:?}"
                    );
                    for page in PAGES {
                        let was = read(cx, space, place(page)).ok().map(|(byte, _)| byte);
                        let want = match (goes(page), over) {
                            (true, true) => Some(0),
                            (true, false) => None,
                            (false, _) => Some(mark(page)),
                        };
                        assert_eq!(was, want, "page {page} where it went: {name:?}");
                        if want.is_some() {
                            write(cx, space, place(page), 250).expect("it may be written");
                        }
                    }
                });
                Active::with(cx, keeps, |cx, space| {
                    for page in PAGES {
                        let was = read(cx, space, place(page)).expect("it may be read").0;
                        assert_eq!(was, mark(page), "page {page} where it stayed: {name:?}")
                    }
                });
                drop((parent, child));
                assert_eq!(frames(cx), nothing, "frames once both are gone: {name:?}")
            }
        }
    }
}
/// Parent and child have the same lists, and end at the same moment. For each list one of them is the last one that has it, and
/// lets go of the pages. Neither may leave that to the other.
///
/// They go over the lists in the same order. So in each round they may meet at any of them.
fn two_that_leave_one_list_at_once(cx: &mut Cx) {
    static BOTH: Meeting = Meeting::new("two spaces with the same lists end at the same moment");
    const LISTS: usize = 64;
    assert_eq!(cx.cpus, 2, "each has a space");
    let mut stays = (cx.cpu.0 == 0).then(|| BOTH.stays(cx.rounds()));
    let mut comes = (cx.cpu.0 == 1).then(|| BOTH.comes(cx.rounds()));
    for round in 0..cx.rounds() {
        let made = (cx.cpu.0 == 0).then(|| {
            let parent = Active::own(cx);
            map(cx, &parent, Some(place(0)), LISTS * 512, WRITE).expect("room");
            for n in 0..LISTS {
                write(cx, &parent, place(n * 512), 1).expect("it may be written");
            }
            let child = fork(cx, &parent);
            (parent.leave(), child)
        });
        let (parent, child) = made.unzip();
        let child = from_the_first(cx, child);
        // The first CPU has the parent, and the second one the child.
        let mine = parent.unwrap_or(child);
        cx.drain();
        cx.meet();
        stays.iter_mut().for_each(Stays::stay);
        comes.iter_mut().for_each(Comes::come);
        drop(mine);
        cx.drain();
        cx.meet();
        let left = out(Count::FrameOut, Count::FrameBack);
        assert_eq!(left, 0, "frames left in round {round}");
        cx.meet();
        cx.round_done()
    }
}
/// Parent and child write to two pages of one list. The child comes when its parent has filled a list of its own, and hasn't let
/// go of the old one. So both get one, and the old one has nobody. Each has its own byte, and what the other one had there.
fn two_neighbours_change_one_list_at_once(cx: &mut Cx) {
    static BOTH: Meeting = Meeting::new("parent and child both copy one list");
    let space = Active::shared(cx).leave();
    let mut stays = (cx.cpu.0 == 0).then(|| BOTH.stays(cx.rounds()));
    let mut comes = (cx.cpu.0 == 1).then(|| BOTH.comes(cx.rounds()));
    for _ in 0..cx.rounds() {
        let made = (cx.cpu.0 == 0).then(|| {
            Active::with(cx, &space, |cx, space| {
                map(cx, space, Some(place(0)), 3, WRITE).expect("room");
                for page in 0..3 {
                    write(cx, space, place(page), 1).expect("it may be written");
                }
                fork(cx, space)
            })
        });
        let child = from_the_first(cx, made);
        cx.drain();
        cx.meet();
        let before = OneEach::counts();
        cx.meet();
        if let Some(both) = &mut stays {
            Active::with(cx, &space, |cx, space| {
                let copied = Place::Counts(Count::ListCopied);
                OneEach::during(copied, &mut || both.stay(), || {
                    write(cx, space, place(0), 2)
                })
                .expect("it may be written");
                assert_eq!(see(cx, space, [0, 1, 2]), [2, 1, 1], "what the parent has")
            })
        }
        if let Some(both) = &mut comes {
            both.wait();
            Active::with(cx, &child, |cx, space| {
                write(cx, space, place(1), 3).expect("it may be written");
                both.come();
                assert_eq!(see(cx, space, [0, 1, 2]), [1, 3, 1], "what the child has")
            })
        }
        cx.drain();
        cx.meet();
        let after = OneEach::counts();
        let more = |what: Count| after[what as usize] - before[what as usize];
        // Each a page and a list, and the child three page tables. Nobody has the old list any more.
        assert_eq!(more(Count::FrameOut), 2 * 2 + 3, "frames for both");
        assert_eq!(more(Count::FrameBack), 1, "the old list");
        assert_eq!([Count::PageCopied, Count::ListCopied].map(more), [2, 2]);
        cx.meet();
        for (space, want) in [(&space, [2, 1, 1]), (&child, [1, 3, 1])] {
            let was = Active::with(cx, space, |cx, space| see(cx, space, [0, 1, 2]));
            assert_eq!(was, want, "one of them sees what the other wrote")
        }
        cx.meet();
        drop(child);
        cx.drain();
        cx.meet();
        cx.round_done()
    }
}
/// The child copies a page that its parent has too, or gives back all of its 2 MiB, and is about to flush. The parent writes to
/// the page at that moment, on another CPU. Then the child runs there too, and still remembers the old page. It may not see what
/// its parent has written. So the parent may not find yet that it has the page alone.
fn a_child_reads_before_it_has_flushed(cx: &mut Cx) {
    static FLUSH: Meeting = Meeting::new("a parent writes while its child is about to flush");
    let space = Active::shared(cx).leave();
    let at = place(0);
    let mut stays = (cx.cpu.0 == 0).then(|| FLUSH.stays(2 * cx.rounds()));
    let mut comes = (cx.cpu.0 == 1).then(|| FLUSH.comes(2 * cx.rounds()));
    for round in 0..2 * cx.rounds() {
        let gives_back = round % 2 == 1;
        let made = (cx.cpu.0 == 0).then(|| shared_page(cx, &space, 1));
        let child = from_the_first(cx, made);
        // Both CPUs know the page as the child has it.
        let was = Active::with(cx, &child, |cx, space| see(cx, space, [0]));
        assert_eq!(was, [1]);
        cx.meet();
        if let Some(flush) = &mut stays {
            let there = Place::Counts(Count::Flush);
            Active::with(cx, &child, |cx, space| {
                OneEach::during(there, &mut || flush.stay(), || {
                    if gives_back {
                        unmap(cx, space, range(at, 1)).expect("room")
                    } else {
                        write(cx, space, at, 3).expect("it may be written");
                    }
                })
            })
        }
        if let Some(flush) = &mut comes {
            flush.wait();
            fence(Acquire);
            Active::with(cx, &space, |cx, space| {
                write(cx, space, at, 2).expect("it may be written")
            });
            let was = Active::with(cx, &child, |_, _| glances(at));
            flush.come();
            let old = was.is_none_or(|was| was == 1);
            assert!(old, "the child reads what its parent wrote")
        }
        cx.meet();
        for (space, want) in [(&space, Some(2)), (&child, (!gives_back).then_some(3))] {
            let was = Active::with(cx, space, |cx, space| read(cx, space, at).ok());
            assert_eq!(was.map(|(byte, _)| byte), want, "a write got lost")
        }
        cx.meet();
        drop(child);
        cx.drain();
        cx.meet();
        if gives_back {
            cx.round_done()
        }
    }
}
/// Every order of three.
pub const ORDERS: [[usize; 3]; 6] = [
    [0, 1, 2],
    [0, 2, 1],
    [1, 0, 2],
    [1, 2, 0],
    [2, 0, 1],
    [2, 1, 0],
];
/// A parent, its child, and the child's child have one list. Each writes to a page that all have and to one that only it writes
/// to, and then they end, in every order. Nobody sees what another one wrote, not even when others have ended, and nothing stays
/// behind.
fn three_generations_in_any_order(cx: &mut Cx) {
    let frames = |cx: &mut Cx| {
        cx.drain();
        out(Count::FrameOut, Count::FrameBack)
    };
    let nothing = frames(cx);
    for writes in ORDERS {
        for ends in ORDERS {
            let first = Active::own(cx).leave();
            let second = Active::with(cx, &first, |cx, space| {
                map(cx, space, Some(place(0)), 4, WRITE).expect("room");
                for page in 0..4 {
                    write(cx, space, place(page), 1).expect("it may be written");
                }
                fork(cx, space)
            });
            let third = Active::with(cx, &second, fork);
            let mut all = [Some(first), Some(second), Some(third)];
            // The first page is everybody's, and each has one of the other three.
            let mut has = [[1; 4]; 3];
            for who in writes {
                let space = all[who].as_ref().expect("nobody has ended");
                Active::with(cx, space, |cx, space| {
                    for page in [0, who + 1] {
                        has[who][page] = who as u8 + 2;
                        write(cx, space, place(page), has[who][page]).expect("it may be written");
                    }
                })
            }
            for gone in ends {
                for (space, has) in all.iter().zip(has) {
                    let Some(space) = space else { continue };
                    let was = Active::with(cx, space, |cx, space| see(cx, space, [0, 1, 2, 3]));
                    assert_eq!(was, has, "written {writes:?}, ended {ends:?}");
                }
                all[gone] = None
            }
            assert_eq!(
                frames(cx),
                nothing,
                "frames, written {writes:?}, ended {ends:?}"
            )
        }
    }
}
/// Up to four spaces of one family, each beside a plain list of what it should have. Again and again one of them does something:
/// it writes, also to many pages in order, forks, ends, or takes away, maps or closes any part of three times 2 MiB. In the end
/// nothing is left.
pub fn a_family_does_anything(cx: &mut Cx) {
    family(cx, |cx, f| {
        f(cx).expect("room");
        true
    })
}
/// Where `family` looks and writes: on both sides of each border that somebody may stop at.
const LOOKS: [usize; 14] = [
    0, 1, 63, 64, 300, 511, 512, 513, 700, 1023, 1024, 1025, 1500, 1535,
];
/// The same, and `during` says how each change is made, and whether it was. If there was no memory for one, nothing has changed.
pub fn family(
    cx: &mut Cx,
    mut during: impl FnMut(&mut Cx, &mut dyn FnMut(&mut Cx) -> Result<(), MapError>) -> bool,
) {
    /// Whether it may be written, and what is in it. `None` if it isn't mapped.
    type Has = [Option<(bool, u8)>; LOOKS.len()];
    let steps = if cfg!(miri) { 12 } else { 60 };
    for round in 0..cx.rounds() {
        let first = Active::own(cx).leave();
        let mut all: [Option<(Ref<Space>, Has)>; 4] =
            [Some((first, [None; LOOKS.len()])), None, None, None];
        for step in 1..=steps {
            let who = cx.below(all.len());
            let Some((space, mut has)) = all[who].take() else {
                continue;
            };
            let new = cx.below(all.len());
            let [one, other] = [(); 2].map(|()| cx.below(LOOKS.len()));
            let (from, to) = (one.min(other), one.max(other));
            // From one place that it looks at to behind another one, or all of it.
            let (from, to) = if cx.below(4) == 0 {
                (0, LOOKS.len() - 1)
            } else {
                (from, to)
            };
            let here = range(place(LOOKS[from]), LOOKS[to] + 1 - LOOKS[from]);
            let what = cx.below(14);
            let made = Active::with(cx, &space, |cx, space| {
                match what {
                    0..=2 => {
                        let writes = cx.below(4) > 0;
                        let rights = if writes { WRITE } else { READ };
                        let done = during(cx, &mut |cx| {
                            map(cx, space, Some(here.start), here.pages.0, rights).map(drop)
                        });
                        if done {
                            has[from..=to].fill(Some((writes, 0)))
                        }
                    }
                    3 | 4 => {
                        if during(cx, &mut |cx| unmap(cx, space, here)) {
                            has[from..=to].fill(None)
                        }
                    }
                    // Only what is mapped as a whole, so that it doesn't stop in the middle.
                    5 if has[from..=to].iter().all(Option::is_some) => {
                        let writes = cx.below(2) == 0;
                        let rights = if writes { WRITE } else { READ };
                        // Between two of these places others may have cut a hole.
                        let done = protect(cx, space, here, Some(rights));
                        if done.is_ok() {
                            let these = has[from..=to].iter_mut().flatten();
                            these.for_each(|(may, _)| *may = writes)
                        } else {
                            // It has changed the first ones. What that is, `the_heap_grows_and_shrinks` asks.
                            unmap(cx, space, range(place(0), 1536)).expect("room");
                            has.fill(None)
                        }
                    }
                    // One after the other, so that new pages come along. Only those that it looks at are compared.
                    12 | 13 => {
                        let first = LOOKS[from];
                        let many = 1 + cx.below(if cfg!(miri) { 8 } else { 100 });
                        for page in first..(first + many).min(1536) {
                            let wrote = write(cx, space, place(page), step).is_ok();
                            let Some(n) = LOOKS.iter().position(|&look| look == page) else {
                                continue;
                            };
                            let may = has[n].is_some_and(|(may, _)| may);
                            assert_eq!(wrote, may, "page {page} in order, step {step} of {round}");
                            if let Some((true, byte)) = &mut has[n] {
                                *byte = step
                            }
                        }
                    }
                    _ => {
                        for _ in 0..1 + cx.below(4) {
                            let n = cx.below(LOOKS.len());
                            let wrote = write(cx, space, place(LOOKS[n]), step).is_ok();
                            let may = has[n].is_some_and(|(may, _)| may);
                            assert_eq!(wrote, may, "page {}, step {step} of {round}", LOOKS[n]);
                            if let Some((true, byte)) = &mut has[n] {
                                *byte = step
                            }
                        }
                    }
                }
                for (n, page) in LOOKS.into_iter().enumerate() {
                    let was = read(cx, space, place(page)).ok().map(|(byte, _)| byte);
                    let want = has[n].map(|(_, byte)| byte);
                    assert_eq!(was, want, "page {page} after step {step} of round {round}")
                }
                (new != who).then(|| fork(cx, space))
            });
            if let Some(made) = made {
                all[new] = Some((made, has))
            }
            if cx.below(8) > 0 || all.iter().all(Option::is_none) {
                all[who] = Some((space, has))
            }
        }
        drop(all);
        cx.drain();
        cx.meet();
        let left = out(Count::FrameOut, Count::FrameBack);
        assert_eq!(left, 0, "a frame stayed behind in round {round}");
        cx.meet();
        cx.round_done()
    }
}

/// How many pages one page table and one list have.
const BLOCK: usize = 512;
/// What page `n` has in the tests of what a read brings. Two neighbours never have the same.
fn sign(n: usize) -> u8 {
    (n % 250) as u8 + 1
}
/// So many pages from the first one on, each written, and a child that has touched nothing yet.
fn a_family(cx: &mut Cx, pages: usize) -> [Ref<Space>; 2] {
    let parent = Active::own(cx).leave();
    let child = Active::with(cx, &parent, |cx, space| {
        map(cx, space, Some(place(0)), pages, WRITE).expect("room");
        for page in 0..pages {
            write(cx, space, place(page), sign(page)).expect("it may be written");
        }
        fork(cx, space)
    });
    [parent, child]
}
/// A child begins without entries. Its first read in 2 MiB brings one for each page that is there, and so does the first
/// instruction that it runs. That takes one fault, no flush, and no memory but the page tables. A write brings its own page only, and
/// so does a read at a place that nobody has touched.
fn a_read_brings_what_is_there(cx: &mut Cx) {
    const RUN: Rights = Rights {
        write: false,
        execute: true,
    };
    /// All of the first 2 MiB, and some of the next.
    const PAGES: usize = BLOCK + MANY;
    let [parent, child] = a_family(cx, PAGES);
    let frames = || OneEach::counts()[Count::FrameOut as usize];
    let reads = |cx: &mut Cx, space: &Space, pages: &mut dyn Iterator<Item = usize>| {
        cost(cx, |cx| {
            pages
                .map(|page| {
                    let (byte, faults) = read(cx, space, place(page)).expect("it may be read");
                    assert_eq!(byte, sign(page), "page {page} in the child");
                    faults
                })
                .sum()
        })
    };
    Active::with(cx, &child, |cx, space| {
        let before = frames();
        // Not the first one of its turn, nor of its block.
        let one = reads(cx, space, &mut iter::once(100));
        assert_eq!(one, [1, 0, 0, 0], "the first read in 2 MiB");
        assert_eq!(frames() - before, 3, "frames, and those are page tables");
        let others = reads(cx, space, &mut (0..BLOCK));
        assert_eq!(others, [0; 4], "all others there");
        let next = reads(cx, space, &mut (BLOCK..PAGES));
        assert_eq!(next, [1, 0, 0, 0], "the next 2 MiB");
        assert_eq!(frames() - before, 4, "frames, and those are page tables");
    });
    drop(child);
    let child = Active::with(cx, &parent, |cx, space| {
        protect(cx, space, range(place(0), PAGES), Some(RUN)).expect("it's mapped");
        fork(cx, space)
    });
    Active::with(cx, &child, |cx, space| {
        let ran = space.resolve(&mut cx.at, &cx.me, place(1), Access::Execute);
        ran.expect("it may be run");
        Cpu::publish_entries();
        assert_eq!(reads(cx, space, &mut (0..BLOCK)), [0; 4], "after a jump");
    });
    drop((child, parent));
    cx.drain();

    let parent = Active::own(cx);
    map(cx, &parent, Some(place(0)), 4, WRITE).expect("room");
    for page in [1, 2] {
        write(cx, &parent, place(page), sign(page)).expect("it may be written");
    }
    let child = fork(cx, &parent);
    // So the child has the old page alone, and no entry for it: its write needs no more than that.
    write(cx, &parent, place(1), 9).expect("it may be written");
    drop(parent);
    let child = Active::new(child);
    let wrote = cost(cx, |cx| {
        write(cx, &child, place(1), sign(1)).expect("it may be written")
    });
    assert_eq!(wrote, [1, 0, 0, 0], "a write to a page that it has alone");
    assert_eq!(glances(place(2)), None, "a write brings its own page only");
    // Nobody had this one, so it's no sign that others are there without an entry.
    assert_eq!(read(cx, &child, place(3)).expect("it may be read"), (0, 1));
    assert_eq!(glances(place(2)), None, "a new page brings itself only");
    assert_eq!(reads(cx, &child, &mut iter::once(2)), [1, 0, 0, 0]);
}
/// A read brings pages that others have too. Nobody can write to one through its entry, whether the others have all of the list or
/// only the page. So both sides write to what a read has brought, in either order, and neither sees it. A page that the reader has
/// alone may be written at once.
fn nobody_writes_through_what_a_read_brought(cx: &mut Cx) {
    const PAGES: usize = MANY;
    /// The one that the child has alone, if it has a list of its own.
    const OWN: usize = 65;
    for (own_list, child_first) in [(false, false), (false, true), (true, false), (true, true)] {
        let [parent, child] = a_family(cx, PAGES);
        let mut has = [sign(1), sign(OWN), sign(PAGES - 1)];
        let look = |cx: &mut Cx, space: &Space| see(cx, space, [1, OWN, PAGES - 1]);
        Active::with(cx, &child, |cx, space| {
            if own_list {
                write(cx, space, place(OWN), 254).expect("it may be written");
                // Its page table has an entry for that one alone, and now a read brings the others.
                has[1] = 254
            }
            see(cx, space, [0]);
            assert_eq!(look(cx, space), has);
            for page in 0..PAGES {
                assert!(glances(place(page)).is_some(), "page {page} was brought");
                if !own_list || page != OWN {
                    let dared = dares(place(page), 251);
                    assert!(!dared, "a read opened somebody else's page")
                }
            }
        });
        let mut both = [(&parent, 252), (&child, 253)];
        if child_first {
            both.reverse()
        }
        for (space, byte) in both {
            Active::with(cx, space, |cx, space| {
                see(cx, space, [0]);
                write(cx, space, place(PAGES - 1), byte).expect("it may be written");
            })
        }
        let was = Active::with(cx, &child, look);
        assert_eq!(was, [has[0], has[1], 253], "what the child has");
        let was = Active::with(cx, &parent, look);
        assert_eq!(was, [sign(1), sign(OWN), 252], "what the parent has");
        drop((parent, child));
        cx.drain()
    }
}
/// A read of a page that others have brings one that the reader has alone, and that may be written from then on. The next fork has
/// to find it, though nobody was told of a write.
fn a_fork_finds_what_a_read_brought(cx: &mut Cx) {
    let [parent, child] = a_family(cx, 3);
    // The child has page 1 alone, and its own child has that list. Then the one in the middle ends.
    let last = Active::with(cx, &child, |cx, space| {
        write(cx, space, place(1), 2).expect("it may be written");
        fork(cx, space)
    });
    drop(child);
    cx.drain();
    let next = Active::with(cx, &last, |cx, space| {
        see(cx, space, [0]);
        assert!(!dares(place(0), 9), "its first parent has it too");
        assert!(dares(place(1), 3), "it's the only one that has it");
        let next = fork(cx, space);
        assert!(!dares(place(1), 9), "a fork has left a page open");
        write(cx, space, place(1), 4).expect("it may be written");
        next
    });
    let was = Active::with(cx, &next, |cx, space| see(cx, space, [0, 1, 2]));
    assert_eq!(was, [sign(0), 3, sign(2)], "what the last child has");
    drop((parent, last, next));
    cx.drain()
}
/// Several mappings have pages in the same 2 MiB. A read brings those of its own only, because the others have other rights, or none.
fn a_read_stays_in_its_mapping(cx: &mut Cx) {
    // One may be written, one may not be touched, and one may only be read.
    let of = |n: usize| 3 * n..3 * (n + 1);
    for is_alone in [false, true] {
        let [parent, child] = a_family(cx, 9);
        if is_alone {
            drop(parent);
            cx.drain()
        }
        let child = Active::new(child);
        protect(cx, &child, range(place(3), 3), None).expect("it's mapped");
        protect(cx, &child, range(place(6), 3), Some(READ)).expect("it's mapped");
        see(cx, &child, [1]);
        for page in of(0) {
            assert_eq!(glances(place(page)), Some(sign(page)), "its own mapping");
            assert_eq!(dares(place(page), sign(page)), is_alone, "page {page}")
        }
        for page in of(1).chain(of(2)) {
            let was = glances(place(page));
            assert_eq!(was, None, "a read went past its mapping, to page {page}")
        }
        see(cx, &child, [7]);
        for page in of(2) {
            assert_eq!(glances(place(page)), Some(sign(page)), "its own mapping");
            assert!(!dares(place(page), 9), "page {page} may only be read")
        }
        for page in of(1) {
            assert_eq!(glances(place(page)), None, "page {page} may not be touched")
        }
        drop(child);
        cx.drain()
    }
}
/// A child has written to a page, and forked. Its own child has ended, so it has that page alone again, and an entry only to read, which
/// its CPU remembers. Then it reads another page. That brings what has no entry, and leaves this one as it is: nobody tells any CPU
/// for a read, and an Arm CPU could go on refusing the write by what it remembers.
fn a_read_leaves_what_has_an_entry(cx: &mut Cx) {
    let [parent, child] = a_family(cx, 3);
    Active::with(cx, &child, |cx, space| {
        write(cx, space, place(1), 2).expect("it may be written");
        drop(fork(cx, space));
        cx.drain();
        let was = read(cx, space, place(1)).expect("it may be read");
        assert_eq!(was, (2, 0), "it has an entry to read");
        see(cx, space, [0]);
        assert_eq!(glances(place(2)), Some(sign(2)), "a read brings the others");
        let wrote = cost(cx, |cx| {
            write(cx, space, place(1), 3).expect("it may be written")
        });
        assert_eq!(
            wrote,
            [1, FOR_A_RIGHT, 0, 0],
            "a read has changed an entry that was there"
        );
    });
    drop((parent, child));
    cx.drain()
}
/// Two threads of a new child. While the first one's read brings 2 MiB, the other one's CPU goes over the same pages all the time,
/// without help. It finds nothing at a page or what is there, and never anything else. And once the first has said that it's done, it
/// finds every page.
fn a_read_beside_a_read(cx: &mut Cx) {
    static DONE: AtomicU32 = AtomicU32::new(0);
    let made = (cx.cpu.0 == 0).then(|| a_family(cx, BLOCK));
    let (parent, first) = made.map(|[parent, child]| (parent, child)).unzip();
    let first = from_the_first(cx, first);
    for round in 1..=cx.rounds() {
        // The first child has the list too, and nobody ever writes to it.
        let made = (cx.cpu.0 == 0).then(|| fork(cx, &first));
        let child = from_the_first(cx, made);
        Active::with(cx, &child, |cx, space| {
            cx.meet();
            if cx.cpu.0 == 0 {
                see(cx, space, [round as usize % BLOCK]);
                DONE.store(round, SeqCst)
            } else {
                loop {
                    let is_done = DONE.load(SeqCst) == round;
                    if is_done {
                        // As at the end of a trap.
                        Cpu::publish_entries()
                    }
                    for page in (0..BLOCK).rev() {
                        let was = glances(place(page));
                        let right = was.map_or(!is_done, |was| was == sign(page));
                        assert!(
                            right,
                            "page {page} is {was:?}, and all are there: {is_done}"
                        )
                    }
                    if is_done {
                        break;
                    }
                }
            }
            cx.meet()
        });
        drop(child);
        cx.drain();
        cx.meet();
        cx.round_done()
    }
    drop(parent)
}

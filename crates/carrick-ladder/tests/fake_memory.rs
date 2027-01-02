//! `carrick-mem` on the fake CPU: first the rows that real CPUs run too, from the same source, and then what
//! only a fake one can force.
#[path = "../kernel/cx.rs"]
mod cx;
#[path = "../kernel/file_tests.rs"]
mod file_tests;
#[path = "fake_memory/forgets.rs"]
mod forgets;
#[path = "../kernel/mapped_file_tests.rs"]
mod mapped_file_tests;
#[path = "../kernel/memory_tests.rs"]
mod memory_tests;
#[path = "fake_memory/most.rs"]
mod most;
#[path = "../kernel/move_tests.rs"]
mod move_tests;
#[path = "fake_memory/moves.rs"]
mod moves;
#[path = "../kernel/new_pages_tests.rs"]
mod new_pages_tests;
#[path = "../kernel/object_tests.rs"]
mod object_tests;
mod objects;
#[path = "fake_memory/rights.rs"]
mod rights;
#[path = "../kernel/shared_tests.rs"]
mod shared_tests;
#[path = "../kernel/space_tests.rs"]
mod space_tests;
#[path = "fake_memory/sums.rs"]
mod sums;
#[path = "fake_memory/unused.rs"]
mod unused;

use carrick_arch::{Access, Arch, CpuId, KernelStack, PAGE, Pages, Trap, UserVa, VaRange};
use carrick_bare::{Meeting, Shared, Stays};
use carrick_guest_linux::begin_heap;
use carrick_ladder::{
    alone::{alone, stops},
    fake_cpu::{
        Fake, FakeCpu, Refuse, Setup, Step, at_a_roots_end, at_look, at_stack_flush, frame_at,
        looks_so_far, page_among_tables,
    },
    one_each::{OneEach, OwnSeat, Place, own_errands},
};
use carrick_mem::{
    About, AccessError, Allowed, Array, Buffer, Bytes, Counted, Goes, Itself, Leaves, Lone, Loose,
    Map, MapError, Mapped, Mark, MemObject, Memory, NewMapping, NoFork, PageNr, Pieces, Pinned,
    PocketCpus, PocketSize, Pool, Pooled, Ref, Rows, STEPS_IN_ONE_HOLD, Source, Sys, TakeError,
    TouchError, Transfer, Vacant, as_dyn,
};
use carrick_sync::{At, Current, Drain, Law, Level, Locked, ObjectL, Top, Word};
use carrick_wire::{Count, Racy, bytes_of};
use cx::Cx;
use memory_tests::{free_frames, out};
use shared_tests::write;
use space_tests::{
    Active, READ, RUN, Space, WRITE, end_of_heap, first_in, map, map_at, protect, range, range_of,
    reserve, touch, unmap, va,
};
use std::{
    array,
    cell::{Cell, RefCell},
    collections::{BTreeMap, BTreeSet, VecDeque},
    hint::spin_loop,
    iter, mem,
    ops::{ControlFlow, Range},
    ptr::{self, null_mut},
    rc::Rc,
    sync::{
        Condvar, LazyLock, Mutex,
        atomic::{
            AtomicBool, AtomicPtr, AtomicU32, AtomicUsize,
            Ordering::{Acquire, Relaxed, Release, SeqCst},
            fence,
        },
    },
    thread,
    time::Instant,
};

fn memory() -> &'static Memory<Fake> {
    Fake::memory()
}
/// Every CPU does `test` once.
fn on(cpus: u32, ram: u64, rounds: u32, test: impl Fn(&mut Cx) + Sync) {
    static SHARED: LazyLock<Shared> = LazyLock::new(|| Shared {
        test: AtomicU32::new(0),
        rounds: AtomicU32::new(0),
        out: Default::default(),
        done: array::from_fn(|_| 0.into()),
        words_len: AtomicU32::new(0),
        words: array::from_fn(|_| 0.into()),
        trap_stack: Default::default(),
    });
    // Miri looks at the order of things, not at luck, and takes up to a minute or two for one round.
    let rounds = if cfg!(miri) { rounds.min(3) } else { rounds };
    let ram = if cfg!(miri) { ram.min(SMALL) } else { ram };
    SHARED.rounds.store(rounds, Relaxed);
    let setup = Setup {
        cpus,
        ram,
        drain: own_errands,
    };
    let free = setup.free();
    Fake::run(setup, |cpu, _, _| {
        let word = Box::leak(Box::new(Word::new(OwnSeat::default())));
        // SAFETY: this thread's own, which nobody else has. It uses neither the token nor the word that it
        // was given.
        #[expect(clippy::disallowed_methods, reason = "here a stack begins")]
        let (at, me) = unsafe { (At::enter(), Current::new(word)) };
        let mut cx = Cx::new(at, me, cpu, cpus, &SHARED, free.clone());
        cx.meet();
        test(&mut cx);
    });
    for cpu in 0..cpus as usize {
        let done = SHARED.done[cpu].load(Relaxed);
        assert!(done >= rounds, "CPU {cpu} did {done} rounds of {rounds}");
    }
}

/// The rows of `kernel/memory.rs`, but for those that are machine code.
mod rows {
    use super::*;

    const RAM: u64 = 64 << 20;
    fn row(cx: &mut Cx, name: &str) {
        let rows = [
            memory_tests::row,
            space_tests::row,
            shared_tests::row,
            move_tests::row,
            object_tests::row,
            file_tests::row,
            mapped_file_tests::row,
            new_pages_tests::row,
        ];
        let known = rows.iter().any(|row| row(cx, name));
        assert!(known, "{name} isn't in these files");
        memory_tests::check(cx)
    }
    macro_rules! rows { ($($name:ident: $rounds:expr;)*) => { $(
        #[test]
        fn $name() {
            alone(concat!("rows::", stringify!($name)), || {
                on(2, RAM, $rounds, |cx| row(cx, stringify!($name)))
            })
        }
    )* } }
    rows! {
        freed_frames_are_never_read: 5_000;
        a_frame_that_claims_to_be_free: 50;
        stacks_are_reused: 500;
        neighbouring_frames_or_no_memory: 300;
        the_last_ref_ends_at_a_drain_point: 1_000;
        collections_keep_what_they_hold: 3;
        an_empty_space_gives_back_its_root: 1_000;
        a_right_goes_everywhere: 1_000;
        a_change_costs_one_flush: 2;
        a_right_that_is_added_works_at_once: 1_000;
        a_space_gives_back_every_frame: 3;
        a_page_comes_at_the_first_touch: 5;
        two_cpus_touch_one_new_page: 100;
        a_large_mapping_costs_nothing: 5;
        memory_runs_out_at_a_touch: 2;
        a_transfer_stops_at_a_hole: 200;
        a_copy_carries_on_where_it_stopped: 200;
        a_copy_into_another_space: 200;
        a_copy_in_pieces_into_another_space: 200;
        bytes_that_nobody_may_change: 100;
        what_a_space_refuses: 10;
        an_unmapped_page_is_gone_everywhere: 1_000;
        a_moved_page_is_gone_everywhere: 1_000;
        a_forgotten_page_is_gone_everywhere: 1_000;
        a_move_costs_exactly_this: 5;
        a_child_keeps_what_its_parent_moves: 5;
        a_move_to_the_next_pages: 5;
        a_longer_mapping_is_one: 5;
        a_touch_beside_a_move: 100;
        new_pages_stay_out_of_a_move: move_tests::BESIDE_A_MOVE;
        the_heap_grows_and_shrinks: 40;
        a_heap_that_meets_a_mapping: 20;
        a_mapping_is_cut_anywhere: 10;
        alike_neighbours_are_one: 2;
        a_long_change_is_one: 5;
        what_is_gone_costs_nothing: 1;
        every_cpu_cuts_one_space: 180;
        unmap_beside_a_copy: 500;
        a_copy_beside_an_unmap: 100;
        a_mapping_takes_anothers_place: 500;
        more_than_64_pages_go_in_turns: 3;
        ids_are_reused_safely: 1_000;
        a_child_sees_what_was_there: 5;
        both_write_and_neither_sees_it: 100;
        each_step_costs_what_it_must: 5;
        the_last_one_keeps_the_page: 100;
        a_writer_beside_forks_flushes_for_copies_only: 5;
        an_old_entry_comes_back: 5;
        a_fault_ends_on_another_cpu: 100;
        a_right_never_opens_a_shared_page: 100;
        a_child_opens_what_it_never_touched: 40;
        a_child_has_the_highest_pages: 20;
        a_cut_mapping_forks_its_pages_once: 20;
        a_fork_gives_back_every_frame: 50;
        a_child_writes_from_a_page_it_never_touched: 20;
        a_status_goes_into_a_shared_page: 100;
        a_fork_beside_a_writer: 100;
        two_forks_of_one_space: 100;
        two_cpus_break_one_page: 100;
        a_reader_never_sees_the_old_page: 100;
        parent_and_child_write_at_once: 100;
        whoever_writes_first_copies: 100;
        a_fork_beside_a_copy: 100;
        a_copy_finds_what_another_cpu_has_mapped: 100;
        a_child_touches_what_its_parent_never_had: 20;
        parent_and_child_touch_a_new_page_at_once: 100;
        a_fork_in_the_middle_of_a_touch: 100;
        a_touch_waits_for_a_fork: 100;
        a_touch_comes_between_two_pieces: 30;
        a_child_sees_one_moment: 50;
        a_write_comes_before_the_flush: 10;
        a_fork_finds_each_open_page: 20;
        what_goes_in_one_stays_in_the_other: 1;
        two_that_leave_one_list_at_once: 200;
        two_neighbours_change_one_list_at_once: 100;
        a_child_reads_before_it_has_flushed: 100;
        three_generations_in_any_order: 1;
        a_family_does_anything: 10;
        both_find_the_same_new_page: 5;
        a_fork_leaves_shared_memory_open: 20;
        one_list_has_both: 2;
        the_last_one_frees_it: 20;
        the_last_mapping_keeps_its_pages_until_the_flush: 20;
        what_is_left_shows_the_same_pages: 20;
        shared_memory_goes_elsewhere: 20;
        whose_a_place_is: 20;
        nobody_gets_a_number_twice: 20;
        two_bring_one_page_at_once: 100;
        a_writer_of_shared_memory_goes_on: 99;
        a_read_brings_what_is_there: 2;
        nobody_writes_through_what_a_read_brought: 5;
        a_fork_finds_what_a_read_brought: 20;
        a_read_stays_in_its_mapping: 20;
        a_read_leaves_what_has_an_entry: 20;
        a_read_beside_a_read: 50;
        a_file_does_what_bytes_do: 20;
        a_longer_file_shows_zeros: 2;
        a_private_write_is_a_copy: 1;
        a_cut_takes_copies_too: 1;
        a_childs_copies_stay: 1;
        a_fork_looks_at_the_parents_mappings: 1;
        a_fork_beside_a_cut_of_copies: 100;
        a_mapping_ends_with_its_file: 10;
        a_hole_needs_room: 10;
        a_cut_takes_pages_from_programs: 2;
        a_cut_finds_a_file_behind_many_others: 2;
        a_files_pages_count_while_they_are_there: 5;
        a_files_pages_move_and_fork: 2;
        a_write_of_nothing_leaves_nothing: 5;
        a_file_copies_from_itself: 10;
        a_cut_beside_another_cpu: 20;
        a_touch_beside_a_cut: 20;
        a_touch_where_a_cut_has_been: 20;
        the_last_mapping_keeps_its_file: 10;
        a_memory_ends_after_the_cut: 20;
        a_full_tree_says_how_much_is_in: 20;
        there_is_room_for_all_or_none: 2;
        a_machine_without_room_takes_none_in_a_tree: 2;
        a_program_writes_where_only_room_was: 10;
        all_files_leave_some_memory: 1;
        where_a_file_ends: 5;
        bytes_come_before_the_length: 5;
        a_kill_ends_a_long_write: 1;
        a_long_read_gives_way_and_ends: 1;
        a_list_takes_room_too: 1;
        a_refusal_gives_room_back: 1;
        a_cut_gives_room_back_last: 1;
        a_long_cut_in_a_block_takes_all: 1;
        a_cut_keeps_the_turn: 200;
        a_wait_for_the_turn_ends: 200;
        two_at_the_end_lose_nothing: 200;
        two_write_with_one_position: 200;
        a_file_is_written_from_a_file: 2;
        new_pages_in_order_come_together: 3;
        new_pages_here_and_there_come_alone: 3;
        a_new_page_takes_few_holds: 2;
        new_pages_stay_in_their_place: 5;
        new_code_comes_page_by_page: 5;
        the_most_pages_are_known: 5;
        new_pages_go_back_one_by_one: 5;
        a_block_goes_in_one: 1;
        a_child_has_new_pages_of_its_own: 20;
        somebody_is_there_before_new_pages: 50;
    }
    /// With a third CPU, which gets the right as well before anything happens to the page.
    #[test]
    fn an_old_entry_does_no_harm() {
        alone("rows::an_old_entry_does_no_harm", || {
            on(3, RAM, 60, |cx| row(cx, "an_old_entry_does_no_harm"))
        })
    }
    #[test]
    fn an_old_page_goes_after_the_flush() {
        alone("rows::an_old_page_goes_after_the_flush", || {
            on(3, RAM, 100, |cx| {
                row(cx, "an_old_page_goes_after_the_flush")
            })
        })
    }
    /// Those that the allocator must stop.
    macro_rules! controls { ($($name:ident: $why:expr;)*) => { $(
        #[test]
        fn $name() {
            stops(concat!("rows::", stringify!($name)), $why, || {
                on(1, RAM, 1, |cx| row(cx, stringify!($name)))
            })
        }
    )* } }
    const WRITTEN: &str = "wrote to memory after it was given back";
    controls! {
        control_written_after_it_was_freed: WRITTEN;
        control_link_written_after_it_was_freed: WRITTEN;
        control_piece_written_after_it_was_freed: WRITTEN;
        control_frame_given_back_twice: "came back that wasn't out";
        control_a_walk_after_a_stranger: "a walk goes on after an object of another pool";
    }
}

const SMALL: u64 = 4 << 20;
/// One CPU does `test` once.
fn once(ram: u64, test: impl Fn(&mut Cx) + Sync) {
    on(1, ram, 0, test)
}
/// For the only CPU, or while the others wait.
fn finding(cx: &mut Cx) -> Result<(), &'static str> {
    cx.drain();
    // SAFETY: nobody makes a stack meanwhile.
    unsafe { memory().check(&mut cx.at.lend()) }
}

struct Shelf {
    ended: u32,
}
impl Law for Shelf {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
static SHELF: LazyLock<Locked<Shelf, ObjectL, Fake>> =
    LazyLock::new(|| Locked::new(Shelf { ended: 0 }));
/// It has something of each kind.
struct Whole {
    _frame: Counted<Fake>,
    _bytes: Bytes<Fake>,
    _child: Option<Ref<Whole>>,
}
impl Pooled for Whole {
    fn last(&mut self, _: &mut At<'_, Drain>) {
        ENDED.fetch_add(1, SeqCst);
    }
}
static ENDED: AtomicU32 = AtomicU32::new(0);
static POOL: LazyLock<Pool<Whole>> = LazyLock::new(Pool::new::<Fake>);

/// What a kernel does with memory. Each makes something, checks it and lets go of it, or it says that there
/// is no memory, and leaves nothing behind.
type Make = fn(&mut At<'_, Top>) -> Result<(), TakeError>;
/// How many frames each asks for, and how many pieces of the heap, if none is spare.
const ASKS: [(u32, usize); 5] = [(2, 4), (3, 7), (0, 40), (5, 0), (1, 0)];
const MAKERS: [(&str, Make); 5] = [
    ("objects", |at| {
        let whole = |at: &mut At<'_, Top>, child| {
            let whole = Whole {
                _frame: memory().frames.take(at)?,
                _bytes: Bytes::new(at, &[7; 300])?,
                _child: child,
            };
            Ref::new(at, &POOL, whole)
        };
        let child = whole(at, None)?;
        whole(at, Some(child)).map(drop)
    }),
    ("an array that grows", |at| {
        let mut array = Array::<u64, Fake>::new();
        for n in 0..3_000 {
            if array.push(n).is_err() {
                let more = array.reserve(at, 1);
                assert!(array.iter().copied().eq(0..n), "it keeps what it has");
                more?;
                array.push(n).expect("`reserve` made room")
            }
        }
        Ok(())
    }),
    ("a map", |at| {
        let mut map = Map::<u64, [u64; 20], Fake>::new();
        (0..40).try_for_each(|key| {
            let room = Vacant::new(at)?;
            map.insert(room, key * 7 % 40, [key; 20]);
            Ok(())
        })
    }),
    ("a stack", |at| {
        let stack = memory().stacks.take(at)?;
        memory().stacks.give(&mut at.lend(), stack);
        Ok(())
    }),
    ("neighbouring frames", |at| {
        Bytes::<Fake>::new(at, &[1; 5 * PAGE]).map(drop)
    }),
];
/// What is out: frames, pieces of the heap and stacks.
fn left() -> [u64; 3] {
    [
        out(Count::FrameOut, Count::FrameBack),
        out(Count::PieceOut, Count::PieceBack),
        out(Count::StackOut, Count::StackBack),
    ]
}
/// Nobody has anything now.
fn nothing_is_out(cx: &mut Cx, after: &str) {
    assert_eq!(finding(cx), Ok(()), "{after}");
    assert_eq!(left(), [0; 3], "something stayed behind after {after}");
}

/// The heap's spare pieces, 64 bytes long, 128, and so on up to a page. Whoever has them says how many are left.
struct Hoard([Vec<Bytes<Fake>>; 7]);
impl Hoard {
    /// More than any of the [`MAKERS`] needs of one size.
    const ENOUGH: usize = 64;
    /// Leaves so many of one size, and enough of all others.
    fn leave(&mut self, at: &mut At<'_, Top>, short: Option<(usize, usize)>) {
        own_errands(&mut at.lend());
        for (size, pieces) in self.0.iter_mut().enumerate() {
            let mut piece = || Bytes::new(at, &[0; PAGE][..64 << size]);
            while pieces.len() < Hoard::ENOUGH {
                pieces.push(piece().expect("room"))
            }
            // Without a frame, what still comes was spare.
            Refuse::From(0).during(|| pieces.extend(iter::from_fn(|| piece().ok())));
            let few = short.filter(|short| short.0 == size);
            let few = few.map_or(Hoard::ENOUGH, |short| short.1);
            pieces.truncate(pieces.len() - few)
        }
        own_errands(&mut at.lend())
    }
    /// The frames and the pieces that are out, but for what is in here.
    fn others(&self) -> (u64, u64) {
        let [frames, pieces, _] = left();
        let kept: usize = self.0.iter().map(Vec::len).sum();
        (frames, pieces - kept as u64)
    }
    /// All frames that are free, or cut into pieces for the heap. Nobody else has a piece.
    fn frames(&mut self, cx: &mut Cx) -> usize {
        self.leave(&mut cx.at, None);
        let bytes = |(size, all): (usize, &Vec<_>)| (all.len() + Hoard::ENOUGH) * (64 << size);
        let bytes: usize = self.0.iter().enumerate().map(bytes).sum();
        assert!(bytes.is_multiple_of(PAGE), "a piece is missing");
        free_frames(cx) + bytes / PAGE
    }
}
/// Refuses each frame that `make` asks for in turn: once alone, and once with all that come after it. A stack
/// that was made at the end of the first round is spare in the second, so for that nothing is left to refuse.
/// Returns how many it asks for if it gets them all.
fn refuse_each(
    cx: &mut Cx,
    hoard: &mut Hoard,
    short: Option<(usize, usize)>,
    (what, make): (&str, Make),
) -> u32 {
    let mut most = 0;
    for kind in [Refuse::Only, Refuse::From] {
        for n in 0.. {
            hoard.leave(&mut cx.at, short);
            let before = left();
            let (made, refused) = kind(n).during(|| make(&mut cx.at));
            let after = format!("{what}, {:?}, pieces {short:?}", kind(n));
            assert_eq!(finding(cx), Ok(()), "{after}");
            assert_eq!(left(), before, "something stayed behind after {after}");
            let want = if refused {
                Err(TakeError::NoMemory)
            } else {
                Ok(())
            };
            assert_eq!(made, want, "{after}");
            if !refused {
                most = most.max(n);
                break;
            }
        }
    }
    most
}
/// Memory runs out only where no frame is free. So each frame is refused, and each piece of the heap too, by
/// leaving no spare one there.
#[test]
fn memory_runs_out_at_each_allocation() {
    alone("memory_runs_out_at_each_allocation", || {
        once(8 << 20, |cx| {
            let mut hoard = Hoard(Default::default());
            for ((what, make), asks) in MAKERS.into_iter().zip(ASKS) {
                let before = hoard.frames(cx);
                let new = refuse_each(cx, &mut hoard, None, (what, make));
                // A stack stays for the next one, so from now on none is new. It is the machine's first, so its
                // page table stays too.
                let frames = refuse_each(cx, &mut hoard, None, (what, make));
                let stays = if new > frames {
                    KernelStack::PAGES + 1
                } else {
                    0
                };
                let mut pieces = 0;
                for size in 0..hoard.0.len() {
                    // Until it needs no more of them than there are.
                    let short = |few| Some((size, few));
                    pieces += (0..)
                        .take_while(|few| {
                            refuse_each(cx, &mut hoard, short(*few), (what, make)) > frames
                        })
                        .count()
                }
                println!("{what}: {new} frames and {pieces} pieces of the heap, each refused");
                assert_eq!((new, pieces), asks, "{what} asks for something else");
                let after = hoard.frames(cx) + stays;
                assert_eq!(after, before, "{what}: frames got lost");
            }
            drop(hoard);
            nothing_is_out(cx, "all that")
        })
    })
}

/// There are frames enough, and every place for a stack has one.
#[test]
fn no_place_for_a_stack_is_no_memory() {
    alone("no_place_for_a_stack_is_no_memory", || {
        once(32 << 20, |cx| {
            let mut all = Array::<KernelStack, Fake>::new();
            all.reserve(&mut cx.at, FakeCpu::STACKS).expect("room");
            for _ in 0..FakeCpu::STACKS {
                let stack = memory().stacks.take(&mut cx.at);
                all.push(stack.expect("a place")).expect("room")
            }
            let before = free_frames(cx);
            assert!(
                before > 100,
                "only {before} frames are left, so that proves nothing"
            );
            for _ in 0..3 {
                assert!(
                    memory().stacks.take(&mut cx.at).is_err(),
                    "there is no place"
                );
                assert_eq!(free_frames(cx), before, "frames got lost");
            }
            let one = all.pop().expect("a stack");
            let place = one.lowest();
            memory().stacks.give(&mut cx.at.lend(), one);
            let again = memory()
                .stacks
                .take(&mut cx.at)
                .expect("the one that came back");
            assert_eq!(again.lowest(), place);
            all.push(again).expect("room");
            while let Some(stack) = all.pop() {
                memory().stacks.give(&mut cx.at.lend(), stack)
            }
            drop(all);
            nothing_is_out(cx, "every stack")
        })
    })
}

/// Of each size, how many pages the heap keeps although nobody has a piece of them.
const PAGES_STAY: usize = 4;
/// Many pieces of each size, and then none. The frames are free again, but for the few pages that stay. And with those, a
/// piece comes and goes without a frame.
#[test]
fn the_heap_gives_its_pages_back() {
    alone("the_heap_gives_its_pages_back", || {
        once(16 << 20, |cx| {
            let before = free_frames(cx);
            for size in (6..=12).map(|n| 1 << n) {
                let piece = |cx: &mut Cx| Bytes::<Fake>::new(&mut cx.at, &vec![1; size]);
                let pages = 100;
                let mut all: Vec<_> = (0..pages * PAGE / size)
                    .map(|_| piece(cx).expect("room"))
                    .collect();
                // Not one page after the other: every second piece first, so each page is whole only at the very end.
                let mut n = 0;
                all.retain(|_| {
                    n += 1;
                    n % 2 == 0
                });
                assert_eq!(finding(cx), Ok(()), "half of them, {size} bytes long");
                drop(all);
                nothing_is_out(cx, "pieces of one size");
                let (few, refused) = Refuse::From(0).during(|| {
                    let few = (0..PAGES_STAY * PAGE / size).map(|_| piece(cx));
                    few.collect::<Result<Vec<_>, _>>()
                });
                assert!(few.is_ok() && !refused, "no page of {size} bytes stayed");
                drop(few);
                nothing_is_out(cx, "those that stayed");
            }
            let stays = 7 * PAGES_STAY;
            assert!(free_frames(cx) + stays >= before, "pages are missing");
        })
    })
}
/// So many stacks stay at most, although nobody has them.
const STACKS_STAY: usize = 15;
/// The same for stacks. The next ones take the first places again, so they need no new page tables.
#[test]
fn stacks_go_back_to_the_frames() {
    const MANY: usize = 100;
    alone("stacks_go_back_to_the_frames", || {
        once(16 << 20, |cx| {
            let mut most = 0;
            let before = free_frames(cx);
            for round in 0..5 {
                let all: Vec<_> = (0..MANY)
                    .map(|_| memory().stacks.take(&mut cx.at).expect("a stack"))
                    .collect();
                let mut places: Vec<_> = all.iter().map(|stack| stack.lowest()).collect();
                places.sort();
                let first: Vec<_> = (0..MANY).map(FakeCpu::stack_at).collect();
                assert_eq!(
                    places, first,
                    "round {round}: a new place, though one was free"
                );
                let flushes = Fake::counts()[Count::Flush as usize];
                for stack in all {
                    memory().stacks.give(&mut cx.at.lend(), stack)
                }
                nothing_is_out(cx, "many stacks");
                let flushes = Fake::counts()[Count::Flush as usize] - flushes;
                assert!(flushes <= MANY as u64 / 8, "{flushes} flushes");
                let missing = before - free_frames(cx);
                // And a page table for every 64 places.
                let stay = STACKS_STAY * KernelStack::PAGES + MANY.div_ceil(64);
                assert!(missing <= stay, "{missing} frames are missing");
                most = most.max(missing);
                assert_eq!(missing, most, "round {round}: memory got lost")
            }
        })
    })
}
/// Two CPUs have many stacks and few in turns. So one takes stacks, and often places, while the other's go away.
#[test]
fn stacks_go_while_others_come() {
    alone("stacks_go_while_others_come", || {
        on(2, 32 << 20, 200, |cx| {
            for _ in 0..cx.rounds() {
                let many = 10 + cx.below(30);
                let all: Vec<_> = (0..many)
                    .map(|_| memory().stacks.take(&mut cx.at).expect("a stack"))
                    .collect();
                let mark = cx.cpu.0 as usize + 1;
                let word =
                    |stack: &KernelStack| stack.lowest().cast::<[usize; KernelStack::LEN / 8]>();
                for stack in &all {
                    // SAFETY: the test has the stack, and nothing runs on it.
                    unsafe { (*word(stack).as_ptr())[KernelStack::LEN / 8 - 1] = mark }
                }
                for stack in all {
                    // SAFETY: as above.
                    let still = unsafe { (*word(&stack).as_ptr())[KernelStack::LEN / 8 - 1] };
                    assert_eq!(still, mark, "two have this stack");
                    memory().stacks.give(&mut cx.at.lend(), stack);
                    cx.drain()
                }
                cx.round_done()
            }
            cx.meet();
            if cx.cpu.0 == 0 {
                nothing_is_out(cx, "all of them")
            }
            cx.meet()
        })
    })
}
/// In the middle of a flush another CPU wants more stacks than are spare. It gets places that nobody has had, because the old
/// stacks may still be known. The fake CPU stops whoever maps a stack where one is still known.
#[test]
fn a_place_is_taken_until_the_flush_is_over() {
    static FLUSH: Meeting = Meeting::new("a CPU takes stacks in the middle of a flush");
    alone("a_place_is_taken_until_the_flush_is_over", || {
        on(2, 16 << 20, 0, |cx| {
            let take = |cx: &mut Cx| -> Vec<_> {
                (0..=STACKS_STAY)
                    .map(|_| memory().stacks.take(&mut cx.at).expect("a stack"))
                    .collect()
            };
            let give = |cx: &mut Cx, all: Vec<KernelStack>| {
                for stack in all {
                    memory().stacks.give(&mut cx.at.lend(), stack)
                }
                cx.drain()
            };
            if cx.cpu.0 == 1 {
                let mut comes = FLUSH.comes(1);
                comes.wait();
                let all = take(cx);
                comes.come();
                cx.meet();
                give(cx, all)
            } else {
                let all = take(cx);
                let mut stays = FLUSH.stays(1);
                at_stack_flush(move || stays.stay(), || give(cx, all));
                cx.meet()
            }
            cx.meet();
            if cx.cpu.0 == 0 {
                nothing_is_out(cx, "all of them")
            }
            cx.meet()
        })
    })
}
/// The kernel writes to the first of 2 MiB that nobody has had, before anybody can read there. If a guest reads first, Linux as a host
/// shows it all 2 MiB as one page of zeros that everybody shares, and takes that apart at the first write. Each of the 512 small pages
/// that come of it then costs two more faults. For 512 MiB that was 40 ms of 150 *(measured on KVM)*.
///
/// The machine's memory here is a real one of this host, so that says whether it has given anything yet.
#[test]
#[cfg_attr(miri, ignore = "it asks the host")]
fn new_memory_is_written_first() {
    const TWO_MIB: usize = 2 << 20;
    /// Whether the host has a page there.
    fn is_given(at: usize) -> bool {
        let mut says = 0;
        // SAFETY: it only looks, and writes one byte for the one page that begins there.
        let done = unsafe { libc::mincore(at as *mut _, 1, (&raw mut says).cast()) };
        assert_eq!(done, 0, "{}", std::io::Error::last_os_error());
        says & 1 != 0
    }
    alone("new_memory_is_written_first", || {
        once(4 * TWO_MIB as u64, |cx| {
            let take = |cx: &mut Cx| memory().frames.take(&mut cx.at).expect("there is memory");
            let at = |page: &Counted<Fake>| FakeCpu::window(page.frame()).addr().get();
            let mut all = vec![take(cx)];
            let mut next = at(&all[0]).next_multiple_of(TWO_MIB);
            for _ in 0..2 {
                assert!(!is_given(next), "nobody has been there");
                while all.iter().all(|page| at(page) != next) {
                    all.push(take(cx))
                }
                assert!(is_given(next), "the host has given nothing yet");
                next += TWO_MIB
            }
        })
    })
}
/// It can go away before anybody looks.
#[test]
fn a_deep_stack_is_named_when_it_has_gone() {
    alone("a_deep_stack_is_named_when_it_has_gone", || {
        once(SMALL, |cx| {
            let all: Vec<_> = (0..=STACKS_STAY)
                .map(|_| memory().stacks.take(&mut cx.at).expect("a stack"))
                .collect();
            let last = all.last().expect("the one that goes first");
            use_stack(last, (12 << 10) + 8);
            let flushes = Fake::counts()[Count::Flush as usize];
            for stack in all {
                memory().stacks.give(&mut cx.at.lend(), stack)
            }
            assert_eq!(
                Fake::counts()[Count::Flush as usize],
                flushes + 1,
                "some have gone"
            );
            assert_eq!(finding(cx), DEEP, "nobody noticed");
        })
    })
}

/// As if a thread had been so deep.
fn use_stack(stack: &KernelStack, bytes: usize) {
    for i in (KernelStack::LEN - bytes..KernelStack::LEN).step_by(8) {
        // SAFETY: the test has the stack, and nothing runs on it.
        unsafe { stack.lowest().add(i).cast::<u64>().write(0) }
    }
}
const DEEP: Result<(), &str> = Err("STACK: a thread used more than 12 KiB of its stack");
/// The mark stays, whoever has the stack next.
#[test]
fn a_deep_stack_is_named() {
    alone("a_deep_stack_is_named", || {
        once(SMALL, |cx| {
            let take = |cx: &mut Cx| memory().stacks.take(&mut cx.at).expect("a stack");
            let stacks = [take(cx), take(cx), take(cx)];
            stacks.iter().for_each(|stack| use_stack(stack, 12 << 10));
            for stack in stacks {
                memory().stacks.give(&mut cx.at.lend(), stack)
            }
            assert_eq!(finding(cx), Ok(()), "12 KiB are allowed");
            let stack = take(cx);
            use_stack(&stack, (12 << 10) + 8);
            memory().stacks.give(&mut cx.at.lend(), stack);
            assert_eq!(finding(cx), DEEP, "nobody noticed");
            let _again = take(cx);
            assert_eq!(finding(cx), DEEP, "the next one hides it");
        })
    })
}
#[test]
fn a_stack_in_use_is_measured_too() {
    alone("a_stack_in_use_is_measured_too", || {
        once(SMALL, |cx| {
            let stacks: [_; 3] = array::from_fn(|_| memory().stacks.take(&mut cx.at));
            let stacks = stacks.map(|stack| stack.expect("a stack"));
            assert_eq!(finding(cx), Ok(()));
            // Even the last one that was made, and only at its very end.
            let lowest = stacks[2].lowest().cast::<u64>();
            // SAFETY: as in `use_stack`.
            unsafe { lowest.write(0) };
            assert_eq!(finding(cx), DEEP, "nobody noticed");
        })
    })
}

/// Somebody writes to what is free, and nobody allocates afterwards. So only the check can find it.
#[test]
fn a_heap_that_doesnt_add_up_is_named() {
    const WRITTEN: Result<(), &str> = Err("PAGE: somebody wrote to memory after it was given back");
    alone("a_heap_that_doesnt_add_up_is_named", || {
        once(SMALL, |cx| {
            // A piece of each size but the largest, and a frame.
            let ram = FakeCpu::window(cx.free.start).cast::<u8>().as_ptr();
            let mut places: Vec<*mut *mut u8> = (6..12)
                .map(|n| {
                    let piece = Bytes::<Fake>::new(&mut cx.at, &vec![1; 1 << n]).expect("room");
                    ram.wrapping_add(piece.as_ptr().addr() - ram.addr()).cast()
                })
                .collect();
            let frame = memory().frames.take(&mut cx.at).expect("a frame");
            places.push(FakeCpu::window(frame.frame()).cast().as_ptr());
            drop(frame);
            assert_eq!(finding(cx), Ok(()));
            for place in places {
                // Each word of its link: the next one, the one before, and the seal.
                for word in 0..3 {
                    // SAFETY: none. That's the mistake. It is undone at once.
                    unsafe {
                        let word = place.add(word);
                        let old = *word;
                        word.write(old.wrapping_byte_add(64));
                        assert_eq!(finding(cx), WRITTEN, "nobody noticed");
                        word.write(old);
                    }
                    assert_eq!(finding(cx), Ok(()));
                }
            }
        })
    })
}

/// Two pairs of neighbours that nobody had before, and nobody has what is behind them. One of each comes back
/// alone, so both are on one list. Then each is joined to its neighbour. After each step, the table, the lists
/// and the sums agree.
#[test]
fn frames_that_come_back_are_all_there() {
    alone("frames_that_come_back_are_all_there", || {
        once(SMALL, |cx| {
            let mut others = vec![];
            let mut pair = || loop {
                let mut take = || memory().frames.take(&mut cx.at).expect("a frame");
                let one = take();
                if one.frame().0.is_multiple_of(2) {
                    let two = take();
                    assert_eq!(two.frame().0, one.frame().0 + 1, "it isn't the next one");
                    break (one, two);
                }
                others.push(one)
            };
            let ((one, two), (three, four)) = (pair(), pair());
            assert_eq!(finding(cx), Ok(()), "all are out");
            for (n, frame) in [two, four, three, one].into_iter().enumerate() {
                drop(frame);
                assert_eq!(finding(cx), Ok(()), "{} came back", n + 1);
            }
            drop(others);
            assert_eq!(finding(cx), Ok(()), "all came back");
        })
    })
}

/// Its end needs the lock that it is dropped under.
#[test]
fn a_ref_dropped_under_a_lock() {
    struct Late;
    impl Pooled for Late {
        fn last(&mut self, at: &mut At<'_, Drain>) {
            ENDED.fetch_add(1, SeqCst);
            assert_eq!(IN_THE_LOCK.load(SeqCst), 0, "it ended under the lock");
            SHELF.with(at, |shelf, _| shelf.ended += 1)
        }
    }
    static IN_THE_LOCK: AtomicU32 = AtomicU32::new(0);
    static LATE: LazyLock<Pool<Late>> = LazyLock::new(Pool::new::<Fake>);
    alone("a_ref_dropped_under_a_lock", || {
        once(SMALL, |cx| {
            let late = Ref::new(&mut cx.at, &LATE, Late).expect("room");
            SHELF.with(&mut cx.at, |_, _| {
                IN_THE_LOCK.store(1, SeqCst);
                drop(late);
                IN_THE_LOCK.store(0, SeqCst);
            });
            assert_eq!(
                (ENDED.load(SeqCst), LATE.live()),
                (0, 1),
                "it ended too early"
            );
            cx.drain();
            let ended = SHELF.with(&mut cx.at, |shelf, _| shelf.ended);
            assert_eq!((ended, LATE.live()), (1, 0));
            nothing_is_out(cx, "it")
        })
    })
}

/// A `Ref` to a trait leads back to the object itself, and never to another type.
#[test]
fn the_way_back_is_checked() {
    trait Seen: Itself + Send + Sync {}
    struct One(u64);
    struct Two(u64);
    impl Pooled for One {
        fn last(&mut self, _: &mut At<'_, Drain>) {
            ENDED.fetch_add(1, SeqCst);
        }
    }
    impl Pooled for Two {
        fn last(&mut self, _: &mut At<'_, Drain>) {}
    }
    impl Seen for One {}
    static ONES: LazyLock<Pool<One>> = LazyLock::new(Pool::new::<Fake>);
    alone("the_way_back_is_checked", || {
        once(SMALL, |cx| {
            let one = Ref::new(&mut cx.at, &ONES, One(1)).expect("room");
            let one = as_dyn!(one, dyn Seen);
            let back = Ref::<One>::back(&one).expect("it's one");
            drop(one);
            cx.drain();
            assert_eq!(ENDED.load(SeqCst), 0, "the way back keeps it");
            assert_eq!(back.0, 1, "the same object");
            let wrong = Ref::<Two>::back(&as_dyn!(back.clone(), dyn Seen));
            let wrong = wrong.map(|it| it.0);
            assert_eq!(wrong, None, "a `Ref` says that it's another type");
            drop(back);
            cx.drain();
            assert_eq!((ENDED.load(SeqCst), ONES.live()), (1, 0));
            nothing_is_out(cx, "it")
        })
    })
}

/// Every order in which seven keys can come, each with one in which they go. After each step the map has just
/// what it should, and knows every key's neighbours.
#[test]
fn a_map_keeps_its_order() {
    const KEYS: usize = if cfg!(miri) { 4 } else { 7 };
    /// Each order of the numbers below `KEYS`.
    fn orders(done: &mut Vec<usize>, each: &mut impl FnMut(&[usize])) {
        if done.len() == KEYS {
            return each(done);
        }
        for key in 0..KEYS {
            if !done.contains(&key) {
                done.push(key);
                orders(done, each);
                done.pop();
            }
        }
    }
    fn agree(map: &mut Map<usize, usize, Fake>, there: &BTreeSet<usize>) {
        for key in 0..KEYS {
            let below = there.range(..=key).next_back().map(|k| (*k, k * 3));
            let above = there.range(key..).next().map(|k| (*k, k * 3));
            let near = [map.up_to(&key), map.starting_at(&key)].map(|e| e.map(|(k, v)| (*k, *v)));
            let value = there.contains(&key).then_some(key * 3);
            let to_change = map.starting_at_mut(&key).map(|(k, v)| (*k, *v));
            let right =
                near == [below, above] && to_change == above && map.get(&key).copied() == value;
            assert!(right, "a map isn't what it should be");
        }
    }
    alone("a_map_keeps_its_order", || {
        once(SMALL, |cx| {
            let mut last: Vec<usize> = (0..KEYS).rev().collect();
            orders(&mut Vec::new(), &mut |order| {
                let (mut map, mut there) = (Map::new(), BTreeSet::new());
                for &key in order {
                    let room = Vacant::new(&mut cx.at).expect("room");
                    assert_eq!(map.insert(room, key, key * 3), None);
                    there.insert(key);
                    agree(&mut map, &there);
                }
                // They go in the order that came just before this one, so each is tried here too.
                for key in mem::replace(&mut last, order.to_vec()) {
                    assert_eq!(map.remove(&key), Some(key * 3));
                    there.remove(&key);
                    agree(&mut map, &there);
                }
                drop(map);
                cx.drain();
            });
            nothing_is_out(cx, "all orders")
        })
    })
}

/// Every way to do some of these one after the other with three keys: one more at the end of a row, the first of a row goes, a whole row
/// goes. After each step the rows have just what plain lists would have, and in their order. In the end all are dropped, once each.
#[test]
fn rows_are_what_a_plain_list_would_be() {
    // Miri takes long for each step, and two keys have all neighbours but a middle one.
    const KEYS: &[u8] = if cfg!(miri) { &[1, 2] } else { &[1, 2, 3] };
    const STEPS: usize = if cfg!(miri) { 3 } else { 5 };
    #[derive(Clone, Copy)]
    enum Does {
        Comes(u8),
        First(u8),
        Row(u8),
        /// All rows but this one.
        Others(u8),
    }
    type Value = (u32, Rc<()>);
    fn round(cx: &mut Cx, steps: &[Does]) {
        let here = Rc::new(());
        let (mut rows, mut gone) = (Rows::<u8, Value, Fake>::new(), Loose::new());
        let (mut plain, mut plain_gone) = (BTreeMap::<u8, VecDeque<u32>>::new(), BTreeSet::new());
        for (nr, does) in (0..).zip(steps) {
            match *does {
                Does::Comes(key) => {
                    let new = Lone::new(&mut cx.at, (nr, here.clone())).expect("room");
                    rows.adds(key, new);
                    plain.entry(key).or_default().push_back(nr)
                }
                Does::First(key) => {
                    let first = rows.takes(&key).map(|one| one.0);
                    let right = plain.get_mut(&key).and_then(VecDeque::pop_front);
                    assert_eq!(first, right, "a row isn't what it should be")
                }
                Does::Row(key) => {
                    rows.loses(&key, &mut gone);
                    plain_gone.extend(plain.remove(&key).unwrap_or_default())
                }
                Does::Others(but) => {
                    rows.loses_all_of(|&key| key != but, &mut gone);
                    for key in KEYS.iter().filter(|&&key| key != but) {
                        plain_gone.extend(plain.remove(key).unwrap_or_default())
                    }
                }
            }
            for &key in KEYS {
                let there = plain.get(&key).is_some_and(|row| !row.is_empty());
                assert_eq!(rows.has(&key), there, "a row isn't what it should be")
            }
            assert_eq!(
                gone.how_many(),
                plain_gone.len() as u64,
                "how many have gone"
            );
        }
        // Half of the rounds take the rest out one by one, and the others leave it to `drop`.
        if steps.len() % 2 == 1 {
            for &key in KEYS {
                let row = iter::from_fn(|| rows.takes(&key).map(|one| one.0));
                let right = plain.remove(&key).unwrap_or_default();
                assert!(row.eq(right), "a row isn't what it should be")
            }
            assert_eq!(gone.is_empty(), plain_gone.is_empty());
            let went: BTreeSet<u32> = iter::from_fn(|| gone.takes().map(|one| one.0)).collect();
            assert_eq!(went, plain_gone, "what goes isn't all on one heap");
            assert_eq!(gone.how_many(), 0, "how many have gone")
        }
        drop((rows, gone));
        cx.drain();
        assert_eq!(Rc::strong_count(&here), 1, "each is dropped once")
    }
    fn tries(cx: &mut Cx, steps: &mut Vec<Does>) {
        round(cx, steps);
        if steps.len() == STEPS {
            return;
        }
        for does in [Does::Comes, Does::First, Does::Row] {
            for &key in KEYS {
                steps.push(does(key));
                tries(cx, steps);
                steps.pop();
            }
        }
        steps.push(Does::Others(2));
        tries(cx, steps);
        steps.pop();
    }
    alone("rows_are_what_a_plain_list_would_be", || {
        once(SMALL, |cx| {
            tries(cx, &mut Vec::new());
            let mut gone = Loose::<u8, u32, Fake>::new();
            for nr in 0..3 {
                let mut one = Lone::new(&mut cx.at, 0).expect("room");
                *one += nr;
                gone.adds(one)
            }
            let went: BTreeSet<u32> = iter::from_fn(|| gone.takes().map(|one| *one)).collect();
            let all = BTreeSet::from([0, 1, 2]);
            assert_eq!(went, all, "what goes isn't all on one heap");
            cx.drain();
            nothing_is_out(cx, "all rows")
        })
    })
}
/// A lock may be held for so many steps only, and then a check stops the kernel. So the way to a key counts, and so does each value that is
/// dropped. One more, the first one out and a whole row out are none, however long the row is. The values are so many that they'd need
/// more than the stack has, if each were dropped inside the one before it.
#[test]
fn rows_count_their_steps() {
    const MANY: u64 = 30_000;
    alone("rows_count_their_steps", || {
        once(SMALL, |cx| {
            let mut rows = Rows::<u8, u64, Fake>::new();
            for nr in 0..MANY {
                rows.adds(2, Lone::new(&mut cx.at, nr).expect("room"))
            }
            for key in [0, 1] {
                rows.adds(key, Lone::new(&mut cx.at, 0).expect("room"))
            }
            let more = [2, 0].map(|key| (key, Lone::new(&mut cx.at, MANY).expect("room")));
            for (key, one) in more {
                let ((), steps) = OneEach::steps_of(|| rows.adds(key, one));
                assert_eq!(steps, u64::from(key), "a step for each lower key")
            }
            let (first, steps) = OneEach::steps_of(|| rows.takes(&2));
            assert_eq!((first.map(|one| *one), steps), (Some(0), 2));
            let mut gone = Loose::new();
            let ((), steps) = OneEach::steps_of(|| rows.loses(&2, &mut gone));
            assert_eq!(steps, 2, "a whole row is as fast as one value");
            let ((), steps) = OneEach::steps_of(|| drop(gone));
            assert_eq!(steps, MANY, "a step for each that goes");
            // Two of key 0 and one of key 1, and a step for each key.
            let ((), steps) = OneEach::steps_of(|| drop(rows));
            assert_eq!(steps, 3 + 2, "a step for each that goes");
            cx.drain();
            nothing_is_out(cx, "all rows")
        })
    })
}

/// What an entry says of those below it counts its new value.
#[test]
fn a_value_written_over_is_counted() {
    #[derive(Clone, Copy, PartialEq)]
    struct Sum(u64);
    impl About<u64, u64> for Sum {
        fn new(_: &u64, v: &u64, left: Option<&Sum>, right: Option<&Sum>) -> Sum {
            Sum(v + left.map_or(0, |s| s.0) + right.map_or(0, |s| s.0))
        }
    }
    alone("a_value_written_over_is_counted", || {
        once(SMALL, |cx| {
            let mut map = Map::<u64, u64, Fake, Sum>::new();
            for (key, v) in [(1, 1), (2, 2), (3, 3), (1, 10)] {
                map.insert(Vacant::new(&mut cx.at).expect("room"), key, v);
            }
            // Each way down looks at every entry on it.
            assert_eq!(map.get_mut(&1), Some(&mut 10));
        })
    })
}

/// More pieces of each size, and more stacks, than two CPUs ever have at once in the test below. What comes
/// back stays with the heap. So from here on it needs no new page, however the CPUs meet.
fn fill_the_heap(cx: &mut Cx) {
    let stacks: [_; 4] = array::from_fn(|_| memory().stacks.take(&mut cx.at));
    for stack in stacks {
        memory()
            .stacks
            .give(&mut cx.at.lend(), stack.expect("a stack"))
    }
    for size in (6..=12).map(|n| 1 << n) {
        let pieces: Vec<_> = (0..256)
            .map(|_| Bytes::<Fake>::new(&mut cx.at, &vec![0; size]).expect("room"))
            .collect();
        drop(pieces);
        cx.drain()
    }
}
/// Whatever is done once more costs nothing more.
#[test]
fn as_many_frames_after_2n_rounds() {
    const N: u32 = 200;
    alone("as_many_frames_after_2n_rounds", || {
        on(2, 16 << 20, 2 * N, |cx| {
            let mut after_n = 0;
            if cx.cpu.0 == 0 {
                fill_the_heap(cx)
            }
            cx.meet();
            for round in 1..=2 * N {
                for (what, make) in MAKERS {
                    make(&mut cx.at).unwrap_or_else(|_| panic!("no room for {what}"));
                }
                // The two never drain at the same time, and each has two rounds' worth at most.
                if round % 2 == cx.cpu.0 {
                    cx.drain()
                }
                cx.round_done();
                if round % N > 0 {
                    continue;
                }
                cx.drain();
                cx.meet();
                if cx.cpu.0 == 0 {
                    nothing_is_out(cx, "so many rounds");
                    let free = free_frames(cx);
                    if round == N {
                        after_n = free
                    } else {
                        assert_eq!(free, after_n, "memory got lost")
                    }
                }
                cx.meet()
            }
        })
    })
}

/// What a page holds: `None` if it may not be read.
fn byte(cx: &mut Cx, space: &Space, page: u64) -> Option<u8> {
    let mut byte = [0];
    let at = SOMEWHERE + page * PAGE as u64;
    space_tests::get(cx, space, at, &mut byte)
        .is_ok()
        .then_some(byte[0])
}
const SOMEWHERE: u64 = 1 << 21;
fn pages(first: u64, n: usize) -> VaRange {
    range(va(SOMEWHERE + first * PAGE as u64), n)
}
/// Ten pages that each hold their number, plus one.
fn ten_pages(cx: &mut Cx) -> Active {
    let space = Active::own(cx);
    map(cx, &space, Some(va(SOMEWHERE)), 10, WRITE).expect("room");
    for page in 0..10 {
        let at = SOMEWHERE + page * PAGE as u64;
        space_tests::put(cx, &space, at, &mut [page as u8 + 1]).expect("it may be written")
    }
    space
}
/// Which of the ten pages are there. Each still holds what it did.
fn there(cx: &mut Cx, space: &Space) -> Vec<u64> {
    let mut there = vec![];
    for page in 0..10 {
        if let Some(byte) = byte(cx, space, page) {
            assert_eq!(u64::from(byte), page + 1, "page {page} is another one");
            there.push(page)
        }
    }
    there
}
/// A program that has run out of memory gives some back. So that needs none, but for a hole in the middle of a
/// mapping, because then there are two. And a right that comes back needs none either.
#[test]
fn giving_back_needs_no_memory() {
    alone("giving_back_needs_no_memory", || {
        once(16 << 20, |cx| {
            let mut hoard = Hoard(Default::default());
            let mut refused = 0;
            for size in 0..hoard.0.len() {
                for (first, n, left) in [
                    (0, 10, vec![]),
                    (0, 3, vec![3, 4, 5, 6, 7, 8, 9]),
                    (7, 3, vec![0, 1, 2, 3, 4, 5, 6]),
                ] {
                    let space = ten_pages(cx);
                    hoard.leave(&mut cx.at, Some((size, 0)));
                    let none = Refuse::From(0);
                    let (gone, _) = none.during(|| unmap(cx, &space, pages(first, n)));
                    assert_eq!(
                        gone,
                        Ok(()),
                        "{n} pages from {first}, no piece of size {size}"
                    );
                    assert_eq!(there(cx, &space), left);
                }
                let space = ten_pages(cx);
                for rights in [None, Some(WRITE)] {
                    hoard.leave(&mut cx.at, Some((size, 0)));
                    let none = Refuse::From(0);
                    let (done, _) = none.during(|| protect(cx, &space, pages(0, 10), rights));
                    assert_eq!(done, Ok(()), "{rights:?}, no piece of size {size}");
                }
                let all: Vec<u64> = (0..10).collect();
                assert_eq!(there(cx, &space), all);

                hoard.leave(&mut cx.at, Some((size, 0)));
                let (gone, no) = Refuse::From(0).during(|| unmap(cx, &space, pages(4, 2)));
                let want = if no { Err(MapError::NoMemory) } else { Ok(()) };
                assert_eq!(gone, want, "a hole, no piece of size {size}");
                let left = if no {
                    all
                } else {
                    vec![0, 1, 2, 3, 6, 7, 8, 9]
                };
                assert_eq!(there(cx, &space), left, "it did half of it");
                refused += u32::from(no);
                drop(space);
                assert_eq!(finding(cx), Ok(()));
            }
            assert_eq!(refused, 1, "a place in the list has one size");
        })
    })
}
/// Wherever memory runs out, what was mapped there before is still whole.
#[test]
fn a_map_that_fails_changes_nothing() {
    alone("a_map_that_fails_changes_nothing", || {
        once(16 << 20, |cx| {
            let mut hoard = Hoard(Default::default());
            let mut refused = 0;
            // In the middle of the other, or in all its place. Only the first needs room for what is left of it.
            let shorts = || iter::once(None).chain((0..7).map(|size| Some((size, 0))));
            let all = [(4, 2), (0, 10)].map(|part| shorts().map(move |short| (part, short)));
            for ((first, len), short) in all.into_iter().flatten() {
                for n in 0.. {
                    let space = ten_pages(cx);
                    hoard.leave(&mut cx.at, short);
                    let new = Some(pages(first, len).start);
                    let (made, no) = Refuse::Only(n).during(|| map(cx, &space, new, len, WRITE));
                    if !no {
                        assert!(made.is_ok());
                        break;
                    }
                    assert_eq!(made, Err(MapError::NoMemory));
                    let all: Vec<u64> = (0..10).collect();
                    assert_eq!(there(cx, &space), all, "it did half of it, {short:?}, {n}");
                    drop(space);
                    assert_eq!(finding(cx), Ok(()));
                    refused += 1;
                }
            }
            println!("{refused} times there was no memory");
            assert!(refused > 0);
        })
    })
}
/// 1,000 values, each of which knows where it was put. None of them ever moves, also not as it goes. Memory runs out at each step once, and then
/// all that are there go in the same way.
#[test]
fn what_is_pinned_never_moves() {
    const MANY: usize = 1_000;
    /// As large as what `poll` has for a descriptor, about.
    struct Here {
        at: Cell<usize>,
        seen: std::rc::Rc<Cell<usize>>,
        _more: [u64; 14],
    }
    impl Here {
        fn is_at(&self) -> usize {
            ptr::from_ref(self).addr()
        }
    }
    impl Drop for Here {
        fn drop(&mut self) {
            // One that found no room has never been anywhere.
            if self.at.get() != 0 {
                assert_eq!(self.at.get(), self.is_at(), "a pinned value has moved")
            }
            self.seen.set(self.seen.get() + 1)
        }
    }
    alone("what_is_pinned_never_moves", || {
        once(16 << 20, |cx| {
            let seen = std::rc::Rc::new(Cell::new(0));
            let tally = carrick_mem::Tally::new(&mut cx.at).expect("there is memory");
            let mut refused = 0;
            for n in 0.. {
                seen.set(0);
                let held = carrick_mem::Held::nothing(tally.clone());
                let mut all = Pinned::<Here, Fake>::with_room_for(MANY, held);
                let (made, no) = Refuse::Only(n).during(|| {
                    (0..MANY).try_for_each(|nth| {
                        let (at, seen) = (Cell::new(0), seen.clone());
                        let _more = [0; 14];
                        all.push(&mut cx.at, Here { at, seen, _more })?;
                        let here = all.get(nth).expect("it has just come");
                        here.at.set(here.is_at());
                        Ok::<_, TakeError>(())
                    })
                });
                assert_eq!(made.is_err(), no);
                let there = all.len();
                for nth in 0..there {
                    let here = all.get(nth).expect("it's one of them");
                    assert_eq!(here.at.get(), here.is_at(), "a pinned value has moved")
                }
                assert!(all.get(there).is_none(), "one more than there are");
                let before = seen.get();
                let mut pauses = 0;
                let pause = || {
                    pauses += 1;
                    false
                };
                Fake::during_if(Place::Pauses, pause, || all.goes(&mut cx.at));
                let pages = there.div_ceil(PAGE / size_of::<Here>());
                assert_eq!(
                    pauses,
                    pages.saturating_sub(1),
                    "how often others may have the CPU"
                );
                assert_eq!(seen.get() - before, there, "each of them goes once");
                assert_eq!(finding(cx), Ok(()));
                if !no {
                    assert_eq!(there, MANY);
                    break;
                }
                refused += 1
            }
            println!("{refused} times there was no memory");
            assert!(refused > 0)
        })
    })
}
/// The same for `protect`, which needs more places in the list than it gives back, wherever it cuts.
#[test]
fn a_protect_that_fails_changes_nothing() {
    alone("a_protect_that_fails_changes_nothing", || {
        once(16 << 20, |cx| {
            let mut hoard = Hoard(Default::default());
            let mut refused = 0;
            for size in 0..hoard.0.len() {
                for (first, n) in [(0, 3), (4, 2), (7, 3)] {
                    let space = ten_pages(cx);
                    hoard.leave(&mut cx.at, Some((size, 0)));
                    let none = Refuse::From(0);
                    let (done, no) =
                        none.during(|| protect(cx, &space, pages(first, n), Some(READ)));
                    let want = if no { Err(MapError::NoMemory) } else { Ok(()) };
                    assert_eq!(done, want);
                    let all: Vec<u64> = (0..10).collect();
                    assert_eq!(there(cx, &space), all);
                    for page in all {
                        let at = SOMEWHERE + page * PAGE as u64;
                        let writes = space_tests::put(cx, &space, at, &mut [0]).is_ok();
                        let changed = (first..first + n as u64).contains(&page) && !no;
                        assert_eq!(writes, !changed, "it did half of it, in page {page}")
                    }
                    refused += u32::from(no);
                    drop(space);
                    assert_eq!(finding(cx), Ok(()))
                }
            }
            assert_eq!(refused, 3, "a place in the list has one size");
        })
    })
}
/// Two mappings, which aren't alike, lose what lies side by side in them. Each keeps its other end, so the list doesn't get longer.
#[test]
fn two_cut_mappings_need_no_memory() {
    alone("two_cut_mappings_need_no_memory", || {
        once(16 << 20, |cx| {
            let mut hoard = Hoard(Default::default());
            for size in 0..hoard.0.len() {
                let space = Active::own(cx);
                for (first, rights) in [(0, WRITE), (4, READ)] {
                    map(cx, &space, Some(pages(first, 4).start), 4, rights).expect("room");
                }
                hoard.leave(&mut cx.at, Some((size, 0)));
                let (gone, _) = Refuse::From(0).during(|| unmap(cx, &space, pages(2, 4)));
                assert_eq!(gone, Ok(()), "no piece of size {size}");
                for page in 0..8 {
                    let left = byte(cx, &space, page).is_some();
                    assert_eq!(left, !(2..6).contains(&page), "page {page}")
                }
            }
        })
    })
}
/// Runs `test` again and again, and each time something else that it asks for is refused: first each frame, and then
/// the heap has no spare piece of one size. `test` makes ready, calls the last function it gets just before the one
/// that may fail, and says whether anything was refused. Returns how many frames were, and how many pieces.
fn each_refused(
    cx: &mut Cx,
    test: impl Fn(&mut Cx, Refuse, &mut dyn FnMut(&mut Cx)) -> bool,
) -> [usize; 2] {
    // The last hoard's pieces may still be on their way back.
    cx.drain();
    let mut hoard = Hoard(Default::default());
    let mut until_none = |short| {
        (0..)
            .take_while(|&n| {
                let before = hoard.others();
                let mut now = |cx: &mut Cx| hoard.leave(&mut cx.at, short);
                let refused = test(cx, Refuse::Only(n), &mut now);
                assert_eq!(finding(cx), Ok(()));
                assert_eq!(hoard.others(), before, "something stayed behind, {short:?}");
                refused
            })
            .count()
    };
    let frames = until_none(None);
    let pieces = (0..7).map(|size| until_none(Some((size, 0))) - frames);
    [frames, pieces.sum()]
}
/// There is no new space then, and the old one is as it was: it may write to each page, and no CPU has flushed.
#[test]
fn a_fork_without_memory_leaves_the_parent() {
    alone("a_fork_without_memory_leaves_the_parent", || {
        once(16 << 20, |cx| {
            let [frames, pieces] = each_refused(cx, |cx, refuse, now| {
                let space = ten_pages(cx);
                unmap(cx, &space, pages(4, 1)).expect("room");
                now(cx);
                let flushes = Fake::counts()[Count::Flush as usize];
                let (new, no) =
                    refuse.during(|| space.duplicate(&mut cx.at, &cx.me, |_| Goes::Too));
                if no {
                    assert!(matches!(new, Err(NoFork::NoMemory)));
                    for page in [0, 1, 2, 3, 5, 6, 7, 8, 9] {
                        let at = pages(page, 1).start;
                        let writes = shared_tests::dares(at, page as u8 + 1);
                        assert!(writes, "the parent lost a right in page {page}")
                    }
                    assert_eq!(Fake::counts()[Count::Flush as usize], flushes)
                } else {
                    assert!(new.is_ok())
                }
                no
            });
            println!("{frames} frames and {pieces} sizes of pieces, each refused");
            // The first page table. The child gets its parent's list of pages.
            assert_eq!(frames, 1);
            assert!(
                pieces > 1,
                "the space and its mappings are pieces of the heap"
            )
        })
    })
}
/// Then a new page is as new as ever: zeros, for one fault, and nobody flushes or copies. And the old ones need no repair.
/// The next fork has them all.
#[test]
fn a_new_page_after_a_fork_without_memory() {
    /// The same 2 MiB as the page that is there, and others.
    const NEW: [u64; 2] = [3, 2 * 512];
    alone("a_new_page_after_a_fork_without_memory", || {
        once(16 << 20, |cx| {
            let old = pages(0, 1).start;
            for new in NEW.map(|page| pages(page, 1).start) {
                let [frames, pieces] = each_refused(cx, |cx, refuse, now| {
                    let space = Active::own(cx);
                    map(cx, &space, Some(old), 3 * 512, WRITE).expect("room");
                    shared_tests::write(cx, &space, old, 1).expect("it may be written");
                    now(cx);
                    let (child, no) =
                        refuse.during(|| space.duplicate(&mut cx.at, &cx.me, |_| Goes::Too));
                    if !no {
                        assert!(child.is_ok());
                        return false;
                    }
                    assert!(matches!(child, Err(NoFork::NoMemory)));
                    let done = |what: Count| Fake::counts()[what as usize];
                    let before = [Count::Flush, Count::PageCopied].map(done);
                    let was = shared_tests::read(cx, &space, new).expect("it may be read");
                    assert_eq!(was, (0, 1), "a new page after a fork without memory");
                    for at in [new, old] {
                        let faults = shared_tests::write(cx, &space, at, 2);
                        let faults = faults.expect("it may be written");
                        assert_eq!(faults, 0, "a fork without memory took a right")
                    }
                    let after = [Count::Flush, Count::PageCopied].map(done);
                    assert_eq!(after, before, "flushes and copies for nobody");
                    let child = shared_tests::fork(cx, &space);
                    Active::with(cx, &child, |cx, space| {
                        for at in [new, old] {
                            let was = shared_tests::read(cx, space, at).expect("it may be read");
                            // The first read brings the other one if it's in the same 2 MiB.
                            let near = new.get() - old.get() < 1 << 21;
                            let faults = u64::from(at == new || !near);
                            assert_eq!(was, (2, faults), "the next fork")
                        }
                    });
                    true
                });
                assert!(
                    frames == 1 && pieces > 1,
                    "{frames} frames, {pieces} pieces"
                )
            }
        })
    })
}
/// A thread touches a page, and has a frame for it. Meanwhile another one of the same program forks, and after that there
/// is no memory left, or one frame. If the touch needs any more, it finds none, and then it leaves nothing behind: no page, no
/// frame, and no change that the parent or the child can see. If what it has is enough, it goes on.
///
/// Since the fork, the child has the list of its parent's pages too. So whoever changes a page there needs a list as well.
#[test]
fn a_touch_without_memory_beside_a_fork() {
    static FORK: Meeting =
        Meeting::new("a fork comes in the middle of a touch, and takes the last memory");
    /// How the page is when the touch looks for the first time.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Page {
        /// Nothing in its 2 MiB is there.
        Alone,
        /// Its neighbour is.
        Beside,
        /// It's there, and another child has it too.
        Shared,
    }
    const ACCESS: [Access; 2] = [Access::Write, Access::Read];
    // Whether the one that forks writes to the page just before.
    let new = [Page::Alone, Page::Beside].into_iter().flat_map(|page| {
        [false, true]
            .into_iter()
            .flat_map(move |written| ACCESS.map(|access| (page, written, access)))
    });
    let ways = new.chain([(Page::Shared, false, Access::Write)]);
    // How many frames there are for the touch.
    let ways: Vec<_> = ways.flat_map(|way| [(way, 1), (way, 2)]).collect();
    let turns = ways.len() as u32;
    alone("a_touch_without_memory_beside_a_fork", || {
        on(2, 16 << 20, 0, |cx| {
            let mut touches = (cx.cpu.0 == 0).then(|| FORK.stays(turns));
            let mut forks = (cx.cpu.0 == 1).then(|| FORK.comes(turns));
            let at = pages(0, 1).start;
            let [behind, neighbour] = [va(at.get() + 1), pages(1, 1).start];
            if cx.cpu.0 == 0 {
                // The heap has a spare place for a block after this. So the first frame that a touch asks for is one that it counts.
                drop(ten_pages(cx));
                cx.drain()
            }
            cx.meet();
            for &((page, written, access), has) in &ways {
                let name = format!("{page:?}, written meanwhile: {written}, {access:?}, has {has}");
                // Whoever only reads a page that came meanwhile needs nothing for it but an entry.
                let reads = written && matches!(access, Access::Read);
                let too_few = match page {
                    // A page, a list and three tables.
                    Page::Alone => true,
                    Page::Beside => has < 2 && !reads,
                    Page::Shared => has < 2,
                };
                let space = Active::shared(cx).leave();
                let first = (cx.cpu.0 == 0).then(|| {
                    Active::with(cx, &space, |cx, space| {
                        map(cx, space, Some(at), 2, WRITE).expect("room");
                        if page == Page::Beside {
                            shared_tests::write(cx, space, neighbour, 1)
                                .expect("it may be written");
                        }
                        (page == Page::Shared).then(|| {
                            shared_tests::write(cx, space, behind, 1).expect("it may be written");
                            shared_tests::fork(cx, space)
                        })
                    })
                });
                cx.drain();
                cx.meet();
                let mut second = None;
                if let Some(fork) = &mut touches {
                    let (done, no) = Active::with(cx, &space, |cx, space| {
                        let has_a_frame = Place::Counts(Count::FrameOut);
                        OneEach::during(has_a_frame, &mut || fork.stay(), || {
                            Refuse::From(has).during(|| match access {
                                Access::Write => shared_tests::write(cx, space, at, 2).map(drop),
                                Access::Read | Access::Execute => {
                                    shared_tests::read(cx, space, at).map(drop)
                                }
                            })
                        })
                    });
                    assert_eq!(no, too_few, "more than there is: {name}");
                    match done {
                        Ok(()) => assert!(!no, "it had no memory: {name}"),
                        Err(e) => {
                            assert!(no && matches!(e, TouchError::NoMemory), "{e:?}: {name}")
                        }
                    }
                } else if let Some(touch) = &mut forks {
                    touch.wait();
                    Active::with(cx, &space, |cx, space| {
                        if written {
                            shared_tests::write(cx, space, behind, 1).expect("it may be written");
                        }
                        second = Some(shared_tests::fork(cx, space))
                    });
                    touch.come()
                }
                cx.drain();
                cx.meet();
                let was_there = u8::from(written || page == Page::Shared);
                let wrote = matches!(access, Access::Write) && !too_few;
                let look = |cx: &mut Cx, space: &Ref<Space>, own: u8, who: &str| {
                    Active::with(cx, space, |cx, space| {
                        let was = [at, behind].map(|at| {
                            shared_tests::read(cx, space, at)
                                .expect("now there is memory")
                                .0
                        });
                        assert_eq!(was, [own, was_there], "what the {who} has: {name}");
                        shared_tests::write(cx, space, at, 3).expect("now there is memory");
                    })
                };
                for child in [&first.flatten(), &second].into_iter().flatten() {
                    look(cx, child, 0, "child")
                }
                cx.meet();
                if cx.cpu.0 == 0 {
                    look(cx, &space, if wrote { 2 } else { 0 }, "parent")
                }
                drop((space, second));
                cx.drain();
                cx.meet();
                if cx.cpu.0 == 0 {
                    nothing_is_out(cx, &name)
                }
                cx.meet()
            }
        })
    })
}
/// One CPU, which kills whoever does something on another one, in the middle of it.
struct Killer {
    comes: Meeting,
    who: AtomicPtr<Word<Fake>>,
}
impl Killer {
    const fn new(name: &'static str) -> Killer {
        Killer {
            comes: Meeting::new(name),
            who: AtomicPtr::new(null_mut()),
        }
    }
    /// All that the killer does.
    fn kills(&self, cx: &mut Cx, times: u32) {
        let mut kill = self.comes.comes(times);
        for _ in 0..times {
            kill.wait();
            self.kills_who_stays(cx);
            kill.come()
        }
    }
    /// Whoever has come as the victim. A [`Meeting`] orders no memory, so this has an order of its own, and it begins in
    /// [`new_thread`](Victim::new_thread).
    fn kills_who_stays(&self, cx: &mut Cx) {
        fence(Acquire);
        // SAFETY: a leaked one, stored before the other CPU came there.
        let who = unsafe { &*self.who.load(Relaxed) };
        who.kill(&mut cx.at)
    }
    fn victim(&'static self, times: u32) -> Victim {
        let stays = Rc::new(RefCell::new(self.comes.stays(times)));
        Victim {
            killer: self,
            stays,
        }
    }
}
/// The CPU that it happens to.
struct Victim {
    killer: &'static Killer,
    stays: Rc<RefCell<Stays<'static>>>,
}
impl Victim {
    /// A new thread on this CPU, and the next one that dies.
    fn new_thread(&self, cx: &mut Cx) {
        let word = Box::leak(Box::new(Word::new(OwnSeat::default())));
        self.killer.who.store(word, Relaxed);
        // For whoever finds this CPU at the meeting.
        fence(Release);
        // SAFETY: this thread's own. The one before is never used again.
        cx.me = unsafe { Current::new(word) };
        OneEach::runs(&cx.me)
    }
    /// Does `f` as a thread that is killed right after `then`, before the kernel's look number `n` at a frame. Says how
    /// often it looked after that.
    fn dies<R>(
        &self,
        cx: &mut Cx,
        n: u32,
        then: impl FnOnce() + 'static,
        f: impl FnOnce(&mut Cx) -> R,
    ) -> (R, u32) {
        self.new_thread(cx);
        let stays = self.stays.clone();
        let stay = move || {
            then();
            stays.borrow_mut().stay()
        };
        let (done, all) = at_look(n, stay, || f(cx));
        self.new_thread(cx);
        (done, all - n)
    }
}
/// The killer kills the thread that has come, and not one that was there before. A meeting orders no memory, and only Miri shows
/// what that means: no x86-64 CPU does.
#[test]
fn a_killer_finds_whoever_stays() {
    static KILLER: Killer = Killer::new("a kill comes while somebody stays");
    const KILLS: u32 = 8;
    alone("a_killer_finds_whoever_stays", || {
        on(2, SMALL, 0, |cx| {
            if cx.cpu.0 == 1 {
                let mut kill = KILLER.comes.comes(KILLS);
                for _ in 0..KILLS {
                    kill.wait();
                    KILLER.kills_who_stays(cx);
                    kill.come();
                    cx.meet()
                }
                return;
            }
            let victim = KILLER.victim(KILLS);
            for n in 0..KILLS {
                victim.new_thread(cx);
                victim.stays.borrow_mut().stay();
                cx.meet();
                let is_killed = cx.me.word().alive().is_err();
                assert!(is_killed, "another thread was killed, and not number {n}")
            }
        })
    })
}
/// Another CPU kills a thread while it forks a big space, at sixty places from the first page to the last. The fork ends
/// within one turn, which is 64 pages. Nothing is left of the child, and no page counts it any more. And the next fork is as good
/// as any.
#[test]
fn a_kill_ends_a_fork_within_a_turn() {
    static KILLER: Killer = Killer::new("a kill comes in the middle of a fork");
    const KILLS: u32 = if cfg!(miri) { 3 } else { 60 };
    /// The way down to the last page table, that itself, and the turn's pages in the set. Then the child goes, which has its
    /// first page table so far, and three lists that its parent has too.
    const TURN: u32 = 5 + 4 * 3;
    alone("a_kill_ends_a_fork_within_a_turn", || {
        on(2, 16 << 20, 0, |cx| {
            if cx.cpu.0 == 1 {
                return KILLER.kills(cx, KILLS);
            }
            // Two long mappings, some that are shorter than a turn, and many without a page.
            let parent = |cx: &mut Cx| {
                let space = Active::own(cx);
                let short = (0..40).map(|n| (1000 + 2 * n, 1));
                for (first, len) in [(0, 300), (512, 300)].into_iter().chain(short) {
                    map(cx, &space, Some(pages(first, 1).start), len, WRITE).expect("room");
                    // Or there would be nothing that a fork has to go over.
                    touch_alone(cx, &space, pages(first, len))
                }
                for n in 0..500 {
                    let at = pages(2000 + 2 * n, 1).start;
                    reserve(cx, &space, Some(at), 1).expect("room");
                }
                space
            };
            // Twice, because the first fork finds memory that nobody has had, and looks at less or more of it.
            let [_, looks] = [(); 2].map(|()| {
                let space = parent(cx);
                let (child, looks) = at_look(u32::MAX, || (), || shared_tests::fork(cx, &space));
                drop((child, space));
                cx.drain();
                looks
            });

            let victim = KILLER.victim(KILLS);
            let pieces = || Fake::counts()[Count::PieceOut as usize];
            let by_then = Rc::new(Cell::new(0));
            let mut most = 0;
            for n in 0..KILLS {
                let space = parent(cx);
                let (at, then) = (looks * n / KILLS, by_then.clone());
                let (new, more) = victim.dies(
                    cx,
                    at,
                    move || then.set(pieces()),
                    |cx| space.duplicate(&mut cx.at, &cx.me, |_| Goes::Too),
                );
                // In its last turn it's as good as done.
                let killed = matches!(new, Err(NoFork::Killed(_)));
                assert!(
                    more <= TURN && (killed || new.is_ok()),
                    "a fork went on for {more} looks, after a kill at {at} of {looks}: {:?}",
                    new.err()
                );
                drop(new);
                most = most.max(more);
                // Each mapping of the child is a piece of the heap.
                let more = pieces() - by_then.get();
                assert!(more <= 64, "a fork went on for {more} pieces of the heap");
                // As a kernel does it before it goes back.
                cx.drain();
                const SOME: [u64; 6] = [0, 299, 512, 811, 1000, 1078];
                let writes = |cx: &mut Cx, byte: u8| {
                    let copies = Fake::counts()[Count::PageCopied as usize];
                    for page in SOME {
                        let at = pages(page, 1).start;
                        shared_tests::write(cx, &space, at, byte).expect("it may be written");
                    }
                    Fake::counts()[Count::PageCopied as usize] - copies
                };
                if n % 2 == 0 {
                    let more = writes(cx, 1);
                    assert_eq!(more, 0, "a page still counts a child that never was")
                } else {
                    // The next fork finds each page that the first one hasn't come to, though nobody has written since.
                    let child = shared_tests::fork(cx, &space);
                    writes(cx, 2);
                    let child = Active::new(child);
                    let was = SOME.map(|page| byte(cx, &child, page));
                    assert_eq!(
                        was,
                        [Some(0); 6],
                        "a child sees what its parent wrote later"
                    );
                    drop(child)
                }
                drop(space);
                cx.drain();
                nothing_is_out(cx, &format!("a kill at {at} of {looks}"))
            }
            println!("at most {most} looks of {looks} after a kill");
            assert!(
                looks > KILLS,
                "a fork of {looks} looks, and {KILLS} places in it"
            )
        })
    })
}
/// Another CPU kills a thread at every place of its first read in 2 MiB, which brings all pages there. The page that it asked for
/// comes all the same, and then the read ends within one turn, which is 64 pages.
#[test]
fn a_kill_ends_a_read_within_a_turn() {
    static KILLER: Killer = Killer::new("a kill comes in the middle of a read");
    /// The way down to the last page table, that itself, and the turn's pages in the set.
    const TURN: u32 = 3 + 1 + 1;
    /// At last it looks for the page that it was asked for, and at that.
    const LAST: u32 = 2;
    const KILLS: u32 = 512 / 64 * TURN + LAST;
    alone("a_kill_ends_a_read_within_a_turn", || {
        on(2, 16 << 20, 0, |cx| {
            if cx.cpu.0 == 1 {
                return KILLER.kills(cx, KILLS);
            }
            let all = pages(512, 512);
            let parent = Active::own(cx);
            map(cx, &parent, Some(all.start), all.pages.0, WRITE).expect("room");
            touch_alone(cx, &parent, all);
            let parent = parent.leave();
            let reads = |cx: &mut Cx, space: &Space| {
                let done = space.resolve(&mut cx.at, &cx.me, all.start, Access::Read);
                done.expect("it has its page, killed or not");
            };
            let there = || {
                let there = |n: &u64| shared_tests::glances(pages(*n, 1).start).is_some();
                (512..1024).filter(there).count()
            };
            // Twice, because the first one finds memory that nobody has had.
            let [_, looks] = [(); 2].map(|()| {
                let child = Active::new(shared_tests::fork(cx, &parent));
                let ((), looks) = at_look(u32::MAX, || (), || reads(cx, &child));
                assert_eq!(there(), 512, "pages that a read brings");
                drop(child);
                cx.drain();
                looks
            });
            let victim = KILLER.victim(KILLS);
            for n in 0..KILLS {
                let child = Active::new(shared_tests::fork(cx, &parent));
                let at = looks - KILLS + n;
                let ((), more) = victim.dies(cx, at, || (), |cx| reads(cx, &child));
                assert!(
                    more <= TURN + LAST,
                    "a read went on for {more} looks, after a kill at {at} of {looks}"
                );
                // All turns until then, and the one that it was in.
                let turns = (n / TURN + 1).min(512 / 64);
                assert_eq!(there(), turns as usize * 64, "pages, killed at {n}");
                drop(child);
                cx.drain()
            }
        })
    })
}
/// One thread is in the middle of a change of its program's memory that isn't over, though it has let go of the list. Another one
/// writes to a page, and has to sleep until it is.
struct WaitsForAChange {
    in_the_middle: Meeting,
    until_somebody_came: Meeting,
    until_the_second_is_over: Meeting,
    /// Whoever comes once the writer sleeps, and can kill it.
    comes: Killer,
}
/// What the third CPU does once the writer waits.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Comes {
    ToKill,
    /// It makes a change of its own, for which it stands in line behind the writer.
    Second,
}
/// In which page the writer writes, and what.
const WRITES: (u64, u8) = (1, 2);
impl WaitsForAChange {
    const fn new() -> WaitsForAChange {
        WaitsForAChange {
            in_the_middle: Meeting::new("a write comes in the middle of a change"),
            until_somebody_came: Meeting::new("something else has come before the change is over"),
            until_the_second_is_over: Meeting::new(
                "a second change is over before the writer goes on",
            ),
            comes: Killer::new("somebody comes while a write waits for a change"),
        }
    }
    /// All of that, on two CPUs. `change` calls what it gets twice: first it goes on when the writer sleeps, and then when somebody has
    /// come. The third CPU does `meanwhile` once the writer waits for all of the change, and calls what that gets when it has come.
    ///
    /// The writer sleeps `sleeps` times: once for the change, and once before that if this has the list when it stops first. If a
    /// second change stands in line behind it, it stops as soon as it lets that one go on, until that is over. So whatever it still has
    /// to do then comes too late, and never by luck in time. Says to the writer what became of its write.
    fn with(
        &'static self,
        cx: &mut Cx,
        who: Comes,
        sleeps: u32,
        before: impl FnOnce(&mut Cx, &Space),
        change: impl FnOnce(&mut Cx, &Space, &mut dyn FnMut()),
        meanwhile: impl FnOnce(&mut Cx, &Space, &mut dyn FnMut()),
    ) -> Option<Result<(), AccessError>> {
        let space = Active::shared(cx).leave();
        let done = match cx.cpu.0 {
            0 => {
                let mut middle = self.in_the_middle.stays(1);
                let mut somebody = self.until_somebody_came.stays(1);
                Active::with(cx, &space, |cx, space| before(cx, space));
                cx.meet();
                let mut is_first = true;
                change(cx, &space, &mut || {
                    if mem::take(&mut is_first) {
                        middle.stay()
                    } else {
                        somebody.stay()
                    }
                });
                None
            }
            1 => {
                let mut middle = self.in_the_middle.comes(1);
                let writer = self.comes.victim(1);
                let second = &self.until_the_second_is_over;
                let mut second = (who == Comes::Second).then(|| second.stays(1));
                let waits = Cell::new(false);
                writer.new_thread(cx);
                cx.meet();
                middle.wait();
                let mut slept = 0;
                let falls_asleep = || {
                    slept += 1;
                    if slept == 1 {
                        middle.come()
                    }
                    let is_last = slept == sleeps;
                    if is_last {
                        waits.set(true);
                        writer.stays.borrow_mut().stay()
                    }
                    is_last
                };
                // Before that, it's the first change that it lets go on.
                let lets_go = || {
                    if waits.get()
                        && let Some(second) = &mut second
                    {
                        second.stay()
                    }
                    waits.get()
                };
                let done = OneEach::during_if(Place::LetsGo, lets_go, || {
                    OneEach::during_if(Place::FallsAsleep, falls_asleep, || {
                        let at = range_of(pages(WRITES.0, 1).start.get(), 1).expect("a page");
                        Transfer::new(&space, at).put_bytes(&mut cx.at, &cx.me, &[WRITES.1])
                    })
                });
                writer.new_thread(cx);
                Some(done)
            }
            _ => {
                let mut change = self.until_somebody_came.comes(1);
                let mut writer = self.comes.comes.comes(1);
                cx.meet();
                writer.wait();
                meanwhile(cx, &space, &mut || {
                    writer.come();
                    change.wait();
                    change.come()
                });
                if who == Comes::Second {
                    let mut writer = self.until_the_second_is_over.comes(1);
                    writer.wait();
                    writer.come()
                }
                None
            }
        };
        cx.meet();
        done
    }
    /// The change gives a long range the right to write back, in two pieces. The writer's entry allows it already, but no CPU has
    /// flushed.
    fn with_a_right(
        &'static self,
        cx: &mut Cx,
        who: Comes,
        meanwhile: impl FnOnce(&mut Cx, &Space, &mut dyn FnMut()),
    ) -> Option<Result<(), AccessError>> {
        let before = |cx: &mut Cx, space: &Space| {
            let all = two_pieces();
            map(cx, space, Some(all.start), all.pages.0, WRITE).expect("room");
            touch(cx, space, all);
            // What is behind the first piece is another mapping meanwhile, so the change asks once more there.
            protect(cx, space, pages(0, 512), Some(READ)).expect("it's mapped")
        };
        let change = |cx: &mut Cx, space: &Space, stays: &mut dyn FnMut()| {
            let done = space.change(&mut cx.at, &cx.me, |mapped, at| {
                mapped.protect(at, &cx.me, two_pieces(), |part| {
                    stays();
                    let (rights, mark) = (Some(WRITE), part.mark);
                    Some(Allowed { rights, mark })
                })
            });
            done.expect("it's mapped")
        };
        self.with(cx, who, 2, before, change, meanwhile)
    }
    /// The change is a fork, in many pieces. The writer's page needs a new entry, which would change what the child gets.
    fn with_a_fork(
        &'static self,
        cx: &mut Cx,
        who: Comes,
        meanwhile: impl FnOnce(&mut Cx, &Space, &mut dyn FnMut()),
    ) -> Option<Result<(), AccessError>> {
        const BLOCKS: u64 = 70;
        let before = |cx: &mut Cx, space: &Space| {
            let all = 512 * BLOCKS as usize;
            map(cx, space, Some(pages(0, 1).start), all, WRITE).expect("room");
            write_in_each(cx, space, 0..BLOCKS)
        };
        let change = |cx: &mut Cx, space: &Space, stays: &mut dyn FnMut()| {
            let twice = || {
                stays();
                stays()
            };
            let child = Fake::during(Place::Pauses, twice, || shared_tests::fork(cx, space));
            assert_eq!(
                byte(cx, &child, WRITES.0),
                Some(0),
                "a write waited for a fork, and its child sees it"
            )
        };
        self.with(cx, who, 1, before, change, meanwhile)
    }
    /// What the third CPU does to kill the writer. That goes at once, and doesn't wait for the rest of the change.
    fn kills(&'static self) -> impl FnOnce(&mut Cx, &Space, &mut dyn FnMut()) {
        |cx, _, has_come| {
            self.comes.kills_who_stays(cx);
            has_come()
        }
    }
}
/// A change of rights goes over this in two pieces.
fn two_pieces() -> VaRange {
    pages(0, 600)
}
#[test]
fn a_kill_ends_the_wait_for_a_new_right() {
    static WAITS: WaitsForAChange = WaitsForAChange::new();
    alone("a_kill_ends_the_wait_for_a_new_right", || {
        on(3, 16 << 20, 0, |cx| {
            let done = WAITS.with_a_right(cx, Comes::ToKill, WAITS.kills());
            assert!(
                matches!(done, None | Some(Err(AccessError::Killed(_)))),
                "a write waited for all of a change, and had been killed: {done:?}"
            )
        })
    })
}
#[test]
fn a_kill_ends_the_wait_for_a_fork() {
    static WAITS: WaitsForAChange = WaitsForAChange::new();
    alone("a_kill_ends_the_wait_for_a_fork", || {
        on(3, 16 << 20, 0, |cx| {
            let done = WAITS.with_a_fork(cx, Comes::ToKill, WAITS.kills());
            assert!(
                matches!(done, None | Some(Err(AccessError::Killed(_)))),
                "a write waited for all of a fork, and had been killed: {done:?}"
            )
        })
    })
}
/// A second change stands in line behind the writer, and takes the right away again. The write comes before that. If the writer only
/// waited, let go and looked again, changes that come one after the other could keep it from its page for ever.
#[test]
fn whoever_waits_for_a_right_is_next() {
    static WAITS: WaitsForAChange = WaitsForAChange::new();
    alone("whoever_waits_for_a_right_is_next", || {
        on(3, 16 << 20, 0, |cx| {
            let done = WAITS.with_a_right(cx, Comes::Second, |cx, space, has_come| {
                let change = || protect(cx, space, two_pieces(), Some(READ));
                let done = OneEach::during(Place::Sleeps, has_come, change);
                done.expect("it's mapped")
            });
            assert!(
                matches!(done, None | Some(Ok(()))),
                "a second change came before the write that had waited for the first: {done:?}"
            )
        })
    })
}
/// The same with a second fork. The write comes first, so the second child sees it.
#[test]
fn whoever_waits_for_a_fork_is_next() {
    static WAITS: WaitsForAChange = WaitsForAChange::new();
    alone("whoever_waits_for_a_fork_is_next", || {
        on(3, 16 << 20, 0, |cx| {
            let done = WAITS.with_a_fork(cx, Comes::Second, |cx, space, has_come| {
                let fork = || shared_tests::fork(cx, space);
                let child = OneEach::during(Place::Sleeps, has_come, fork);
                assert_eq!(
                    byte(cx, &child, WRITES.0),
                    Some(WRITES.1),
                    "a second fork came before the write that had waited for the first"
                )
            });
            assert!(
                matches!(done, None | Some(Ok(()))),
                "a write after a fork: {done:?}"
            )
        })
    })
}
/// A thread gives a long range the right to write back, and is killed in the first of its two pieces. So it ends with some entries
/// that allow more already. Another one writes there just before the flush. It has to wait for that, and is refused once.
#[test]
fn a_killed_change_flushes_first() {
    static KILLER: Killer = Killer::new("a kill, and then a write, come in the middle of a change");
    const ROUNDS: u32 = if cfg!(miri) { 2 } else { 20 };
    alone("a_killed_change_flushes_first", || {
        on(2, 16 << 20, 0, |cx| {
            let all = pages(0, 600);
            let space = Active::shared(cx);
            let victim = (cx.cpu.0 == 0).then(|| KILLER.victim(2 * ROUNDS));
            let mut comes = (cx.cpu.0 == 1).then(|| KILLER.comes.comes(2 * ROUNDS));
            for _ in 0..ROUNDS {
                if let Some(victim) = &victim {
                    victim.new_thread(cx);
                    map(cx, &space, Some(all.start), all.pages.0, WRITE).expect("room");
                    touch(cx, &space, all);
                    // What is behind the first piece is another mapping meanwhile, so the change asks once more there.
                    protect(cx, &space, pages(0, 512), Some(READ)).expect("it's mapped")
                }
                cx.meet();
                shared_tests::read(cx, &space, all.start).expect("it may be read");
                cx.meet();
                if let Some(victim) = &victim {
                    let stay = || victim.stays.borrow_mut().stay();
                    let mut pieces = 0;
                    let done = OneEach::during(Place::Counts(Count::Flush), stay, || {
                        space.change(&mut cx.at, &cx.me, |mapped, at| {
                            mapped.protect(at, &cx.me, all, |part| {
                                pieces += 1;
                                stay();
                                let (rights, mark) = (Some(WRITE), part.mark);
                                Some(Allowed { rights, mark })
                            })
                        })
                    });
                    assert!(matches!(done, Err(MapError::Killed(_))), "{done:?}");
                    assert_eq!(pieces, 1, "it was killed in the first piece");
                    victim.new_thread(cx)
                } else if let Some(comes) = &mut comes {
                    comes.wait();
                    KILLER.kills_who_stays(cx);
                    comes.come();
                    comes.wait();
                    // It goes on when this one falls asleep, because it has to wait for it.
                    let mut has_come = false;
                    let come = || {
                        has_come = true;
                        comes.come()
                    };
                    let faults = OneEach::during(Place::FallsAsleep, come, || {
                        shared_tests::write(cx, &space, all.start, 1).expect("it may be written")
                    });
                    if !has_come {
                        comes.come()
                    }
                    assert_eq!(faults, 1, "refusals of a write that is allowed")
                }
                cx.meet();
                if cx.cpu.0 == 0 {
                    unmap(cx, &space, all).expect("room")
                }
                cx.drain();
                cx.meet()
            }
        })
    })
}
/// The first page of each 2 MiB is written, so the next fork finds an entry there that allows it.
fn write_in_each(cx: &mut Cx, space: &Space, blocks: Range<u64>) {
    for block in blocks {
        let first = pages(block * 512, 1).start;
        shared_tests::write(cx, space, first, 1).expect("it may be written");
    }
}
/// So many times 2 MiB, which is more than a fork goes over in two pieces.
const MANY_BLOCKS: u64 = 200;
/// A fork fails when the child already has some of the lists. Another thread of the program waits for the space's list at that moment,
/// and wants a new page, in 2 MiB where the parent may still write to an old one. It gets its page, as if nobody had forked. If the
/// child's lists were still there, that block would be shared and open, and the kernel would stop.
///
/// This goes on once for each of `blocks`, which says where the page is. `fails` forks, and stays in the hold in which that fails. The
/// other thread does `first`, and then it comes. As soon as it has the space's list, the fork stops until that thread has its page,
/// or waits for the rest of the fork. Says to that thread how often it slept for each page: once for the space's list, and once more if
/// the fork wasn't over then.
fn a_page_comes_as_a_fork_fails(
    cx: &mut Cx,
    [moment, next]: [&'static Meeting; 2],
    blocks: &[u64],
    mut fails: impl FnMut(&mut Cx, &Space, usize),
    first: impl Fn(&mut Cx),
) -> Vec<u32> {
    let times = blocks.len() as u32;
    let mut slept = vec![];
    let space = Active::shared(cx);
    let mut forks = (cx.cpu.0 == 0).then(|| next.stays(times));
    let mut comes = (cx.cpu.0 == 1).then(|| (moment.comes(times), next.comes(times)));
    if forks.is_some() {
        let all = 512 * MANY_BLOCKS as usize;
        map(cx, &space, Some(pages(0, 1).start), all, WRITE).expect("room");
        write_in_each(cx, &space, 0..MANY_BLOCKS)
    }
    for (n, &block) in blocks.iter().enumerate() {
        cx.meet();
        if let Some(next) = &mut forks {
            // A fork before this one may have taken that right.
            write_in_each(cx, &space, block..block + 1);
            OneEach::during(Place::LetsGo, || next.stay(), || fails(cx, &space, n))
        }
        if let Some((comes, next)) = &mut comes {
            comes.wait();
            first(cx);
            let new = pages(block * 512 + 1 + n as u64, 1).start;
            let mut sleeps = 0;
            let sleeps_now = || {
                sleeps += 1;
                match sleeps {
                    1 => comes.come(),
                    _ => next.come(),
                }
                sleeps == 2
            };
            let done = OneEach::during_if(Place::Sleeps, sleeps_now, || {
                space.resolve(&mut cx.at, &cx.me, new, Access::Write)
            });
            done.expect("a new page beside a fork that fails");
            assert!(sleeps > 0, "nobody had the list");
            if sleeps == 1 {
                next.come()
            }
            slept.push(sleeps)
        }
        cx.meet()
    }
    slept
}
#[test]
fn a_page_comes_as_a_fork_is_killed() {
    static MOMENT: Killer = Killer::new("a page comes as a fork is killed");
    static NEXT: Meeting = Meeting::new("the fork goes on once somebody else had the list");
    /// Which list the child is just getting when its parent is killed, counted from 1, and in which 2 MiB the new page is. That list
    /// it still gets. In one piece go 64.
    const KILLS: [(u64, u64); 7] = [
        (1, 0),
        (60, 59),
        (64, 0),
        (65, 64),
        (130, 0),
        (130, 129),
        (MANY_BLOCKS, 150),
    ];
    alone("a_page_comes_as_a_fork_is_killed", || {
        on(2, 64 << 20, 0, |cx| {
            let victim = (cx.cpu.0 == 0).then(|| MOMENT.victim(KILLS.len() as u32));
            let fails = |cx: &mut Cx, space: &Space, n: usize| {
                let fork = |cx: &mut Cx| space.duplicate(&mut cx.at, &cx.me, |_| Goes::Too);
                let victim = victim.as_ref().expect("it forks");
                victim.new_thread(cx);
                // The space, who has it, and its one mapping are a piece of the heap each. Then each list takes one, for its place in the child.
                let mut pieces = 0;
                let killed = || {
                    pieces += 1;
                    let is_now = pieces == 3 + KILLS[n].0;
                    if is_now {
                        victim.stays.borrow_mut().stay()
                    }
                    is_now
                };
                let new = OneEach::during_if(Place::Counts(Count::PieceOut), killed, || fork(cx));
                victim.new_thread(cx);
                assert!(matches!(new, Err(NoFork::Killed(_))), "kill {n}")
            };
            let slept = a_page_comes_as_a_fork_fails(
                cx,
                [&MOMENT.comes, &NEXT],
                &KILLS.map(|(_, block)| block),
                fails,
                |cx| MOMENT.kills_who_stays(cx),
            );
            // As many go in one hold as a piece of the fork has steps, or everybody else would wait for all of them.
            for (slept, (lists, _)) in slept.into_iter().zip(KILLS) {
                let want = if lists > 64 { 2 } else { 1 };
                assert_eq!(slept, want, "waits for a killed fork's {lists} lists")
            }
        })
    })
}
#[test]
fn a_page_comes_as_a_fork_has_no_memory() {
    static MOMENT: Meeting = Meeting::new("a page comes as a fork has no memory");
    static NEXT: Meeting = Meeting::new("the fork goes on once somebody else had the list");
    /// Which of its requests for a frame is refused, and where the new page is. The very first one is for the new space, and these are
    /// for the lists.
    const REFUSED: [(u32, u64); 2] = [(1, 0), (2, 100)];
    alone("a_page_comes_as_a_fork_has_no_memory", || {
        on(2, 64 << 20, 0, |cx| {
            let mut stays = (cx.cpu.0 == 0).then(|| MOMENT.stays(REFUSED.len() as u32));
            let mut hoard = Hoard(Default::default());
            let fails = |cx: &mut Cx, space: &Space, n: usize| {
                // Or the heap would have pieces enough for all lists, from the fork before.
                hoard.leave(&mut cx.at, None);
                let fork = || space.duplicate(&mut cx.at, &cx.me, |_| Goes::Too);
                let stays = stays.as_mut().expect("it forks");
                let (new, _) = OneEach::during(
                    Place::Refused,
                    || stays.stay(),
                    || Refuse::From(REFUSED[n].0).during(fork),
                );
                assert!(matches!(new, Err(NoFork::NoMemory)), "request {n}")
            };
            let slept = a_page_comes_as_a_fork_fails(
                cx,
                [&MOMENT, &NEXT],
                &REFUSED.map(|(_, block)| block),
                fails,
                |_| (),
            );
            // The fork lets go of the space's list, and looks for pages that nobody has used. Until it's over, nobody may touch what the
            // child has a part of.
            assert!(slept.iter().all(|slept| *slept == 2), "{slept:?}")
        })
    })
}
/// A page is where the name of a page table should be. Whoever comes there stops the kernel, and doesn't take it for "no table
/// here": a fork would leave the right to write in what lies below, and its own check wouldn't see that either.
fn stops_at_a_page(name: &str, comes_by: impl Fn(&mut Cx, Active, VaRange) + Sync) {
    stops(name, "PAGE: a page is where a table should be", || {
        once(SMALL, |cx| {
            let space = Active::own(cx);
            let page = range(va(1 << 30), 1);
            map(cx, &space, Some(page.start), 1, WRITE).expect("room");
            touch(cx, &space, page);
            comes_by(cx, space, page);
            panic!("the kernel went past a page that is where a table should be")
        })
    })
}
#[test]
fn a_change_of_rights_stops_at_a_page_among_tables() {
    let name = "a_change_of_rights_stops_at_a_page_among_tables";
    stops_at_a_page(name, |cx, space, page| {
        page_among_tables(page.start)();
        protect(cx, &space, page, Some(READ)).expect("it's there");
        mem::forget(space)
    })
}
/// The page comes when the fork has changed every entry and looks at them all once more.
#[test]
fn a_forks_own_check_stops_at_a_page_among_tables() {
    /// The way down to the last page table, and that itself. A fork ends with that, as it has a single page to look at.
    const DOWN: u32 = 3 + 1;
    let name = "a_forks_own_check_stops_at_a_page_among_tables";
    stops_at_a_page(name, |cx, space, page| {
        // The first one closes the entries, and those after it leave that out.
        drop(shared_tests::fork(cx, &space));
        cx.drain();
        let (child, looks) = at_look(u32::MAX, || (), || shared_tests::fork(cx, &space));
        drop(child);
        cx.drain();
        let comes = page_among_tables(page.start);
        let (child, _) = at_look(looks - DOWN, comes, || shared_tests::fork(cx, &space));
        mem::forget((child, space))
    })
}
#[test]
fn a_touch_stops_at_a_page_among_tables() {
    stops_at_a_page("a_touch_stops_at_a_page_among_tables", |cx, space, page| {
        page_among_tables(page.start)();
        touch(cx, &space, page);
        mem::forget(space)
    })
}
/// The page comes when the space has given up its root. The fake CPU looks at all tables until then, and would stop by itself.
#[test]
fn the_end_of_a_space_stops_at_a_page_among_tables() {
    let name = "the_end_of_a_space_stops_at_a_page_among_tables";
    stops_at_a_page(name, |cx, space, page| {
        at_a_roots_end(page_among_tables(page.start));
        drop(space);
        cx.drain()
    })
}
/// What a fork has to do for each 2 MiB that its program has. The fake CPU counts each look at a frame. So this is exact on any
/// machine, however fast that is.
///
/// Most pages come along with others. The first fork looks at each of those once, whether somebody has used it. The next fork doesn't.
#[test]
fn a_fork_goes_down_once_for_a_turn() {
    /// A turn has 64 pages.
    const TURNS: u32 = 512 / 64;
    /// Three tables that name the next one, the last table, and the pages in the set.
    const EACH: u32 = 3 + 1 + 1;
    /// What else a block costs: the child's own frame and its place in the list, and all pages of both once.
    const OTHERS: u32 = 10;
    /// Once to take away the right to write, and once because a test build looks whether that is so.
    const MOST: u32 = 2 * TURNS * EACH + OTHERS;
    /// So many come along in 2 MiB that a program goes through in order.
    const ALONG: u32 = 512 - 14;
    alone("a_fork_goes_down_once_for_a_turn", || {
        once(32 << 20, |cx| {
            for came_along in [false, true] {
                let mut looks = |blocks: usize| {
                    let space = Active::own(cx);
                    let all = range(va(1 << 30), blocks * 512);
                    map(cx, &space, Some(all.start), all.pages.0, WRITE).expect("room");
                    if came_along {
                        writes_to(cx, &space, all)
                    } else {
                        touch_alone(cx, &space, all)
                    }
                    let forks = [(); 2].map(|()| {
                        let (child, looks) =
                            at_look(u32::MAX, || (), || shared_tests::fork(cx, &space));
                        drop(child);
                        cx.drain();
                        // Each block is open again, and no page is alone in its list.
                        for block in 0..blocks {
                            writes_to(cx, &space, range(page_of(all, block * 512), 1))
                        }
                        looks
                    });
                    drop(space);
                    cx.drain();
                    forks
                };
                // So the allocator has frames that were used before, each time.
                looks(5);
                let [five, four] = [looks(5), looks(4)];
                let [first, second] = [0, 1].map(|n| five[n] - four[n]);
                let along = if came_along { ALONG + TURNS } else { 0 };
                println!(
                    "{first} looks at frames for 2 MiB more, and {second} in the next fork. At most {MOST}, and {along}"
                );
                assert!(
                    first <= MOST + along && second <= MOST,
                    "{first} looks at frames for 2 MiB more, then {second}, and not {MOST}, and {along} in the first"
                )
            }
        })
    })
}
/// Page `n` of these, counted from 0.
fn page_of(all: VaRange, n: usize) -> UserVa {
    va(all.start.get() + (n * PAGE) as u64)
}
/// Writes to the first byte of each of these pages, in order.
fn writes_to(cx: &mut Cx, space: &Space, all: VaRange) {
    for page in 0..all.pages.0 {
        write(cx, space, page_of(all, page), 1).expect("it may be written");
    }
}
/// A fork of very many mappings or pages lets go of the space's list after each 64 steps, so whoever waits for that, or for the CPU,
/// waits no longer than that. All of it has one flush, however long it is, and a small one is one piece.
#[test]
fn a_long_fork_goes_in_pieces() {
    /// A block's last turn may go beyond a piece, by one block's turns. For each turn a test build looks as often as the change.
    const MOST: u32 = (64 + 8) * 5;
    /// What has happened in each 2 MiB since the last fork.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Since {
        Written,
        /// Two pages came in for reading, the second one beside the first.
        Read,
        Nothing,
    }
    use Since::*;
    alone("a_long_fork_goes_in_pieces", || {
        once(64 << 20, |cx| {
            // How many mappings, how many 2 MiB with a page, and what has happened there since the last fork. How many pieces is that? There's
            // a step for each mapping and list and the end of a stage, and 17 for each block that is written again: eight to count its
            // pages, and nine to take away the rights. Where pages came only for reading, eight have to be counted too, and one looks at
            // the block. A test build looks at every block once more, which is nine again.
            for (mappings, blocks, since) in [
                (1, 1, Nothing),
                (1, 2, Written),
                (1000, 0, Nothing),
                (1, 20, Written),
                (1, 20, Read),
                (1, 20, Nothing),
                (300, 12, Written),
            ] {
                let space = Active::own(cx);
                for n in 0..mappings {
                    let at = va((1 << 40) + n * 2 * PAGE as u64);
                    reserve(cx, &space, Some(at), 1).expect("room");
                }
                let first = |block: u64| va((1 << 30) + (block << 21));
                for block in 0..blocks {
                    if since == Read {
                        let both = range(first(block), 2);
                        map(cx, &space, Some(both.start), both.pages.0, READ).expect("room");
                        touch(cx, &space, both);
                        continue;
                    }
                    map(cx, &space, Some(first(block)), 1, WRITE).expect("room");
                    shared_tests::write(cx, &space, first(block), 1).expect("it may be written");
                }
                let mut steps = 2 * blocks + mappings + 3;
                steps += blocks
                    * match since {
                        Nothing => {
                            drop(shared_tests::fork(cx, &space));
                            // Or that child would go at the first pause, which counts too.
                            cx.drain();
                            1
                        }
                        Read => 8 + 1,
                        Written => 8 + 9,
                    };
                if cfg!(debug_assertions) {
                    steps += 9 * blocks + 1
                }
                let flushes = Fake::counts()[Count::Flush as usize];
                let looks = Rc::new(RefCell::new(vec![]));
                let mut before = looks_so_far();
                let mut piece = || {
                    let now = looks_so_far();
                    looks.borrow_mut().push(now - before);
                    before = now
                };
                let each = || {
                    piece();
                    false
                };
                let forks = || shared_tests::fork(cx, &space);
                let child = Fake::during_if(Place::Pauses, each, forks);
                piece();
                let flushes = Fake::counts()[Count::Flush as usize] - flushes;
                drop((child, space));
                cx.drain();
                let looks = looks.take();
                let what = format!("{mappings} mappings, {blocks} blocks, {since:?}: {looks:?}");
                println!("{what}");
                let most = looks.iter().max().expect("a piece");
                assert!(*most <= MOST, "a long piece of a fork: {what}");
                assert_eq!(flushes, u64::from(since == Written), "flushes for {what}");
                let least = steps.div_ceil(64 + 8) as usize;
                let pieces = least..=steps.div_ceil(64) as usize;
                assert!(
                    pieces.contains(&looks.len()),
                    "{pieces:?} pieces for {what}"
                )
            }
        })
    })
}
/// Whoever forks again and again pays for the 2 MiB in which somebody has written since the last time, and not for all that the
/// program has. Counted as above, for five times 2 MiB. What somebody wrote to shared memory costs nothing: a fork leaves it as
/// it is.
#[test]
fn a_fork_looks_only_where_somebody_wrote() {
    /// All pages of one list: eight turns, each with the way down to the page table. And the list's own frame once, to count what it names.
    const LIST: u32 = 512 / 64 * 5 + 1;
    alone("a_fork_looks_only_where_somebody_wrote", || {
        once(32 << 20, |cx| {
            let space = Active::own(cx);
            let all = range(va(1 << 30), 5 * 512);
            map(cx, &space, Some(all.start), all.pages.0, WRITE).expect("room");
            touch(cx, &space, all);
            let place = |block: u64, page: u64| {
                va(all.start.get() + block * (1 << 21) + page * PAGE as u64)
            };
            let looks_at = |cx: &mut Cx, page: u64, blocks: &[u64]| {
                for block in blocks {
                    let at = place(*block, page);
                    shared_tests::write(cx, &space, at, 1).expect("it may be written");
                }
                cx.drain();
                let flushes = Fake::counts()[Count::Flush as usize];
                let (child, looks) = at_look(u32::MAX, || (), || shared_tests::fork(cx, &space));
                let flushes = Fake::counts()[Count::Flush as usize] - flushes;
                drop(child);
                cx.drain();
                (looks, flushes)
            };
            let looks = |cx: &mut Cx, blocks: &[u64]| looks_at(cx, 0, blocks);
            // The first ones find memory that nobody has had.
            for _ in 0..2 {
                looks(cx, &[]);
            }
            let (none, flushes) = looks(cx, &[]);
            assert_eq!(flushes, 0, "flushes where nobody wrote");
            for blocks in [&[3][..], &[0, 4], &[0, 1, 2, 3, 4]] {
                let (some, flushes) = looks(cx, blocks);
                let want = blocks.len() as u32 * LIST;
                assert_eq!(
                    some - none,
                    want,
                    "looks at frames for {blocks:?}, where somebody wrote"
                );
                assert_eq!(flushes, 1, "one flush does for all")
            }
            // Now the first two of them are shared memory. Each time somebody writes to a page of it that nobody has touched. The
            // allocator finds another frame then, and may look once more or less for it. A block that is gone over is far more.
            object_tests::share(cx, &space, range(all.start, 2 * 512), WRITE);
            looks_at(cx, 0, &[0, 1]);
            // And one private page has a place beside it.
            map(cx, &space, Some(place(0, 511)), 1, WRITE).expect("room");
            looks_at(cx, 511, &[0]);
            let (none, _) = looks(cx, &[]);
            let mut more = |page: u64, blocks: &[u64]| {
                let (some, flushes) = looks_at(cx, page, blocks);
                ((some + LIST / 2 - none) / LIST, flushes)
            };
            assert_eq!(
                more(1, &[0, 1]),
                (0, 0),
                "blocks and flushes for shared memory"
            );
            assert_eq!(
                more(0, &[2]),
                (1, 1),
                "blocks and flushes for private memory"
            );
            assert_eq!(more(511, &[0]), (1, 1), "a private page beside it");
        })
    })
}
/// Two pages in each of three times 2 MiB, which a parent and its child have.
const SHARED: [u64; 6] = [0, 1, 512, 513, 1024, 1025];
fn with_a_child(cx: &mut Cx) -> [Ref<Space>; 2] {
    let parent = Active::own(cx).leave();
    let child = Active::with(cx, &parent, |cx, space| {
        map(cx, space, Some(pages(0, 1).start), 3 * 512, WRITE).expect("room");
        for page in SHARED {
            let at = pages(page, 1).start;
            shared_tests::write(cx, space, at, page as u8 | 2).expect("it may be written");
        }
        shared_tests::fork(cx, space)
    });
    [parent, child]
}
/// What is in each of those.
fn what_is_shared(cx: &mut Cx, space: &Space) -> [Option<u8>; 6] {
    SHARED.map(|page| byte(cx, space, page))
}
/// A program gives back pages that its parent or its child has too. It can do that without memory, like any others, though
/// their list isn't its own. Nobody sees them again, not even when something else is mapped there. And the other one keeps them.
#[test]
fn giving_back_shared_pages_needs_no_memory() {
    alone("giving_back_shared_pages_needs_no_memory", || {
        once(16 << 20, |cx| {
            let mut hoard = Hoard(Default::default());
            let had = SHARED.map(|page| Some(page as u8 | 2));
            // How many lists it needs once something is mapped there again: one where a page stays beside those that went.
            for (first, len, lists) in [
                (1, 1, 1),
                (1, 1024, 2),
                (0, 1025, 1),
                (512, 512, 0),
                (0, 1536, 0),
            ] {
                for in_child in [false, true] {
                    // A hole in the middle takes a place in the list of mappings, so there are some.
                    hoard.leave(&mut cx.at, None);
                    let before = hoard.others();
                    let mut both = with_a_child(cx);
                    both.rotate_left(in_child.into());
                    let [gives, keeps] = &both;
                    let name = format!("{len} pages from {first}, in the child: {in_child}");
                    let but = |went: Option<u8>| {
                        let goes = |page: u64| (first..first + len).contains(&page);
                        array::from_fn(|n| if goes(SHARED[n]) { went } else { had[n] })
                    };
                    Active::with(cx, gives, |cx, space| {
                        hoard.leave(&mut cx.at, None);
                        let gone = pages(first, len as usize);
                        let (done, _) = Refuse::From(0).during(|| unmap(cx, space, gone));
                        assert_eq!(done, Ok(()), "{name}");
                        assert_eq!(what_is_shared(cx, space), but(None), "{name}, gone");
                        // Then nobody can clear those that stayed in the list. So nothing may be mapped there.
                        let mut over = || map(cx, space, Some(gone.start), gone.pages.0, WRITE);
                        let (done, no) = Refuse::From(0).during(&mut over);
                        assert_eq!(no, lists > 0, "{name}, and something else without memory");
                        if no {
                            assert_eq!(done, Err(MapError::NoMemory));
                            assert_eq!(what_is_shared(cx, space), but(None), "{name}, still gone");
                            let copied = Fake::counts()[Count::ListCopied as usize];
                            map(cx, space, Some(gone.start), gone.pages.0, WRITE).expect("room");
                            let copied = Fake::counts()[Count::ListCopied as usize] - copied;
                            assert_eq!(copied, lists, "{name}: lists of its own");
                        }
                        assert_eq!(
                            what_is_shared(cx, space),
                            but(Some(0)),
                            "{name}, mapped again"
                        );
                    });
                    let was = Active::with(cx, keeps, what_is_shared);
                    assert_eq!(was, had, "{name}, where they stay");
                    drop(both);
                    hoard.leave(&mut cx.at, None);
                    assert_eq!(hoard.others(), before, "something stayed behind: {name}")
                }
            }
        })
    })
}
/// brk(2) can't say that there is no memory: a program that gets the old end takes a smaller heap for done. So a heap that
/// another space has too shrinks without any. When it grows again, there are zeros, whether the other one is still there or not.
#[test]
fn a_shared_heap_shrinks_without_memory() {
    const START: u64 = SOMEWHERE;
    let bytes = |pages: u64| pages * PAGE as u64;
    alone("a_shared_heap_shrinks_without_memory", || {
        once(16 << 20, |cx| {
            let mut hoard = Hoard(Default::default());
            // To a part of its 2 MiB, and to nothing.
            for (to, others_end) in [(3, false), (3, true), (0, false), (0, true)] {
                for in_child in [false, true] {
                    let parent = Active::own(cx).leave();
                    let child = Active::with(cx, &parent, |cx, space| {
                        begin_heap(space, &mut cx.at, &cx.me, va(START), UserVa::LOWEST)
                            .expect("nobody kills it");
                        let end = end_of_heap(cx, space, va(START), va(START + bytes(10)));
                        assert_eq!(end, bytes(10));
                        for page in 0..10 {
                            let at = pages(page, 1).start;
                            shared_tests::write(cx, space, at, 7).expect("it may be written");
                        }
                        shared_tests::fork(cx, space)
                    });
                    let mut both = [parent, child];
                    both.rotate_left(in_child.into());
                    let [shrinks, stays] = both;
                    let mut stays = Some(stays);
                    Active::with(cx, &shrinks, |cx, space| {
                        hoard.leave(&mut cx.at, None);
                        let end = |cx: &mut Cx, to| {
                            end_of_heap(cx, space, va(START), va(START + bytes(to)))
                        };
                        let (less, _) = Refuse::From(0).during(|| end(cx, to));
                        assert_eq!(less, bytes(to), "a smaller heap without memory");
                        if others_end {
                            stays = None;
                            cx.drain()
                        }
                        let (more, no) = Refuse::From(0).during(|| end(cx, 10));
                        let why = "only for a part of what others have it needs a list";
                        assert_eq!(no, to > 0 && !others_end, "{why}");
                        let want = if no { to } else { 10 };
                        assert_eq!(more, bytes(want), "a larger one without memory");
                        assert_eq!(end(cx, 10), bytes(10));
                        for page in 0..10 {
                            let want = if page < to { 7 } else { 0 };
                            let was = byte(cx, space, page);
                            assert_eq!(was, Some(want), "page {page} of a heap that grew again")
                        }
                    });
                    if let Some(stays) = &stays {
                        Active::with(cx, stays, |cx, space| {
                            let was: Vec<_> = (0..10).map(|page| byte(cx, space, page)).collect();
                            assert_eq!(was, [Some(7); 10], "the other one's heap")
                        })
                    }
                    drop((shrinks, stays));
                    assert_eq!(finding(cx), Ok(()));
                }
            }
        })
    })
}
/// Something else is mapped over pages that another space has too. If there is no memory for a list of its own at either end,
/// nothing has changed, in neither of them.
#[test]
fn a_mapping_over_shared_pages_without_memory() {
    alone("a_mapping_over_shared_pages_without_memory", || {
        once(16 << 20, |cx| {
            let had = SHARED.map(|page| Some(page as u8 | 2));
            let [frames, _] = each_refused(cx, |cx, refuse, now| {
                let [parent, child] = with_a_child(cx);
                now(cx);
                let no = Active::with(cx, &child, |cx, space| {
                    // All but the first page and the last.
                    let over = pages(1, 1024);
                    let new = || map(cx, space, Some(over.start), over.pages.0, WRITE).map(drop);
                    let (done, no) = refuse.during(new);
                    let want = if no { Err(MapError::NoMemory) } else { Ok(()) };
                    assert_eq!(done, want);
                    let mut want = had;
                    if !no {
                        want[1..5].fill(Some(0))
                    }
                    assert_eq!(what_is_shared(cx, space), want, "refused: {no}");
                    no
                });
                let was = Active::with(cx, &parent, what_is_shared);
                assert_eq!(was, had, "in the parent");
                no
            });
            assert_eq!(frames, 2, "a list for each end, and none in the middle")
        })
    })
}
/// A process that ends, is killed or becomes another program lets go of its space. That asks for no memory, whoever else has
/// its pages, and whichever of them goes first.
#[test]
fn the_end_of_a_space_needs_no_memory() {
    alone("the_end_of_a_space_needs_no_memory", || {
        once(16 << 20, |cx| {
            for parent_first in [false, true] {
                cx.drain();
                let before = left();
                let [parent, child] = with_a_child(cx);
                Active::with(cx, &child, |cx, space| {
                    let at = pages(0, 1).start;
                    shared_tests::write(cx, space, at, 9).expect("it may be written")
                });
                let mut both = [parent, child];
                both.rotate_left((!parent_first).into());
                for space in both {
                    let (_, asked) = Refuse::From(0).during(|| {
                        drop(space);
                        cx.drain()
                    });
                    assert!(
                        !asked,
                        "an end asks for memory, the parent first: {parent_first}"
                    )
                }
                assert_eq!(left(), before, "something stayed behind")
            }
        })
    })
}
/// `a_family_does_anything`, and one change in three finds no memory. A smaller mapping is always possible, unless it is cut in
/// two.
#[test]
fn a_family_does_anything_without_memory() {
    alone("a_family_does_anything_without_memory", || {
        on(1, 16 << 20, 10, |cx| {
            let mut refused = 0;
            shared_tests::family(cx, |cx, change| {
                if cx.below(3) > 0 {
                    change(cx).expect("room");
                    return true;
                }
                let (done, no) = Refuse::From(0).during(|| change(cx));
                refused += u32::from(done.is_err());
                assert!(done.is_ok() || (no && done == Err(MapError::NoMemory)));
                done.is_ok()
            });
            println!("{refused} changes had no memory");
            assert!(refused > 0 || cfg!(miri))
        })
    })
}
/// What one of two spaces does with a list that both have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Does {
    /// To the page with this number.
    Writes(u64),
    UnmapsOne(u64),
    UnmapsAll,
    MapsOver(u64),
    /// Takes away every right and gives them back. Then it writes to that page.
    Opens(u64),
    /// Writes to a page of shared memory behind those three, which nobody has touched. It takes a list of one's own too, though
    /// the page is everybody's.
    Touches,
    Forks,
    Ends,
}
/// Shared memory for that, if one of the two does it. Returns where that is.
fn share_behind(cx: &mut Cx, space: &Space, both: [Does; 2]) -> Option<*const MemObject<OneEach>> {
    both.contains(&Does::Touches).then(|| {
        let object = MemObject::zeros(&mut cx.at, Pages(1), None).expect("room");
        let place = &raw const *object;
        object_tests::show(cx, space, pages(3, 1), WRITE, object);
        place
    })
}
/// Whether this CPU can wait for the other one. Not while it has the machine's memory, or the pages that are both's: the other
/// one may want some too.
fn may_wait(shared: Option<*const MemObject<OneEach>>) -> bool {
    !OneEach::has_the_memory() && !shared.is_some_and(OneEach::holds_one_in)
}
/// Where in it who writes such a byte has a place.
fn place_of(byte: u8) -> UserVa {
    va(pages(3, 1).start.get() + u64::from(byte))
}
/// Whoever is still there finds there what the parent wrote, and what the child did.
fn both_find(cx: &mut Cx, space: &Ref<Space>, both: [Does; 2], name: &str) {
    if !both.contains(&Does::Touches) {
        return;
    }
    let was = Active::with(cx, space, |cx, space| {
        [2, 3].map(|by| shared_tests::read(cx, space, place_of(by)).expect("it's mapped"))
    });
    let want =
        [(both[0], 2), (both[1], 3)].map(|(does, by)| if does == Does::Touches { by } else { 0 });
    assert_eq!(was.map(|(byte, _)| byte), want, "what is shared: {name}")
}
impl Does {
    /// On this CPU, all of it. Gives the space back, unless it has ended.
    fn does(self, cx: &mut Cx, space: Ref<Space>, byte: u8) -> Option<Ref<Space>> {
        if self == Does::Ends {
            drop(space);
            cx.drain();
            return None;
        }
        Active::with(cx, &space, |cx, space| match self {
            Does::Writes(n) => {
                let wrote = shared_tests::write(cx, space, pages(n, 1).start, byte);
                wrote.expect("it may be written");
            }
            Does::UnmapsOne(n) => unmap(cx, space, pages(n, 1)).expect("room"),
            Does::UnmapsAll => unmap(cx, space, pages(0, 3)).expect("room"),
            Does::MapsOver(n) => {
                map(cx, space, Some(pages(n, 1).start), 1, WRITE).expect("room");
            }
            Does::Opens(n) => {
                for rights in [None, Some(WRITE)] {
                    protect(cx, space, pages(0, 3), rights).expect("it's mapped")
                }
                let wrote = shared_tests::write(cx, space, pages(n, 1).start, byte);
                wrote.expect("it may be written");
            }
            Does::Touches => {
                let wrote = shared_tests::write(cx, space, place_of(byte), byte);
                wrote.expect("it may be written");
            }
            Does::Forks => drop(shared_tests::fork(cx, space)),
            Does::Ends => unreachable!("that was above"),
        });
        cx.drain();
        Some(space)
    }
    /// What is in the three pages then. Each had a 1.
    fn leaves(self, byte: u8) -> [Option<u8>; 3] {
        let mut has = [Some(1); 3];
        match self {
            Does::Writes(n) | Does::Opens(n) => has[n as usize] = Some(byte),
            Does::UnmapsOne(n) => has[n as usize] = None,
            Does::UnmapsAll => has = [None; 3],
            Does::MapsOver(n) => has[n as usize] = Some(0),
            Does::Touches | Does::Forks | Does::Ends => {}
        }
        has
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Turn {
    Childs,
    Parents,
    Over,
}
/// Two CPUs that do one thing after the other, thousands of times. Whoever waits sleeps. If it computed instead, a busy host would let
/// it do so for a whole time slice at each turn, while the other one can't begin.
struct Turns<T = Turn> {
    now: Mutex<T>,
    changed: Condvar,
}
impl<T: Copy> Turns<T> {
    const fn from(first: T) -> Turns<T> {
        Turns {
            now: Mutex::new(first),
            changed: Condvar::new(),
        }
    }
    fn goes_to(&self, to: T) {
        *self.now.lock().expect("a panic ends the process") = to;
        self.changed.notify_one()
    }
    fn until(&self, may: impl Fn(T) -> bool) -> T {
        let now = self.now.lock().expect("a panic ends the process");
        let now = self.changed.wait_while(now, |now| !may(*now));
        *now.expect("a panic ends the process")
    }
}
impl Turns {
    const fn new() -> Turns {
        Turns::from(Turn::Childs)
    }
    /// For the parent's CPU. It waits for its turn, and there may be none any more.
    fn is_the_parents(&self) -> bool {
        self.until(|now| now != Turn::Childs) == Turn::Parents
    }
    /// For the child's CPU: the parent does all that it was asked, and then this goes on.
    fn parents(&self) {
        self.goes_to(Turn::Parents);
        self.until(|now| now == Turn::Childs);
    }
}
/// A child changes pages of a list that its parent has too. In the middle of it, at each of the kernel's looks at a frame in
/// turn, the parent does something with the same list on another CPU, from its first step to its last. Neither sees what the
/// other one did, and nothing stays behind.
#[test]
fn a_parent_comes_in_at_any_look_of_its_child() {
    use Does::{Ends, Forks, MapsOver, Opens, Touches, UnmapsAll, UnmapsOne, Writes};
    /// What the parent is to do, with its space. It leaves the space here again.
    static ASKED: Mutex<Option<(Does, Option<Ref<Space>>)>> = Mutex::new(None);
    static TURN: Turns = Turns::new();
    fn asked<R>(f: impl FnOnce(&mut Option<(Does, Option<Ref<Space>>)>) -> R) -> R {
        f(&mut ASKED.lock().expect("a panic ends the process"))
    }
    alone("a_parent_comes_in_at_any_look_of_its_child", || {
        on(2, 16 << 20, 0, |cx| {
            if cx.cpu.0 == 1 {
                while TURN.is_the_parents() {
                    let (does, space) = asked(Option::take).expect("it was asked");
                    let left = does.does(cx, space.expect("it hasn't ended"), 2);
                    asked(|asked| *asked = Some((does, left)));
                    TURN.goes_to(Turn::Childs)
                }
                return;
            }
            let mut met = 0;
            let all = [
                Writes(1),
                Opens(1),
                UnmapsOne(1),
                UnmapsAll,
                MapsOver(1),
                Touches,
                Forks,
                Ends,
            ];
            for childs in all {
                let parents = [
                    Writes(0),
                    Writes(1),
                    Opens(0),
                    Opens(1),
                    UnmapsOne(0),
                    UnmapsOne(1),
                    UnmapsAll,
                    MapsOver(0),
                    MapsOver(1),
                    Touches,
                    Forks,
                    Ends,
                ];
                for parents in parents {
                    for n in 0.. {
                        let name = format!("{parents:?} at look {n} of a child that {childs:?}");
                        cx.drain();
                        let before = left();
                        let parent = Active::own(cx).leave();
                        let mut shared = None;
                        let child = Active::with(cx, &parent, |cx, space| {
                            map(cx, space, Some(pages(0, 1).start), 3, WRITE).expect("room");
                            for page in 0..3 {
                                let wrote = shared_tests::write(cx, space, pages(page, 1).start, 1);
                                wrote.expect("it may be written");
                            }
                            shared = share_behind(cx, space, [parents, childs]);
                            shared_tests::fork(cx, space)
                        });
                        // Then it has page tables.
                        let was = Active::with(cx, &child, |cx, space| {
                            [0, 1, 2].map(|page| byte(cx, space, page))
                        });
                        assert_eq!(was, [Some(1); 3]);
                        asked(|asked| *asked = Some((parents, Some(parent))));
                        let came = Rc::new(Cell::new(None));
                        let comes = {
                            let came = came.clone();
                            move || {
                                let may = may_wait(shared);
                                came.set(Some(may));
                                if may {
                                    TURN.parents()
                                }
                            }
                        };
                        let (child, _) = at_look(n, comes, || childs.does(cx, child, 3));
                        match came.get() {
                            Some(true) => met += 1,
                            Some(false) | None => TURN.parents(),
                        }
                        let parent = asked(Option::take).and_then(|(_, space)| space);
                        for (who, space, want) in [
                            ("the child", &child, childs.leaves(3)),
                            ("the parent", &parent, parents.leaves(2)),
                        ] {
                            let Some(space) = space else { continue };
                            let was = Active::with(cx, space, |cx, space| {
                                [0, 1, 2].map(|page| byte(cx, space, page))
                            });
                            assert_eq!(was, want, "what {who} has: {name}");
                            both_find(cx, space, [parents, childs], &name)
                        }
                        drop((child, parent));
                        cx.drain();
                        assert_eq!(left(), before, "something stayed behind: {name}");
                        if came.get().is_none() {
                            break;
                        }
                    }
                }
            }
            TURN.goes_to(Turn::Over);
            println!("the parent came in the middle {met} times");
            assert!(met > 100, "it came only {met} times")
        })
    })
}
/// The same for a thread that changes a long range: takes it all away, maps something else over it, or takes away all rights.
/// It ends within one piece. What was before that is as it wanted, and all the rest is as it was.
#[test]
fn a_kill_ends_a_change_within_a_turn() {
    static KILLER: Killer = Killer::new("a kill comes in the middle of a long change");
    /// So many come at even distances, and after them so many look for a place among the short mappings. Those take few looks.
    const KILLS: u32 = if cfg!(miri) { 2 } else { 40 };
    const LOOK_FOR_IT: u32 = if cfg!(miri) { 0 } else { 12 };
    const ALL_KILLS: u32 = KILLS + LOOK_FOR_IT;
    /// For each page four page tables, and three times its place in the set.
    const EACH: u32 = 7;
    /// Before the first page it takes as many places in the list at most. Each is a piece of the heap, which looks once at that
    /// piece's page. If no piece were free, the heap would cut a new page, and that's two looks more. Here one always is.
    const ROOMS: u32 = 3;
    #[derive(Clone, Copy, Debug)]
    enum How {
        Unmapped,
        Replaced,
        Closed,
    }
    /// What is done, and whether something else is mapped in the same 2 MiB, before the range and behind it. If nothing is, all 2 MiB
    /// go in one piece.
    const ALL: [(How, bool); 5] = [
        (How::Unmapped, true),
        (How::Replaced, true),
        (How::Closed, true),
        (How::Unmapped, false),
        (How::Replaced, false),
    ];
    const LEN: usize = 1000;
    fn pages(first: u64, n: usize) -> VaRange {
        crate::pages(8 + first, n)
    }
    /// After 512 pages it gives way, and before that it gives those back. That looks twice at each. If the kill comes there, it still
    /// does the rest of that.
    const GIVES_BACK: u32 = 2 * 512;
    alone("a_kill_ends_a_change_within_a_turn", || {
        on(2, 16 << 20, 0, |cx| {
            if cx.cpu.0 == 1 {
                return KILLER.kills(cx, ALL_KILLS * ALL.len() as u32);
            }
            // Two long mappings, a hundred short ones that nobody has touched, and a long one.
            let shorts = |page: usize| (600..700).contains(&page);
            let before = |cx: &mut Cx, has_neighbours: bool| {
                let space = Active::own(cx);
                if has_neighbours {
                    let place = crate::pages(0, 1).start;
                    map(cx, &space, Some(place), 8, RUN).expect("room");
                    let behind = pages(LEN as u64, 1).start;
                    map(cx, &space, Some(behind), 8, RUN).expect("room");
                }
                for (first, len, rights) in [(0, 300, WRITE), (300, 300, READ), (700, 300, WRITE)] {
                    let at = pages(first, 1).start;
                    map(cx, &space, Some(at), len, rights).expect("room");
                    touch(cx, &space, pages(first, len))
                }
                for page in (0..100).map(|n| 600 + n) {
                    let rights = [READ, WRITE][page as usize % 2];
                    let at = pages(page, 1).start;
                    map(cx, &space, Some(at), 1, rights).expect("room");
                }
                for page in [0, 299, 700, 999] {
                    shared_tests::write(cx, &space, pages(page, 1).start, 7)
                        .expect("it may be written");
                }
                space
            };
            let change = |cx: &mut Cx, space: &Space, how| match how {
                How::Unmapped => unmap(cx, space, pages(0, LEN)),
                How::Replaced => map(cx, space, Some(pages(0, 1).start), LEN, RUN).map(drop),
                How::Closed => protect(cx, space, pages(0, LEN), None),
            };
            // What may be done there, if anything is.
            let is = |cx: &mut Cx, space: &Space, page: usize| {
                first_in(cx, space, pages(page as u64, 1)).map(|part| part.rights)
            };
            let victim = KILLER.victim(ALL_KILLS * ALL.len() as u32);
            for (how, has_neighbours) in ALL {
                let space = before(cx, has_neighbours);
                let was: Vec<_> = (0..LEN).map(|page| is(cx, &space, page)).collect();
                let mut pauses = vec![];
                let then = || pauses.push(looks_so_far());
                let (done, looks) = at_look(
                    u32::MAX,
                    || (),
                    || at_each_pause(then, || change(cx, &space, how)),
                );
                assert_eq!(done, Ok(()));
                // If all goes in pieces of 2 MiB, it's over after two. The first has less than 512 pages.
                let gives_way = usize::from(has_neighbours);
                assert_eq!(pauses.len(), gives_way, "how often it gives way: {how:?}");
                drop(space);
                cx.drain();
                let new = match how {
                    How::Unmapped => None,
                    How::Replaced => Some(Some(RUN)),
                    How::Closed => Some(None),
                };
                // A change of rights has longer pieces, too.
                let is_long = matches!(how, How::Closed) || !has_neighbours;
                let turn = ROOMS + EACH * if is_long { 512 } else { 64 };
                let (mut most, mut ends) = (0, Vec::new());
                // A kill at the first ends before the short ones, and one at the second behind them.
                let mut around = [0, looks];
                for n in 0..ALL_KILLS {
                    let space = before(cx, has_neighbours);
                    let is_even = n < KILLS;
                    let at = if is_even {
                        looks / KILLS * n
                    } else {
                        around[0].midpoint(around[1])
                    };
                    let (done, more) = victim.dies(cx, at, || (), |cx| change(cx, &space, how));
                    let killed = matches!(done, Err(MapError::Killed(_)));
                    let gives_back = |pause: &&u32| {
                        !matches!(how, How::Closed) && (**pause - GIVES_BACK..**pause).contains(&at)
                    };
                    let turn = match pauses.iter().find(gives_back) {
                        Some(pause) => pause - at,
                        None => turn,
                    };
                    assert!(
                        more <= turn && (killed || (done.is_ok() && looks - at <= turn)),
                        "a change went on for {more} looks, after a kill at {at} of {looks}: {how:?}, {done:?}"
                    );
                    most = most.max(more);
                    let now: Vec<_> = (0..LEN).map(|page| is(cx, &space, page)).collect();
                    let end = now.iter().position(|now| *now != new).unwrap_or(LEN);
                    assert_eq!(killed, end < LEN, "what it says, and where it ended");
                    assert_eq!(
                        now[end..],
                        was[end..],
                        "what a kill has left as it was: {how:?}"
                    );
                    for page in [299, 700, 999].into_iter().filter(|page| *page >= end) {
                        let here = shared_tests::read(cx, &space, pages(page as u64, 1).start);
                        assert_eq!(here.expect("it may be read").0, 7)
                    }
                    match end {
                        _ if shorts(end) => around = [at; 2],
                        ..600 => around[0] = around[0].max(at),
                        _ => around[1] = around[1].min(at),
                    }
                    if is_even {
                        ends.push(end)
                    }
                    drop(space);
                    cx.drain();
                    nothing_is_out(cx, &format!("{how:?}, a kill at {at} of {looks}"))
                }
                assert!(ends.is_sorted());
                ends.dedup();
                println!(
                    "{how:?}, with neighbours: {has_neighbours}: at most {most} looks of {looks} after a kill, and it ended at {ends:?}"
                );
                // What goes in pieces of 2 MiB never ends there.
                let [before, behind] = around;
                assert!(
                    cfg!(miri) || !has_neighbours || before == behind,
                    "no kill among the short ones: {around:?}"
                )
            }
        })
    })
}
/// What a thread does with a long range, or with very many mappings.
#[derive(Clone, Copy, Debug)]
enum Long {
    Unmapped,
    Replaced,
    Closed,
    /// It only looks for one that isn't there.
    Searched,
    /// It goes from mapping to mapping, as `madvise` does. A change of one would hear a kill by itself, so this makes none.
    Walked,
    /// The pages go, and the mapping stays: `MADV_DONTNEED`.
    Forgotten,
    /// To a place where no page table fits as it is. The first half of the time goes into lists for that.
    Moved,
}
impl Long {
    const ALL: [Long; 7] = [
        Long::Unmapped,
        Long::Replaced,
        Long::Closed,
        Long::Searched,
        Long::Walked,
        Long::Forgotten,
        Long::Moved,
    ];
    /// Where a move goes.
    const TO: u64 = 20 * 512 + 100;
    /// It gives way after so many pages or mappings, if there are more.
    fn in_one(self) -> usize {
        match self {
            Long::Unmapped | Long::Replaced | Long::Closed | Long::Forgotten | Long::Moved => 512,
            Long::Searched => 256,
            Long::Walked => 64,
        }
    }
    /// How often it gives way.
    fn pauses(self, much: usize) -> usize {
        let once = much.div_ceil(self.in_one()) - 1;
        if let Long::Moved = self {
            2 * once
        } else {
            once
        }
    }
    /// Where the page of this number is. With a hole between any two mappings, or they would be one.
    fn page(self, n: usize) -> u64 {
        match self {
            Long::Unmapped | Long::Replaced | Long::Closed | Long::Forgotten | Long::Moved => {
                n as u64
            }
            Long::Searched | Long::Walked => 2 * n as u64,
        }
    }
    /// A space that has so many. Each page is there.
    fn space(self, cx: &mut Cx, much: usize) -> Active {
        let space = Active::own(cx);
        if let Long::Searched | Long::Walked = self {
            for n in 0..much {
                let at = pages(self.page(n), 1).start;
                map(cx, &space, Some(at), 1, WRITE).expect("room");
            }
        } else {
            let all = pages(0, much);
            map(cx, &space, Some(all.start), much, WRITE).expect("room");
            touch(cx, &space, all);
            if let Long::Forgotten = self {
                for page in 0..much as u64 {
                    let at = pages(page, 1).start.get();
                    space_tests::put(cx, &space, at, &mut [7]).expect("it's there")
                }
            }
        }
        cx.drain();
        space
    }
    fn does(self, cx: &mut Cx, space: &Space, much: usize) -> Result<(), MapError> {
        let all = pages(0, much);
        match self {
            Long::Unmapped => unmap(cx, space, all),
            Long::Replaced => map(cx, space, Some(all.start), much, READ).map(drop),
            Long::Closed => protect(cx, space, all, None),
            Long::Searched => space.change(&mut cx.at, &cx.me, |all, at| {
                let found = all.find(at, &cx.me, |_| false)?;
                assert!(found.is_none(), "nobody looks for any of them");
                Ok(())
            }),
            Long::Walked => space.change(&mut cx.at, &cx.me, |all, at| {
                let mut met = 0;
                all.each_in(at, &cx.me, pages(0, 2 * much - 1), |_, _, part| {
                    assert_eq!(part.range, pages(2 * met, 1), "the next one");
                    met += 1;
                    Ok(ControlFlow::Continue(()))
                })?;
                assert_eq!(met, much as u64, "each of them once");
                Ok(())
            }),
            Long::Forgotten => space_tests::forget(cx, space, all),
            Long::Moved => {
                let to = pages(Long::TO, much);
                space_tests::relocate(cx, space, all, to, Leaves::Nothing)
            }
        }
    }
}
/// Does `body`, and calls `then` each time that this CPU gives way in the middle of it.
fn at_each_pause<R>(mut then: impl FnMut(), body: impl FnOnce() -> R) -> R {
    let each = || {
        then();
        false
    };
    Fake::during_if(Place::Pauses, each, body)
}
/// In the middle of a long change the others have a turn, once for each 2 MiB. All pages before that are free by then, because whoever
/// comes next may want them. And a shorter change costs nothing more: nobody looks at a queue for it.
#[test]
fn a_long_change_gives_way_after_each_two_mib() {
    alone("a_long_change_gives_way_after_each_two_mib", || {
        once(64 << 20, |cx| {
            for how in Long::ALL {
                let piece = how.in_one();
                for much in [1, piece, piece + 1, 2 * piece, 2 * piece + 1] {
                    let space = how.space(cx, much);
                    let [had, ..] = left();
                    let mut went = vec![];
                    // A move also gives back page tables that it doesn't need any more.
                    let then = || went.push(had.saturating_sub(left()[0]));
                    let done = at_each_pause(then, || how.does(cx, &space, much));
                    assert_eq!(done, Ok(()));
                    let what = format!("{how:?}, {much} in all: {went:?}");
                    let pauses = how.pauses(much);
                    assert_eq!(went.len(), pauses, "how often it gives way: {what}");
                    if let Long::Unmapped | Long::Replaced | Long::Forgotten = how {
                        let mut gone = (1..).map(|n: usize| (n * piece) as u64);
                        let all = went.iter().all(|went| *went >= gone.next().expect("more"));
                        assert!(all, "pages that are free at each pause: {what}")
                    }
                    drop(space);
                    cx.drain()
                }
            }
        })
    })
}
/// Whoever looks for a mapping gives way after 256, and goes on where it was. It sees each one once, from the lowest to the highest,
/// and none behind the one that it has found. The limits of a program are counted in this way.
#[test]
fn a_search_sees_each_mapping_once() {
    alone("a_search_sees_each_mapping_once", || {
        once(64 << 20, |cx| {
            for much in [255, 256, 257, 512, 513] {
                let space = Long::Searched.space(cx, much);
                let there: Vec<_> = (0..much as u64).map(|n| pages(2 * n, 1)).collect();
                let borders = [0, 254, 255, 256, 257, 511, 512];
                let wanted = borders.map(|n| there.get(n).copied());
                for wanted in wanted.into_iter().flatten().map(Some).chain([None]) {
                    let mut saw = vec![];
                    let found = space.change(&mut cx.at, &cx.me, |all, at| {
                        all.find(at, &cx.me, |part| {
                            saw.push(part.range);
                            Some(part.range) == wanted
                        })
                    });
                    let found = found.expect("nobody kills it").map(|part| part.range);
                    assert_eq!(found, wanted, "what a search finds among {much}");
                    let up_to = there.iter().position(|part| Some(*part) == wanted);
                    let all = &there[..up_to.map_or(much, |n| n + 1)];
                    assert!(
                        saw == all,
                        "what a search sees among {much}, up to {wanted:?}: {} of {}, {saw:?}",
                        saw.len(),
                        all.len()
                    )
                }
                drop(space);
                cx.drain()
            }
        })
    })
}
/// The same for a block that goes whole. Another space had its pages too, and lets go of them while the CPUs flush. So this one is the
/// last, and 512 pages come free at once. They do before anybody else has a turn, and not when the change goes on.
#[test]
fn a_blocks_pages_go_before_a_pause() {
    static FLUSH: Meeting = Meeting::new("a child goes while its parent's CPU flushes");
    const BLOCK: usize = 512;
    alone("a_blocks_pages_go_before_a_pause", || {
        on(2, 64 << 20, 0, |cx| {
            let mut flushes = (cx.cpu.0 == 0).then(|| FLUSH.stays(1));
            let mut leaves = (cx.cpu.0 == 1).then(|| FLUSH.comes(1));
            let space = Active::shared(cx).leave();
            static CHILD: Mutex<Option<Ref<Space>>> = Mutex::new(None);
            if flushes.is_some() {
                Active::with(cx, &space, |cx, space| {
                    let all = pages(0, 2 * BLOCK);
                    map(cx, space, Some(all.start), all.pages.0, WRITE).expect("room");
                    touch_alone(cx, space, all);
                    *CHILD.lock().expect("nobody panics") = Some(shared_tests::fork(cx, space))
                });
                cx.drain()
            }
            cx.meet();
            if let Some(flush) = &mut flushes {
                let [had, ..] = left();
                let mut went = vec![];
                let then = || went.push(had - left()[0]);
                let done = at_each_pause(then, || {
                    let there = Place::Counts(Count::Flush);
                    let goes = || flush.stay();
                    Fake::during(there, goes, || unmap(cx, &space, pages(0, 2 * BLOCK)))
                });
                assert_eq!(done, Ok(()));
                // The second one is only its own by then, so it goes in pieces.
                let first = went.first().is_some_and(|went| *went >= BLOCK as u64);
                assert!(
                    first,
                    "a block's pages, before anybody else has a turn: {went:?}"
                )
            } else if let Some(flush) = &mut leaves {
                flush.wait();
                drop(CHILD.lock().expect("nobody panics").take());
                cx.drain();
                flush.come()
            }
            cx.meet();
            drop(space);
            cx.drain();
            cx.meet()
        })
    })
}
/// While one thread gives way in the middle of a change, another one of the same program comes. It may use what is still there, and
/// finds what has changed already. A change of its own waits for all of the first one, and then nothing of that is still to come. A
/// third one that comes after that is the last. It closes what the second one maps, and would find nothing there before that.
#[test]
fn a_second_change_waits_for_one_that_gives_way() {
    static PAUSE: Meeting = Meeting::new("a second change waits while the first one gives way");
    static THEN: Meeting = Meeting::new("a third one waits behind the second");
    const PAGES: usize = 600;
    alone("a_second_change_waits_for_one_that_gives_way", || {
        on(3, 16 << 20, 0, |cx| {
            let mut first = (cx.cpu.0 == 0).then(|| (PAUSE.stays(1), THEN.stays(1)));
            let mut second = (cx.cpu.0 == 1).then(|| PAUSE.comes(1));
            let mut third = (cx.cpu.0 == 2).then(|| THEN.comes(1));
            let space = Active::shared(cx).leave();
            let all = pages(0, PAGES);
            if first.is_some() {
                map(cx, &space, Some(all.start), PAGES, WRITE).expect("room");
                let mut bytes = vec![7; PAGES * PAGE];
                space_tests::put(cx, &space, all.start.get(), &mut bytes)
                    .expect("it may be written")
            }
            cx.meet();
            if let Some((second, third)) = &mut first {
                let stays = || {
                    second.stay();
                    third.stay()
                };
                let done = Fake::during(Place::Pauses, stays, || unmap(cx, &space, all));
                assert_eq!(done, Ok(()))
            } else if let Some(second) = &mut second {
                second.wait();
                let was = [0, 511, 512, PAGES as u64 - 1].map(|page| byte(cx, &space, page));
                assert_eq!(
                    was,
                    [None, None, Some(7), Some(7)],
                    "in the middle of a change"
                );
                let mut waited = false;
                let come = || {
                    waited = true;
                    second.come()
                };
                let done = Fake::during(Place::FallsAsleep, come, || {
                    map(cx, &space, Some(all.start), 100, WRITE)
                });
                assert!(done.is_ok() && waited, "the second one waits: {done:?}")
            } else if let Some(third) = &mut third {
                third.wait();
                let mut waited = false;
                let come = || {
                    waited = true;
                    third.come()
                };
                let done = Fake::during(Place::FallsAsleep, come, || {
                    protect(cx, &space, pages(0, 100), Some(READ))
                });
                assert!(done.is_ok() && waited, "the third one comes last: {done:?}")
            }
            cx.meet();
            let was = [0, 99, 100, PAGES as u64 - 1].map(|page| byte(cx, &space, page));
            assert_eq!(was, [Some(0), Some(0), None, None], "after all changes");
            cx.meet();
            drop(space);
            cx.drain();
            cx.meet()
        })
    })
}
/// While it gives way, somebody kills it. It stops there, and what is behind that stays as it was.
#[test]
fn a_kill_in_a_pause_ends_a_long_change() {
    alone("a_kill_in_a_pause_ends_a_long_change", || {
        once(64 << 20, |cx| {
            for how in Long::ALL {
                let much = 5 * how.in_one();
                let space = how.space(cx, much);
                let word: &'static Word<Fake> = Box::leak(Box::new(Word::new(OwnSeat::default())));
                // SAFETY: this thread's own. The one before is never used again.
                cx.me = unsafe { Current::new(word) };
                let mut pauses = 0;
                let then = || {
                    pauses += 1;
                    if pauses == 2 {
                        // SAFETY: it's as if another thread had this CPU meanwhile, and that has a token of its own.
                        #[expect(clippy::disallowed_methods, reason = "as if on another stack")]
                        word.kill(&mut unsafe { At::enter() })
                    }
                };
                let done = at_each_pause(then, || how.does(cx, &space, much));
                assert!(
                    matches!(done, Err(MapError::Killed(_))),
                    "it was killed: {how:?}, {done:?}"
                );
                assert_eq!(pauses, 2, "it goes on after a kill: {how:?}");
                let word = Box::leak(Box::new(Word::new(OwnSeat::default())));
                // SAFETY: as above.
                cx.me = unsafe { Current::new(word) };
                let is_there = |cx: &mut Cx, page: usize| {
                    if let Long::Forgotten = how {
                        return byte(cx, &space, how.page(page)) == Some(7);
                    }
                    let part = first_in(cx, &space, pages(how.page(page), 1));
                    part.is_some_and(|part| part.rights == Some(WRITE))
                };
                let end = 2 * how.in_one();
                let was = [end - 1, end, much - 1].map(|page| is_there(cx, page));
                // A move that hasn't begun leaves nothing behind.
                let stays = matches!(how, Long::Searched | Long::Walked | Long::Moved);
                assert_eq!(was, [stays, true, true], "where it ended: {how:?}");
                let elsewhere = first_in(cx, &space, pages(Long::TO, much));
                assert_eq!(elsewhere, None, "what is at the other place: {how:?}");
                drop(space);
                cx.drain();
                nothing_is_out(cx, &format!("{how:?}"))
            }
        })
    })
}
/// Once the first page of a move has gone, a kill comes too late. The move goes on to its end, and gives its CPU away no more, because
/// whoever has been killed ends first.
#[test]
fn a_kill_in_a_pause_doesnt_halve_a_move() {
    alone("a_kill_in_a_pause_doesnt_halve_a_move", || {
        once(64 << 20, |cx| {
            let much = 5 * Long::Moved.in_one();
            let space = Long::Moved.space(cx, much);
            let word: &'static Word<Fake> = Box::leak(Box::new(Word::new(OwnSeat::default())));
            // SAFETY: this thread's own. The one before is never used again.
            cx.me = unsafe { Current::new(word) };
            // The first of those in which pages go.
            let last = Long::Moved.pauses(much) / 2 + 1;
            let mut pauses = 0;
            let then = || {
                pauses += 1;
                if pauses == last {
                    // SAFETY: it's as if another thread had this CPU meanwhile, and that has a token of its own.
                    #[expect(clippy::disallowed_methods, reason = "as if on another stack")]
                    word.kill(&mut unsafe { At::enter() })
                }
            };
            let done = at_each_pause(then, || Long::Moved.does(cx, &space, much));
            assert_eq!(done, Ok(()), "a move that has begun");
            assert_eq!(pauses, last, "how often it gives way");
            let word = Box::leak(Box::new(Word::new(OwnSeat::default())));
            // SAFETY: as above.
            cx.me = unsafe { Current::new(word) };
            let to = pages(Long::TO, much);
            let there = [pages(0, much), to].map(|range| first_in(cx, &space, range));
            let there = there.map(|part| part.map(|part| part.range));
            assert_eq!(there, [None, Some(to)], "where it is now");
            drop(space);
            cx.drain();
            nothing_is_out(cx, "a kill in a pause of a move")
        })
    })
}
/// The page stays shared, and whoever could read it still can, without a fault.
#[test]
fn a_repair_without_memory_changes_nothing() {
    alone("a_repair_without_memory_changes_nothing", || {
        once(16 << 20, |cx| {
            let refused = [false, true].map(|in_child| {
                each_refused(cx, |cx, refuse, now| {
                    let at = pages(3, 1).start;
                    let parent = ten_pages(cx).leave();
                    let child = shared_tests::fork(cx, &parent);
                    let [writes, other] = if in_child {
                        [&child, &parent]
                    } else {
                        [&parent, &child]
                    };
                    now(cx);
                    let no = Active::with(cx, writes, |cx, space| {
                        let there = shared_tests::glances(at);
                        assert_eq!(there.is_none(), in_child);
                        let count = |what: Count| Fake::counts()[what as usize];
                        let before = [Count::FrameOut, Count::FrameUnused].map(count);
                        let wrote = refuse.during(|| shared_tests::write(cx, space, at, 77));
                        let (wrote, no) = wrote;
                        let after = [Count::FrameOut, Count::FrameUnused].map(count);
                        if no {
                            assert_eq!(
                                after[0] - before[0],
                                after[1] - before[1],
                                "all that was taken for it is unused"
                            );
                            assert!(matches!(wrote, Err(TouchError::NoMemory)));
                            assert_eq!(shared_tests::glances(at), there, "a page went");
                            assert_eq!(self::there(cx, space).len(), 10);
                            shared_tests::write(cx, space, at, 77).expect("now there is memory");
                        }
                        assert_eq!(shared_tests::glances(at), Some(77));
                        no
                    });
                    let all = Active::with(cx, other, |cx, space| there(cx, space).len());
                    assert_eq!(all, 10, "somebody else's page went");
                    no
                })
            });
            // The parent needs a page and a list. The child needs three page tables too, and a piece where they are listed.
            assert_eq!(
                refused,
                [[2, 0], [5, 1]],
                "frames and pieces that were refused"
            );
        })
    })
}
/// A child touches shared memory, and something is missing: for itself, or for the object. Then nothing is there that wasn't
/// before, for nobody. Once there is memory, both have the same page.
#[test]
fn shared_memory_that_doesnt_come() {
    alone("shared_memory_that_doesnt_come", || {
        once(16 << 20, |cx| {
            let refused = [false, true].map(|is_there| {
                each_refused(cx, |cx, refuse, now| {
                    let at = pages(1, 1).start;
                    let parent = Active::own(cx).leave();
                    let child = Active::with(cx, &parent, |cx, space| {
                        object_tests::share(cx, space, pages(0, 3), WRITE);
                        let child = shared_tests::fork(cx, space);
                        if is_there {
                            shared_tests::write(cx, space, at, 1).expect("it may be written");
                        }
                        child
                    });
                    now(cx);
                    let no = Active::with(cx, &child, |cx, space| {
                        let (wrote, no) = refuse.during(|| shared_tests::write(cx, space, at, 77));
                        if no {
                            assert!(matches!(wrote, Err(TouchError::NoMemory)));
                            assert_eq!(
                                shared_tests::glances(at),
                                None,
                                "it's there without memory"
                            );
                            let was =
                                shared_tests::read(cx, space, at).expect("now there is memory");
                            assert_eq!(was.0, u8::from(is_there), "what was there before");
                            shared_tests::write(cx, space, at, 77).expect("it may be written");
                        }
                        no
                    });
                    let was = Active::with(cx, &parent, |cx, space| {
                        shared_tests::read(cx, space, at).expect("it may be read").0
                    });
                    assert_eq!(was, 77, "the parent has another page");
                    no
                })
            });
            // A block and three page tables for the child. If nobody has touched the page, a block for the object, and the page
            // itself. And one piece where they are listed.
            assert_eq!(
                refused,
                [[6, 1], [4, 1]],
                "frames and pieces that were refused"
            );
        })
    })
}
/// A thread touches a new page of shared memory, and has a frame for it. Before it comes back with that, another one maps something
/// over the only page near it. So the list and the page tables there are gone, and there is no memory for others. Then the frame
/// goes back, and doesn't stay with the shared memory, where nobody has it mapped.
#[test]
fn shared_memory_comes_only_where_it_has_a_place() {
    static GONE: Meeting = Meeting::new("a list goes in the middle of a touch");
    alone("shared_memory_comes_only_where_it_has_a_place", || {
        on(2, 16 << 20, 0, |cx| {
            let [near, new, other] = [0, 1, 2].map(|n| pages(n, 1).start);
            let mut touches = (cx.cpu.0 == 0).then(|| GONE.stays(1));
            let mut covers = (cx.cpu.0 == 1).then(|| GONE.comes(1));
            let left = [false, true].map(|is_touched| {
                let space = Active::shared(cx).leave();
                let child = (cx.cpu.0 == 0).then(|| {
                    let child = Active::with(cx, &space, |cx, space| {
                        map(cx, space, Some(near), 1, WRITE).expect("room");
                        object_tests::share(cx, space, pages(1, 2), WRITE);
                        shared_tests::fork(cx, space)
                    });
                    // So the shared memory has a list, and the thread needs nothing but the page.
                    for (space, at) in [(&child, other), (&space, near)] {
                        Active::with(cx, space, |cx, space| {
                            shared_tests::write(cx, space, at, 1).expect("it may be written")
                        });
                    }
                    child
                });
                cx.drain();
                cx.meet();
                if let Some(gone) = touches.as_mut().filter(|_| is_touched) {
                    let (done, no) = Active::with(cx, &space, |cx, space| {
                        let has_a_frame = Place::Counts(Count::FrameOut);
                        OneEach::during(has_a_frame, &mut || gone.stay(), || {
                            Refuse::From(1).during(|| shared_tests::write(cx, space, new, 2))
                        })
                    });
                    let no_memory = matches!(done, Err(TouchError::NoMemory));
                    assert!(no && no_memory, "it needs more: {done:?}")
                } else if let Some(touch) = &mut covers {
                    if is_touched {
                        touch.wait()
                    }
                    Active::with(cx, &space, |cx, space| {
                        map(cx, space, Some(near), 1, WRITE).expect("room")
                    });
                    if is_touched {
                        touch.come()
                    }
                }
                cx.drain();
                cx.meet();
                let left = out(Count::FrameOut, Count::FrameBack);
                cx.meet();
                if let Some(child) = &child {
                    for (space, byte) in [(&space, 3), (child, 4)] {
                        let was = Active::with(cx, space, |cx, space| {
                            let was =
                                shared_tests::read(cx, space, new).expect("now there is memory");
                            shared_tests::write(cx, space, new, byte).expect("it may be written");
                            was.0
                        });
                        assert_eq!(was, if byte == 3 { 0 } else { 3 }, "one page for both")
                    }
                }
                drop((space, child));
                cx.drain();
                cx.meet();
                left
            });
            assert_eq!(left[1], left[0], "frames after a touch without memory");
            if cx.cpu.0 == 0 {
                nothing_is_out(cx, "all that")
            }
        })
    })
}
/// A private mapping of shared memory would need a copy at the first write. Nobody can ask for one yet, so nobody gets one, and what
/// was there stays.
#[test]
fn nobody_gets_a_copy_of_shared_memory() {
    alone("nobody_gets_a_copy_of_shared_memory", || {
        once(16 << 20, |cx| {
            let object = MemObject::zeros(&mut cx.at, Pages(1), None).expect("room");
            let space = Active::own(cx);
            let [shared, private] = [0, 1].map(|n| pages(n, 1));
            object_tests::show(cx, &space, shared, WRITE, object.clone());
            map(cx, &space, Some(private.start), 1, WRITE).expect("room");
            shared_tests::write(cx, &space, private.start, 5).expect("it may be written");
            for rights in [None, Some(READ), Some(WRITE)] {
                let source = Source {
                    object: object.clone(),
                    first: PageNr(0),
                    most: WRITE,
                    keeps: None,
                };
                let new = NewMapping {
                    rights,
                    mark: Mark::default(),
                    what: Mapped::Private(Some(source)),
                };
                let was = map_at(cx, &space, Some(private.start), 1, new).map(drop);
                assert_eq!(was, Err(MapError::Refused), "a private mapping of it");
            }
            assert_eq!(byte(cx, &space, 1), Some(5), "what was there");
            drop((space, object));
            cx.drain();
            nothing_is_out(cx, "all that")
        })
    })
}
/// A copy over several pieces finds no memory on its way, at each place where it can. It says how much is left, and goes
/// on from there once there is some. No byte is lost, and none is copied to another place.
#[test]
fn a_copy_in_pieces_goes_on_after_no_memory() {
    const PAGES: usize = 601;
    /// Where each piece begins in the pages, and how long it is. One is empty. What is between them stays zeros.
    const PIECES: [(usize, usize); 4] = [
        (PAGE - 5, 8),
        (3 * PAGE, 2 * PAGE),
        (0, 0),
        (600 * PAGE + 1, 3),
    ];
    const LEN: usize = 8 + 2 * PAGE + 3;
    let text: Vec<u8> = (0..LEN).map(|n| (n % 251) as u8 + 1).collect();
    // What the program has after so many bytes. A page that isn't there is all zeros.
    let check = |cx: &mut Cx, space: &Ref<Space>, done: usize| {
        let mut want = vec![0; PAGES * PAGE];
        let mut copied = 0;
        for (at, len) in PIECES {
            let now = len.min(done - copied);
            want[at..][..now].copy_from_slice(&text[copied..][..now]);
            copied += now
        }
        Active::with(cx, space, |_, _| {
            for (page, want) in want.chunks(PAGE).enumerate() {
                let mut has = [0; PAGE];
                let at = pages(page as u64, 1).start;
                // SAFETY: a page of ours, and the space is active.
                let left = unsafe { FakeCpu::read_user(has.as_mut_ptr(), at, PAGE) };
                assert!(left == 0 || left == PAGE);
                assert!(has == want, "page {page} after {done} bytes")
            }
        })
    };
    alone("a_copy_in_pieces_goes_on_after_no_memory", || {
        once(16 << 20, |cx| {
            for runs_here in [true, false] {
                let [frames, pieces] = each_refused(cx, |cx, refuse, now| {
                    let space = Active::own(cx).leave();
                    map(cx, &space, Some(pages(0, 1).start), PAGES, WRITE).expect("room");
                    let here = if runs_here {
                        space.clone()
                    } else {
                        Active::own(cx).leave()
                    };
                    let ranges = PIECES.map(|(at, len)| {
                        let at = pages(0, 1).start.get() + at as u64;
                        space_tests::range_of(at, len).expect("in the user half")
                    });
                    let mut copy = Transfer::of_pieces(&space, ranges.into_iter(), LEN);
                    let mut ours = text.clone();
                    let ours = Racy::of(&mut ours);
                    now(cx);
                    let (put, no) = Active::with(cx, &here, |cx, _| {
                        refuse.during(|| copy.put(&mut cx.at, &cx.me, &ours))
                    });
                    if no {
                        assert!(matches!(put, Err(AccessError::NoMemory)));
                        let left = copy.left();
                        check(cx, &space, LEN - left);
                        let rest = ours.part(LEN - left, left).expect("a part");
                        Active::with(cx, &here, |cx, _| copy.put(&mut cx.at, &cx.me, &rest))
                            .expect("now there is memory")
                    } else {
                        assert!(put.is_ok())
                    }
                    assert_eq!(copy.left(), 0);
                    check(cx, &space, LEN);
                    no
                });
                assert!(frames > 4 && pieces > 0, "{frames} frames, {pieces} pieces")
            }
        })
    })
}
/// Nobody has touched this page, nor any near it. So its first touch takes a page, a block of slots and three page tables, and
/// a piece of the heap for the block's place. Whatever is missing, all that came is unused, and goes back.
#[test]
fn a_first_touch_without_memory_changes_nothing() {
    alone("a_first_touch_without_memory_changes_nothing", || {
        once(16 << 20, |cx| {
            let refused = each_refused(cx, |cx, refuse, now| {
                let at = pages(3, 1).start;
                let space = Active::own(cx);
                map(cx, &space, Some(at), 1, WRITE).expect("room");
                now(cx);
                let all = [Count::FrameOut, Count::FrameUnused, Count::FrameBack];
                let count = |what: Count| Fake::counts()[what as usize];
                let before = all.map(count);
                let (wrote, no) = refuse.during(|| shared_tests::write(cx, &space, at, 77));
                cx.drain();
                let after = all.map(count);
                let [out, unused, back] = [0, 1, 2].map(|n| after[n] - before[n]);
                if no {
                    assert!(matches!(wrote, Err(TouchError::NoMemory)));
                    assert_eq!(
                        [unused, back],
                        [out; 2],
                        "all that was taken for it is unused"
                    );
                    shared_tests::write(cx, &space, at, 77).expect("now there is memory");
                } else {
                    assert_eq!([out, unused, back], [5, 0, 0], "a touch with enough memory")
                }
                assert_eq!(shared_tests::glances(at), Some(77));
                no
            });
            assert_eq!(refused, [5, 1], "frames and pieces that were refused");
        })
    })
}
/// Takes all frames and gives back so many, which lie side by side. They come in the order of their numbers.
fn all_but(cx: &mut Cx, free: usize) -> Vec<Counted<Fake>> {
    cx.drain();
    let mut all = all_frames(cx);
    all.sort_by_key(|frame| frame.frame().0);
    drop(all.split_off(all.len() - free));
    cx.drain();
    assert_eq!(memory().frames.free(&mut cx.at.lend()), Pages(free));
    all
}
/// New memory whose first pages are there, so many of them.
fn begun(cx: &mut Cx, there: u64) -> Active {
    let space = Active::own(cx);
    map(cx, &space, Some(pages(0, 1).start), 64, WRITE).expect("room");
    for page in 0..there {
        write(cx, &space, pages(page, 1).start, 1).expect("it may be written");
    }
    space
}
/// As [`touch`], but from the last page to the first. So none comes along with another one, and no fork has to look at any of them.
fn touch_alone(cx: &mut Cx, space: &Space, all: VaRange) {
    for page in (0..all.pages.0).rev() {
        touch(cx, space, range(page_of(all, page), 1))
    }
}
/// How many frames the first touch of this page takes.
fn brings(cx: &mut Cx, space: &Space, page: u64) -> u64 {
    let [before, ..] = left();
    write(cx, space, pages(page, 1).start, 1).expect("there is memory");
    left()[0] - before
}
/// 8 pages lie before this one. So its first touch takes 8 frames, and asks for them once. If a child has the list too, the touch
/// needs one of its own before that. Whatever is missing, nothing has changed. Once there is memory, all 8 come.
#[test]
fn new_pages_without_memory_change_nothing() {
    alone("new_pages_without_memory_change_nothing", || {
        once(16 << 20, |cx| {
            for shared in [false, true] {
                let refused = each_refused(cx, |cx, refuse, now| {
                    let space = begun(cx, 8);
                    let child = shared.then(|| shared_tests::fork(cx, &space));
                    now(cx);
                    let before = left();
                    let at = pages(8, 1).start;
                    let (wrote, no) = refuse.during(|| write(cx, &space, at, 9));
                    cx.drain();
                    if no {
                        assert!(matches!(wrote, Err(TouchError::NoMemory)));
                        assert_eq!(left(), before, "something stayed behind");
                        write(cx, &space, at, 9).expect("now there is memory");
                    }
                    let took = left()[0] - before[0];
                    assert_eq!(took, 8 + u64::from(shared), "pages, and a list");
                    assert_eq!(shared_tests::glances(at), Some(9));
                    drop((child, space));
                    no
                });
                assert_eq!(refused, [1 + usize::from(shared), 0], "shared: {shared}")
            }
        })
    })
}
/// A touch would like 16 new pages, and no two free frames lie side by side. So it gets the page that it needs. Later there are
/// neighbours again.
#[test]
fn new_pages_come_alone_without_neighbours() {
    alone("new_pages_come_alone_without_neighbours", || {
        once(SMALL, |cx| {
            let space = begun(cx, 16);
            let mut others = all_but(cx, 0);
            others.retain(|frame| frame.frame().0.is_multiple_of(2));
            cx.drain();
            assert_eq!(brings(cx, &space, 16), 1, "one page alone");
            drop(others);
            cx.drain();
            assert_eq!(brings(cx, &space, 17), 16, "there are neighbours again")
        })
    })
}
/// A sixteenth of the machine's memory is for those who need a page. So a touch that would like 16 pages brings only as many as there
/// are beyond that, and one if there are none.
#[test]
fn new_pages_leave_the_last_memory_alone() {
    alone("new_pages_leave_the_last_memory_alone", || {
        once(SMALL, |cx| {
            let sixteenth = memory().frames.all().0 / 16;
            for (beyond, wants) in [(16, 16), (15, 8), (2, 2), (1, 1), (0, 1)] {
                let space = begun(cx, 16);
                let others = all_but(cx, sixteenth + beyond);
                let took = brings(cx, &space, 16);
                assert_eq!(took, wants, "little is left: a sixteenth and {beyond}");
                drop((others, space));
                cx.drain()
            }
        })
    })
}
/// A thread has taken 8 frames for one page that it needs and 7 that it would like, and a sixteenth of the memory is left. Then
/// another one touches the same page, and as many others as there are frames: each of them comes. The first thread finds its page
/// there, and before it goes on, all that it took is free. So the next one who needs a page gets it.
#[test]
fn what_a_wish_took_is_there_for_others() {
    static BOTH: Meeting = Meeting::new("somebody uses the last memory in the middle of a touch");
    alone("what_a_wish_took_is_there_for_others", || {
        on(2, SMALL, 0, |cx| {
            let first = (cx.cpu.0 == 0).then(|| {
                let space = begun(cx, 8);
                // Every second page of these will be touched. The first one brings their list and their page table.
                map(cx, &space, Some(pages(512, 1).start), 512, WRITE).expect("room");
                write(cx, &space, pages(512, 1).start, 1).expect("it may be written");
                space.leave()
            });
            let space = Active::new(space_tests::from_the_first(cx, first));
            let sixteenth = memory().frames.all().0 / 16;
            let at = pages(8, 1).start;
            if cx.cpu.0 == 0 {
                let others = all_but(cx, sixteenth + 8);
                let mut both = BOTH.stays(1);
                cx.meet();
                let has_frames = Place::Counts(Count::FrameOut);
                OneEach::during(has_frames, || both.stay(), || write(cx, &space, at, 1))
                    .expect("the other one has brought it");
                let free = memory().frames.free(&mut cx.at.lend());
                assert_eq!(free, Pages(8), "what nobody used is free at once");
                write(cx, &space, pages(20, 1).start, 1).expect("there is memory");
                drop(others)
            } else {
                let mut both = BOTH.comes(1);
                cx.meet();
                both.wait();
                write(cx, &space, at, 2).expect("a page that somebody needs");
                for n in 1..sixteenth as u64 {
                    let at = pages(512 + 2 * n, 1).start;
                    write(cx, &space, at, 1).expect("a page that somebody needs");
                }
                let more = write(cx, &space, pages(30, 1).start, 1);
                assert!(matches!(more, Err(TouchError::NoMemory)), "all is used");
                both.come()
            }
            cx.meet();
            drop(space);
            cx.drain();
            cx.meet();
            if cx.cpu.0 == 0 {
                nothing_is_out(cx, "all that")
            }
            cx.meet()
        })
    })
}
/// A thread has taken 8 frames for one page that it needs and 7 that it would like. Then another one brings that page, and begins a
/// change of rights in two pieces. So the first thread sleeps until that is over, and gives back all 8 before it does.
#[test]
fn whoever_waits_for_a_right_has_no_frames() {
    static BRINGS: Meeting = Meeting::new("a page comes while somebody has frames for it");
    static CHANGES: Meeting = Meeting::new(
        "a touch comes in the first piece of a change of rights, and waits for its end",
    );
    alone("whoever_waits_for_a_right_has_no_frames", || {
        on(2, 16 << 20, 0, |cx| {
            let long = pages(512, 600);
            let first = (cx.cpu.0 == 0).then(|| {
                let space = begun(cx, 8);
                map(cx, &space, Some(long.start), long.pages.0, WRITE).expect("room");
                touch(cx, &space, long);
                protect(cx, &space, pages(512, 512), Some(READ)).expect("it's mapped");
                space.leave()
            });
            let space = Active::new(space_tests::from_the_first(cx, first));
            let at = pages(8, 1).start;
            if cx.cpu.0 == 0 {
                let (mut brings, changes) = (BRINGS.comes(1), RefCell::new(CHANGES.stays(2)));
                brings.wait();
                write(cx, &space, at, 1).expect("it may be written");
                let mut pieces = 0;
                let changes_rights = || {
                    space.change(&mut cx.at, &cx.me, |mapped, at| {
                        mapped.protect(at, &cx.me, long, |part| {
                            pieces += 1;
                            if pieces == 1 {
                                brings.come();
                                changes.borrow_mut().stay()
                            }
                            let (rights, mark) = (Some(WRITE), part.mark);
                            Some(Allowed { rights, mark })
                        })
                    })
                };
                // Between the two pieces. Not before the other one waits for the end of all: it could be slow to get the list, and find
                // that everything is over.
                let mut pauses = 0;
                let first_pause = || {
                    pauses += 1;
                    if pauses == 1 {
                        changes.borrow_mut().stay()
                    }
                };
                at_each_pause(first_pause, changes_rights).expect("it's mapped");
                assert!(pauses >= 1, "a change of rights in one piece")
            } else {
                let (mut brings, mut changes) = (BRINGS.stays(1), CHANGES.comes(2));
                // First it waits for the list. Then it waits for the change.
                let mut out = Vec::new();
                let falls_asleep = || {
                    out.push(left()[0]);
                    changes.wait();
                    changes.come();
                    out.len() == 2
                };
                let has_frames = Place::Counts(Count::FrameOut);
                let done = OneEach::during(
                    has_frames,
                    || brings.stay(),
                    || {
                        OneEach::during_if(Place::FallsAsleep, falls_asleep, || {
                            write(cx, &space, at, 2)
                        })
                    },
                );
                done.expect("the other one has brought it");
                assert_eq!(out[0] - out[1], 8, "it sleeps, and still has frames")
            }
            cx.meet();
            drop(space);
            cx.drain();
            cx.meet();
            if cx.cpu.0 == 0 {
                nothing_is_out(cx, "all that")
            }
            cx.meet()
        })
    })
}
/// Programs ran code in frames that are free again. One of them is now a page that nobody has written to, and that may be run
/// from the start. Whoever runs that finds zeros.
///
/// Which frame a page gets is up to the kernel, and may change with it. So no other frame is free here.
#[test]
fn a_new_page_runs_no_old_code() {
    // More than the first touch needs: a page, a block of slots, three page tables, and what the heap may want.
    const FREE: usize = 16;
    alone("a_new_page_runs_no_old_code", || {
        once(SMALL, |cx| {
            let at = pages(0, 1).start;
            let space = Active::own(cx);
            map(cx, &space, Some(at), 1, RUN).expect("room");
            let mut others: Vec<_> =
                iter::from_fn(|| memory().frames.take(&mut cx.at).ok()).collect();
            let ran = others.split_off(others.len() - FREE);
            for frame in &ran {
                let code = Step::Call([1, 0, 0]).words();
                frame
                    .bytes()
                    .part(0, 24)
                    .expect("in a page")
                    .copy_from(bytes_of(&code));
                FakeCpu::publish_code(frame.frame())
            }
            let old: Vec<_> = ran.iter().map(Counted::frame).collect();
            drop(ran);
            cx.drain();

            space
                .resolve(&mut cx.at, &cx.me, at, Access::Execute)
                .expect("it may be run");
            let new = frame_at(at).expect("it's there");
            assert!(
                old.contains(&new),
                "nobody ran code in {new:?}, so this test shows nothing"
            );
            let (trap, regs) = space_tests::run(at);
            let is_old = matches!(trap, Trap::Syscall { .. }) && regs.call[0] != 0;
            assert!(!is_old, "it runs what was in the frame before: {trap:?}");
            drop(others);
            cx.drain()
        })
    })
}
/// A new code page claimed on the shared-list fast path (`claim_shared`) is published for instruction fetch,
/// so it never runs code that was in the frame before (on one CPU, this verifies that it is published at all).
#[test]
fn a_warm_new_page_runs_no_old_code() {
    // More than the first touch needs: a page, a block of slots, three page tables, and what the heap may want.
    const FREE: usize = 16;
    alone("a_warm_new_page_runs_no_old_code", || {
        once(SMALL, |cx| {
            let (first, at) = (pages(0, 1).start, pages(2, 1).start);
            let space = Active::own(cx);
            map(cx, &space, Some(first), 4, RUN).expect("room");
            space
                .resolve(&mut cx.at, &cx.me, first, Access::Execute)
                .expect("warm");
            let before = OneEach::exclusive_touches();
            let mut others: Vec<_> =
                iter::from_fn(|| memory().frames.take(&mut cx.at).ok()).collect();
            let ran = others.split_off(others.len() - FREE);
            for frame in &ran {
                let code = Step::Call([1, 0, 0]).words();
                frame
                    .bytes()
                    .part(0, 24)
                    .expect("in a page")
                    .copy_from(bytes_of(&code));
                FakeCpu::publish_code(frame.frame())
            }
            let old: Vec<_> = ran.iter().map(Counted::frame).collect();
            drop(ran);
            cx.drain();

            space
                .resolve(&mut cx.at, &cx.me, at, Access::Execute)
                .expect("it may be run");
            assert_eq!(OneEach::exclusive_touches(), before, "not the shared path");
            let new = frame_at(at).expect("it's there");
            assert!(
                old.contains(&new),
                "nobody ran code in {new:?}, so this test shows nothing"
            );
            let (trap, regs) = space_tests::run(at);
            let is_old = matches!(trap, Trap::Syscall { .. }) && regs.call[0] != 0;
            assert!(!is_old, "it runs what was in the frame before: {trap:?}");
            drop(others);
            cx.drain()
        })
    })
}
/// A page with code in it is copied because somebody writes beside that. The copy runs the same code, and not what
/// was in its frame before.
#[test]
fn a_copied_page_runs_its_own_code() {
    alone("a_copied_page_runs_its_own_code", || {
        once(SMALL, |cx| {
            let rights = carrick_arch::Rights {
                write: true,
                execute: true,
            };
            let at = pages(0, 1).start;
            let runs = |n: u64| (Trap::Syscall { imm: 0 }, n);
            for n in 1..=20 {
                let parent = Active::own(cx).leave();
                let child = Active::with(cx, &parent, |cx, space| {
                    map(cx, space, Some(at), 1, WRITE).expect("room");
                    let mut code = bytes_of(&Step::Call([n, 0, 0]).words()).to_vec();
                    space_tests::put(cx, space, at.get(), &mut code).expect("it may be written");
                    protect(cx, space, pages(0, 1), Some(rights)).expect("it's mapped");
                    shared_tests::fork(cx, space)
                });
                for space in [&child, &parent] {
                    Active::with(cx, space, |cx, space| {
                        shared_tests::write(cx, space, va(at.get() + 2000), 1).expect("it may");
                        let (trap, regs) = space_tests::run(at);
                        assert_eq!((trap, regs.call[0]), runs(n), "it runs other code")
                    })
                }
                drop((parent, child));
                cx.drain()
            }
        })
    })
}
/// A child gets the right to run code that it has never touched. It has no entry for the page until it runs there, and
/// no CPU may have the frame's old code by then.
#[test]
fn a_child_runs_code_that_it_never_touched() {
    alone("a_child_runs_code_that_it_never_touched", || {
        once(SMALL, |cx| {
            let at = pages(0, 1).start;
            for n in 1..=20 {
                let parent = Active::own(cx).leave();
                let child = Active::with(cx, &parent, |cx, space| {
                    map(cx, space, Some(at), 1, WRITE).expect("room");
                    let mut code = bytes_of(&Step::Call([n, 0, 0]).words()).to_vec();
                    space_tests::put(cx, space, at.get(), &mut code).expect("it may be written");
                    protect(cx, space, pages(0, 1), None).expect("it's mapped");
                    shared_tests::fork(cx, space)
                });
                Active::with(cx, &child, |cx, space| {
                    protect(cx, space, pages(0, 1), Some(RUN)).expect("it's mapped");
                    let (trap, _) = space_tests::run(at);
                    let Trap::PageFault { va, access } = trap else {
                        panic!("{trap:?}, and a child has no entries at first")
                    };
                    space
                        .resolve(&mut cx.at, &cx.me, va, access)
                        .expect("it may be run");
                    let (trap, regs) = space_tests::run(at);
                    let was = (trap, regs.call[0]);
                    assert_eq!(was, (Trap::Syscall { imm: 0 }, n), "it runs other code")
                });
                drop((parent, child));
                cx.drain()
            }
        })
    })
}
/// Nobody may do anything there, whatever rights it was mapped with. A `resolve` that says yes would send the
/// program back to the same fault for ever.
#[test]
fn a_reserved_page_is_nobodys() {
    alone("a_reserved_page_is_nobodys", || {
        once(SMALL, |cx| {
            let space = Active::own(cx);
            let rights = carrick_arch::Rights {
                write: true,
                execute: true,
            };
            let new = NewMapping {
                rights: Some(rights),
                mark: Mark::default(),
                what: Mapped::Reserved,
            };
            let at = va(SOMEWHERE);
            space_tests::map_at(cx, &space, Some(at), 1, new).expect("room");
            let (trap, _) = space_tests::run(at);
            let access = Access::Execute;
            assert_eq!(trap, Trap::PageFault { va: at, access });
            for access in [Access::Read, Access::Write, access] {
                let may = space.resolve(&mut cx.at, &cx.me, at, access);
                assert!(may.is_err(), "the space says yes to {access:?}")
            }
        })
    })
}
/// Each page has a program of its own. The mapping loses its beginning before the rest may be run, at once or
/// after every right had gone.
#[test]
fn a_cut_mappings_code_is_published() {
    alone("a_cut_mappings_code_is_published", || {
        once(SMALL, |cx| {
            for by_none in [false, true] {
                let space = Active::own(cx);
                map(cx, &space, Some(va(SOMEWHERE)), 8, WRITE).expect("room");
                for page in 0..8 {
                    let words = Step::Call([page + 1, 0, 0]).words();
                    let mut code = bytes_of(&words).to_vec();
                    let at = pages(page, 1).start.get();
                    space_tests::put(cx, &space, at, &mut code).expect("it may be written")
                }
                unmap(cx, &space, pages(0, 1)).expect("room");
                if by_none {
                    protect(cx, &space, pages(1, 7), None).expect("it's mapped")
                }
                protect(cx, &space, pages(1, 7), Some(RUN)).expect("it's mapped");
                for page in 1..8 {
                    let (trap, regs) = space_tests::run(pages(page, 1).start);
                    assert_eq!(
                        (trap, regs.call[0]),
                        (Trap::Syscall { imm: 0 }, page + 1),
                        "a CPU doesn't run what is in page {page}"
                    )
                }
            }
        })
    })
}
/// What the product does, which has no debug assertions. So these need a build without them, and with a mistake in it.
mod product {
    use super::*;

    fn plants(#[cfg(carrick_planted)] mistake: u32) {
        #[cfg(carrick_planted)]
        assert!(carrick_wire::plant(mistake))
    }
    /// It does what it can: whoever forgets a `Shootdown` there still flushes, before any page has a new owner. A checked build stops
    /// instead.
    #[test]
    #[cfg_attr(
        any(debug_assertions, not(carrick_planted)),
        ignore = "it needs --release and --cfg carrick_planted"
    )]
    fn a_dropped_shootdown_still_flushes() {
        alone("product::a_dropped_shootdown_still_flushes", || {
            plants(
                #[cfg(carrick_planted)]
                carrick_mem::mistakes::ShootdownIsDropped,
            );
            on(2, 64 << 20, 1_000, |cx| {
                let row = "an_unmapped_page_is_gone_everywhere";
                assert!(space_tests::row(cx, row));
                memory_tests::check(cx)
            })
        })
    }
    /// It stops before a page table goes in which a page still has its entry.
    #[test]
    #[cfg_attr(
        any(debug_assertions, not(carrick_planted)),
        ignore = "it needs --release and --cfg carrick_planted"
    )]
    fn a_page_table_goes_empty() {
        let why = "PAGE: a page table goes, and something is in it";
        stops("product::a_page_table_goes_empty", why, || {
            plants(
                #[cfg(carrick_planted)]
                carrick_mem::mistakes::ABlockGoesWithItsFirstMapping,
            );
            on(2, 64 << 20, 1, |cx| {
                assert!(space_tests::row(cx, "what_is_gone_costs_nothing"))
            })
        })
    }
}
/// Thousands of others don't make it slow to find a place. It used to go past them all, and that took 5,400
/// times as long as with a given place.
#[test]
fn a_gap_is_found_beside_thousands() {
    const MANY: u64 = 32_000;
    alone("a_gap_is_found_beside_thousands", || {
        once(64 << 20, |cx| {
            let space = Active::own(cx);
            // Every second page is free, and that's too little for two.
            // So many pages below the end of the user half.
            let end = carrick_arch::UserVa::END;
            let place = |below: u64| va(end - below * PAGE as u64);
            let mut take = |at: Option<u64>, pages| {
                let start = Instant::now();
                let at = reserve(cx, &space, at.map(place), pages).expect("room");
                (at, start.elapsed())
            };
            for n in 1..=MANY {
                take(Some(2 * n), 1);
            }
            let mut middle = |given: bool| {
                let mut times: Vec<_> = (0..500)
                    .map(|n| {
                        let below = 2 * MANY + 2 * (n + 1) + if given { 2_000 } else { 0 };
                        let (at, time) = take(given.then_some(below), 2);
                        assert_eq!(at, place(below));
                        time
                    })
                    .collect();
                times.sort_unstable();
                times[times.len() / 2]
            };
            let (chosen, given) = (middle(false), middle(true));
            println!("beside {MANY}: {chosen:?} to find a place, {given:?} with a given one");
            assert!(chosen < 50 * given, "it goes past all the others");
        })
    })
}

/// The pages that a family on several CPUs uses, in three blocks.
const USED: [u64; 12] = [0, 1, 63, 64, 300, 511, 512, 513, 1023, 1024, 1025, 1535];
/// What a relative should have in each of them: whether it may write there, and the byte. Or nothing is mapped.
type Has = [Option<(bool, u8)>; USED.len()];
/// One random step of a relative, `byte` if it writes. Then all of its pages are as they should be. Gives back a child, if that
/// was the step.
fn a_relatives_step(cx: &mut Cx, space: &Space, has: &mut Has, byte: u8) -> Option<Ref<Space>> {
    let (a, b) = (cx.below(USED.len()), cx.below(USED.len()));
    let all = cx.below(5) == 0;
    let some = if all {
        0..=USED.len() - 1
    } else {
        a.min(b)..=a.max(b)
    };
    let (first, last) = (USED[*some.start()], USED[*some.end()]);
    let here = pages(first, (last + 1 - first) as usize);
    let (no_memory, what) = (cx.below(3) == 0, cx.below(16));
    let mut change = |cx: &mut Cx, change: &dyn Fn(&mut Cx) -> Result<(), MapError>, then| {
        let done = if no_memory {
            Refuse::From(0).during(|| change(cx)).0
        } else {
            change(cx)
        };
        match done {
            Ok(()) => has[some.clone()].fill(then),
            Err(e) => assert!(no_memory && e == MapError::NoMemory, "step {what}: {e:?}"),
        }
    };
    let mut child = None;
    match what {
        0 | 1 => {
            let writes = cx.below(5) > 0;
            let rights = if writes { WRITE } else { READ };
            let map =
                |cx: &mut Cx| map(cx, space, Some(here.start), here.pages.0, rights).map(drop);
            change(cx, &map, Some((writes, 0)))
        }
        2 | 3 => change(cx, &|cx| unmap(cx, space, here), None),
        4 | 5 => {
            // A hole in the range refuses it, and what comes before the hole may have changed.
            let writes = cx.below(2) == 0;
            let rights = if writes { WRITE } else { READ };
            if has[some.clone()].iter().all(Option::is_some) {
                match protect(cx, space, here, Some(rights)) {
                    Ok(()) => {
                        let some = has[some].iter_mut().flatten();
                        some.for_each(|(may, _)| *may = writes)
                    }
                    Err(_) => {
                        unmap(cx, space, pages(0, 3 * 512)).expect("room");
                        has.fill(None)
                    }
                }
            }
        }
        6 | 7 => child = Some(shared_tests::fork(cx, space)),
        _ => {
            for _ in 0..1 + cx.below(4) {
                let n = cx.below(USED.len());
                let at = pages(USED[n], 1).start;
                // By the CPU's own copy, or by the kernel's.
                let wrote = if cx.below(2) == 0 {
                    shared_tests::write(cx, space, at, byte).is_ok()
                } else {
                    space_tests::put(cx, space, at.get(), &mut [byte]).is_ok()
                };
                let may = has[n].is_some_and(|(may, _)| may);
                assert_eq!(wrote, may, "a write to page {}", USED[n]);
                if let Some((true, was)) = &mut has[n] {
                    *was = byte
                }
            }
        }
    }
    for (page, has) in USED.into_iter().zip(has) {
        let there = shared_tests::read(cx, space, pages(page, 1).start).ok();
        assert_eq!(
            there.map(|(byte, _)| byte),
            has.map(|(_, byte)| byte),
            "one of a family sees what another wrote: page {page} after step {what}"
        )
    }
    child
}
/// Relatives on four CPUs at once, handed from one to another. Each does anything at all, beside a plain list of what it should
/// have, and often there is no memory. No meeting is arranged: `a_parent_comes_in_at_any_look_of_its_child`
/// does that. So this one notices a planted mistake only now and then, and no list names it.
#[test]
fn a_family_on_several_cpus() {
    static AWAY: Mutex<Vec<(Ref<Space>, Has)>> = Mutex::new(Vec::new());
    const CPUS: u32 = 4;
    const STEPS: u32 = 400;
    fn away<R>(f: impl FnOnce(&mut Vec<(Ref<Space>, Has)>) -> R) -> R {
        f(&mut AWAY.lock().expect("a panic ends the process"))
    }
    alone("a_family_on_several_cpus", || {
        on(CPUS, 64 << 20, 40, |cx| {
            for round in 0..cx.rounds() {
                if cx.cpu.0 == 0 {
                    let first = Active::own(cx);
                    let mut has: Has = [None; USED.len()];
                    let all = pages(0, 3 * 512);
                    map(cx, &first, Some(all.start), all.pages.0, WRITE).expect("room");
                    for (n, page) in USED.into_iter().enumerate() {
                        let byte = n as u8 + 1;
                        let wrote = shared_tests::write(cx, &first, pages(page, 1).start, byte);
                        wrote.expect("it may be written");
                        has[n] = Some((true, byte))
                    }
                    for _ in 1..CPUS {
                        let child = shared_tests::fork(cx, &first);
                        away(|all| all.push((child, has)))
                    }
                    away(|all| all.push((first.leave(), has)))
                }
                cx.drain();
                cx.meet();
                let mut mine = vec![away(Vec::pop).expect("one for each")];
                cx.meet();
                for _ in 0..STEPS {
                    if mine.is_empty() {
                        mine.extend(away(Vec::pop))
                    }
                    if mine.is_empty() {
                        break;
                    }
                    let (space, mut has) = mine.swap_remove(cx.below(mine.len()));
                    let byte = (cx.below(250) + 1) as u8;
                    let child = Active::with(cx, &space, |cx, space| {
                        a_relatives_step(cx, space, &mut has, byte)
                    });
                    if let Some(child) = child {
                        // One that finds no room ends here.
                        let _ended = away(|all| {
                            let has_room = all.len() < 6;
                            if has_room {
                                all.push((child, has));
                                return None;
                            }
                            Some(child)
                        });
                    }
                    // Some end, some go to another CPU, and somebody else's comes here.
                    match cx.below(8) {
                        0 => drop(space),
                        1 | 2 => {
                            let n = cx.below(6);
                            mine.push(away(|all| {
                                all.push((space, has));
                                all.swap_remove(n % all.len())
                            }))
                        }
                        _ => mine.push((space, has)),
                    }
                    if mine.len() < 3 && cx.below(4) == 0 {
                        mine.extend(away(Vec::pop))
                    }
                    cx.drain()
                }
                drop(mine);
                cx.drain();
                cx.meet();
                if cx.cpu.0 == 0 {
                    drop(away(mem::take))
                }
                cx.drain();
                cx.meet();
                let frames = out(Count::FrameOut, Count::FrameBack);
                let pieces = out(Count::PieceOut, Count::PieceBack);
                assert_eq!(
                    (frames, pieces),
                    (0, 0),
                    "something of a family stayed behind after round {round}"
                );
                cx.meet();
                cx.round_done()
            }
        })
    })
}
/// A child has a list that its parent has too, and finds no memory at one of its requests. At each of the
/// kernel's looks before and after that, the parent does something with the same list, on another CPU. What was refused has
/// changed nothing, it can be done afterwards, and neither has what the other one did.
///
/// `childs` is what the child does. Each has a test of its own, called `name`, with a limit of its own: all six one after the other took
/// more than half of it on a busy machine (#5176).
fn a_parent_comes_in(name: &str, childs: Does) {
    use Does::{Ends, Forks, MapsOver, Opens, Touches, UnmapsAll, UnmapsOne, Writes};
    static ASKED: Mutex<Option<(Does, Option<Ref<Space>>)>> = Mutex::new(None);
    static TURN: Turns = Turns::new();
    fn asked<R>(f: impl FnOnce(&mut Option<(Does, Option<Ref<Space>>)>) -> R) -> R {
        f(&mut ASKED.lock().expect("a panic ends the process"))
    }
    /// Whether it was done. If not, there was no memory.
    fn tries(
        cx: &mut Cx,
        space: &Ref<Space>,
        does: Does,
        byte: u8,
        refuse: Refuse,
    ) -> (bool, bool) {
        let first = |n: u64| pages(n, 1).start;
        Active::with(cx, space, |cx, space| {
            let of_map = |done: Result<(), MapError>| match done {
                Ok(()) => true,
                Err(MapError::NoMemory) => false,
                Err(e) => panic!("{does:?}: {e:?}"),
            };
            let of_write = |done: Result<u64, TouchError>| match done {
                Ok(_) => true,
                Err(TouchError::NoMemory) => false,
                Err(e) => panic!("{does:?}: {e:?}"),
            };
            refuse.during(|| match does {
                Writes(n) => of_write(shared_tests::write(cx, space, first(n), byte)),
                UnmapsOne(n) => of_map(unmap(cx, space, pages(n, 1))),
                UnmapsAll => of_map(unmap(cx, space, pages(0, 3))),
                MapsOver(n) => of_map(map(cx, space, Some(first(n)), 1, WRITE).map(drop)),
                Opens(n) => {
                    let both = [None, Some(WRITE)];
                    let done = both.map(|rights| of_map(protect(cx, space, pages(0, 3), rights)));
                    assert_eq!(done, [true; 2], "a change of all rights cuts nothing");
                    of_write(shared_tests::write(cx, space, first(n), byte))
                }
                Touches => of_write(shared_tests::write(cx, space, place_of(byte), byte)),
                Forks => match space.duplicate(&mut cx.at, &cx.me, |_| Goes::Too) {
                    Ok(_) => true,
                    Err(NoFork::NoMemory) => false,
                    Err(NoFork::TooMany) => unreachable!("there is no limit"),
                    Err(NoFork::Killed(_)) => panic!("nobody kills anybody here"),
                },
                Ends => unreachable!("an end wants no memory"),
            })
        })
    }
    fn has(cx: &mut Cx, space: &Ref<Space>) -> [Option<u8>; 3] {
        Active::with(cx, space, |cx, space| {
            [0, 1, 2].map(|page| byte(cx, space, page))
        })
    }
    alone(name, || {
        on(2, 16 << 20, 0, |cx| {
            if cx.cpu.0 == 1 {
                while TURN.is_the_parents() {
                    let (does, space) = asked(Option::take).expect("it was asked");
                    let left = does.does(cx, space.expect("it hasn't ended"), 2);
                    asked(|asked| *asked = Some((does, left)));
                    TURN.goes_to(Turn::Childs)
                }
                return;
            }
            let (mut tried, mut met, mut refused, mut spared, mut most) = (0, 0, 0, 0, 0);
            for parents in [
                Writes(0),
                Writes(1),
                UnmapsOne(1),
                UnmapsAll,
                MapsOver(1),
                Opens(0),
                Touches,
                Forks,
                Ends,
            ] {
                for refuse in [Refuse::Only, Refuse::From] {
                    for k in 0.. {
                        // Whether any of these was refused. If not, the child wants no more than `k`.
                        let mut any = false;
                        for n in 0.. {
                            tried += 1;
                            let name = format!(
                                "{parents:?} at look {n} of a child that {childs:?}, {:?}",
                                refuse(k)
                            );
                            cx.drain();
                            let before = left();
                            let parent = Active::own(cx).leave();
                            let mut shared = None;
                            let child = Active::with(cx, &parent, |cx, space| {
                                map(cx, space, Some(pages(0, 1).start), 3, WRITE).expect("room");
                                for page in 0..3 {
                                    shared_tests::write(cx, space, pages(page, 1).start, 1)
                                        .expect("it may be written");
                                }
                                shared = share_behind(cx, space, [parents, childs]);
                                shared_tests::fork(cx, space)
                            });
                            assert_eq!(has(cx, &child), [Some(1); 3]);
                            asked(|asked| *asked = Some((parents, Some(parent))));
                            let came = Rc::new(Cell::new(None));
                            let comes = {
                                let came = came.clone();
                                move || {
                                    let may = may_wait(shared);
                                    came.set(Some(may));
                                    if may {
                                        TURN.parents()
                                    }
                                }
                            };
                            let ((done, no), _) =
                                at_look(n, comes, || tries(cx, &child, childs, 3, refuse(k)));
                            assert!(
                                done || no,
                                "it says there is no memory, and nobody refused any: {name}"
                            );
                            // Only an unmap does without what it's refused. Whoever does anything else hears of it.
                            if no {
                                let unmaps = matches!(childs, UnmapsOne(_));
                                assert_eq!(done, unmaps, "whether it's done all the same: {name}")
                            }
                            any |= no;
                            refused += u32::from(!done);
                            spared += u32::from(no && done);
                            met += u32::from(came.get() == Some(true));
                            let want = if done { childs.leaves(3) } else { [Some(1); 3] };
                            assert_eq!(
                                has(cx, &child),
                                want,
                                "what the child has, done: {done}: {name}"
                            );
                            if came.get() != Some(true) {
                                TURN.parents()
                            }
                            let parent = asked(Option::take).and_then(|(_, space)| space);
                            let its = |cx: &mut Cx| parent.as_ref().map(|parent| has(cx, parent));
                            let theirs = parent.as_ref().map(|_| parents.leaves(2));
                            assert_eq!(its(cx), theirs, "what the parent has: {name}");
                            if !done {
                                let again = tries(cx, &child, childs, 3, Refuse::Only(u32::MAX));
                                assert_eq!(again, (true, false), "now there is memory: {name}")
                            }
                            assert_eq!(
                                has(cx, &child),
                                childs.leaves(3),
                                "what the child has in the end: {name}"
                            );
                            assert_eq!(its(cx), theirs, "what the parent has in the end: {name}");
                            for space in [Some(&child), parent.as_ref()].into_iter().flatten() {
                                both_find(cx, space, [parents, childs], &name)
                            }
                            assert_eq!(finding(cx), Ok(()), "{name}");
                            drop((child, parent));
                            cx.drain();
                            assert_eq!(left(), before, "something stayed behind: {name}");
                            if came.get().is_none() {
                                break;
                            }
                        }
                        if !any {
                            assert!(
                                k > 0,
                                "{parents:?}: a child that {childs:?} wants no memory"
                            );
                            break;
                        }
                        most = most.max(k + 1)
                    }
                }
            }
            TURN.goes_to(Turn::Over);
            println!(
                "a child that {childs:?} asks for up to {most} frames: {tried} orders, met {met}, refused {refused}, refused and done all \
                 the same {spared}"
            );
            assert!(met > 100, "it came only {met} times")
        })
    })
}
#[test]
fn a_parent_comes_in_while_its_child_finds_no_memory_to_write() {
    a_parent_comes_in(
        "a_parent_comes_in_while_its_child_finds_no_memory_to_write",
        Does::Writes(1),
    )
}
#[test]
fn a_parent_comes_in_while_its_child_finds_no_memory_to_unmap() {
    a_parent_comes_in(
        "a_parent_comes_in_while_its_child_finds_no_memory_to_unmap",
        Does::UnmapsOne(1),
    )
}
#[test]
fn a_parent_comes_in_while_its_child_finds_no_memory_to_map_over() {
    a_parent_comes_in(
        "a_parent_comes_in_while_its_child_finds_no_memory_to_map_over",
        Does::MapsOver(1),
    )
}
#[test]
fn a_parent_comes_in_while_its_child_finds_no_memory_to_open() {
    a_parent_comes_in(
        "a_parent_comes_in_while_its_child_finds_no_memory_to_open",
        Does::Opens(1),
    )
}
#[test]
fn a_parent_comes_in_while_its_child_finds_no_memory_to_touch() {
    a_parent_comes_in(
        "a_parent_comes_in_while_its_child_finds_no_memory_to_touch",
        Does::Touches,
    )
}
#[test]
fn a_parent_comes_in_while_its_child_finds_no_memory_to_fork() {
    a_parent_comes_in(
        "a_parent_comes_in_while_its_child_finds_no_memory_to_fork",
        Does::Forks,
    )
}

/// Each request for memory of a child's first touch is refused in turn. Then no entry is there and no frame has stayed, and the next
/// read goes as if nothing had been.
#[test]
fn a_childs_first_read_without_memory() {
    alone("a_childs_first_read_without_memory", || {
        once(16 << 20, |cx| {
            let all = pages(512, 512);
            let parent = Active::own(cx);
            map(cx, &parent, Some(all.start), 512, WRITE).expect("room");
            for n in 0..512 {
                shared_tests::write(cx, &parent, pages(512 + n, 1).start, n as u8 | 1).expect("w");
            }
            let parent = parent.leave();
            let count = || {
                (0..512)
                    .filter(|n| shared_tests::glances(pages(512 + n, 1).start).is_some())
                    .count()
            };
            let mut refusals = 0;
            for access in [Access::Read, Access::Write] {
                for kind in [Refuse::Only, Refuse::From] {
                    for n in 0.. {
                        let child = Active::new(shared_tests::fork(cx, &parent));
                        cx.drain();
                        let before = left();
                        let (done, no) =
                            kind(n).during(|| child.resolve(&mut cx.at, &cx.me, all.start, access));
                        cx.drain();
                        if no {
                            refusals += 1;
                            assert!(matches!(done, Err(TouchError::NoMemory)), "{done:?}");
                            assert_eq!(left(), before, "refused {n}");
                            assert_eq!(count(), 0, "entries, refused {n}");
                        } else {
                            done.expect("has all");
                        }
                        for p in 0..512 {
                            let (byte, faults) =
                                shared_tests::read(cx, &child, pages(512 + p, 1).start).expect("r");
                            assert_eq!(byte, p as u8 | 1);
                            let first = if no {
                                0
                            } else if matches!(access, Access::Write) {
                                1
                            } else {
                                512
                            };
                            assert_eq!(faults, u64::from(p == first), "page {p} {no} {access:?}");
                        }
                        drop(child);
                        cx.drain();
                        if !no {
                            break;
                        }
                    }
                }
            }
            assert!(refusals > 0, "nothing was refused");
            drop(parent);
            cx.drain();
        })
    })
}
/// Two threads each of a parent and its child, all in the same pages: they read, write, fork, unmap, and take rights away and give
/// them back. Nobody ever sees what the other side has written, nor a page that may not be touched, and what may only be read stays.
#[test]
fn two_threads_each_in_the_same_pages() {
    const ALL: usize = 576;
    /// Always there and never writable, and never touchable.
    const ONLY_READ: usize = 500;
    const CLOSED: usize = 505;
    const HOLE: usize = 510;
    const OPS: usize = 300;
    const ROUNDS: u32 = 8;
    alone("two_threads_each_in_the_same_pages", || {
        on(4, 64 << 20, ROUNDS, |cx| {
            let at = |page: usize| pages(512 + page as u64, 1).start;
            for round in 0..cx.rounds() {
                let made = (cx.cpu.0 == 0).then(|| {
                    let parent = Active::own(cx);
                    map(cx, &parent, Some(at(0)), ALL, WRITE).expect("room");
                    for page in 0..ALL {
                        shared_tests::write(cx, &parent, at(page), 1).expect("w");
                    }
                    protect(cx, &parent, range(at(ONLY_READ), 5), Some(READ)).expect("p");
                    protect(cx, &parent, range(at(CLOSED), 5), None).expect("p");
                    unmap(cx, &parent, range(at(HOLE), 2)).expect("u");
                    let parent = parent.leave();
                    let child = Active::with(cx, &parent, shared_tests::fork);
                    (parent, child)
                });
                let (parent, child) = made.unzip();
                let parent = space_tests::from_the_first(cx, parent);
                let child = space_tests::from_the_first(cx, child);
                let is_child = cx.cpu.0 >= 2;
                let changes = cx.cpu.0 % 2 == 1;
                let tag = if is_child { 0x80 } else { 0x40 };
                let space = if is_child { &child } else { &parent };
                let right = |byte: u8, page: usize| {
                    byte <= 1
                        || byte & 0xc0 == tag
                        || panic!("round {round}: page {page} has {byte:#x} on CPU with {tag:#x}")
                };
                cx.meet();
                for _ in 0..OPS {
                    let page = loop {
                        let page = cx.below(ALL);
                        if !(ONLY_READ..HOLE + 2).contains(&page) {
                            break page;
                        }
                    };
                    let what = cx.below(16);
                    let fresh = Active::with(cx, space, |cx, space| {
                        match what {
                            0..=5 => {
                                if let Ok((byte, _)) = shared_tests::read(cx, space, at(page)) {
                                    right(byte, page);
                                }
                            }
                            6..=8 => {
                                let byte = tag | cx.below(64) as u8;
                                let _ = shared_tests::write(cx, space, at(page), byte);
                            }
                            9 => {
                                let n = cx.below(5);
                                shared_tests::read(cx, space, at(ONLY_READ + n)).expect("r");
                                for n in 0..5 {
                                    let was = shared_tests::glances(at(ONLY_READ + n));
                                    assert!(was.is_none_or(|was| was == 1), "only read: {was:?}");
                                    assert!(
                                        !shared_tests::dares(at(ONLY_READ + n), 0xff),
                                        "written"
                                    );
                                    assert_eq!(
                                        shared_tests::glances(at(CLOSED + n)),
                                        None,
                                        "closed"
                                    );
                                }
                                for n in 0..2 {
                                    assert_eq!(shared_tests::glances(at(HOLE + n)), None, "a hole");
                                }
                            }
                            10 | 11 => return Some(shared_tests::fork(cx, space)),
                            _ if changes => {
                                let first = cx.below(ONLY_READ - 1);
                                let n = 1 + cx.below((ONLY_READ - first).min(130));
                                let part = range(at(first), n);
                                match what {
                                    12 => {
                                        unmap(cx, space, part).expect("u");
                                        for p in first..first + n {
                                            assert_eq!(
                                                shared_tests::glances(at(p)),
                                                None,
                                                "unmapped"
                                            );
                                        }
                                        map(cx, space, Some(at(first)), n, WRITE).expect("room");
                                    }
                                    13 => {
                                        protect(cx, space, part, None).expect("p");
                                        for p in first..first + n {
                                            assert_eq!(
                                                shared_tests::glances(at(p)),
                                                None,
                                                "closed"
                                            );
                                        }
                                        protect(cx, space, part, Some(WRITE)).expect("p");
                                    }
                                    _ => {
                                        protect(cx, space, part, Some(READ)).expect("p");
                                        let look = |cx: &mut Cx| {
                                            let all: Vec<u8> = (first..first + n)
                                                .map(|p| {
                                                    shared_tests::read(cx, space, at(p))
                                                        .expect("r")
                                                        .0
                                                })
                                                .collect();
                                            for p in first..first + n {
                                                assert!(
                                                    !shared_tests::dares(at(p), 0xff),
                                                    "a page to read was written"
                                                );
                                            }
                                            all
                                        };
                                        let one = look(cx);
                                        let two = look(cx);
                                        assert_eq!(one, two, "it changes, and nobody may write");
                                        protect(cx, space, part, Some(WRITE)).expect("p");
                                    }
                                }
                            }
                            _ => {
                                for p in (0..ONLY_READ).step_by(7) {
                                    if let Some(byte) = shared_tests::glances(at(p)) {
                                        right(byte, p);
                                    }
                                }
                            }
                        }
                        None
                    });
                    if let Some(fresh) = fresh {
                        Active::with(cx, &fresh, |cx, space| {
                            let first = cx.below(400);
                            let mut had = [0; 8];
                            for (n, had) in had.iter_mut().enumerate() {
                                let Ok((byte, _)) = shared_tests::read(cx, space, at(first + n))
                                else {
                                    continue;
                                };
                                right(byte, first + n);
                                *had = byte;
                            }
                            for (n, had) in had.into_iter().enumerate() {
                                let Ok((byte, _)) = shared_tests::read(cx, space, at(first + n))
                                else {
                                    continue;
                                };
                                assert_eq!(byte, had, "a grandchild sees what comes later");
                                if n % 2 == 0
                                    && shared_tests::write(cx, space, at(first + n), 0xc0).is_ok()
                                {
                                    assert_eq!(shared_tests::glances(at(first + n)), Some(0xc0));
                                }
                            }
                        });
                        drop(fresh);
                        cx.drain();
                    }
                }
                drop((parent, child));
                cx.drain();
                cx.meet();
                cx.drain();
                cx.meet();
                let left = out(Count::FrameOut, Count::FrameBack);
                assert_eq!(left, 0, "a frame stayed behind in round {round}");
                cx.meet();
                cx.round_done()
            }
        });
    })
}

/// CPU 1 needs memory for a page, and there is none. But others have some on the way back, and wait at a certain moment.
struct Needs {
    begins: AtomicU32,
    /// 0 until it has an answer. Then 1 if it has its page, and 2 if there was no memory.
    answer: AtomicU32,
}
impl Needs {
    const fn new() -> Needs {
        Needs {
            begins: AtomicU32::new(0),
            answer: AtomicU32::new(0),
        }
    }
    /// All that CPU 1 does: so many tries, each with a page of its own. It has the tables for them already, so it needs one frame. No two
    /// of the pages are neighbours, or one would bring the next.
    fn touches(&self, cx: &mut Cx, tries: u32) {
        let space = Active::own(cx);
        let (first, all) = (va(SOMEWHERE), 1 + 2 * tries as usize);
        map(cx, &space, Some(first), all, WRITE).expect("room");
        touch(cx, &space, pages(0, 1));
        cx.drain();
        cx.meet();
        for page in 1..=u64::from(tries) {
            while self.begins.swap(0, Acquire) == 0 {
                thread::yield_now()
            }
            let page = pages(2 * page, 1).start;
            let done = space.resolve(&mut cx.at, &cx.me, page, Access::Write);
            let answer = match done {
                Ok(_) => 1,
                Err(TouchError::NoMemory) => 2,
                Err(why) => panic!("{why:?}"),
            };
            // As before it goes back to its program.
            cx.drain();
            self.answer.store(answer, Release)
        }
        cx.meet();
        drop(space);
        cx.drain();
        cx.meet()
    }
    /// CPU 1 begins, and this returns once it has an answer or sleeps. Nothing wakes it by chance.
    fn begin(&self) {
        self.answer.store(0, Relaxed);
        self.begins.store(1, Release);
        while self.answer.load(Acquire) == 0 && !FakeCpu::sleeps(CpuId(1)) {
            thread::yield_now()
        }
    }
    /// Once CPU 1 has it.
    fn answer(&self) -> u32 {
        let begin = Instant::now();
        loop {
            match self.answer.load(Acquire) {
                0 => {}
                answer => return answer,
            }
            assert!(
                begin.elapsed().as_secs() < 60,
                "CPU 1 waits, and nothing is on its way that it could wait for"
            );
            thread::yield_now()
        }
    }
}
/// All that is free, for as long as somebody has this. It leaves the spaces alone, with all that came along there.
fn all_frames(cx: &mut Cx) -> Vec<Counted<Fake>> {
    cx.drain();
    let next = || {
        let is_there = memory().frames.free(&mut cx.at.lend()) > Pages(0);
        is_there.then(|| memory().frames.take(&mut cx.at).expect("it's free"))
    };
    iter::from_fn(next).collect()
}
/// A space with so many pages, on no CPU.
fn large(cx: &mut Cx, n: usize) -> Ref<Space> {
    let space = Active::own(cx);
    // Page by page, so that none comes along with another one. For such pages, whoever finds no memory waits for this space's list, and
    // not for what the CPUs give back.
    for page in 0..n as u64 {
        let page = pages(page, 1);
        map(cx, &space, Some(page.start), 1, WRITE).expect("room");
        touch(cx, &space, page)
    }
    space.leave()
}
/// CPU 0 has all memory, and gives a space of 300 pages back in this way.
fn waits_for(name: &str, gives: impl Fn(&mut Cx, Ref<Space>, &dyn Fn()) + Sync) {
    alone(name, || {
        static NEEDS: Needs = Needs::new();
        on(2, 16 << 20, 0, |cx| {
            if cx.cpu.0 == 1 {
                return NEEDS.touches(cx, 1);
            }
            let space = large(cx, 300);
            cx.meet();
            let all = all_frames(cx);
            gives(cx, space, &|| NEEDS.begin());
            cx.drain();
            assert_eq!(NEEDS.answer(), 1, "no memory, and some was on its way back");
            drop(all);
            cx.drain();
            cx.meet();
            cx.meet();
            nothing_is_out(cx, name)
        })
    })
}
/// `munmap` of a large mapping. Its pages are on the CPU's list, some of them for as long as the call takes.
#[test]
fn a_touch_waits_for_an_unmap() {
    waits_for("a_touch_waits_for_an_unmap", |cx, space, begin| {
        let nth = Cell::new(0);
        let middle = || {
            nth.set(nth.get() + 1);
            if nth.get() == 100 {
                begin()
            }
            nth.get() == 100
        };
        let unmaps = || unmap(cx, &space, pages(0, 300)).expect("it needs no memory");
        OneEach::during_if(Place::Counts(Count::FrameBack), middle, unmaps)
    })
}
/// The end of a process. Nothing but its space is on the list so far, and none of its pages.
#[test]
fn a_touch_waits_for_a_space_that_ends() {
    waits_for("a_touch_waits_for_a_space_that_ends", |_, space, begin| {
        drop(space);
        begin()
    })
}
/// The same a little later: the space has gone, and its pages go.
#[test]
fn a_touch_waits_for_the_pages_of_a_space() {
    waits_for(
        "a_touch_waits_for_the_pages_of_a_space",
        |cx, space, begin| {
            drop(space);
            OneEach::during(Place::Counts(Count::FrameBack), begin, || cx.drain())
        },
    )
}
/// A program and its child have one list for their pages, and the program makes one of its own. Meanwhile the child ends. So the old
/// list goes at the copy, after a look at each of its places. No page goes with it, and no flush came before it. So only whoever
/// drops the list can say that something is on its way.
#[test]
fn a_touch_waits_for_a_list_that_goes_at_a_copy() {
    static NEEDS: Needs = Needs::new();
    static STEPS: Steps = Steps::new();
    static CHILD: Mutex<Option<Ref<Space>>> = Mutex::new(None);
    let name = "a_touch_waits_for_a_list_that_goes_at_a_copy";
    let test = |cx: &mut Cx| {
        if cx.cpu.0 == 1 {
            return NEEDS.touches(cx, 1);
        }
        if cx.cpu.0 == 2 {
            cx.meet();
            STEPS.after(1);
            let child = CHILD.lock().expect("nobody panicked").take();
            drop(child.expect("the parent has made one"));
            // What the child had alone is free then, and CPU 1 mustn't find that.
            let all = all_frames(cx);
            STEPS.does(1, || ());
            STEPS.after(3);
            drop(all)
        } else {
            let space = large(cx, 300);
            *CHILD.lock().expect("nobody panicked") = Some(shared_tests::fork(cx, &space));
            cx.meet();
            let mut all = all_frames(cx);
            // One is for the new list, and one for the page.
            all.truncate(all.len() - 2);
            cx.drain();
            let child_ends = || {
                STEPS.does(0, || ());
                STEPS.after(2)
            };
            let write = || space.resolve(&mut cx.at, &cx.me, pages(0, 1).start, Access::Write);
            let goes = || OneEach::during(Place::Counts(Count::FrameBack), || NEEDS.begin(), write);
            let done = OneEach::during(Place::Counts(Count::ListCopied), child_ends, goes);
            done.expect("it has the memory");
            cx.drain();
            let answer = NEEDS.answer();
            assert_eq!(answer, 1, "no memory, and a list was on its way back");
            STEPS.does(2, || ());
            drop((space, all))
        }
        cx.drain();
        cx.meet();
        cx.meet();
        if cx.cpu.0 == 0 {
            nothing_is_out(cx, name)
        }
    };
    alone(name, || on(3, 16 << 20, 0, test))
}
/// Something of its own is on the way back, and nobody else does anything. It gives that back itself, and doesn't sleep for ever.
#[test]
fn a_touch_waits_for_its_own_cpu() {
    alone("a_touch_waits_for_its_own_cpu", || {
        on(1, 16 << 20, 0, |cx| {
            let space = large(cx, 300);
            let all = all_frames(cx);
            drop(space);
            let frame = memory().frames.take(&mut cx.at);
            assert!(frame.is_ok(), "no memory, and some was on its own list");
            drop((frame, all));
            cx.drain();
            nothing_is_out(cx, "a take")
        })
    })
}
/// The same for a piece of the heap. There is no frame that could be cut, but a piece is on its way.
#[test]
fn a_piece_waits_for_its_own_cpu() {
    alone("a_piece_waits_for_its_own_cpu", || {
        on(1, 16 << 20, 0, |cx| {
            // It cuts a page, so there are pieces.
            let first = Bytes::<Fake>::new(&mut cx.at, &[0; 64]).expect("room");
            let all = all_frames(cx);
            let mut pieces: Vec<Bytes<Fake>> =
                iter::from_fn(|| Bytes::new(&mut cx.at, &[0; 64]).ok()).collect();
            assert!(pieces.pop().is_some(), "no piece was spare");
            let piece = Bytes::<Fake>::new(&mut cx.at, &[0; 64]);
            assert!(piece.is_ok(), "no memory, and a piece was on its own list");
            drop((piece, pieces, all, first));
            cx.drain();
            nothing_is_out(cx, "a piece")
        })
    })
}
/// CPU 0 has all memory and CPU 2 nothing, and CPU 1 finds none. Whoever is there brings about the steps of a test in their order.
/// The space of CPU 0 has so many pages that an unmap of all but the last one gives way twice, and then goes on.
struct Three {
    needs: Needs,
    step: Steps,
}
impl Three {
    const PAGES: usize = 2 * 512 + 2;
    /// `first` is what CPU 0 does, and `third` what CPU 2 does. Each gets a small object, whose end brings no frame.
    fn run(
        &'static self,
        name: &str,
        tries: u32,
        first: impl Fn(&mut Cx, Ref<Space>, Bytes<Fake>) + Sync,
        third: impl Fn(&mut Cx, Bytes<Fake>) + Sync,
    ) {
        alone(name, || {
            on(3, 16 << 20, 0, |cx| {
                if cx.cpu.0 == 1 {
                    return self.needs.touches(cx, tries);
                }
                // The other one keeps the page of the heap.
                let [small, stays] =
                    [(); 2].map(|()| Bytes::new(&mut cx.at, &[0; 64]).expect("room"));
                if cx.cpu.0 == 0 {
                    let space = large(cx, Three::PAGES);
                    cx.meet();
                    let all = all_frames(cx);
                    self.step.does(0, || ());
                    first(cx, space, small);
                    self.needs.answer();
                    drop(all)
                } else {
                    cx.meet();
                    third(cx, small)
                }
                drop(stays);
                cx.drain();
                cx.meet();
                cx.meet();
                if cx.cpu.0 == 0 {
                    nothing_is_out(cx, name)
                }
            })
        })
    }
}
/// Whoever finds no memory waits for all that have something on their lists then. The first one is done, and nothing came of it.
#[test]
fn a_touch_waits_for_each_cpu() {
    static THREE: Three = Three {
        needs: Needs::new(),
        step: Steps::new(),
    };
    let first = |cx: &mut Cx, space, _small| {
        THREE.step.does(1, || drop(space));
        THREE.step.does(3, || THREE.needs.begin());
        THREE.step.does(5, || cx.drain());
        let answer = THREE.needs.answer();
        assert_eq!(answer, 1, "no memory, and a second CPU still had some")
    };
    let third = |cx: &mut Cx, small| {
        THREE.step.does(2, || drop(small));
        THREE.step.does(4, || cx.drain())
    };
    THREE.run("a_touch_waits_for_each_cpu", 1, first, third)
}
/// But it doesn't wait for anybody who comes later. On a busy machine there is always one, so it might wait for ever.
#[test]
fn a_touch_waits_for_nobody_who_comes_later() {
    static THREE: Three = Three {
        needs: Needs::new(),
        step: Steps::new(),
    };
    let first = |cx: &mut Cx, space, small| {
        THREE.step.does(1, || drop(small));
        THREE.step.does(2, || THREE.needs.begin());
        THREE.step.does(4, || cx.drain());
        let answer = THREE.needs.answer();
        assert_eq!(answer, 2, "nothing came back, so there is no memory");
        THREE.step.does(5, || drop(space))
    };
    let third = |cx: &mut Cx, small| {
        THREE.step.does(3, || drop(small));
        THREE.step.after(6);
        cx.drain()
    };
    THREE.run("a_touch_waits_for_nobody_who_comes_later", 1, first, third)
}
/// The first touch finds no memory, and by then CPU 2 has something on its list. That is what others would wait for now. The second
/// touch comes later than that, and so does what CPU 0 gives back. So it waits for more than CPU 2.
#[test]
fn a_touch_waits_for_who_came_after_the_last_one() {
    static THREE: Three = Three {
        needs: Needs::new(),
        step: Steps::new(),
    };
    let first = |cx: &mut Cx, space, small| {
        THREE.step.does(1, || drop(small));
        THREE.step.does(2, || THREE.needs.begin());
        THREE.step.does(4, || cx.drain());
        assert_eq!(THREE.needs.answer(), 2, "nothing has come back");
        THREE.step.does(5, || drop(space));
        THREE.step.does(6, || THREE.needs.begin());
        THREE.step.does(8, || cx.drain());
        assert_eq!(
            THREE.needs.answer(),
            1,
            "no memory, and a CPU had some that the last touch didn't wait for"
        )
    };
    let third = |cx: &mut Cx, small| {
        THREE.step.does(3, || drop(small));
        THREE.step.does(7, || cx.drain())
    };
    let name = "a_touch_waits_for_who_came_after_the_last_one";
    THREE.run(name, 2, first, third)
}
/// An unmap gives way in the middle, and somebody stands in line for memory. That one has a page at the next pause, and doesn't wait for
/// the end of the unmap. It comes when pages have just been taken out, and none of them is on the CPU's list yet: once before the first
/// pause and once before the second. In between CPU 2 takes all that has come back, and the CPU of the unmap has nothing on its way.
///
/// Two blocks go whole, and the place of each in the heap says already that memory is coming. Behind the second pause a single page
/// goes, of a block that stays. For that one only the unmap itself can say so, and it has to say so again.
#[test]
fn whoever_is_in_line_has_a_page_at_the_next_pause() {
    static THREE: Three = Three {
        needs: Needs::new(),
        step: Steps::new(),
    };
    const PAUSES: u32 = 2;
    const WISHES: u32 = PAUSES + 1;
    let first = |cx: &mut Cx, space: Ref<Space>, _small| {
        let (pauses, begun) = (Cell::new(0), Cell::new(0));
        let middle = || {
            if begun.get() == pauses.get() && begun.get() < WISHES {
                begun.set(begun.get() + 1);
                THREE.needs.begin()
            }
            false
        };
        let pause = || {
            let nth = pauses.get() + 1;
            pauses.set(nth);
            let answer = THREE.needs.answer();
            assert_eq!(
                answer, 1,
                "no memory at pause {nth}, and some was on its way back"
            );
            THREE.step.does(2 * nth - 1, || ());
            THREE.step.after(2 * nth + 1)
        };
        let done = at_each_pause(pause, || {
            let unmaps = || unmap(cx, &space, pages(0, Three::PAGES - 1));
            Fake::during_if(Place::Counts(Count::Flush), middle, unmaps)
        });
        assert_eq!((done, pauses.get(), begun.get()), (Ok(()), PAUSES, WISHES));
        cx.drain();
        assert_eq!(
            THREE.needs.answer(),
            1,
            "no memory behind the last pause, and a page was on its way back"
        );
        THREE.step.does(2 * PAUSES + 1, || ())
    };
    let third = |cx: &mut Cx, _small| {
        let mut has = vec![];
        for nth in 1..=PAUSES {
            THREE.step.does(2 * nth, || has.extend(all_frames(cx)));
        }
        // Or the last wish would get one of these.
        THREE.step.after(2 * PAUSES + 2)
    };
    let name = "whoever_is_in_line_has_a_page_at_the_next_pause";
    THREE.run(name, WISHES, first, third)
}
/// The steps of a test that several CPUs do, in their order.
struct Steps(AtomicU32);
impl Steps {
    const fn new() -> Steps {
        Steps(AtomicU32::new(0))
    }
    /// Returns once `n` steps are done.
    fn after(&self, n: u32) {
        self.wait(|| self.0.load(Acquire) >= n)
    }
    /// It's the next step.
    fn does(&self, n: u32, step: impl FnOnce()) {
        self.after(n);
        step();
        self.0.store(n + 1, Release)
    }
    /// Returns once these CPUs sleep, or `n` steps are done: then somebody went on who should have slept.
    fn sleep(&self, cpus: &[u32], n: u32) {
        let sleep = || cpus.iter().all(|&cpu| FakeCpu::sleeps(CpuId(cpu)));
        self.wait(|| sleep() || self.0.load(Acquire) >= n)
    }
    fn wait(&self, done: impl Fn() -> bool) {
        let begin = Instant::now();
        while !done() {
            // Later than whoever waits for an answer: that one says more.
            let late = begin.elapsed().as_secs() >= 100;
            assert!(!late, "somebody waits for ever, after {:?}", self.0);
            thread::yield_now()
        }
    }
}
/// What each CPU has in a test of the line. Nothing is free. What it doesn't give back stays until all are done.
struct Drops {
    /// Its end brings one frame.
    frame: Option<Counted<Fake>>,
    /// Its end brings none.
    small: Option<Bytes<Fake>>,
}
/// Each CPU does `test`, and CPU 0 has all other memory meanwhile.
fn in_line(name: &str, cpus: u32, test: impl Fn(&mut Cx, &mut Drops) + Sync) {
    alone(name, || {
        on(cpus, 16 << 20, 0, |cx| {
            // One of them keeps the page of the heap.
            let [small, stays] = [(); 2].map(|()| Bytes::new(&mut cx.at, &[0; 64]).expect("room"));
            let frame = memory().frames.take(&mut cx.at).expect("room");
            cx.drain();
            cx.meet();
            let all = (cx.cpu.0 == 0).then(|| all_frames(cx));
            cx.meet();
            let mut has = Drops {
                frame: Some(frame),
                small: Some(small),
            };
            test(cx, &mut has);
            cx.meet();
            drop((has, all, stays));
            cx.drain();
            cx.meet();
            if cx.cpu.0 == 0 {
                nothing_is_out(cx, name)
            }
            cx.meet()
        })
    })
}
fn take(cx: &mut Cx) -> Option<Counted<Fake>> {
    memory().frames.take(&mut cx.at).ok()
}
/// CPU 1 finds no frame. Before it's in line, whoever had something on its list then is done, and somebody else drops a frame. So
/// only what it sees as it gets in line counts.
#[test]
fn whoever_gets_in_line_looks_again() {
    static STEPS: Steps = Steps::new();
    in_line("whoever_gets_in_line_looks_again", 3, |cx, has| {
        match cx.cpu.0 {
            0 => {
                STEPS.does(0, || has.small = None);
                STEPS.does(2, || cx.drain());
            }
            1 => {
                STEPS.after(1);
                // It has just let go of the lock under which it found none.
                let gap = || {
                    STEPS.does(1, || ());
                    STEPS.after(4)
                };
                let frame = OneEach::during(Place::Opens, gap, || take(cx));
                STEPS.does(4, || ());
                assert!(frame.is_some(), "no memory, and a frame was on its way")
            }
            _ => {
                STEPS.does(3, || has.frame = None);
                STEPS.sleep(&[1], 5);
                cx.drain()
            }
        }
    })
}
/// Two stand in line. The first is refused, because the CPU that it waited for had no frame. By then another one had dropped some, so
/// the next in line isn't refused with it.
#[test]
fn the_next_in_line_is_not_refused_too() {
    static STEPS: Steps = Steps::new();
    in_line(
        "the_next_in_line_is_not_refused_too",
        4,
        |cx, has| match cx.cpu.0 {
            0 => {
                STEPS.does(0, || has.small = None);
                STEPS.does(2, || cx.drain());
            }
            1 => {
                STEPS.after(1);
                assert!(take(cx).is_none(), "it waits for who comes later")
            }
            2 => {
                STEPS.after(1);
                STEPS.sleep(&[1], 9);
                let frame = take(cx);
                assert!(frame.is_some(), "the next in line was refused as well")
            }
            _ => {
                STEPS.after(1);
                STEPS.sleep(&[1, 2], 9);
                STEPS.does(1, || has.frame = None);
                STEPS.does(3, || cx.drain());
            }
        },
    )
}
/// The first in line wants two neighbours, and the next one a single frame. A single frame comes back. The first one is refused, and
/// the frame is the next one's. Whoever comes then doesn't pass them.
///
/// CPU 3 comes last. Before it's in line, or has passed it, CPU 0 gives nothing back, so nobody in line has an answer. So if CPU 3 has a
/// frame before CPU 0 has begun with that, it has passed the line. If it gets one later, CPU 2 was refused, and says so itself. CPU 2 waits
/// with its answer, and keeps its frame, until CPU 3 has said what it got, or that one might get the same frame. CPU 1 waits for nobody.
#[test]
fn a_long_run_holds_nobody_up() {
    static STEPS: Steps = Steps::new();
    static GIVES_BACK: AtomicBool = AtomicBool::new(false);
    in_line("a_long_run_holds_nobody_up", 4, |cx, has| {
        match cx.cpu.0 {
            0 => {
                STEPS.does(0, || has.small = None);
                STEPS.after(3);
                STEPS.sleep(&[3], 4);
                GIVES_BACK.store(true, Release);
                cx.drain()
            }
            1 => {
                STEPS.after(1);
                let two = Array::<u64, Fake>::new().reserve(&mut cx.at, PAGE / 4);
                assert_eq!(two, Err(TakeError::NoMemory), "there were no neighbours")
            }
            2 => {
                STEPS.after(1);
                STEPS.sleep(&[1], 9);
                let frame = take(cx);
                STEPS.after(4);
                assert!(frame.is_some(), "refused, because the first was too long")
            }
            _ => {
                STEPS.after(1);
                STEPS.sleep(&[1, 2], 9);
                // It's free from here on, and the first in line has no use for it.
                STEPS.does(1, || has.frame = None);
                STEPS.does(2, || cx.drain());
                let late = take(cx);
                let was_in_line = GIVES_BACK.load(Acquire);
                assert!(late.is_none() || was_in_line, "somebody passed the line");
                STEPS.does(3, || ());
                assert!(late.is_none(), "the last in line has the next one's frame")
            }
        }
    })
}
/// CPUs 1 to 3 stand in line, and the first two are killed there. Both leave it before any frame is there, and hear that they were killed, not
/// that there is no memory. So one frame is enough for the third.
#[test]
fn a_kill_holds_the_line_up_for_nobody() {
    static STEPS: Steps = Steps::new();
    static WHO: [AtomicPtr<Word<Fake>>; 2] = [const { AtomicPtr::new(null_mut()) }; 2];
    static GIVES: Mutex<Vec<Counted<Fake>>> = Mutex::new(Vec::new());
    in_line("a_kill_holds_the_line_up_for_nobody", 4, |cx, has| {
        let cpu = cx.cpu.0;
        if cpu == 0 {
            STEPS.does(3, || has.small = None);
            STEPS.sleep(&[1, 2, 3], 9);
            for who in &WHO {
                // SAFETY: a leaked one, stored before its CPU slept.
                unsafe { &*who.load(Acquire) }.kill(&mut cx.at)
            }
            STEPS.after(6);
            drop(GIVES.lock().expect("nobody panicked").pop());
            cx.drain();
            STEPS.after(7);
            GIVES.lock().expect("nobody panicked").clear();
            cx.drain()
        } else {
            let killed = WHO.get(cpu as usize - 1);
            if let Some(who) = killed {
                who.store(std::ptr::from_ref(cx.me.word()).cast_mut(), Release)
            }
            STEPS.does(cpu - 1, || {
                GIVES
                    .lock()
                    .expect("nobody panicked")
                    .extend(has.frame.take())
            });
            STEPS.after(4);
            (1..cpu).for_each(|before| STEPS.sleep(&[before], 9));
            let got = memory().frames.take(&mut cx.at);
            match killed {
                Some(_) => {
                    let left = matches!(got, Err(TakeError::Killed(_)));
                    STEPS.does(3 + cpu, || {
                        assert!(left, "CPU {cpu} was killed in line: {:?}", got.map(drop))
                    })
                }
                None => {
                    assert!(got.is_ok(), "CPU {cpu} was in line, and has none");
                    STEPS.does(6, || ())
                }
            }
        }
    })
}
/// CPU 1 is the first in line, and has noted that only CPU 0 gives something. Then CPU 3 has a frame on its list, and CPU 1 is killed. CPU 2 is
/// the first now, and notes anew who gives. CPU 0 brings nothing, and CPU 2 isn't refused: it waits for CPU 3, and gets that frame.
#[test]
fn the_next_in_line_notes_anew_who_gives() {
    static STEPS: Steps = Steps::new();
    static WHO: AtomicPtr<Word<Fake>> = AtomicPtr::new(null_mut());
    in_line("the_next_in_line_notes_anew_who_gives", 4, |cx, has| {
        match cx.cpu.0 {
            0 => {
                STEPS.does(0, || has.small = None);
                STEPS.after(3);
                // SAFETY: a leaked one, stored before its CPU slept.
                unsafe { &*WHO.load(Acquire) }.kill(&mut cx.at);
                STEPS.does(4, || cx.drain())
            }
            1 => {
                WHO.store(std::ptr::from_ref(cx.me.word()).cast_mut(), Release);
                STEPS.does(1, || ());
                let got = memory().frames.take(&mut cx.at);
                let left = matches!(got, Err(TakeError::Killed(_)));
                assert!(left, "it was killed in line: {:?}", got.map(drop));
                STEPS.does(3, || ())
            }
            2 => {
                STEPS.after(2);
                STEPS.sleep(&[1], 9);
                let got = take(cx);
                let what = "the next one was refused, and a frame was on its way";
                assert!(got.is_some(), "{what}")
            }
            _ => {
                STEPS.after(2);
                STEPS.sleep(&[1, 2], 9);
                // Only now is it on this CPU's list. The first had noted before that who gives.
                STEPS.does(2, || has.frame = None);
                STEPS.after(5);
                cx.drain()
            }
        }
    })
}
/// An unmap has taken its pages out, and waits until all CPUs have flushed. None of them is on its list yet. One page stays, and so
/// does the block that they are in. Otherwise the block's place in the heap would go before the flush, and that says it too.
#[test]
fn a_touch_waits_for_the_flush_of_an_unmap() {
    waits_for(
        "a_touch_waits_for_the_flush_of_an_unmap",
        |cx, space, begin| {
            let unmaps = || unmap(cx, &space, pages(0, 299)).expect("it needs no memory");
            OneEach::during(Place::Counts(Count::Flush), begin, unmaps)
        },
    )
}
/// Whoever has just unmapped something wants memory before it has given that back. Then it does so first, and doesn't wait for itself.
/// And once there is nothing left, it hears so.
#[test]
fn whoever_unmaps_waits_for_nobody_else() {
    alone("whoever_unmaps_waits_for_nobody_else", || {
        on(1, 16 << 20, 0, |cx| {
            let [mine, ours] = [(); 2].map(|()| {
                let space = Active::own(cx);
                map(cx, &space, Some(va(SOMEWHERE)), 1, WRITE).expect("room");
                touch(cx, &space, pages(0, 1));
                space.leave()
            });
            let child = shared_tests::fork(cx, &ours);
            let mut all = all_frames(cx);
            let unmaps = |cx: &mut Cx, space| {
                Active::with(cx, space, |cx, space| unmap(cx, space, pages(0, 1)))
                    .expect("it needs no memory")
            };
            unmaps(cx, &mine);
            let first = take(cx);
            assert!(first.is_some(), "no memory, and it had just unmapped some");
            all.extend(first);
            all.extend(iter::from_fn(|| take(cx)));
            // The child has this page too, so only the page tables come back.
            unmaps(cx, &ours);
            all.extend(iter::from_fn(|| take(cx)));
            drop((child, ours, mine, all));
            cx.drain();
            nothing_is_out(cx, "an unmap")
        })
    })
}
/// So many CPUs have at most so many frames each, and there is one for each of them. So nobody is ever refused, in whatever order
/// they come. Each lets go of them all, and only gives them back when it has to wait, or now and then.
fn enough_for_all(name: &str, cpus: u32, each: usize) {
    let rounds = if cfg!(miri) { 20 } else { 80_000 / cpus };
    alone(name, || {
        on(cpus, 16 << 20, 0, |cx| {
            let mut has = Vec::new();
            for _ in 0..each {
                has.push(take(cx).expect("room"))
            }
            cx.meet();
            let all = (cx.cpu.0 == 0).then(|| all_frames(cx));
            cx.meet();
            for round in 0..rounds {
                has.clear();
                if cx.below(4) == 0 {
                    cx.drain()
                }
                while has.len() < each {
                    let frame = take(cx);
                    has.push(frame.unwrap_or_else(|| panic!("no memory in round {round}")))
                }
            }
            // The others may still wait for what this one has dropped.
            cx.drain();
            cx.meet();
            drop((has, all));
            cx.drain();
            cx.meet();
            if cx.cpu.0 == 0 {
                nothing_is_out(cx, name)
            }
            cx.meet()
        })
    })
}
#[test]
fn enough_for_4_cpus() {
    enough_for_all("enough_for_4_cpus", 4, 5)
}
#[test]
fn enough_for_8_cpus() {
    enough_for_all("enough_for_8_cpus", 8, 1)
}
#[test]
fn enough_for_16_cpus() {
    enough_for_all("enough_for_16_cpus", 16, 2)
}
/// There is less than all of them want. Some are refused, and nobody waits for ever.
#[test]
fn too_little_for_16_cpus() {
    let name = "too_little_for_16_cpus";
    let rounds = if cfg!(miri) { 10 } else { 5_000 };
    alone(name, || {
        on(16, 16 << 20, 0, |cx| {
            let own = (cx.cpu.0 < 5).then(|| take(cx).expect("room"));
            cx.meet();
            let all = (cx.cpu.0 == 0).then(|| all_frames(cx));
            cx.meet();
            drop(own);
            for _ in 0..rounds {
                let has = [(); 2].map(|()| take(cx));
                drop(has);
                if cx.below(4) == 0 {
                    cx.drain()
                }
            }
            cx.drain();
            cx.meet();
            drop(all);
            cx.drain();
            cx.meet();
            if cx.cpu.0 == 0 {
                nothing_is_out(cx, name)
            }
            cx.meet()
        })
    })
}
/// A whole write across a page edge checks the first page before it makes the second one ready: if the first is missing
/// or read-only, the second stays untouched and tight memory still answers Fault rather than NoMemory.
#[test]
fn a_whole_write_checks_the_first_page_first() {
    alone("a_whole_write_checks_the_first_page_first", || {
        once(16 << 20, |cx| {
            let space = Active::own(cx);
            let page0 = pages(1, 1).start;
            let page1 = pages(2, 1).start;
            map(cx, &space, Some(page1), 1, WRITE).expect("room");
            let straddle = range_of(page1.get() - 2, 4).expect("straddles a page edge");
            let mut word = [1u8, 2, 3, 4];
            for (kind, map_first) in [("unmapped", false), ("read-only", true)] {
                if map_first {
                    map(cx, &space, Some(page0), 1, READ).expect("room");
                }
                let (oom, _) = Refuse::From(0).during(|| {
                    let mut to = Transfer::new(&space, straddle);
                    to.put_whole(&mut cx.at, &cx.me, &Racy::of(&mut word))
                });
                assert!(
                    matches!(oom, Err(AccessError::Fault { done: 0 })),
                    "{kind} first page under no memory: got {oom:?}"
                );
                let before = out(Count::FrameOut, Count::FrameBack);
                let mut to = Transfer::new(&space, straddle);
                let got = to.put_whole(&mut cx.at, &cx.me, &Racy::of(&mut word));
                let after = out(Count::FrameOut, Count::FrameBack);
                assert!(
                    matches!(got, Err(AccessError::Fault { done: 0 })),
                    "{kind} first page with memory: got {got:?}"
                );
                assert_eq!(
                    after, before,
                    "{kind} first page must not touch the second page"
                );
            }
        })
    })
}
/// CPU 1 is inside its shared hold just before reading the leaf entry; CPU 0 claims the slot and
/// writes the entry (`Release`) meanwhile. Only the kernel's own atomics order the two, so under
/// Miri a `Relaxed` load in `Tables::look` can see the entry before its slot (`ALookLoadsEntryRelaxed`).
#[test]
fn an_entry_is_seen_before_its_place() {
    static IN: AtomicU32 = AtomicU32::new(0);
    static DONE: AtomicU32 = AtomicU32::new(0);
    fn wait(for_what: &AtomicU32, n: u32) {
        while for_what.load(Relaxed) < n {
            thread::yield_now()
        }
    }
    alone("an_entry_is_seen_before_its_place", || {
        on(2, 64 << 20, 1, |cx| {
            let space = Active::shared(cx);
            let at = 1 << 21;
            let page = |n: u32| va(at + 2 * u64::from(n) * PAGE as u64);
            let goes = |cx: &mut Cx, n| {
                space
                    .resolve(&mut cx.at, &cx.me, page(n), Access::Write)
                    .expect("it may be written")
            };
            if cx.cpu.0 == 0 {
                map(cx, &space, Some(page(0)), 500, WRITE).expect("room");
                goes(cx, 0);
            }
            cx.meet();
            for n in 1..40_u32 {
                if cx.cpu.0 == 0 {
                    wait(&IN, n);
                    goes(cx, n);
                    DONE.store(n, Relaxed)
                } else {
                    // Three looks lead down to the last table, and the fourth finds the entry in it.
                    let stay = move || {
                        IN.store(n, Relaxed);
                        wait(&DONE, n)
                    };
                    at_look(3, stay, || goes(cx, n));
                }
                cx.meet();
            }
            drop(space);
            cx.drain();
            cx.meet();
            cx.round_done()
        })
    })
}
/// CPU 0 resolves a warm empty page on the shared-list path; CPU 1 (with the same space active)
/// reads the page directly through the CPU without faulting. Without `publish_entries()` on the
/// shared path (`ASharedTouchForgetsPublish`), the fake CPU refuses the unpublished entry.
#[test]
fn a_shared_touch_publishes_its_entry_to_another_cpu() {
    alone("a_shared_touch_publishes_its_entry_to_another_cpu", || {
        on(2, 64 << 20, 1, |cx| {
            let space = Active::shared(cx);
            let at = 1 << 21;
            let page = |n: u64| va(at + 2 * n * PAGE as u64);
            if cx.cpu.0 == 0 {
                map(cx, &space, Some(page(0)), 32, WRITE).expect("room");
                space
                    .resolve(&mut cx.at, &cx.me, page(0), Access::Write)
                    .expect("warm");
            }
            cx.meet();
            for n in 1..=4_u64 {
                if cx.cpu.0 == 0 {
                    space
                        .resolve(&mut cx.at, &cx.me, page(n), Access::Write)
                        .expect("shared touch");
                }
                cx.meet();
                if cx.cpu.0 == 1 {
                    // Entering a program is a barrier for CPU 1, so any entry published by CPU 0
                    // must be visible to CPU 1's direct read.
                    assert_eq!(
                        shared_tests::glances(page(n)),
                        Some(0),
                        "another CPU didn't see the published entry at page {n}"
                    );
                }
                cx.meet();
            }
            drop(space);
            cx.drain();
            cx.meet();
            cx.round_done()
        })
    })
}
/// No mistake: regression guard ensuring a child's first read (4 holds), subsequent write (2 holds),
/// and COW write (4 holds) take no extra spinlock holds from the shared-list fast path and pay zero
/// spinlock holds for uncontended `RwMutex` turns.
#[test]
fn a_childs_read_takes_no_extra_holds() {
    alone("a_childs_read_takes_no_extra_holds", || {
        on(1, 64 << 20, 1, |cx| {
            let space = Active::own(cx);
            map(cx, &space, Some(va(1 << 21)), 1024, WRITE).expect("room");
            write(cx, &space, va(1 << 21), 1).expect("w");
            write(cx, &space, va(2 << 21), 1).expect("w");
            let child = shared_tests::fork(cx, &space);
            for (name, access, at, want) in [
                ("first read", Access::Read, 1 << 21, 4),
                ("then a write", Access::Write, 1 << 21, 2),
                ("a write that has to copy", Access::Write, 2 << 21, 4),
            ] {
                let (_, holds) = OneEach::holds_of(|| {
                    child
                        .resolve(&mut cx.at, &cx.me, va(at), access)
                        .expect("ok")
                });
                assert_eq!(holds, want, "spinlock holds for {name}");
            }
            drop(child);
            drop(space);
            cx.drain();
            cx.round_done()
        })
    })
}
/// When one thread takes `LayoutLock::write` for a cold block, other threads touching warm pages
/// wait as readers and never become writers. With `N` cold blocks, exclusive fault holds stay at `N`
/// (with `ABusyListMakesAWriter`, the waiting threads become writers and exceed the bound).
#[test]
fn a_busy_list_makes_no_extra_writers() {
    static PAUSED: AtomicU32 = AtomicU32::new(0);
    static RELEASE: AtomicU32 = AtomicU32::new(0);
    alone("a_busy_list_makes_no_extra_writers", || {
        on(4, 64 << 20, 1, |cx| {
            const BLOCK: u64 = 1 << 21;
            let space = Active::shared(cx);
            // Block 0 is warmed for CPUs 1..3; blocks 1..=4 are cold blocks for CPU 0.
            let warm_page =
                |cpu: u32, i: u64| va(BLOCK + ((u64::from(cpu) * 64 + i * 2) * PAGE as u64));
            let cold_page = |b: u64| va((2 + b) * BLOCK);
            if cx.cpu.0 == 0 {
                map(cx, &space, Some(va(BLOCK)), 512 * 5, WRITE).expect("room");
                space
                    .resolve(&mut cx.at, &cx.me, va(BLOCK), Access::Write)
                    .expect("warm block 0");
            }
            cx.meet();
            let before = OneEach::exclusive_touches();
            cx.meet();
            const COLD: u64 = 4;
            for b in 0..COLD {
                let target = (b as u32 + 1) * 3;
                if cx.cpu.0 == 0 {
                    // Hold `LayoutLock::write` on a cold block until CPUs 1..3 have arrived at the lock.
                    let mut paused = false;
                    let stay = || {
                        if !paused {
                            paused = true;
                            PAUSED.store(b as u32 + 1, Release);
                            while RELEASE.load(Acquire) < target {
                                thread::yield_now();
                            }
                        }
                    };
                    let done = OneEach::during(Place::ExclusiveTouch, stay, || {
                        space.resolve(&mut cx.at, &cx.me, cold_page(b), Access::Write)
                    });
                    assert!(done.is_ok(), "cold block {b}");
                    assert!(
                        paused,
                        "CPU 0 never entered ExclusiveTouch on cold block {b}"
                    );
                } else {
                    while PAUSED.load(Acquire) < b as u32 + 1 {
                        thread::yield_now();
                    }
                    // Signal CPU 0 once we are queued on `LayoutLock`.
                    let mut signaled = false;
                    let on_wait = || {
                        if !signaled {
                            signaled = true;
                            RELEASE.fetch_add(1, Release);
                        }
                    };
                    OneEach::during(Place::FallsAsleep, on_wait, || {
                        space
                            .resolve(
                                &mut cx.at,
                                &cx.me,
                                warm_page(cx.cpu.0, b + 1),
                                Access::Write,
                            )
                            .expect("warm page")
                    });
                    assert!(signaled, "CPU {} never waited on LayoutLock", cx.cpu.0);
                }
                cx.meet();
            }
            if cx.cpu.0 == 0 {
                let exclusive = OneEach::exclusive_touches() - before;
                assert!(
                    exclusive <= COLD,
                    "exclusive holds in fault path: {exclusive} for {COLD} cold blocks"
                );
            }
            drop(space);
            cx.drain();
            cx.meet();
            cx.round_done()
        })
    })
}
/// On a read-only mapping whose block's list is shared after a fork, `repair_shared` must not claim
/// a new page into the shared list: it takes the exclusive path to break the list first.
#[test]
fn a_shared_touch_never_claims_in_a_shared_list() {
    alone("a_shared_touch_never_claims_in_a_shared_list", || {
        on(1, 64 << 20, 1, |cx| {
            let space = Active::own(cx);
            map(cx, &space, Some(pages(0, 1).start), 4, READ).expect("room");
            space
                .resolve(&mut cx.at, &cx.me, pages(0, 1).start, Access::Read)
                .expect("warm");
            let child = shared_tests::fork(cx, &space);
            let before = OneEach::exclusive_touches();
            space
                .resolve(&mut cx.at, &cx.me, pages(2, 1).start, Access::Read)
                .expect("read after fork");
            assert!(
                OneEach::exclusive_touches() > before,
                "shared touch claimed into a shared list"
            );
            drop(child);
            drop(space);
            cx.drain();
            cx.round_done()
        })
    })
}
/// A brand-new mapping in an already-warm, open block must still take the exclusive path on its first
/// touch so `layout.first_touch` marks `mapping.is_touched = true`.
#[test]
fn a_shared_touch_never_skips_first_touch() {
    alone("a_shared_touch_never_skips_first_touch", || {
        on(1, 64 << 20, 1, |cx| {
            let space = Active::own(cx);
            map(cx, &space, Some(pages(0, 1).start), 2, WRITE).expect("warm mapping");
            space
                .resolve(&mut cx.at, &cx.me, pages(0, 1).start, Access::Write)
                .expect("warm block 0");
            // Different rights so this stays a separate, untouched mapping inside the same 2 MiB block.
            let second = pages(4, 2);
            map(cx, &space, Some(second.start), 2, READ).expect("untouched mapping");
            assert!(
                !space_tests::first_in(cx, &space, second)
                    .expect("mapped")
                    .is_touched,
                "second mapping begins untouched"
            );
            space
                .resolve(&mut cx.at, &cx.me, second.start, Access::Read)
                .expect("first touch");
            assert!(
                space_tests::first_in(cx, &space, second)
                    .expect("mapped")
                    .is_touched,
                "a first touch on a warm block must mark the mapping touched"
            );
            drop(space);
            cx.drain();
            cx.round_done()
        })
    })
}

/// Every used frame handed out through a CPU's [`carrick_mem::Pocket`] must still arrive zeroed,
/// checking every single byte both from `Frames::take` and from a mapped user page.
#[test]
fn pocket_used_pages_are_zeroed() {
    alone("pocket_used_pages_are_zeroed", || {
        on(1, 2 << 20, 1, |cx| {
            let frames = &OneEach::memory().frames;
            // Dirty every free frame so zero untouched frames remain anywhere.
            let mut all = Vec::new();
            while let Ok(frame) = frames.take(&mut cx.at) {
                let mut dirty = [0xABu8; PAGE];
                frame.bytes().copy_from(&dirty);
                dirty.fill(0);
                all.push(frame);
            }
            drop(all);
            cx.drain();

            OneEach::set_pocket_limit(Pages(8));
            let mut taken = Vec::new();
            for _ in 0..8 {
                let frame = frames.take(&mut cx.at).expect("frame from pocket");
                let mut seen = [0x55u8; PAGE];
                frame.bytes().copy_to(&mut seen);
                assert!(
                    seen.iter().all(|&byte| byte == 0),
                    "a used page handed out through a pocket was not zeroed"
                );
                taken.push(frame);
            }
            // Verify the pocket actually held frames after the refill and cleared cleanly.
            frames.empty_pocket(&mut cx.at.lend());
            drop(taken);
            cx.drain();

            // Also verify a single mapped user page fulfilled through a pocket refill.
            let space = Active::own(cx);
            let target = pages(0, 1);
            map(cx, &space, Some(target.start), 1, WRITE).expect("mapped");
            space
                .resolve(&mut cx.at, &cx.me, target.start, Access::Read)
                .expect("fault via pocket");
            let mut user_bytes = [0x55u8; PAGE];
            Transfer::new(
                &space,
                range_of(target.start.get(), PAGE).expect("user range"),
            )
            .get(&mut cx.at, &cx.me, &Racy::of(&mut user_bytes))
            .expect("read mapped page");
            assert!(
                user_bytes.iter().all(|&byte| byte == 0),
                "a mapped used page fulfilled through a pocket was not zeroed"
            );

            frames.empty_pocket(&mut cx.at.lend());
            OneEach::set_pocket_limit(Pages(0));
            drop(space);
            cx.drain();
            cx.round_done()
        })
    })
}

/// A page that comes back stays with its CPU: whoever takes one next there has it, zeroed, and the table agrees with what is out.
///
/// What it costs: no hold of a lock to take one that is there, and none for one that comes back. Only a full pocket needs one for each half of
/// itself.
#[test]
fn a_page_comes_back_into_a_pocket() {
    alone("a_page_comes_back_into_a_pocket", || {
        once(8 << 20, |cx| {
            let frames = &OneEach::memory().frames;
            let take = |cx: &mut Cx| frames.take(&mut cx.at).expect("there is memory");
            OneEach::set_pocket_limit(Pages(8));
            // Seven more came along with it.
            let page = take(cx);
            page.bytes().copy_from(&[0xAB; PAGE]);
            let was = page.frame();
            let back = |cx: &mut Cx, pages: Vec<_>| {
                let ((), holds) = OneEach::holds_of(|| {
                    drop(pages);
                    cx.drain()
                });
                holds
            };
            assert_eq!(back(cx, vec![page]), 0, "holds for a page that comes back");
            assert_eq!(finding(cx), Ok(()), "with a page back in the pocket");
            let (page, holds) = OneEach::holds_of(|| take(cx));
            assert_eq!(holds, 0, "holds to take a page that is there");
            assert_eq!(
                page.frame(),
                was,
                "another page than the one that came back"
            );
            let mut seen = [0x55; PAGE];
            page.bytes().copy_to(&mut seen);
            assert_eq!(seen, [0; PAGE], "somebody else's bytes");
            let (more, holds) = OneEach::holds_of(|| (0..6).map(|_| take(cx)).collect());
            assert_eq!(holds, 0, "holds to take six that are there");
            assert_eq!(back(cx, more), 0, "holds for six pages that come back");
            // Seven are in it again. The other seven take a refill.
            let more: Vec<_> = (0..14).map(|_| take(cx)).collect();
            assert_eq!(finding(cx), Ok(()), "with 15 pages out");
            // The pocket has one, and eight have room. So the next one finds it full, and so does each fourth one after that.
            assert_eq!(back(cx, more), 2, "holds for 14 pages that come back");
            assert_eq!(finding(cx), Ok(()), "after a full pocket");
            frames.empty_pocket(&mut cx.at.lend());
            OneEach::set_pocket_limit(Pages(0));
            drop(page);
            nothing_is_out(cx, "pages in a pocket")
        })
    })
}

/// A refill takes pages that somebody has had, side by side or not. Otherwise a machine whose free pages lie one by one goes on to new memory each
/// time, and its host has to find memory for all of that.
#[test]
fn a_refill_takes_used_pages_first() {
    alone("a_refill_takes_used_pages_first", || {
        once(8 << 20, |cx| {
            let frames = &OneEach::memory().frames;
            let take = |cx: &mut Cx| frames.take(&mut cx.at).expect("there is memory");
            let mut pages: Vec<_> = (0..24).map(|_| Some(take(cx))).collect();
            let gone: Vec<_> = pages
                .iter_mut()
                .step_by(2)
                .filter_map(Option::take)
                .collect();
            let was: Vec<_> = gone.iter().map(|page| page.frame()).collect();
            drop(gone);
            cx.drain();
            OneEach::set_pocket_limit(Pages(8));
            let (eight, holds) = OneEach::holds_of(|| (0..8).map(|_| take(cx)).collect::<Vec<_>>());
            let used = (eight.iter()).filter(|page| was.contains(&page.frame()));
            assert_eq!(used.count(), 8, "pages that somebody has had");
            assert_eq!(holds, 1, "holds for eight that aren't neighbours");
            assert_eq!(finding(cx), Ok(()), "after such a refill");
            drop((eight, pages));
            cx.drain();
            frames.empty_pocket(&mut cx.at.lend());
            OneEach::set_pocket_limit(Pages(0));
            nothing_is_out(cx, "pages in a pocket")
        })
    })
}

/// The holds that move the most free pages count what they do, as each other hold does, and each step of it. There is a refill of 32 pages that lie one by
/// one, which looks at several lists for each page. There is the end of that pocket, where no page has a free neighbour, and of one where all have.
#[test]
fn a_hold_that_moves_free_pages_is_short() {
    const MANY: usize = 32;
    alone("a_hold_that_moves_free_pages_is_short", || {
        once(8 << 20, |cx| {
            let frames = &OneEach::memory().frames;
            let take = |cx: &mut Cx| frames.take(&mut cx.at).expect("there is memory");
            let mut pages: Vec<_> = (0..4 * MANY).map(|_| Some(take(cx))).collect();
            drop(
                pages
                    .iter_mut()
                    .step_by(2)
                    .map(Option::take)
                    .collect::<Vec<_>>(),
            );
            cx.drain();
            OneEach::set_pocket_limit(Pages(MANY));
            let (page, fills) = OneEach::longest_hold(|| take(cx));
            let ends =
                |cx: &mut Cx| OneEach::longest_hold(|| frames.empty_pocket(&mut cx.at.lend())).1;
            let alone = ends(cx);
            // Now all the memory is in one piece, and what a refill brings is side by side.
            OneEach::set_pocket_limit(Pages(0));
            drop((page, pages));
            cx.drain();
            OneEach::set_pocket_limit(Pages(MANY));
            let page = take(cx);
            let joined = ends(cx);
            for (steps, want, what) in [
                (fills, 825, "fills a pocket"),
                (alone, 31, "empties a pocket"),
                (joined, 57, "empties a pocket of neighbours"),
            ] {
                assert_eq!(steps, want, "steps in a hold that {what}");
                assert!(steps < STEPS_IN_ONE_HOLD.into(), "{what}: far too many")
            }
            OneEach::set_pocket_limit(Pages(0));
            drop(page);
            nothing_is_out(cx, "pages in a pocket")
        })
    })
}

/// Memory is nearly short, so a refill brings two pages. One goes to whoever wants it. The other one stays with the CPU, and whoever finds no memory
/// has to know that.
#[test]
fn a_refill_of_two_pages_is_noted() {
    alone("a_refill_of_two_pages_is_noted", || {
        once(8 << 20, |cx| {
            let frames = &OneEach::memory().frames;
            let free = |cx: &mut Cx| frames.free(&mut cx.at.lend());
            let two_more = Pages(frames.all().0 / 16 + 2);
            let mut pages = Vec::new();
            while free(cx) > two_more {
                pages.push(frames.take(&mut cx.at).expect("there is memory"))
            }
            OneEach::set_pocket_limit(Pages(8));
            let page = frames.take(&mut cx.at).expect("there is memory");
            assert_eq!(two_more.0 - free(cx).0, 2, "pages that a refill brings");
            assert!(
                !frames.pocket_mask(&mut cx.at).is_empty(),
                "one page stays, and nobody would ask for it"
            );
            frames.empty_pocket(&mut cx.at.lend());
            assert_eq!(two_more.0 - free(cx).0, 1, "pages that are out after that");
            OneEach::set_pocket_limit(Pages(0));
            drop((page, pages));
            nothing_is_out(cx, "pages in a pocket")
        })
    })
}

/// While memory is short, a page that comes back goes to all, and no CPU keeps it. So a program that takes the last page and gives it back, over
/// and over, asks each CPU for its pocket once at most, and not each time. A CPU that has a pocket already keeps that until somebody asks.
#[test]
fn a_page_begins_no_pocket_while_memory_is_short() {
    alone("a_page_begins_no_pocket_while_memory_is_short", || {
        once(8 << 20, |cx| {
            let frames = &OneEach::memory().frames;
            let short = frames.all().0 / 16;
            let mut pages = Vec::new();
            while frames.free(&mut cx.at.lend()).0 > short {
                pages.push(frames.take(&mut cx.at).expect("there is memory"))
            }
            OneEach::set_pocket_limit(Pages(8));
            let nobody = |cx: &mut Cx| frames.pocket_mask(&mut cx.at).is_empty();
            for _ in 0..1000 {
                let page = frames.take(&mut cx.at).expect("there is memory");
                assert!(nobody(cx), "a refill, and memory is short");
                drop(page);
                cx.drain();
                assert!(nobody(cx), "a CPU keeps one of the last pages")
            }
            // A sixteenth and two more: now a page may stay.
            pages.truncate(pages.len() - 3);
            cx.drain();
            assert!(!nobody(cx), "there is enough, and no page stays");
            frames.empty_pocket(&mut cx.at.lend());
            OneEach::set_pocket_limit(Pages(0));
            drop(pages);
            nothing_is_out(cx, "pages in a pocket")
        })
    })
}

/// Each piece in a pocket may be the only one of its page that isn't free. Even then all pockets together keep at most a quarter of the memory. A
/// machine without half a mebibyte for each CPU has none.
#[test]
fn a_pocket_is_a_small_part_of_the_memory() {
    /// 64 to 4,096 bytes.
    const SIZES: usize = 7;
    for cpus in 1..=64 {
        // It isn't always a whole number of pages for each CPU.
        for (share, more) in (0..100).flat_map(|share| [(share, 0), (share, 15)]) {
            let all = Pages(16 * cpus * share + more);
            let size = PocketSize::of(all, cpus as u32);
            let most = cpus * (size.pages.0 + SIZES * size.pieces.0);
            assert!(
                most * 4 <= all.0,
                "a machine with {cpus} CPUs and {all:?} has {most} pages in pockets"
            );
            assert_eq!(
                size == PocketSize::NONE,
                share < 8,
                "a machine with {cpus} CPUs and {all:?} has pockets"
            );
        }
    }
    let large = PocketSize {
        pages: Pages(32),
        pieces: Pieces(16),
    };
    assert_eq!(PocketSize::of(Pages(1 << 20), 8), large);
}

/// A pocket keeps to its limit: 16 pieces of a size. The next one that comes back finds it full, and one hold gives half of them to the heap.
///
/// Bare: counts of pieces and of holds.
#[test]
fn a_pocket_keeps_16_pieces_of_a_size() {
    alone("a_pocket_keeps_16_pieces_of_a_size", || {
        once(8 << 20, |cx| {
            let piece = |cx: &mut Cx| Bytes::<Fake>::new(&mut cx.at, &[0; 64]).expect("room");
            let take = |cx: &mut Cx, many| -> Vec<_> { (0..many).map(|_| piece(cx)).collect() };
            let back = |cx: &mut Cx, pieces: Vec<_>| {
                let ((), holds) = OneEach::holds_of(|| {
                    drop(pieces);
                    cx.drain()
                });
                holds
            };
            OneEach::keeps(Pieces(16));
            // The end of the first list begins the pocket.
            let one = take(cx, 1);
            back(cx, one);
            let (eight, many) = (take(cx, 8), take(cx, 41));
            // They fit. So this is what a list costs that has nothing for the heap.
            let fits = back(cx, eight);
            let eight = take(cx, 8);
            // The pocket is empty again. The 17th piece finds it full, and so do the 25th, the 33rd and the 41st. If it kept 17,
            // only the 18th, the 27th and the 36th would.
            assert_eq!(
                back(cx, many) - fits,
                4,
                "holds for 41 pieces that come back"
            );
            let (nine, holds) = OneEach::holds_of(|| take(cx, 9));
            assert_eq!(holds, 0, "holds to take 9 pieces that are there");
            let (last, holds) = OneEach::holds_of(|| take(cx, 1));
            assert_eq!(holds, 1, "a hold to take one more than a pocket keeps");
            drop((eight, nine, last));
            cx.drain();
            OneEach::memory().frames.empty_pocket(&mut cx.at.lend());
            OneEach::keeps(Pieces(0));
            nothing_is_out(cx, "pieces in a pocket")
        })
    })
}

/// The longest answer that there can be: 16 of the smallest pieces, each the last one of its page. All of those pages go in one hold, and the heap
/// goes over each piece of them.
#[test]
fn an_answer_is_a_short_hold() {
    /// Of 64 bytes, in a page.
    const IN_A_PAGE: usize = 64;
    alone("an_answer_is_a_short_hold", || {
        once(8 << 20, |cx| {
            let piece = |cx: &mut Cx| Bytes::<Fake>::new(&mut cx.at, &[0; 64]).expect("room");
            let mut pieces: Vec<_> = (0..40 * IN_A_PAGE).map(|_| piece(cx)).collect();
            let page = |piece: &Bytes<Fake>| piece.as_ptr().addr() / PAGE;
            pieces.sort_by_key(page);
            // One of each page stays, and nobody has a pocket yet.
            pieces.dedup_by_key(|piece| page(piece));
            cx.drain();
            // The heap keeps a few whole pages whatever happens. These are those.
            pieces.truncate(pieces.len() - 8);
            cx.drain();
            OneEach::keeps(Pieces(16));
            // The end of this list begins the pocket.
            drop(pieces.pop());
            cx.drain();
            pieces.truncate(pieces.len() - 16);
            cx.drain();
            let frames = &OneEach::memory().frames;
            let (_, steps) = OneEach::longest_hold(|| frames.empty_pocket(&mut cx.at.lend()));
            let all = (16 * IN_A_PAGE) as u64;
            assert!(
                steps == all && all <= STEPS_IN_ONE_HOLD.into(),
                "steps in one hold of an answer: {steps}"
            );
            OneEach::keeps(Pieces(0));
            drop(pieces);
            nothing_is_out(cx, "pieces in a pocket")
        })
    })
}

/// Two halves of a page are in CPU 1's pocket, and the heap needs no more pages of that size. Whoever counts what is free waits until that page is
/// back too. Otherwise two counts would differ though nobody has more than before.
#[test]
fn what_is_in_a_pocket_counts_as_free() {
    alone("what_is_in_a_pocket_counts_as_free", || {
        on(2, 8 << 20, 1, |cx| {
            let frames = &OneEach::memory().frames;
            let is_first = cx.cpu.0 == 0;
            let half = |cx: &mut Cx| Bytes::<Fake>::new(&mut cx.at, &[0; 2048]).expect("room");
            if is_first {
                // The heap keeps four such pages whatever happens.
                let keeps: Vec<_> = (0..8).map(|_| half(cx)).collect();
                drop(keeps);
                cx.drain();
                BEFORE.store(frames.free(&mut cx.at.lend()).0, Relaxed);
                OneEach::keeps(Pieces(4))
            }
            cx.meet();
            if !is_first {
                // The first drain begins the pocket.
                let all: Vec<_> = (0..10).map(|_| half(cx)).collect();
                drop(frames.take(&mut cx.at).expect("room"));
                cx.drain();
                drop(all);
                cx.drain()
            }
            cx.meet();
            if is_first {
                assert!(frames.pocket_mask(&mut cx.at).has(CpuId(1)), "it has none");
                let free = loop {
                    if let Some(free) = frames.free_without_pockets(&mut cx.at.lend()) {
                        break free;
                    }
                    spin_loop()
                };
                let before = Pages(BEFORE.load(Relaxed));
                assert_eq!(free, before, "a page in a pocket isn't counted");
                IS_OVER.store(true, Release)
            } else {
                while !IS_OVER.load(Acquire) {
                    let _ = frames.empty_pocket_if_asked(&mut cx.at.lend());
                    spin_loop()
                }
            }
            cx.meet();
            if is_first {
                OneEach::keeps(Pieces(0))
            }
            cx.round_done()
        })
    })
}
static BEFORE: AtomicUsize = AtomicUsize::new(0);
static IS_OVER: AtomicBool = AtomicBool::new(false);

/// It says nothing of what is on its way, because whoever wants that waits for its answer. So a look at what it says shows nothing, and the check of a
/// test build looks at its list.
#[test]
fn a_cpu_with_a_pocket_has_nothing_on_its_way() {
    stops(
        "a_cpu_with_a_pocket_has_nothing_on_its_way",
        "PAGE: a CPU goes on, and memory is still on its way there",
        || {
            once(8 << 20, |cx| {
                let frames = &OneEach::memory().frames;
                OneEach::keeps(Pieces(4));
                drop(frames.take(&mut cx.at).expect("room"));
                cx.drain();
                assert!(!frames.pocket_mask(&mut cx.at).is_empty(), "it has none");
                frames.check_all_is_back();
                drop(frames.take(&mut cx.at).expect("room"));
                frames.check_all_is_back()
            })
        },
    )
}

/// Half of the memory is free, and no two pages of that are neighbours. So whoever wants two of them finds none, and asks each CPU that has let go of
/// something since the last time. That's one question for each such wish, and none if the CPU has slept meanwhile.
#[test]
fn a_long_wish_asks_each_busy_cpu_once() {
    const WISHES: usize = 20;
    alone("a_long_wish_asks_each_busy_cpu_once", || {
        on(2, 8 << 20, 1, |cx| {
            let frames = &OneEach::memory().frames;
            let is_first = cx.cpu.0 == 0;
            let mut others = Vec::new();
            if is_first {
                let mut all = Vec::new();
                while let Ok(frame) = frames.take(&mut cx.at) {
                    all.push(frame)
                }
                others = all
                    .extract_if(.., |frame| frame.frame().0.is_multiple_of(2))
                    .collect();
                drop(all);
                cx.drain();
                OneEach::keeps(Pieces(4))
            }
            for (is_busy, want) in [(true, WISHES), (false, 0)] {
                let mut questions = 0;
                for wish in 1..=WISHES {
                    cx.meet();
                    if !is_first && is_busy {
                        drop(frames.take(&mut cx.at).expect("half of them are free"));
                        cx.drain()
                    }
                    cx.meet();
                    if is_first {
                        let two = Buffer::<Fake>::new_exact(&mut cx.at, Pages(2));
                        assert!(two.is_err(), "no two of them are neighbours");
                        WISH.store(wish, Release)
                    } else {
                        while WISH.load(Acquire) != wish {
                            let was_asked = frames.empty_pocket_if_asked(&mut cx.at.lend());
                            questions += usize::from(was_asked);
                            spin_loop()
                        }
                    }
                }
                if !is_first {
                    assert_eq!(
                        questions, want,
                        "questions, and the CPU was busy: {is_busy}"
                    )
                }
                cx.meet()
            }
            if is_first {
                OneEach::keeps(Pieces(0))
            }
            drop(others);
            cx.round_done()
        })
    })
}
static WISH: AtomicUsize = AtomicUsize::new(0);

/// CPU 1 has an entry for a page. CPU 0 unmaps it, and its next page is the very same one, straight from its pocket. By then no CPU may
/// remember where the page was, although nobody has taken a lock since.
#[test]
fn a_page_of_a_pocket_has_no_old_entry() {
    alone("a_page_of_a_pocket_has_no_old_entry", || {
        on(2, 8 << 20, 50, |cx| {
            let frames = &OneEach::memory().frames;
            let is_first = cx.cpu.0 == 0;
            let space = Active::shared(cx);
            let at = pages(0, 1);
            if is_first {
                OneEach::set_pocket_limit(Pages(8));
                // It keeps the block there, so only the page itself comes back.
                map(cx, &space, Some(pages(1, 1).start), 1, WRITE).expect("room");
            }
            let put = |cx: &mut Cx, page: u64, byte: u8| {
                space_tests::put(cx, &space, pages(page, 1).start.get(), &mut [byte; 8])
            };
            if is_first {
                put(cx, 1, 1).expect("it may be written")
            }
            for _ in 0..cx.rounds() {
                if is_first {
                    map(cx, &space, Some(at.start), 1, WRITE).expect("room");
                }
                cx.meet();
                // Only the other CPU, or an old entry of this one would be found first.
                if !is_first {
                    put(cx, 0, 1).expect("it may be written")
                }
                cx.meet();
                let page = is_first.then(|| {
                    unmap(cx, &space, at).expect("it's there");
                    cx.drain();
                    let page = frames.take(&mut cx.at).expect("it came back");
                    page.bytes().copy_from(&[7; PAGE]);
                    page
                });
                cx.meet();
                if !is_first {
                    let done = put(cx, 0, 9);
                    assert!(done.is_err(), "an old entry leads to a page of a pocket")
                }
                cx.meet();
                if let Some(page) = page {
                    let mut seen = [0; PAGE];
                    page.bytes().copy_to(&mut seen);
                    assert_eq!(seen, [7; PAGE], "what somebody wrote through an old entry");
                    drop(page);
                    cx.drain()
                }
                cx.round_done()
            }
            frames.empty_pocket(&mut cx.at.lend());
            cx.meet();
            if is_first {
                OneEach::set_pocket_limit(Pages(0))
            }
        })
    })
}

/// With a pocket wired and both the pocket and `free.runs` empty, a refill finds nothing and must
/// fall back to `take_or_with` without calling `Sys::may_allocate` a second time.
#[test]
fn a_pocket_refill_asks_may_allocate_once() {
    alone("a_pocket_refill_asks_may_allocate_once", || {
        once(2 << 20, |cx| {
            let frames = &OneEach::memory().frames;
            let mut all = Vec::new();
            while let Ok(frame) = frames.take(&mut cx.at) {
                all.push(frame);
            }
            OneEach::set_pocket_limit(Pages(8));
            frames.empty_pocket(&mut cx.at.lend());

            let (got, refused) = Refuse::Only(1).during(|| frames.take(&mut cx.at));
            assert_eq!(got.map(drop), Err(TakeError::NoMemory));
            assert!(
                !refused,
                "a refill that found nothing asked may_allocate twice"
            );

            OneEach::set_pocket_limit(Pages(0));
            drop(all);
            cx.drain();
            nothing_is_out(cx, "empty pocket refill")
        })
    })
}

/// Runs the same allocation-by-allocation refusal matrix as `memory_runs_out_at_each_allocation`,
/// but with a per-CPU pocket enabled.
#[test]
fn memory_runs_out_at_each_allocation_with_a_pocket() {
    alone("memory_runs_out_at_each_allocation_with_a_pocket", || {
        once(8 << 20, |cx| {
            OneEach::set_pocket_limit(Pages(8));
            let mut hoard = Hoard(Default::default());
            for ((what, make), asks) in MAKERS.into_iter().zip(ASKS) {
                memory().frames.empty_pocket(&mut cx.at.lend());
                let before = hoard.frames(cx);
                let new = refuse_each(cx, &mut hoard, None, (what, make));
                let frames = refuse_each(cx, &mut hoard, None, (what, make));
                let stays = if new > frames {
                    KernelStack::PAGES + 1
                } else {
                    0
                };
                let mut pieces = 0;
                for size in 0..hoard.0.len() {
                    let short = |few| Some((size, few));
                    pieces += (0..)
                        .take_while(|few| {
                            refuse_each(cx, &mut hoard, short(*few), (what, make)) > frames
                        })
                        .count()
                }
                println!(
                    "{what} (pocket): {new} frames and {pieces} pieces of the heap, each refused"
                );
                assert_eq!((new, pieces), asks, "{what} asks for something else");
                memory().frames.empty_pocket(&mut cx.at.lend());
                let after = hoard.frames(cx) + stays;
                assert_eq!(after, before, "{what}: frames got lost");
            }
            memory().frames.empty_pocket(&mut cx.at.lend());
            OneEach::set_pocket_limit(Pages(0));
            drop(hoard);
            nothing_is_out(cx, "all that with a pocket")
        })
    })
}

/// Taking one frame refills the pocket, and a subsequent 64-frame request while `free.runs` still
/// has room must leave the pocket untouched instead of emptying it before the first try.
#[test]
fn own_pocket_stays_on_multi_page_request() {
    alone("own_pocket_stays_on_multi_page_request", || {
        once(16 << 20, |cx| {
            let frames = &OneEach::memory().frames;
            OneEach::set_pocket_limit(Pages(8));
            let one = frames.take(&mut cx.at).expect("refills pocket of 8");
            assert_eq!(
                frames.pocket_mask(&mut cx.at),
                PocketCpus::of(CpuId(0)),
                "pocket must be marked after refill"
            );

            let big = Buffer::<Fake>::new(&mut cx.at, 6).expect("64 frames at once");
            assert_eq!(
                frames.pocket_mask(&mut cx.at),
                PocketCpus::of(CpuId(0)),
                "own pocket was emptied before the first try"
            );
            assert!(
                frames.empty_pocket(&mut cx.at.lend()),
                "own pocket had frames left after 64-frame request"
            );

            OneEach::set_pocket_limit(Pages(0));
            drop((big, one));
            cx.drain();
            nothing_is_out(cx, "multi-page request with pocket")
        })
    })
}

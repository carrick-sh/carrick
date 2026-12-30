//! The tests of `kernel/memory.rs` about spaces: mappings, rights, and copies to and from a program.
use crate::{
    cx::Cx,
    memory_tests::{free_frames, out},
    shared_tests,
};
use carrick_arch::{Access, Arch, PAGE, Pages, Rights, Trap, UserRegs, UserVa, VaRange};
use carrick_bare::{AtLeast, Meeting};
use carrick_guest_linux::{Most, begin_heap, move_heap};
use carrick_ladder::{
    one_each::{Cpu, OneEach, Place},
    toy::allow,
};
use carrick_mem::{
    AccessError, Allowed, Leaves, MapError, Mapped, Mark, NewMapping, Part, Ref, Shows,
    Space as AnySpace, Sys, TouchError, Transfer, UserRange,
};
use carrick_wire::{Count, Racy, bytes_of, index};
use core::{
    array::from_fn,
    hint::spin_loop,
    iter,
    ops::Deref,
    ptr::{from_ref, null_mut},
    sync::atomic::{
        AtomicPtr, AtomicU32,
        Ordering::{Acquire, Relaxed, Release, SeqCst},
        fence,
    },
};

/// False if `test` isn't in this file.
pub fn row(cx: &mut Cx, test: &str) -> bool {
    match test {
        "a_right_goes_everywhere" => a_right_goes_everywhere(cx),
        "a_change_costs_one_flush" => a_change_costs_one_flush(cx),
        "a_right_that_is_added_works_at_once" => a_right_that_is_added_works_at_once(cx),
        "a_space_gives_back_every_frame" => a_space_gives_back_every_frame(cx),
        "a_page_comes_at_the_first_touch" => a_page_comes_at_the_first_touch(cx),
        "two_cpus_touch_one_new_page" => two_cpus_touch_one_new_page(cx),
        "a_large_mapping_costs_nothing" => a_large_mapping_costs_nothing(cx),
        "memory_runs_out_at_a_touch" => memory_runs_out_at_a_touch(cx),
        "a_transfer_stops_at_a_hole" => a_transfer_stops_at_a_hole(cx),
        "a_copy_carries_on_where_it_stopped" => a_copy_carries_on_where_it_stopped(cx),
        "a_copy_into_another_space" => a_copy_into_another_space(cx),
        "a_copy_in_pieces_into_another_space" => a_copy_in_pieces_into_another_space(cx),
        "bytes_that_nobody_may_change" => bytes_that_nobody_may_change(cx),
        "what_a_space_refuses" => what_a_space_refuses(cx),
        "an_unmapped_page_is_gone_everywhere" => an_unmapped_page_is_gone_everywhere(cx),
        "a_moved_page_is_gone_everywhere" => a_moved_page_is_gone_everywhere(cx),
        "a_forgotten_page_is_gone_everywhere" => a_forgotten_page_is_gone_everywhere(cx),
        "the_heap_grows_and_shrinks" => the_heap_grows_and_shrinks(cx),
        "a_heap_that_meets_a_mapping" => a_heap_that_meets_a_mapping(cx),
        "a_mapping_is_cut_anywhere" => a_mapping_is_cut_anywhere(cx),
        "alike_neighbours_are_one" => alike_neighbours_are_one(cx),
        "a_long_change_is_one" => a_long_change_is_one(cx),
        "what_is_gone_costs_nothing" => what_is_gone_costs_nothing(cx),
        "every_cpu_cuts_one_space" => every_cpu_cuts_one_space(cx),
        "unmap_beside_a_copy" => unmap_beside_a_copy(cx),
        "a_copy_beside_an_unmap" => a_copy_beside_an_unmap(cx),
        "a_mapping_takes_anothers_place" => a_mapping_takes_anothers_place(cx),
        "more_than_64_pages_go_in_turns" => more_than_64_pages_go_in_turns(cx),
        "ids_are_reused_safely" => ids_are_reused_safely(cx),
        "touches_in_time" => touches_in_time(cx),
        _ => return false,
    }
    true
}

pub type Space = AnySpace<OneEach>;
pub const READ: Rights = Rights {
    write: false,
    execute: false,
};
pub const WRITE: Rights = Rights {
    write: true,
    execute: false,
};
pub const RUN: Rights = Rights {
    write: false,
    execute: true,
};
pub const ALL: Rights = Rights {
    write: true,
    execute: true,
};

/// The space that this CPU's user addresses mean.
pub struct Active(Option<Ref<Space>>);
impl Active {
    pub fn new(space: Ref<Space>) -> Active {
        // SAFETY: `drop` calls `deactivate` before the space goes.
        unsafe { space.activate() };
        Active(Some(space))
    }
    /// It isn't active any more, and the caller has it.
    pub fn leave(self) -> Ref<Space> {
        self.0.clone().expect("until it's dropped")
    }
    /// Does `f` as a program in `space`.
    pub fn with<R>(cx: &mut Cx, space: &Ref<Space>, f: impl FnOnce(&mut Cx, &Space) -> R) -> R {
        f(cx, &Active::new(space.clone()))
    }
    /// One for this CPU alone.
    pub fn own(cx: &mut Cx) -> Active {
        Active::new(Space::new(&mut cx.at).expect("room"))
    }
    /// The same one for everybody. The first CPU makes it.
    pub fn shared(cx: &mut Cx) -> Active {
        let made = (cx.cpu.0 == 0).then(|| Space::new(&mut cx.at).expect("room"));
        Active::new(from_the_first(cx, made))
    }
}
/// Everybody comes here, and gets what the first CPU has brought.
pub fn from_the_first(cx: &Cx, brought: Option<Ref<Space>>) -> Ref<Space> {
    static BROUGHT: AtomicPtr<Ref<Space>> = AtomicPtr::new(null_mut());
    if let Some(space) = &brought {
        BROUGHT.store(from_ref(space).cast_mut(), Release)
    }
    cx.meet();
    // SAFETY: the first CPU keeps it until everybody has cloned it.
    let space = unsafe { BROUGHT.load(Acquire).as_ref() }
        .expect("the first one has brought it")
        .clone();
    cx.meet();
    space
}
impl Deref for Active {
    type Target = Space;
    fn deref(&self) -> &Space {
        self.0.as_ref().expect("until it's dropped")
    }
}
impl Drop for Active {
    fn drop(&mut self) {
        Space::deactivate();
        self.0 = None;
    }
}

pub fn va(at: u64) -> UserVa {
    UserVa::new(at).expect("a user address")
}
pub fn range(start: UserVa, pages: usize) -> VaRange {
    let pages = Pages(pages);
    VaRange { start, pages }
}
/// New pages at `at`, or if that is `None`, at the highest gap. There has to be one.
pub fn map(
    cx: &mut Cx,
    space: &Space,
    at: Option<UserVa>,
    pages: usize,
    rights: Rights,
) -> Result<UserVa, MapError> {
    let new = NewMapping {
        rights: Some(rights),
        mark: Mark::default(),
        what: Mapped::Private(None),
    };
    map_at(cx, space, at, pages, new)
}
/// Finds the place and takes it at once, because another CPU may look for one too.
pub fn map_at(
    cx: &mut Cx,
    space: &Space,
    to: Option<UserVa>,
    pages: usize,
    new: NewMapping<OneEach>,
) -> Result<UserVa, MapError> {
    let me = &cx.me;
    space.change(&mut cx.at, me, |all, at| {
        let to = to.or_else(|| Some(all.gap(at, me, Pages(pages))?.start));
        let to = to.expect("a gap");
        all.map(at, me, range(to, pages), new).map(|()| to)
    })
}
/// The highest place for so many pages.
fn gap(cx: &mut Cx, space: &Space, pages: usize) -> Option<UserVa> {
    let me = &cx.me;
    let gap = space.change(&mut cx.at, me, |all, at| {
        Ok::<_, MapError>(all.gap(at, me, Pages(pages)))
    });
    gap.expect("nobody kills it").map(|gap| gap.start)
}
/// The first of what is mapped there.
pub fn first_in(cx: &mut Cx, space: &Space, range: VaRange) -> Option<Part> {
    let me = &cx.me;
    let first = space.change(&mut cx.at, me, |all, at| {
        Ok::<_, MapError>(all.first_in(at, me, range))
    });
    first.expect("nobody kills it")
}
/// Takes addresses, and nobody can use them.
pub fn reserve(
    cx: &mut Cx,
    space: &Space,
    at: Option<UserVa>,
    pages: usize,
) -> Result<UserVa, MapError> {
    let new = NewMapping {
        rights: None,
        mark: Mark::default(),
        what: Mapped::Reserved,
    };
    map_at(cx, space, at, pages, new)
}
/// Every page of it is there from now on.
pub fn touch(cx: &mut Cx, space: &Space, all: VaRange) {
    for page in 0..all.pages.0 {
        let at = va(all.start.get() + (page * PAGE) as u64);
        let done = space.resolve(&mut cx.at, &cx.me, at, Access::Read);
        done.expect("it may be read");
    }
}
pub fn protect(
    cx: &mut Cx,
    space: &Space,
    range: VaRange,
    to: Option<Rights>,
) -> Result<(), MapError> {
    allow(space, &mut cx.at, &cx.me, range, to)
}
#[expect(
    clippy::disallowed_methods,
    reason = "a test says itself where its bytes are"
)]
pub fn range_of(at: u64, len: usize) -> Option<UserRange> {
    UserRange::new(at, len)
}
/// Whether all of it was written. If not, how much was.
pub fn put(cx: &mut Cx, space: &Space, at: u64, bytes: &mut [u8]) -> Result<(), usize> {
    let range = range_of(at, bytes.len()).expect("in the user half");
    let done = Transfer::new(space, range).put(&mut cx.at, &cx.me, &Racy::of(bytes));
    done.map_err(how_far)
}
pub fn get(cx: &mut Cx, space: &Space, at: u64, bytes: &mut [u8]) -> Result<(), usize> {
    let range = range_of(at, bytes.len()).expect("in the user half");
    let done = Transfer::new(space, range).get(&mut cx.at, &cx.me, &Racy::of(bytes));
    done.map_err(how_far)
}
fn how_far(e: AccessError) -> usize {
    match e {
        AccessError::Fault { done } => done,
        AccessError::Killed(_) => panic!("nobody kills anybody here"),
        AccessError::NoMemory => panic!("there is enough"),
    }
}

/// Four for each round, so that a CPU can tell what is certain from what is just changing.
static STEP: AtomicU32 = AtomicU32::new(0);
const THERE: u32 = 0;
const GONE: u32 = 2;
/// How often some CPU has seen for itself what a step promises.
static SEEN: AtomicU32 = AtomicU32::new(0);
/// More pages than one hold of the lock changes, and more than any CPU flushes one by one.
const MANY: usize = 70;

/// How a page stops being there to write to.
#[derive(Clone, Copy)]
enum Away {
    /// It has only these rights left.
    Rights(Option<Rights>),
    Unmapped,
    /// It's somewhere else, and comes back.
    Moved,
}
/// The first CPU takes a right away and gives it back, in one mapping and then in the other. The other
/// CPUs use the pages all the time. Whatever `protect` or `unmap` has said is so on every CPU.
///
/// `reads` if they only read while the right is gone. So they remember the page without the right, and a
/// refused write doesn't make them forget it.
fn change_rights(cx: &mut Cx, away: &[Away], reads: bool) {
    let space = Active::shared(cx);
    let lens = [1, MANY];
    let places = lens.map(|pages| (1 << 21) + (pages * PAGE) as u64);
    if cx.cpu.0 == 0 {
        for (at, pages) in places.into_iter().zip(lens) {
            map(cx, &space, Some(va(at)), pages, WRITE).expect("room");
        }
    }
    cx.meet();
    if cx.cpu.0 != 0 {
        return use_until_the_end(cx, &space, places, reads);
    }
    let elsewhere = |here: VaRange| {
        range(
            va(here.start.get() + (1 << 21) + 5 * PAGE as u64),
            here.pages.0,
        )
    };
    let mut step = 0;
    let mut next = || {
        step += 1;
        STEP.store(step, SeqCst);
    };
    let mut seen = 0;
    let mut everybody_sees = |cx: &Cx| {
        seen += cx.cpus - 1;
        while SEEN.load(SeqCst) < seen {
            spin_loop()
        }
    };
    for round in 0..cx.rounds() as usize {
        let which = round % 2;
        let range = range(va(places[which]), lens[which]);
        let to = away[round / 2 % away.len()];
        everybody_sees(cx);

        next();
        match to {
            Away::Rights(to) => protect(cx, &space, range, to),
            Away::Unmapped => unmap(cx, &space, range),
            Away::Moved => relocate(cx, &space, range, elsewhere(range), Leaves::Nothing),
        }
        .expect("it's mapped");
        next();
        everybody_sees(cx);

        next();
        match to {
            Away::Rights(_) => protect(cx, &space, range, Some(WRITE)),
            Away::Unmapped => map(cx, &space, Some(range.start), range.pages.0, WRITE).map(drop),
            Away::Moved => relocate(cx, &space, elsewhere(range), range, Leaves::Nothing),
        }
        .expect("it's mapped again");
        next();
        cx.drain();
        cx.round_done();
    }
    everybody_sees(cx);
    cx.everybody_has_counted();
    STEP.store(u32::MAX, SeqCst);
}
fn use_until_the_end(cx: &mut Cx, space: &Space, places: [u64; 2], reads: bool) {
    let mut told = u32::MAX;
    // The page of each mapping that this CPU used last while the right was gone.
    let mut remembers = [0; 2];
    loop {
        let step = STEP.load(SeqCst);
        if step == u32::MAX {
            break;
        }
        let which = step as usize / 4 % 2;
        let page = [0, [0, 63, 64, MANY - 1][cx.below(4)]][which];
        let own = 8 * u64::from(cx.cpu.0);
        let place = |which: usize, page: usize| places[which] + (page * PAGE) as u64 + own;
        let at = place(which, page);
        // What has just been given back, before another change makes the CPU forget the old entry.
        let at_once = step % 4 != THERE || step == 0 || {
            let other = 1 - which;
            put(cx, space, place(other, remembers[other]), &mut [1; 8]).is_ok()
        };
        if step % 4 == GONE {
            remembers[which] = page
        }
        let wrote = if reads && step % 4 != THERE {
            get(cx, space, at, &mut [0; 8]).expect("reading was always allowed");
            false
        } else {
            put(cx, space, at, &mut [1; 8]).is_ok()
        };
        // The step was the same all the time that we used the page, or this look says nothing. Without the
        // fence a CPU may look before it knows whether the write above is allowed. If the first CPU gives the
        // right back in between, a good write looks like one that came too late. An EPYC 9V45 does that (#4498).
        fence(SeqCst);
        if STEP.load(SeqCst) != step {
            continue;
        }
        match step % 4 {
            THERE => assert!(
                wrote && at_once,
                "a CPU refused what is allowed, in round {}",
                step / 4
            ),
            GONE => assert!(!wrote, "a right was still there, in round {}", step / 4),
            _ => continue,
        }
        if told != step {
            told = step;
            if step % 4 == GONE {
                // Now, and not at the end: the runner looks at each CPU's own count.
                cx.round_done()
            }
            SEEN.fetch_add(1, SeqCst);
        }
        cx.shared.out[2].store(u64::from(step / 4), Relaxed);
    }
}
/// Once `protect` returns, no CPU writes there any more.
pub fn a_right_goes_everywhere(cx: &mut Cx) {
    change_rights(cx, &[Away::Rights(Some(READ)), Away::Rights(None)], false)
}
/// It costs one flush, however many pages there are, and none if no CPU can remember anything. And this
/// CPU, which has just used them all, does in each of them as the new rights say.
///
/// Only the first CPU does anything, because the flushes of all are counted.
pub fn a_change_costs_one_flush(cx: &mut Cx) {
    for _ in 0..cx.rounds() {
        if cx.cpu.0 == 0 {
            // x86-64 drops the whole space for the first, and goes page by page for the second. The first is longer than one
            // piece.
            flush_once(cx, 600);
            flush_once(cx, 20)
        }
        cx.drain();
        cx.round_done()
    }
}
fn flush_once(cx: &mut Cx, pages: usize) {
    let space = Active::own(cx);
    let at = map(cx, &space, None, pages, WRITE).expect("room");
    touch(cx, &space, range(at, pages));
    for (to, flushes) in [
        (Some(WRITE), 0),
        (Some(READ), 1),
        (Some(READ), 0),
        (Some(WRITE), 1),
        (None, 1),
        (None, 0),
        (Some(READ), 0),
        (Some(RUN), 1),
        (Some(READ), 1),
    ] {
        let before = OneEach::counts()[Count::Flush as usize];
        protect(cx, &space, range(at, pages), to).expect("it's mapped");
        let after = OneEach::counts()[Count::Flush as usize];
        assert_eq!(
            after - before,
            flushes,
            "flushes, once the rights are {to:?}"
        );
        for page in 0..pages {
            let at = at.get() + (page * PAGE) as u64;
            let reads = get(cx, &space, at, &mut [0]).is_ok();
            let writes = put(cx, &space, at, &mut [1]).is_ok();
            // Whatever the bytes there mean, the CPU says if it may not even look at them.
            let (trap, _) = run(va(at));
            let access = Access::Execute;
            let runs = trap != (Trap::PageFault { va: va(at), access });
            let may = |right: fn(Rights) -> bool| to.is_some_and(right);
            let may = (to.is_some(), may(|to| to.write), may(|to| to.execute));
            assert_eq!(
                (reads, writes, runs),
                may,
                "the CPU does otherwise in page {page}, with {to:?}"
            );
        }
    }
}
/// A CPU that has just read there may write as soon as `protect` returns.
pub fn a_right_that_is_added_works_at_once(cx: &mut Cx) {
    change_rights(cx, &[Away::Rights(Some(READ))], true)
}

/// Every CPU maps in the same space at once. Nobody gets a place that somebody has, each page is new,
/// and at the end every frame comes back.
pub fn a_space_gives_back_every_frame(cx: &mut Cx) {
    const EACH: usize = 6;
    for round in 0..cx.rounds() {
        let space = Active::shared(cx);
        let who = cx.cpu.0 as usize;
        let mut pages_of = [0; EACH];
        let mut mine = [0; EACH];
        for (n, (at, pages)) in mine.iter_mut().zip(&mut pages_of).enumerate() {
            *pages = 1 + cx.below([4, 700][n % 2]);
            // Some far from each other and from the lowest place on, so that they need tables of all kinds. The space puts
            // the others at the end of the user half.
            let far = UserVa::LOWEST.get() + (((EACH * who + n) as u64 * 3) << 38);
            let far = (n % 3 == 0).then_some(va(far));
            let got = map(cx, &space, far, *pages, WRITE).expect("room");
            assert!(far.is_none_or(|far| far == got));
            *at = got.get();
        }
        // Once to write and once to look, with everybody's writes in between.
        for look in [false, true] {
            for (n, (at, pages)) in mine.into_iter().zip(pages_of).enumerate() {
                for page in 0..pages {
                    let at = at + (page * PAGE) as u64;
                    let mut mark = [round as usize, who + 1, n, page].map(|n| n as u8);
                    let mut was = [1; 4];
                    get(cx, &space, at, &mut was).expect("it's there");
                    if look {
                        assert_eq!(was, mark, "two mappings have this page");
                        continue;
                    }
                    assert_eq!(was, [0; 4], "a page isn't new");
                    put(cx, &space, at, &mut mark).expect("it may be written");
                }
            }
            cx.meet();
        }
        drop(space);
        cx.drain();
        cx.meet();
        assert_eq!(
            out(Count::FrameOut, Count::FrameBack),
            0,
            "a frame stayed behind"
        );
        assert_eq!(out(Count::PieceOut, Count::PieceBack), 0);
        cx.meet();
        cx.round_done();
    }
    if cx.cpu.0 == 0 {
        find_the_highest_gap(cx)
    }
}
/// The highest place that is large enough, and it may lie between two others.
fn find_the_highest_gap(cx: &mut Cx) {
    let space = Active::own(cx);
    // So many pages below the end of the user half.
    let place = |below: usize| va(UserVa::END - (below * PAGE) as u64);
    for (below, pages) in [(3, 1), (9, 3)] {
        map(cx, &space, Some(place(below)), pages, WRITE).expect("room");
    }
    for (pages, below) in [(4, 13), (3, 6), (2, 2), (1, 14)] {
        assert_eq!(map(cx, &space, None, pages, WRITE), Ok(place(below)));
    }
    // Two pages are left above the lowest place, and more below it. Those are no gap.
    let lowest = UserVa::LOWEST.get() as usize / PAGE;
    let rest = UserVa::END as usize / PAGE - 14 - lowest - 2;
    reserve(cx, &space, Some(place(14 + rest)), rest).expect("room");
    map(cx, &space, Some(va(PAGE as u64)), 1, WRITE).expect("room");
    assert_eq!(gap(cx, &space, 3), None);
    assert_eq!(map(cx, &space, None, 2, WRITE), Ok(UserVa::LOWEST));
    assert_eq!(gap(cx, &space, 1), None);
}
/// What the first CPU does is counted, and nobody else does anything.
fn alone(cx: &mut Cx, test: fn(&mut Cx)) {
    for _ in 0..cx.rounds() {
        if cx.cpu.0 == 0 {
            test(cx)
        }
        cx.drain();
        cx.meet();
        cx.round_done()
    }
}
/// How many frames `f` takes, and how often the CPUs flush for it.
fn frames_and_flushes(cx: &mut Cx, f: impl FnOnce(&mut Cx)) -> [u64; 2] {
    let before = OneEach::counts();
    f(cx);
    let after = OneEach::counts();
    [Count::FrameOut, Count::Flush].map(|what| after[what as usize] - before[what as usize])
}
/// A mapping takes no frame. The first touch of a page takes one for it, and those that hold what is around it if
/// nobody has touched that: a table of the CPU's for 2 MiB of addresses, and the space's own block for the same 512 pages.
/// The page is all zeros, whoever had its frame before. After that it's there.
pub fn a_page_comes_at_the_first_touch(cx: &mut Cx) {
    alone(cx, |cx| {
        let space = Active::own(cx);
        // Its first 12 pages are the last ones in their 2 MiB.
        let start = va((2 << 21) - (12 * PAGE) as u64);
        let place = |page: usize| start.get() + (page * PAGE) as u64;
        let mapped = frames_and_flushes(cx, |cx| {
            map(cx, &space, Some(start), 1100, WRITE).expect("room");
        });
        assert_eq!(mapped, [0, 0], "frames and flushes for a mapping");
        for (page, frames, why) in [
            (3, 5, "a page, a block and three tables"),
            (4, 1, "a page beside another"),
            (12, 3, "a page, a block and a table"),
            (523, 1, "the last page of a block"),
            (524, 3, "the first page of the next block"),
            (1099, 3, "a page behind that"),
        ] {
            let mut was = [1; 16];
            for part in 0..PAGE / was.len() {
                let at = place(page) + (part * was.len()) as u64;
                let frames = if part == 0 { frames } else { 0 };
                let took = frames_and_flushes(cx, |cx| {
                    get(cx, &space, at, &mut was).expect("it may be read")
                });
                assert_eq!(took, [frames, 0], "{why}, at page {page}, part {part}");
                assert_eq!(was, [0; 16], "a new page is empty");
            }
            let wrote = frames_and_flushes(cx, |cx| {
                for part in 0..PAGE / was.len() {
                    let at = place(page) + (part * was.len()) as u64;
                    put(cx, &space, at, &mut [0xff; 16]).expect("it may be written")
                }
            });
            assert_eq!(wrote, [0, 0], "the page is there already")
        }
    })
}
/// Two threads of one program touch a new page. The second comes when the first has found nothing there and has a frame
/// for it, and is done before the first goes on. There is one page, both have written to it, and what the first one took
/// for nothing goes back.
pub fn two_cpus_touch_one_new_page(cx: &mut Cx) {
    static BOTH: Meeting = Meeting::new("two CPUs touch one new page");
    let mut stays = (cx.cpu.0 == 0).then(|| BOTH.stays(cx.rounds()));
    let mut comes = (cx.cpu.0 == 1).then(|| BOTH.comes(cx.rounds()));
    for _ in 0..cx.rounds() {
        let space = Active::shared(cx);
        let at = 1 << 21;
        if stays.is_some() {
            map(cx, &space, Some(va(at)), 1, WRITE).expect("room");
        }
        cx.meet();
        if let Some(both) = &mut stays {
            let has_a_frame = Place::Counts(Count::FrameOut);
            OneEach::during(
                has_a_frame,
                || both.stay(),
                || put(cx, &space, at, &mut [1]),
            )
            .expect("it may be written")
        } else if let Some(both) = &mut comes {
            both.wait();
            put(cx, &space, at + 1, &mut [2]).expect("it may be written");
            both.come()
        }
        cx.meet();
        let mut was = [9; 4];
        get(cx, &space, at, &mut was).expect("it may be read");
        assert_eq!(was, [1, 2, 0, 0], "a write got lost");
        cx.drain();
        cx.meet();
        // The space's first table, a page, a block and three tables.
        let has = out(Count::FrameOut, Count::FrameBack);
        assert_eq!(has, 1 + 5, "frames for one page");
        cx.meet();
        drop(space);
        cx.drain();
        cx.meet();
        cx.round_done()
    }
}
/// Whatever is done with a terabyte takes as much as with three pages: no frame and no flush if nobody has touched it,
/// and what one page costs if somebody has touched one. That goes for the heap too, and nothing takes a time that depends
/// on the length.
pub fn a_large_mapping_costs_nothing(cx: &mut Cx) {
    alone(cx, |cx| {
        for touched in [false, true] {
            let [three, terabyte] = [3, 1 << 28].map(|pages| what_it_costs(cx, pages, touched));
            assert_eq!(
                terabyte, three,
                "a terabyte costs more than three pages, touched: {touched}"
            )
        }
    })
}
/// How many pieces of the heap each step takes with a mapping of so many pages. Its last one is there or not.
fn what_it_costs(cx: &mut Cx, pages: usize, touched: bool) -> [u64; 7] {
    let space = Active::own(cx);
    let at = va(1 << 40);
    let last = at.get() + ((pages - 1) * PAGE) as u64;
    let mut pieces = [0; 7];
    let mut steps = pieces.iter_mut();
    let mut step = |cx: &mut Cx, f: &mut dyn FnMut(&mut Cx)| {
        let before = OneEach::counts()[Count::PieceOut as usize];
        let costs = frames_and_flushes(cx, f);
        let after = OneEach::counts()[Count::PieceOut as usize];
        *steps.next().expect("one of seven") = after - before;
        costs
    };
    let costs = step(cx, &mut |cx| {
        map(cx, &space, Some(at), pages, WRITE).expect("room");
    });
    assert_eq!(costs, [0, 0], "a mapping of {pages} pages");
    if touched {
        put(cx, &space, last, &mut [7]).expect("it may be written")
    }
    let flush = u64::from(touched);
    for (to, flush) in [
        (None, flush),
        // There was no entry, so nobody can remember one.
        (Some(WRITE), 0),
        (Some(READ), flush),
        (Some(WRITE), flush),
    ] {
        let had = step(cx, &mut |cx| {
            protect(cx, &space, range(at, pages), to).expect("it's mapped")
        });
        assert_eq!(had, [0, flush], "{pages} pages, for the rights {to:?}")
    }
    let mut child = None;
    let costs = step(cx, &mut |cx| child = Some(shared_tests::fork(cx, &space)));
    // Its first page table. The list with the page that is there is its parent's too.
    assert_eq!(costs, [1, flush], "a fork, with {pages} pages");
    drop(child);
    // In the middle, so that both ends stay.
    let costs = step(cx, &mut |cx| {
        unmap(cx, &space, range(va(at.get() + PAGE as u64), pages - 2)).expect("room")
    });
    assert_eq!(costs, [0, 0], "what nobody has touched goes");
    let mut was = [1];
    get(cx, &space, last, &mut was).expect("it may be read");
    assert_eq!(was, [if touched { 7 } else { 0 }], "the last page stays");
    unmap(cx, &space, range(at, pages)).expect("it's mapped");
    pieces
}
/// More is mapped than there is. Whoever touches a page too many hears of it, as often as they try, and that changes
/// nothing: what was there still is, and once some memory is back, the next touch gets it.
pub fn memory_runs_out_at_a_touch(cx: &mut Cx) {
    alone(cx, |cx| {
        let space = Active::own(cx);
        let start = va(1 << 21);
        let place = |page: usize| va(start.get() + (page * PAGE) as u64);
        let more_than_all = free_frames(cx) + 64;
        map(cx, &space, Some(start), more_than_all, WRITE).expect("it's only addresses");
        let touch = |cx: &mut Cx, page: usize| {
            space.resolve(&mut cx.at, &cx.me, place(page), Access::Write)
        };
        let there = (0..more_than_all).find(|&page| match touch(cx, page) {
            Ok(_) => {
                put(cx, &space, place(page).get(), &mut [page as u8]).expect("it's there");
                false
            }
            Err(e) => {
                assert!(matches!(e, TouchError::NoMemory), "{e:?}");
                true
            }
        });
        let there = there.expect("there was room for everything");
        let has = out(Count::FrameOut, Count::FrameBack);
        for page in [there, there, there + 1] {
            assert!(matches!(touch(cx, page), Err(TouchError::NoMemory)));
            cx.drain();
            let now = out(Count::FrameOut, Count::FrameBack);
            assert_eq!(now, has, "it kept something")
        }
        for page in [0, there / 2, there - 1] {
            let mut was = [0];
            get(cx, &space, place(page).get(), &mut was).expect("it was there before");
            assert_eq!(was, [page as u8], "page {page}")
        }
        unmap(cx, &space, range(start, 8)).expect("it's mapped");
        cx.drain();
        touch(cx, there).expect("now there is memory");
        cx.shared.out[3].store(there as u64, Relaxed);
        drop(space);
        cx.drain();
        assert_eq!(
            out(Count::FrameOut, Count::FrameBack),
            0,
            "a frame stayed behind"
        );
        assert_eq!(out(Count::PieceOut, Count::PieceBack), 0)
    })
}

/// Byte number `n` of a text that is another one for each `seed`.
fn text(seed: usize, n: usize) -> u8 {
    (seed + n * 7 + n / 256) as u8
}
/// However it's cut into pieces, a copy says exactly how far it got: up to a hole, or to the end of the
/// user half.
pub fn a_transfer_stops_at_a_hole(cx: &mut Cx) {
    const LEN: usize = 3 * PAGE;
    let space = Active::own(cx);
    let top = UserVa::END - LEN as u64;
    let before_hole = map(cx, &space, Some(va(1 << 21)), 3, WRITE);
    let before_hole = before_hole.expect("room").get();
    map(cx, &space, Some(va(top)), 3, WRITE).expect("room");
    for round in 0..cx.rounds() as usize {
        let (first, past) = [(before_hole, cx.below(5000)), (top, 0)][round % 2];
        let whole = 1 + cx.below(LEN);
        let start = first + (LEN - whole) as u64;
        let range = range_of(start, whole + past).expect("in the user half");
        for writes in [true, false] {
            let mut transfer = Transfer::new(&*space, range);
            let mut done = 0;
            let end = loop {
                let mut piece = [0; 1000];
                let piece = &mut piece[..cx.below(1000).min(transfer.left())];
                if writes {
                    let new = |(n, byte): (usize, &mut u8)| *byte = text(round, done + n);
                    piece.iter_mut().enumerate().for_each(new);
                }
                let bytes = Racy::of(piece);
                let end = if writes {
                    transfer.put(&mut cx.at, &cx.me, &bytes)
                } else {
                    transfer.get(&mut cx.at, &cx.me, &bytes)
                };
                let end = end.map_err(how_far);
                let came = end.map_or_else(|all| all - done, |()| piece.len());
                let same = |(n, byte): (usize, &u8)| *byte == text(round, done + n);
                assert!(piece[..came].iter().enumerate().all(same), "other bytes");
                done += came;
                assert_eq!(transfer.left(), whole + past - done);
                if end.is_err() || transfer.left() == 0 {
                    break end;
                }
            };
            assert_eq!(done, whole);
            assert_eq!(end, if past > 0 { Err(whole) } else { Ok(()) });
        }
        cx.round_done();
    }
    // A range that is used up may end where the user half does.
    let nothing = range_of(UserVa::END, 0).expect("in the user half");
    let mut transfer = Transfer::new(&*space, nothing);
    let end = transfer.put(&mut cx.at, &cx.me, &Racy::of(&mut []));
    assert_eq!(end.map_err(how_far), Ok(()));
}

/// The hole has a page by the time that the same copy goes on.
pub fn a_copy_carries_on_where_it_stopped(cx: &mut Cx) {
    for round in 0..cx.rounds() as usize {
        let space = Active::own(cx);
        let at = 1 << 21;
        map(cx, &space, Some(va(at)), 1, WRITE).expect("room");
        let before = 1 + cx.below(20);
        let start = at + (PAGE - before) as u64;
        let mut bytes = [0; 100];
        (bytes.iter_mut().enumerate()).for_each(|(n, byte)| *byte = text(round, n));
        let user = range_of(start, bytes.len()).expect("in the user half");
        let mut copy = Transfer::new(&*space, user);
        let end = copy.put(&mut cx.at, &cx.me, &Racy::of(&mut bytes));
        assert_eq!(end.map_err(how_far), Err(before));
        map(cx, &space, Some(va(at + PAGE as u64)), 1, WRITE).expect("room");
        let end = copy.put(&mut cx.at, &cx.me, &Racy::of(&mut bytes[before..]));
        assert_eq!(end.map_err(how_far), Ok(()));
        let mut there = [0; 100];
        get(cx, &space, start, &mut there).expect("it's there");
        assert_eq!(there, bytes, "it went on somewhere else");
        drop(space);
        cx.drain();
        cx.round_done();
    }
}
/// Two programs have different bytes at the same addresses. Whoever copies names one of them, whichever runs here, or if
/// none does. The other keeps its own. Everything is as with the program that runs: a page comes at its first touch, a
/// shared one is copied, and a copy stops at a hole or a missing right and says how far it got.
pub fn a_copy_into_another_space(cx: &mut Cx) {
    const LEN: usize = 400;
    let start = va(1 << 21);
    let place = |page: usize| start.get() + (page * PAGE) as u64;
    // In two pages, and not aligned.
    let at = place(1) - 101;
    for round in 0..cx.rounds() {
        let [first, second] = [1, 2].map(|byte| byte + (round % 100) as u8 * 2);
        let spaces = [first, second].map(|byte| {
            let space = Active::own(cx);
            map(cx, &space, Some(start), 4, WRITE).expect("room");
            put(cx, &space, place(3), &mut [byte; 8]).expect("it may be written");
            space.leave()
        });
        let [mine, other] = &spaces;
        let copies = |cx: &mut Cx| {
            let mut was = [1; LEN];
            get(cx, other, at, &mut was).expect("nobody has touched it");
            assert_eq!(was, [0; LEN], "a new page is empty");
            put(cx, other, at, &mut [second; LEN]).expect("it may be written");
            get(cx, other, at, &mut was).expect("it may be read");
            assert_eq!(was, [second; LEN], "what the other one has");
            let mut last = [0; 8];
            get(cx, other, place(3), &mut last).expect("it may be read");
            assert_eq!(last, [second; 8], "what the other one has");
        };
        if round % 2 == 0 {
            copies(cx)
        } else {
            Active::with(cx, mine, |cx, _| copies(cx))
        }
        // Its child has the same pages. A write into one of the two isn't seen by the other.
        let child = shared_tests::fork(cx, other);
        put(cx, &child, at, &mut [first; LEN]).expect("it may be written");
        for (space, want) in [(&child, first), (other, second), (mine, 0)] {
            Active::with(cx, space, |cx, space| {
                let mut was = [1; LEN];
                get(cx, space, at, &mut was).expect("it may be read");
                assert_eq!(was, [want; LEN], "somebody else's bytes")
            })
        }
        protect(cx, other, range(va(place(1)), 1), Some(READ)).expect("it's mapped");
        unmap(cx, other, range(va(place(3)), 1)).expect("it's mapped");
        let part = (place(1) - at) as usize;
        assert_eq!(
            put(cx, other, at, &mut [9; LEN]),
            Err(part),
            "how far it got"
        );
        let mut was = [0; LEN];
        get(cx, other, at, &mut was).expect("it may be read");
        let (wrote, kept) = was.split_at(part);
        assert!(
            wrote.iter().all(|byte| *byte == 9),
            "what came before the end"
        );
        assert!(
            kept.iter().all(|byte| *byte == second),
            "it wrote where it may not"
        );
        assert_eq!(get(cx, other, place(3) - 4, &mut [0; 8]), Err(4), "a hole");
        drop((child, spaces));
        cx.drain();
        cx.round_done()
    }
}

/// A copy goes over the pieces of a program that runs nowhere, as writev(2) has them, while another one runs here and has
/// pages at the same addresses. A piece in the middle reaches into a page that nobody has touched. If the last one ends at a
/// hole, all that came before it is there, and counts.
pub fn a_copy_in_pieces_into_another_space(cx: &mut Cx) {
    const LEN: usize = 300;
    let start = va(1 << 21);
    let place = |page: usize| start.get() + (page * PAGE) as u64;
    for round in 0..cx.rounds() {
        let space = Active::own(cx);
        map(cx, &space, Some(start), 6, WRITE).expect("room");
        let space = space.leave();
        unmap(cx, &space, range(va(place(5)), 1)).expect("it's mapped");
        let mine = Active::own(cx);
        map(cx, &mine, Some(start), 6, WRITE).expect("room");
        touch(cx, &mine, range(start, 6));
        // Where each begins, and how long it is. One of them is empty.
        let up_to = |last| {
            let middle = place(2) - 41;
            [(place(0) + 7, 90), (middle, 0), (middle, 110), (last, 100)]
        };
        let (whole, holed) = (up_to(place(4) - 60), up_to(place(5) - 60));
        let all = |some: [(u64, usize); 4]| {
            let one = |(at, len)| range_of(at, len).expect("in the user half");
            Transfer::of_pieces(&space, some.into_iter().map(one), LEN)
        };
        let byte = |n: usize| (n + round as usize) as u8;
        let mut ours: [u8; LEN] = from_fn(byte);
        let done = all(whole).put(&mut cx.at, &cx.me, &Racy::of(&mut ours));
        assert_eq!(done.map_err(how_far), Ok(()));
        // Each piece by itself, and then all of them.
        let mut before = 0;
        for (at, len) in whole {
            let mut was = [1; LEN];
            get(cx, &mine, at, &mut was[..len]).expect("it may be read");
            assert_eq!(was[..len], [0; LEN][..len], "it was for another program");
            get(cx, &space, at, &mut was[..len]).expect("it may be read");
            assert_eq!(was[..len], ours[before..][..len], "what is in one piece");
            before += len
        }
        let mut was = [0; LEN];
        let done = all(whole).get(&mut cx.at, &cx.me, &Racy::of(&mut was));
        assert_eq!(done.map_err(how_far), Ok(()));
        assert_eq!(was, ours, "what is in all pieces");

        let mut ours: [u8; LEN] = from_fn(|n| !byte(n));
        let done = all(holed).put(&mut cx.at, &cx.me, &Racy::of(&mut ours));
        assert_eq!(
            done.map_err(how_far),
            Err(260),
            "how far it got in all pieces"
        );
        let mut was = [0; LEN];
        let done = all(holed).get(&mut cx.at, &cx.me, &Racy::of(&mut was));
        assert_eq!(
            done.map_err(how_far),
            Err(260),
            "how far it got in all pieces"
        );
        assert_eq!(was[..260], ours[..260], "what came before the hole");
        drop((space, mine));
        cx.drain();
        cx.round_done()
    }
}

/// A text goes to a program from where nobody may write, as an image's bytes do. On its way are a page that a child shares, two
/// that nobody has touched, and a hole. All that lies before the hole arrives, in one copy or in two, and the child keeps its
/// own page.
pub fn bytes_that_nobody_may_change(cx: &mut Cx) {
    static TEXT: [u8; 4 * PAGE] = {
        let mut text = [0; 4 * PAGE];
        let mut n = 0;
        while n < text.len() {
            text[n] = (n % 251) as u8;
            n += 1
        }
        text
    };
    /// As much as a kernel stack has room for.
    const SOME: usize = PAGE / 8;
    let start = va(1 << 21);
    let first_page = (start.get()..start.get() + PAGE as u64).step_by(SOME);
    for _ in 0..cx.rounds() {
        let space = Active::own(cx);
        map(cx, &space, Some(start), 3, WRITE).expect("room");
        for at in first_page.clone() {
            put(cx, &space, at, &mut [0xff; SOME]).expect("it may be written");
        }
        let child = shared_tests::fork(cx, &space);

        let skip = cx.below(PAGE);
        let (whole, past) = (3 * PAGE - skip, cx.below(100));
        let (at, first) = (start.get() + skip as u64, cx.below(whole));
        let user = range_of(at, whole + past).expect("in the user half");
        let mut copy = Transfer::new(&*space, user);
        let (one, two) = TEXT[..whole + past].split_at(first);
        let end = copy.put_bytes(&mut cx.at, &cx.me, one);
        assert_eq!(end.map_err(how_far), Ok(()));
        let end = copy.put_bytes(&mut cx.at, &cx.me, two);
        assert_eq!(
            end.map_err(how_far),
            if past > 0 { Err(whole) } else { Ok(()) }
        );

        let mut was = [0; SOME];
        for (nr, want) in TEXT[..whole].chunks(SOME).enumerate() {
            let was = &mut was[..want.len()];
            get(cx, &space, at + (nr * SOME) as u64, was).expect("it's there");
            assert_eq!(was, want, "other bytes");
        }
        for at in first_page.clone() {
            get(cx, &child, at, &mut was).expect("it's there");
            assert_eq!(was, [0xff; SOME], "the child's page");
        }
        drop((child, space));
        cx.drain();
        cx.round_done();
    }
}

/// What a program may ask for by mistake is an answer, and changes nothing.
pub fn what_a_space_refuses(cx: &mut Cx) {
    assert!(range_of(UserVa::END, 0).is_some());
    for (at, len) in [(UserVa::END - 1, 2), (UserVa::END, 1), (u64::MAX, 2)] {
        assert_eq!(range_of(at, len), None);
    }
    a_range_splits_inside_itself();
    for _ in 0..cx.rounds() {
        let space = Active::own(cx);
        let last = va(UserVa::END - PAGE as u64);
        for (at, pages) in [
            (va(PAGE as u64 + 1), 1),
            (last, 2),
            (last, usize::MAX),
            (last, 0),
        ] {
            assert_eq!(
                map(cx, &space, Some(at), pages, WRITE),
                Err(MapError::Refused),
                "{at:?} {pages}"
            );
        }
        for pages in [usize::MAX, UserVa::END as usize / PAGE] {
            assert_eq!(gap(cx, &space, pages), None, "a gap for {pages} pages")
        }
        // Addresses alone need no memory, and nobody can have a right to them.
        let all = range(va(PAGE as u64), UserVa::END as usize / PAGE - 2);
        let reserved = reserve(cx, &space, Some(all.start), all.pages.0);
        assert_eq!(reserved, Ok(all.start));
        assert_eq!(gap(cx, &space, 2), None);
        assert_eq!(put(cx, &space, 1 << 30, &mut [1]), Err(0));
        let refused = Err(MapError::Refused);
        assert_eq!(protect(cx, &space, all, Some(READ)), refused);
        assert_eq!(protect(cx, &space, all, None), Ok(()));
        // The last page is still free.
        for (start, pages) in [(last, 1), (last, 2), (last, 0), (va(1), 1)] {
            assert_eq!(
                protect(cx, &space, range(start, pages), Some(READ)),
                refused
            );
        }
        assert_eq!(map(cx, &space, Some(last), 1, READ), Ok(last));
        assert_eq!(
            put(cx, &space, last.get(), &mut [1]),
            Err(0),
            "it's only for reading"
        );
        assert_eq!(get(cx, &space, last.get(), &mut [1]), Ok(()));
        cx.round_done();
    }
}

/// Runs what is at `at` until it needs the kernel.
pub fn run(at: UserVa) -> (Trap, <Cpu as Arch>::Regs) {
    let mut regs = <Cpu as Arch>::Regs::start(at, at);
    loop {
        let trap = Cpu::enter_user(&mut regs).trap;
        if trap == Trap::Pending {
            Cpu::cpu().pending.swap(0, SeqCst);
            continue;
        }
        return (trap, regs);
    }
}

/// What a program finds where `n` was written.
fn bytes(n: u32) -> [u8; 4] {
    let mut bytes = [0; 4];
    bytes.copy_from_slice(bytes_of(&n));
    bytes
}
pub fn unmap(cx: &mut Cx, space: &Space, range: VaRange) -> Result<(), MapError> {
    let me = &cx.me;
    space.change(&mut cx.at, me, |all, at| all.unmap(at, me, range))
}
pub fn forget(cx: &mut Cx, space: &Space, range: VaRange) -> Result<(), MapError> {
    let me = &cx.me;
    space.change(&mut cx.at, me, |all, at| all.forget(at, me, range))
}
pub fn relocate(
    cx: &mut Cx,
    space: &Space,
    from: VaRange,
    to: VaRange,
    leaves: Leaves,
) -> Result<(), MapError> {
    let me = &cx.me;
    space.change(&mut cx.at, me, |all, at| {
        all.relocate(at, me, from, to, leaves)
    })
}
pub fn extend(cx: &mut Cx, space: &Space, behind: VaRange) -> Result<(), MapError> {
    let me = &cx.me;
    space.change(&mut cx.at, me, |all, at| all.extend(at, me, behind))
}
pub fn map_again(cx: &mut Cx, space: &Space, start: UserVa, to: VaRange) -> Result<(), MapError> {
    let me = &cx.me;
    space.change(&mut cx.at, me, |all, at| all.map_again(at, me, start, to))
}
/// Once `unmap` returns, no CPU writes there any more. Then other pages come to the same place.
pub fn an_unmapped_page_is_gone_everywhere(cx: &mut Cx) {
    change_rights(cx, &[Away::Unmapped], false)
}
/// The same once a move returns.
pub fn a_moved_page_is_gone_everywhere(cx: &mut Cx) {
    change_rights(cx, &[Away::Moved], false)
}
/// Once `forget` returns, every CPU finds zeros there, whatever it still remembers. And all of them have the same new pages then.
pub fn a_forgotten_page_is_gone_everywhere(cx: &mut Cx) {
    let space = Active::shared(cx);
    let at = |page: usize| va((1 << 21) + (page * PAGE) as u64);
    let is_first = cx.cpu.0 == 0;
    if is_first {
        map(cx, &space, Some(at(0)), MANY, WRITE).expect("room");
    }
    cx.meet();
    for round in 0..cx.rounds() as usize {
        let pages = [1, MANY][round % 2];
        let [old, new] = [1, 2].map(|n| (round % 100) as u8 * 2 + n);
        let all_are = |cx: &mut Cx, byte: u8| {
            for page in 0..pages {
                let mut is = [0];
                get(cx, &space, at(page).get(), &mut is).expect("it may be read");
                assert_eq!(is, [byte], "page {page} of {pages} in round {round}")
            }
        };
        let fill = |cx: &mut Cx, byte: u8| {
            for page in 0..pages {
                put(cx, &space, at(page).get(), &mut [byte]).expect("it may be written")
            }
        };
        if is_first {
            fill(cx, old)
        }
        cx.meet();
        all_are(cx, old);
        cx.meet();
        if is_first {
            forget(cx, &space, range(at(0), pages)).expect("nobody else has these pages")
        }
        cx.meet();
        for page in 0..pages {
            // By what this CPU remembers, if it does. Nobody asks the kernel.
            let was = shared_tests::glances(at(page)).unwrap_or(0);
            assert_eq!(
                was, 0,
                "a CPU still has page {page} of {pages}, which is forgotten"
            )
        }
        all_are(cx, 0);
        cx.meet();
        if cx.cpu.0 + 1 == cx.cpus {
            fill(cx, new)
        }
        cx.meet();
        all_are(cx, new);
        cx.meet();
        cx.drain();
        cx.round_done()
    }
}
/// Three pages with a letter each, and the middle one goes. The last still has its own letter, and may get other rights.
fn a_hole_in_the_middle(cx: &mut Cx) {
    let space = Active::own(cx);
    let [first, middle, last] = [0, 1, 2].map(|page| va((1 << 21) + (page * PAGE) as u64));
    map(cx, &space, Some(first), 3, WRITE).expect("room");
    for (at, letter) in [(first, b'a'), (middle, b'b'), (last, b'c')] {
        put(cx, &space, at.get(), &mut [letter]).expect("it may be written")
    }
    unmap(cx, &space, range(middle, 1)).expect("room");
    let cut = "what the space says of the pages beside a hole";
    assert_eq!(
        protect(cx, &space, range(last, 1), Some(READ)),
        Ok(()),
        "{cut}"
    );
    let has = [first, middle, last].map(|at| {
        let mut was = [0];
        get(cx, &space, at.get(), &mut was).map(|()| was[0])
    });
    assert_eq!(has, [Ok(b'a'), Err(0), Ok(b'c')], "{cut}")
}
/// Many changes in a small place, against a plain list of what each page should be. Each cuts mappings wherever
/// it begins and ends. A page without any rights looks as if it were gone. So if one is lost, the space says so only
/// when the next change needs a gap, or finds one.
pub fn a_mapping_is_cut_anywhere(cx: &mut Cx) {
    for _ in 0..cx.rounds() {
        a_hole_in_the_middle(cx);
        for each in [1, 40] {
            many_cuts(cx, each)
        }
        cx.round_done()
    }
}
/// Each page of the list stands for so many, and what goes for the first of them goes for the last. If they are many, a change
/// goes in pieces.
fn many_cuts(cx: &mut Cx, each: usize) {
    /// Up to the highest place, so that the space finds its gaps here too. As many below these are free again after each
    /// step, so there is always a gap.
    const PAGES: usize = 24;
    const ALL: usize = 2 * PAGES;
    let space = Active::own(cx);
    let place = |page: usize| va(UserVa::END - ((ALL - page) * each * PAGE) as u64);
    // The rights, and the byte that was written last.
    let mut want = [None::<(Option<Rights>, u8)>; ALL];
    for step in 1..=60_u8 {
        let first = PAGES + cx.below(PAGES);
        let pages = 1 + cx.below(ALL - first);
        let here = range(place(first), pages * each);
        let rights = [READ, WRITE][cx.below(2)];
        let new = Some((Some(rights), 0));
        let free = |at: &usize| want[*at..][..pages].iter().all(Option::is_none);
        match cx.below(6) {
            0 => {
                let at = map(cx, &space, Some(here.start), here.pages.0, rights);
                assert_eq!(at, Ok(here.start));
                want[first..][..pages].fill(new)
            }
            1 => {
                let says = first_in(cx, &space, here).map(|part| {
                    let pages = first..first + pages;
                    (part.range.start, part.rights, pages)
                });
                let these = first..first + pages;
                let mut there = these.clone().filter_map(|page| Some((page, want[page]?)));
                let there = there.next().map(|(page, (to, _))| (place(page), to, these));
                assert_eq!(says, there, "the first of what is there after step {step}")
            }
            2 | 3 => {
                let there = (0..=ALL - pages).rev().find(free);
                let there = there.expect("there is a gap");
                assert_eq!(
                    map(cx, &space, None, here.pages.0, rights),
                    Ok(place(there)),
                    "what the space says of its highest gap after step {step}"
                );
                want[there..][..pages].fill(new);
                unmap(cx, &space, range(place(0), PAGES * each)).expect("room");
                want[..PAGES].fill(None)
            }
            4 => {
                unmap(cx, &space, here).expect("room");
                want[first..][..pages].fill(None)
            }
            _ => {
                let to = [None, Some(READ), Some(WRITE)][cx.below(3)];
                let these = &mut want[first..][..pages];
                // It stops at the first hole.
                let hole = these.iter().position(Option::is_none);
                assert_eq!(
                    protect(cx, &space, here, to),
                    hole.map_or(Ok(()), |_| Err(MapError::Refused)),
                    "what the space says of a change of rights in step {step}"
                );
                these[..hole.unwrap_or(pages)]
                    .iter_mut()
                    .flatten()
                    .for_each(|(rights, _)| *rights = to)
            }
        }
        for (page, want) in want.iter_mut().enumerate() {
            let (rights, byte) = want.unwrap_or_default();
            let may = rights.is_some_and(|rights| rights.write);
            let last = (each > 1).then(|| (each - 1) * PAGE);
            for behind in iter::once(0).chain(last) {
                let at = va(place(page).get() + behind as u64);
                let says = [Access::Read, Access::Write, Access::Execute]
                    .map(|access| space.resolve(&mut cx.at, &cx.me, at, access).is_ok());
                assert_eq!(
                    says,
                    [rights.is_some(), may, false],
                    "what the space says of page {page} after step {step}"
                );
                let at = at.get();
                let mut was = [0];
                let reads = get(cx, &space, at, &mut was).is_ok();
                assert_eq!(reads, rights.is_some(), "page {page} after step {step}");
                if reads {
                    assert_eq!(was[0], byte, "page {page} is another one after step {step}")
                }
                let writes = put(cx, &space, at, &mut [step]).is_ok();
                assert_eq!(writes, may, "page {page} after step {step}");
            }
            if may {
                *want = Some((rights, step))
            }
        }
    }
    drop(space);
    cx.drain()
}
/// How many pieces of its own memory the kernel has out.
fn pieces(cx: &mut Cx) -> u64 {
    cx.drain();
    out(Count::PieceOut, Count::PieceBack)
}
/// Mappings side by side that are alike are one. So the list doesn't grow for good with what a program changes and changes
/// back, whatever comes first, and what goes for one long mapping goes for them together.
pub fn alike_neighbours_are_one(cx: &mut Cx) {
    alone(cx, pages_that_change_and_change_back)
}
fn pages_that_change_and_change_back(cx: &mut Cx) {
    const PAGES: usize = 1024;
    let place = |page: usize| va((1 << 21) + (page * PAGE) as u64);
    let page = |page: usize| range(place(page), 1);
    let space = Active::own(cx);
    map(cx, &space, Some(place(0)), PAGES, WRITE).expect("room");
    let one = pieces(cx);
    for n in 0..PAGES {
        protect(cx, &space, page(n), Some(READ)).expect("it's mapped");
        protect(cx, &space, page(n), Some(WRITE)).expect("it's mapped");
    }
    assert_eq!(pieces(cx), one, "pieces for pages that are as they were");
    // From its middle on, up and down.
    let from_the_middle = || (0..PAGES / 2).flat_map(|n| [PAGES / 2 + n, PAGES / 2 - 1 - n]);
    for to in [READ, WRITE] {
        for n in from_the_middle() {
            protect(cx, &space, page(n), Some(to)).expect("it's mapped")
        }
        assert_eq!(pieces(cx), one, "pieces once all pages are alike again")
    }
    for n in from_the_middle().step_by(3).chain(from_the_middle()) {
        map(cx, &space, Some(place(n)), 1, WRITE).expect("room");
    }
    assert_eq!(pieces(cx), one, "pieces for new pages where old ones were");
    // Those that aren't alike stay apart.
    let other = |n: &usize| n % 2 == 1;
    for n in (0..PAGES).filter(other) {
        protect(cx, &space, page(n), Some(READ)).expect("it's mapped")
    }
    assert_eq!(pieces(cx) - one, PAGES as u64 - 1, "pieces for unlike ones");
    protect(cx, &space, range(place(0), PAGES), Some(READ)).expect("it's mapped");
    assert_eq!(pieces(cx), one, "pieces after one change of all");
    unmap(cx, &space, range(place(0), PAGES)).expect("a whole one");

    // What was done to a page goes for the mapping that it's in, and for each part of that later.
    let (all, half) = (range(place(0), PAGES), range(place(0), PAGES / 2));
    for n in [PAGES / 2, 0] {
        map(cx, &space, Some(place(n)), PAGES / 2, READ).expect("room");
    }
    let is = |is_touched, range| {
        Some(Part {
            range,
            rights: Some(READ),
            most: Some(ALL),
            shows: Shows::Zeros,
            mark: Mark::default(),
            is_touched,
        })
    };
    assert_eq!(
        first_in(cx, &space, all),
        is(false, all),
        "two that are one"
    );
    let mut was = [1];
    get(cx, &space, place(PAGES - 1).get(), &mut was).expect("it may be read");
    assert_eq!(
        first_in(cx, &space, all),
        is(true, all),
        "one that is in use"
    );
    protect(cx, &space, range(place(PAGES / 2), 1), Some(WRITE)).expect("it's mapped");
    assert_eq!(first_in(cx, &space, all), is(true, half), "a part of it");
    let inside = range(place(3), 4);
    assert_eq!(
        first_in(cx, &space, inside),
        is(true, inside),
        "a few of its pages"
    );
}
/// A change of a long range goes in pieces, and nobody can tell: whoever says what a mapping allows hears of it once, and what
/// is new is one mapping that has nothing of the old one.
pub fn a_long_change_is_one(cx: &mut Cx) {
    alone(cx, pieces_that_nobody_sees)
}
fn pieces_that_nobody_sees(cx: &mut Cx) {
    const PAGES: usize = 700;
    let place = |page: usize| va((1 << 21) + (page * PAGE) as u64);
    let pages = |first: usize, behind: usize| range(place(first), behind - first);
    let space = Active::own(cx);
    // Two that aren't alike. The second one is as short as a piece.
    let long = [(pages(0, PAGES), WRITE), (pages(PAGES, PAGES + 64), READ)];
    for (part, rights) in long {
        map(cx, &space, Some(part.start), part.pages.0, rights).expect("room");
        touch(cx, &space, part)
    }
    let mut asked = [None; 10];
    let mut asks = asked.iter_mut();
    let me = &cx.me;
    let done = space.change(&mut cx.at, me, |all, at| {
        all.protect(at, me, pages(10, PAGES + 60), |part| {
            *asks.next().expect("it asks no ten times") = Some((part.range, part.rights));
            Some(Allowed {
                rights: Some(RUN),
                mark: part.mark,
            })
        })
    });
    assert_eq!(done, Ok(()));
    let mut each = [None; 10];
    each[0] = Some((pages(10, PAGES), Some(WRITE)));
    each[1] = Some((pages(PAGES, PAGES + 60), Some(READ)));
    assert_eq!(asked, each, "what was asked about");
    let all = pages(0, PAGES + 64);
    let its =
        |cx: &mut Cx, range| first_in(cx, &space, range).map(|part| (part.range, part.rights));
    let new = pages(10, PAGES + 60);
    assert_eq!(its(cx, pages(10, PAGES + 64)), Some((new, Some(RUN))));

    // The same rights as what is there, and nothing else of it.
    for rights in [WRITE, WRITE] {
        map(cx, &space, Some(all.start), all.pages.0, rights).expect("room");
        let new = Some(Part {
            range: all,
            rights: Some(rights),
            most: Some(ALL),
            shows: Shows::Zeros,
            mark: Mark::default(),
            is_touched: false,
        });
        let is = first_in(cx, &space, all);
        assert_eq!(is, new, "what is new, and nobody has touched");
        touch(cx, &space, all)
    }
    unmap(cx, &space, all).expect("a whole one")
}
/// A program that uses one place after the other, or many at once, has as many frames as before once they are unmapped. And a
/// fork hears nothing of them.
pub fn what_is_gone_costs_nothing(cx: &mut Cx) {
    alone(cx, places_that_come_and_go)
}
/// How many frames are out.
fn frames(cx: &mut Cx) -> u64 {
    cx.drain();
    out(Count::FrameOut, Count::FrameBack)
}
fn places_that_come_and_go(cx: &mut Cx) {
    const STAYS: u64 = 1 << 21;
    let own = |cx: &mut Cx, space: &Space, at: UserVa| {
        put(cx, space, at.get(), &mut [7]).expect("it may be written");
    };
    let sees = |cx: &mut Cx, space: &Space, at: UserVa, want: u8| {
        let mut was = [!want];
        get(cx, space, at.get(), &mut was).expect("it may be read");
        assert_eq!(was, [want], "what is at {:#x}", at.get())
    };
    let space = Active::own(cx);
    map(cx, &space, Some(va(STAYS)), 2, WRITE).expect("room");
    own(cx, &space, va(STAYS));
    let little = frames(cx);
    let list = pieces(cx);
    // Each place has a page, a block and a page table of its own. Further apart, it has a table more for 1 GiB, and one more
    // for 512 GiB.
    for (apart, places, each) in [(1 << 21, 400, 3), (1 << 30, 100, 4), (1 << 39, 200, 5)] {
        let place = |n: u64| va(STAYS + n * apart);
        for n in 1..=places {
            map(cx, &space, Some(place(n)), 1, WRITE).expect("room");
            own(cx, &space, place(n));
            assert_eq!(
                frames(cx) - little,
                each,
                "frames at a place {apart:#x} further"
            );
            if n % 2 == 0 {
                // Then nobody has an entry there any more, and the page table goes all the same.
                protect(cx, &space, range(place(n), 1), None).expect("it's mapped")
            }
            unmap(cx, &space, range(place(n), 1)).expect("a whole one");
            assert_eq!(
                frames(cx),
                little,
                "frames {n} times {apart:#x} further, once it's gone"
            );
        }
        for n in 1..=places {
            map(cx, &space, Some(place(n)), 1, WRITE).expect("room");
            own(cx, &space, place(n));
        }
        let pages = index((places * apart) / PAGE as u64);
        unmap(cx, &space, range(va(place(1).get() - PAGE as u64), pages)).expect("no hole in one");
        assert_eq!(
            frames(cx),
            little,
            "frames of {places} places that go at once"
        );
        assert_eq!(
            pieces(cx),
            list,
            "pieces of {places} places that go at once"
        );
        // Whoever maps over them wants the addresses, and not what was there: one mapping over all, or one over each. Behind
        // every second one something else is mapped, which nobody touches.
        let all = range(va(place(1).get() - PAGE as u64), pages);
        for at_once in [true, false] {
            for n in 1..=places {
                map(cx, &space, Some(place(n)), 1, WRITE).expect("room");
                own(cx, &space, place(n));
                if n % 2 == 0 {
                    let behind = va(place(n).get() + 2 * PAGE as u64);
                    map(cx, &space, Some(behind), 1, READ).expect("room");
                }
            }
            if at_once {
                reserve(cx, &space, Some(all.start), all.pages.0).expect("room");
            } else {
                for n in 1..=places {
                    map(cx, &space, Some(place(n)), 1, WRITE).expect("room");
                }
            }
            assert_eq!(
                frames(cx),
                little,
                "frames of {places} places that a new mapping covers, all at once: {at_once}"
            );
            if !at_once {
                own(cx, &space, place(1));
                sees(cx, &space, place(places), 0)
            }
            unmap(cx, &space, all).expect("no hole in one");
            assert_eq!(frames(cx), little, "frames once those are gone too")
        }
    }
    // The heap gives back what it doesn't need any more.
    let start = va(1 << 40);
    begin_heap(&space, &mut cx.at, &cx.me, start, UserVa::LOWEST).expect("nobody kills it");
    for len in [1 << 22, 0, 1 << 24, 0] {
        end_of_heap(cx, &space, start, va(start.get() + len));
        if len > 0 {
            own(cx, &space, va(start.get() + len - 1))
        } else {
            assert_eq!(frames(cx), little, "frames of a heap with nothing in it")
        }
    }
    let before = frames(cx);
    let child = shared_tests::fork(cx, &space);
    assert_eq!(frames(cx) - before, 1, "frames for a child with one page");
    // It has touched nothing, so there isn't even a page table. It gives back its share of the list as a whole, and needs none of its own.
    unmap(cx, &child, range(va(STAYS), 2)).expect("a whole one");
    assert_eq!(frames(cx) - before, 1, "frames for a child with nothing");
    drop(child);

    // What another mapping still reaches into stays, on both sides of the one that goes.
    let page = |n: u64| va((1 << 41) + n * PAGE as u64);
    for n in [0, 511, 512, 1023] {
        map(
            cx,
            &space,
            Some(page(n)),
            1,
            if n % 2 == 0 { READ } else { WRITE },
        )
        .expect("room");
        sees(cx, &space, page(n), 0)
    }
    unmap(cx, &space, range(page(511), 2)).expect("whole ones");
    let there = frames(cx) - little;
    assert_eq!(
        there,
        2 + 2 + 2 + 2,
        "pages, blocks, their tables, and those above"
    );
    for n in [0, 1023] {
        sees(cx, &space, page(n), 0)
    }
    assert_eq!(frames(cx) - little, there, "it was all there still");
    unmap(cx, &space, range(page(0), 1024)).expect("whole ones");
    assert_eq!(frames(cx), little, "frames once all of it has gone");
    sees(cx, &space, va(STAYS), 7)
}
/// How many bytes the heap has once its end has been asked to be there.
pub fn end_of_heap(cx: &mut Cx, space: &Space, start: UserVa, to: UserVa) -> u64 {
    let end = move_heap(space, &mut cx.at, &cx.me, Some(to), Most::ANYTHING);
    end.expect("nobody kills it").get() - start.get()
}
/// The end goes anywhere, and the program takes pages of its heap away, maps others there and changes their rights.
/// Against a plain list, which does what `mappings` has seen real Linux do.
pub fn the_heap_grows_and_shrinks(cx: &mut Cx) {
    const PAGES: usize = 12;
    let start = va(1 << 21);
    let place = |page: usize| va(start.get() + (page * PAGE) as u64);
    for _ in 0..cx.rounds() {
        let space = Active::own(cx);
        begin_heap(&space, &mut cx.at, &cx.me, start, UserVa::LOWEST).expect("nobody kills it");
        // Behind the last page there is something else, and it stays.
        map(cx, &space, Some(place(PAGES)), 1, READ).expect("room");
        let mut end = 0_usize;
        // Whether it may be written, and what was, at its beginning and at its end.
        let mut want = [None::<(bool, u8)>; PAGES];
        for step in 1..=60_u8 {
            let first = cx.below(PAGES);
            let pages = 1 + cx.below(PAGES - first);
            let here = range(place(first), pages);
            let writes = cx.below(2) == 0;
            let rights = if writes { WRITE } else { READ };
            match cx.below(6) {
                0..=2 => {
                    let to = cx.below((PAGES + 2) * PAGE);
                    let (old, new) = (end.div_ceil(PAGE), to.div_ceil(PAGE));
                    let may = if new > old {
                        // One page more has to be free.
                        new < PAGES && want[old..=new].iter().all(Option::is_none)
                    } else {
                        new == old || want[new..old].iter().any(Option::is_some)
                    };
                    if may {
                        end = to;
                        want[new.min(old)..old].fill(None);
                        want[old.min(new)..new].fill(Some((true, 0)))
                    }
                    let to = va(start.get() + to as u64);
                    let says = end_of_heap(cx, &space, start, to);
                    assert_eq!(says, end as u64, "the end of a heap after step {step}");
                    let below = end_of_heap(cx, &space, start, va(start.get() - 1));
                    assert_eq!(below, end as u64, "a heap that ends before it begins")
                }
                3 => {
                    unmap(cx, &space, here).expect("room");
                    want[first..][..pages].fill(None)
                }
                4 => {
                    map(cx, &space, Some(here.start), pages, rights).expect("room");
                    want[first..][..pages].fill(Some((writes, 0)))
                }
                _ => {
                    let these = &mut want[first..][..pages];
                    let hole = these.iter().position(Option::is_none);
                    let done = protect(cx, &space, here, Some(rights));
                    assert_eq!(done.is_ok(), hole.is_none());
                    these[..hole.unwrap_or(pages)]
                        .iter_mut()
                        .flatten()
                        .for_each(|(may, _)| *may = writes)
                }
            }
            for (page, want) in want.iter_mut().enumerate() {
                for at in [place(page).get(), place(page + 1).get() - 1] {
                    let mut was = [0];
                    let there = get(cx, &space, at, &mut was).is_ok().then_some(was[0]);
                    assert_eq!(
                        there,
                        want.map(|(_, byte)| byte),
                        "what is in page {page} of a heap after step {step}"
                    );
                    let wrote = put(cx, &space, at, &mut [step]).is_ok();
                    assert_eq!(wrote, want.is_some_and(|(may, _)| may), "page {page}")
                }
                if let Some((true, byte)) = want {
                    *byte = step
                }
            }
        }
        drop(space);
        cx.drain();
        cx.round_done();
    }
}
/// A heap that grows a page at a time is one mapping however long it gets, and ends a page before another one. A child
/// has a heap of its own, which begins and ends where its parent's did.
pub fn a_heap_that_meets_a_mapping(cx: &mut Cx) {
    alone(cx, a_long_heap)
}
fn a_long_heap(cx: &mut Cx) {
    const PAGES: usize = 700;
    let start = va(1 << 21);
    let bytes = |pages: usize| (pages * PAGE) as u64;
    let place = |page: usize| va(start.get() + bytes(page));
    let Pages(all) = OneEach::memory().frames.all();
    let space = Active::own(cx);
    begin_heap(&space, &mut cx.at, &cx.me, start, UserVa::LOWEST).expect("nobody kills it");
    map(cx, &space, Some(place(PAGES)), 1, READ).expect("room");
    assert_eq!(end_of_heap(cx, &space, start, place(1)), bytes(1));
    let one = pieces(cx);
    for page in 2..PAGES {
        assert_eq!(end_of_heap(cx, &space, start, place(page)), bytes(page));
    }
    assert_eq!(
        pieces(cx),
        one,
        "a heap takes more for each page it grows by"
    );
    for (to, what) in [
        (place(PAGES), "it touches the other one"),
        (va(place(PAGES - 1).get() + 1), "a byte is a page"),
        (place(PAGES + 1), "it goes over the other one"),
        (va(UserVa::END - 1), "nothing is behind the last page"),
    ] {
        assert_eq!(
            end_of_heap(cx, &space, start, to),
            bytes(PAGES - 1),
            "{what}"
        )
    }
    unmap(cx, &space, range(place(PAGES), 1)).expect("room");
    // As much at once as there is memory, and then once more. But no more than that at once.
    let mut end = PAGES - 1;
    for (more, may) in [(all + 1, false), (all, true), (all + 1, false), (all, true)] {
        let now = end_of_heap(cx, &space, start, place(end + more));
        end += if may { more } else { 0 };
        assert_eq!(now, bytes(end), "{more} pages more of {all}")
    }
    put(cx, &space, start.get(), &mut [1]).expect("it may be written");

    let child = shared_tests::fork(cx, &space);
    assert_eq!(end_of_heap(cx, &child, start, place(1)), bytes(1));
    assert_eq!(
        end_of_heap(cx, &child, start, place(3)),
        bytes(3),
        "a child's heap"
    );
    put(cx, &child, start.get(), &mut [2]).expect("it may be written");
    let mut was = [0];
    get(cx, &space, start.get(), &mut was).expect("it may be read");
    assert_eq!(was, [1], "a child writes into its parent's heap");
    assert_eq!(
        end_of_heap(cx, &space, start, place(end - 1)),
        bytes(end - 1),
        "its parent's heap is as long as it was"
    );
}
/// One mapping, whose pages belong to the CPUs in turn. Each does what it likes with its own, all at the same time,
/// and finds there what it left. So a change may cut what another CPU is just cutting too, or join it with what is beside
/// it.
pub fn every_cpu_cuts_one_space(cx: &mut Cx) {
    const EACH: usize = 12;
    let space = Active::shared(cx);
    let (who, cpus) = (cx.cpu.0 as usize, cx.cpus as usize);
    let all = range(va(1 << 21), EACH * cpus);
    let place = |mine: usize| va(all.start.get() + ((mine * cpus + who) * PAGE) as u64);
    for _ in 0..cx.rounds() {
        if who == 0 {
            map(cx, &space, Some(all.start), all.pages.0, WRITE).expect("room");
        }
        cx.meet();
        // May it be written, and what was.
        let mut want = [Some((true, 0)); EACH];
        for step in 1..=10_u8 {
            let mine = cx.below(EACH);
            let here = range(place(mine), 1);
            let writes = cx.below(2) == 0;
            let rights = if writes { WRITE } else { READ };
            match cx.below(3) {
                0 => {
                    unmap(cx, &space, here).expect("room");
                    want[mine] = None
                }
                1 => {
                    let at = map(cx, &space, Some(here.start), 1, rights);
                    assert_eq!(at, Ok(here.start));
                    want[mine] = Some((writes, 0))
                }
                _ => {
                    let done = protect(cx, &space, here, Some(rights));
                    assert_eq!(done.is_ok(), want[mine].is_some());
                    want[mine] = want[mine].map(|(_, byte)| (writes, byte))
                }
            }
            for (mine, want) in want.iter_mut().enumerate() {
                let at = place(mine).get();
                let mut was = [0];
                let there = get(cx, &space, at, &mut was).is_ok().then_some(was[0]);
                assert_eq!(
                    there,
                    want.map(|(_, byte)| byte),
                    "a page after step {step}"
                );
                let wrote = put(cx, &space, at, &mut [step]).is_ok();
                let may = want.is_some_and(|(writes, _)| writes);
                assert_eq!(wrote, may, "a right after step {step}");
                if wrote {
                    *want = Some((true, step))
                }
            }
        }
        cx.meet();
        if who == 0 {
            unmap(cx, &space, all).expect("whole mappings")
        }
        cx.drain();
        cx.meet();
        cx.round_done()
    }
}
/// Set by the first CPU when it's done.
static OVER: AtomicU32 = AtomicU32::new(0);
/// Up to which round the second CPU has written to each page.
static COPIED: AtomicU32 = AtomicU32::new(0);
/// Up to which round it has found that they are gone.
static STOPPED: AtomicU32 = AtomicU32::new(0);
/// Does `turn` until the first CPU is done.
fn until_over(cx: &mut Cx, mut turn: impl FnMut(&mut Cx)) {
    while OVER.load(SeqCst) == 0 {
        turn(cx)
    }
    for _ in 0..cx.rounds() {
        cx.round_done()
    }
}
/// In which round the pages have begun to go back.
static GO_BACK: AtomicU32 = AtomicU32::new(0);
/// Every CPU has flushed the pages, and the first of them is about to go back.
static UNMAPPED: Meeting = Meeting::new("a copy finds its page gone before the page goes back");
/// A copy that an unmap cuts short has written to the pages up to there. Once they go back, none writes to them
/// any more.
///
/// In each round the first CPU unmaps them while the second one copies, and stops as the first page goes back. The
/// second one goes on until it finds them gone. The others copy all the time.
pub fn unmap_beside_a_copy(cx: &mut Cx) {
    const PAGES: usize = 3;
    const LEN: usize = 1500;
    let space = Active::shared(cx);
    let here = range(va(1 << 21), PAGES);
    let copy = |cx: &mut Cx| {
        let at = here.start.get() + cx.below(PAGES * PAGE - LEN) as u64;
        let done = put(cx, &space, at, &mut [1; LEN]);
        assert!(done.is_ok() || done < Err(LEN));
        done
    };
    match cx.cpu.0 {
        0 => {
            // It keeps the block there. Else that would go back as well, and nobody has to flush for a block.
            let beside = va(here.start.get() + (PAGES * PAGE) as u64);
            map(cx, &space, Some(beside), 1, READ).expect("room");
            get(cx, &space, beside.get(), &mut [0]).expect("it may be read");
            let mut gone = UNMAPPED.stays(cx.rounds());
            for round in 1..=cx.rounds() {
                map(cx, &space, Some(here.start), PAGES, WRITE).expect("room");
                // So the other CPU remembers the pages.
                while COPIED.load(SeqCst) != round {
                    spin_loop()
                }
                let stops = || {
                    GO_BACK.store(round, SeqCst);
                    gone.stay()
                };
                let there = Place::Counts(Count::FrameBack);
                OneEach::during(there, stops, || unmap(cx, &space, here))
                    .expect("it's all of a mapping");
                while STOPPED.load(SeqCst) != round {
                    spin_loop()
                }
                cx.drain();
                cx.round_done();
            }
            OVER.store(1, SeqCst)
        }
        1 => {
            let mut gone = UNMAPPED.comes(cx.rounds());
            let mut cut = AtLeast::times(
                1,
                "an unmap cuts a copy short",
                "nobody but the CPU knows how far a copy is when the page goes",
            );
            for round in 1..=cx.rounds() {
                // Each page, or it would have to look for it later.
                for page in 0..PAGES {
                    let at = here.start.get() + (page * PAGE) as u64;
                    while put(cx, &space, at, &mut [1]).is_err() {}
                }
                COPIED.store(round, SeqCst);
                let done = loop {
                    let go_back = GO_BACK.load(SeqCst) == round;
                    // The first CPU has the lock that a copy wants when it finds no page.
                    let comes = || gone.come();
                    match OneEach::during(Place::HasToWait, comes, || copy(cx)) {
                        Err(done) => break done,
                        Ok(()) => assert!(!go_back, "a copy writes to a page that goes back"),
                    }
                };
                if done > 0 {
                    cut.saw()
                }
                STOPPED.store(round, SeqCst);
                cx.round_done()
            }
        }
        _ => until_over(cx, |cx| _ = copy(cx)),
    }
}
/// One CPU copies into a space that isn't the running program's, and another one unmaps the page there. Whoever comes
/// second waits. So either all bytes are in the page before it goes, or the copy finds no page. It never writes to a
/// frame that is free, or somebody else's by then.
pub fn a_copy_beside_an_unmap(cx: &mut Cx) {
    static UNMAP: Meeting = Meeting::new("an unmap comes while the kernel copies into the page");
    static COPY: Meeting = Meeting::new("a copy comes while the page is taken out");
    const LEN: usize = 100;
    let here = range(va(1 << 21), 1);
    let at = here.start.get();
    // One round each way.
    let each = cx.rounds().div_ceil(2);
    let mut unmaps = (cx.cpu.0 == 0).then(|| (UNMAP.comes(each), COPY.stays(each)));
    let mut copies = (cx.cpu.0 == 1).then(|| (UNMAP.stays(each), COPY.comes(each)));
    for round in 0..2 * each {
        let copy_first = round % 2 == 0;
        // Nobody runs in it when the two meet.
        let space = Active::shared(cx).leave();
        let child = (cx.cpu.0 == 0).then(|| {
            Active::with(cx, &space, |cx, space| {
                map(cx, space, Some(here.start), 1, WRITE).expect("room");
                put(cx, space, at, &mut [1; LEN]).expect("it may be written");
                // So the page is copied first, and that is counted while the copy has it.
                shared_tests::fork(cx, space)
            })
        });
        cx.meet();
        let mut waited = false;
        if let Some((unmap_comes, copy_comes)) = &mut unmaps {
            if copy_first {
                unmap_comes.wait();
                let come = || {
                    waited = true;
                    unmap_comes.come()
                };
                OneEach::during(Place::HasToWait, come, || unmap(cx, &space, here))
            } else {
                let there = Place::Counts(Count::Flush);
                OneEach::during(there, || copy_comes.stay(), || unmap(cx, &space, here))
            }
            .expect("it's all of a mapping");
            assert_eq!(
                waited, copy_first,
                "an unmap takes the page while it's in use"
            );
            // The page is free from here on.
            cx.drain()
        } else if let Some((unmap_comes, copy_comes)) = &mut copies {
            let done = if copy_first {
                let there = Place::Counts(Count::PageCopied);
                let bytes = &mut [2; LEN];
                OneEach::during(there, || unmap_comes.stay(), || put(cx, &space, at, bytes))
            } else {
                copy_comes.wait();
                let come = || {
                    waited = true;
                    copy_comes.come()
                };
                OneEach::during(Place::HasToWait, come, || {
                    put(cx, &space, at, &mut [2; LEN])
                })
            };
            assert_eq!(waited, !copy_first, "a copy goes to a page that is going");
            assert_eq!(
                done,
                if copy_first { Ok(()) } else { Err(0) },
                "how far it got"
            )
        }
        cx.meet();
        if let Some(child) = child {
            Active::with(cx, &child, |cx, space| {
                let mut was = [0; LEN];
                get(cx, space, at, &mut was).expect("it may be read");
                assert_eq!(was, [1; LEN], "a child sees what came after the fork")
            })
        }
        drop(space);
        cx.drain();
        cx.meet();
        assert_eq!(
            out(Count::FrameOut, Count::FrameBack),
            0,
            "a frame stayed behind"
        );
        cx.meet();
        cx.round_done()
    }
    if cx.cpu.0 == 0 {
        // Each free frame is looked at once more.
        free_frames(cx);
    }
}
/// The number of the last page that the first CPU has begun to map.
static BEGUN: AtomicU32 = AtomicU32::new(0);
/// The number of the last one that has its bytes.
static WRITTEN: AtomicU32 = AtomicU32::new(0);
/// The number of the last one that the second CPU has surely looked at.
static LOOKED: AtomicU32 = AtomicU32::new(0);
/// The old page is gone, and every CPU has flushed it. The new one isn't there yet.
static GAP: Meeting = Meeting::new("a copy comes while no page is there");
/// A copy never finds that a page is missing while another mapping takes its place. It finds what is there now,
/// and nothing older than what was there when it began.
///
/// So in each round the first CPU stops in between, until the second one has looked for the page and found none. The
/// others look all the time.
///
/// One copy may have some of its bytes from the old page and some from the new one. arm64 reads these four one by
/// one, and a copy that finds nothing at the second goes on there once the new page has come. An Apple M4 shows it.
/// So each byte is judged alone.
pub fn a_mapping_takes_anothers_place(cx: &mut Cx) {
    let space = Active::shared(cx);
    let here = va(1 << 21);
    // Never 0, which is what a new page has at first.
    let mark = |page: u32| (page % 255) as u8 + 1;
    let replace = |cx: &mut Cx, page: u32| {
        BEGUN.store(page, SeqCst);
        let at = map(cx, &space, Some(here), 1 + page as usize % 2, WRITE);
        assert_eq!(at, Ok(here));
        touch(cx, &space, range(here, 1));
        put(cx, &space, here.get(), &mut [mark(page); 4]).expect("it may be written");
        WRITTEN.store(page, SeqCst)
    };
    // Returns the oldest page that it may have found.
    let look = |cx: &mut Cx| {
        let first = WRITTEN.load(SeqCst);
        let mut was = [0; 4];
        let all = get(cx, &space, here.get(), &mut was);
        assert_eq!(all, Ok(()), "there was always a page here");
        // Without it an arm64 CPU may look here before it has all the bytes.
        fence(SeqCst);
        let last = BEGUN.load(SeqCst);
        for byte in was {
            let new = byte == 0 && first < last;
            assert!(
                new || (first..=last).any(|page| mark(page) == byte),
                "a page of before: {was:?}, and page {first} has {}, and {last} was the last",
                mark(first)
            )
        }
        first
    };
    if cx.cpu.0 == 0 {
        // Its block has another page. Or the block would go each time, and its list is the first frame that comes back: that needs
        // no flush, so the two would meet before the page has gone.
        let beside = range(va(here.get() + 8 * PAGE as u64), 1);
        map(cx, &space, Some(beside.start), 1, WRITE).expect("room");
        touch(cx, &space, beside);
        replace(cx, 0)
    }
    cx.meet();
    match cx.cpu.0 {
        0 => {
            let mut gap = GAP.stays(cx.rounds());
            for page in 1..=cx.rounds() {
                // The old page's frame comes back in the gap.
                let there = Place::Counts(Count::FrameBack);
                OneEach::during(there, || gap.stay(), || replace(cx, page));
                // So the other CPU remembers this page when the next one takes its place.
                while LOOKED.load(SeqCst) != page {
                    spin_loop()
                }
                cx.drain();
                cx.round_done();
            }
            OVER.store(1, SeqCst)
        }
        1 => {
            let mut gap = GAP.comes(cx.rounds());
            for page in 1..=cx.rounds() {
                gap.wait();
                // Without it an arm64 CPU may look for the page before it sees that the other is there.
                fence(Acquire);
                let mut found_none = false;
                let comes = || {
                    found_none = true;
                    gap.come()
                };
                OneEach::during(Place::HasToWait, comes, || look(cx));
                assert!(
                    found_none,
                    "a page of before: it's gone, and a copy finds it"
                );
                while look(cx) != page {}
                LOOKED.store(page, SeqCst);
                cx.round_done()
            }
        }
        _ => until_over(cx, |cx| _ = look(cx)),
    }
}
/// 64 pages go in one piece, with one flush. So more go in turns, and fewer go together, whatever mappings they are of. That's so
/// where something else stays in the same 2 MiB. If nothing does, all pages there go in one piece, with their page tables.
pub fn more_than_64_pages_go_in_turns(cx: &mut Cx) {
    let frames_out = || out(Count::FrameOut, Count::FrameBack);
    // The counters don't know the heap's own pages. To take every frame there is does, but it takes long.
    let free = (cx.cpu.0 == 0).then(|| free_frames(cx));
    for _ in 0..cx.rounds() {
        // Only one CPU does anything, because the flushes of all are counted.
        if cx.cpu.0 == 0 {
            for (mappings, pages, turns, has_neighbour) in [
                (1, 64, 1),
                (1, 65, 2),
                (1, 128, 2),
                (1, 150, 3),
                (6, 10, 1),
                (3, 30, 2),
            ]
            .into_iter()
            .flat_map(|(mappings, pages, turns)| {
                [(mappings, pages, turns, true), (mappings, pages, 1, false)]
            }) {
                let space = Active::own(cx);
                let all = range(va(1 << 21), mappings * pages);
                // The heap keeps the frames that it has once cut. So it has to have them before anybody counts.
                map(cx, &space, Some(all.start), 1, WRITE).expect("room");
                touch(cx, &space, range(all.start, 1));
                unmap(cx, &space, range(all.start, 1)).expect("a whole one");
                cx.drain();
                let had = frames_out();
                let neighbour = range(va((1 << 21) + (511 * PAGE) as u64), 1);
                if has_neighbour {
                    map(cx, &space, Some(neighbour.start), 1, WRITE).expect("room");
                }
                for n in 0..mappings {
                    let at = va((1 << 21) + (n * pages * PAGE) as u64);
                    map(cx, &space, Some(at), pages, WRITE).expect("room");
                }
                touch(cx, &space, all);
                let before = OneEach::counts()[Count::Flush as usize];
                unmap(cx, &space, all).expect("whole mappings");
                let flushes = OneEach::counts()[Count::Flush as usize] - before;
                assert_eq!(
                    flushes, turns,
                    "{mappings} times {pages} pages, beside another one: {has_neighbour}"
                );
                if has_neighbour {
                    unmap(cx, &space, neighbour).expect("a whole one")
                }
                cx.drain();
                assert_eq!(frames_out(), had, "frames, once they are gone");
                drop(space);
            }
        }
        cx.drain();
        cx.round_done()
    }
    if let Some(free) = free {
        let kept = free - free_frames(cx);
        assert!(
            kept < 10,
            "{kept} frames are still out, and the heap may have cut some"
        );
    }
}
/// Two spaces have other pages at the same place, and one after the other gets a new space's. On real CPUs all of
/// them have the same id today.
pub fn ids_are_reused_safely(cx: &mut Cx) {
    let here = va(1 << 21);
    let new = |cx: &mut Cx, mark: u32| {
        let space = Active::own(cx);
        map(cx, &space, Some(here), 1, WRITE).expect("room");
        put(cx, &space, here.get(), &mut bytes(mark * 16 + cx.cpu.0)).expect("it may be written");
        space.0.clone().expect("it's there")
    };
    let mut two = [new(cx, 0), new(cx, 1)];
    for round in 2..cx.rounds() + 2 {
        for (n, space) in two.iter().enumerate() {
            let space = Active::new(space.clone());
            let mut was = [0; 4];
            get(cx, &space, here.get(), &mut was).expect("it's there");
            let mark = round - 2 + (n as u32 + round) % 2;
            let mark = bytes(mark * 16 + cx.cpu.0);
            assert_eq!(was, mark, "a page of another space, in round {round}");
        }
        two[round as usize % 2] = new(cx, round);
        cx.drain();
        cx.round_done();
    }
    drop(two)
}

fn a_range_splits_inside_itself() {
    let start = UserVa::END - 8;
    let range = |at, len| range_of(at, len).expect("in the user half");
    let all = range(start, 8);
    for n in 0..=8 {
        let parts = (range(start, n), range(start + n as u64, 8 - n));
        assert_eq!(all.split_at(n), Some(parts));
    }
    assert_eq!((all.split_at(9), all.split_at(usize::MAX)), (None, None));
}

/// How long one touch of a new page takes, while every CPU touches others: first all of them in one mapping, each in its own
/// 2 MiB, and then each in a mapping of its own. It adds up, over all CPUs, the shortest of all rounds.
fn touches_in_time(cx: &mut Cx) {
    const PAGES: usize = 512;
    let mine = |cx: &Cx, first: u64, apart: u64| va(first + u64::from(cx.cpu.0) * apart);
    let mut least = [u64::MAX; 3];
    for _ in 0..cx.rounds() {
        let space = Active::shared(cx);
        let own = mine(cx, 1 << 40, 1 << 30);
        map(cx, &space, Some(own), PAGES, WRITE).expect("room");
        let one = va(1 << 30);
        let down = va(1 << 35);
        if cx.cpu.0 == 0 {
            let pages = PAGES * cx.cpus as usize;
            map(cx, &space, Some(one), pages, WRITE).expect("room");
            map(cx, &space, Some(down), pages, WRITE).expect("room");
        }
        let part = |of: UserVa| mine(cx, of.get(), (PAGES * PAGE) as u64);
        // From the last page down nothing comes along, so each touch shares the list with the others'.
        let ways = [(part(one), false), (own, false), (part(down), true)];
        for ((start, goes_down), least) in ways.into_iter().zip(&mut least) {
            cx.meet();
            let begin = Cpu::now();
            for n in 0..PAGES {
                let page = if goes_down { PAGES - 1 - n } else { n };
                let at = start.get() + (page * PAGE) as u64;
                put(cx, &space, at, &mut [1]).expect("it may be written")
            }
            *least = (*least).min((Cpu::now().0 - begin.0) / PAGES as u64)
        }
        cx.meet();
        drop(space);
        cx.drain();
        cx.meet();
        cx.round_done()
    }
    for (out, least) in cx.shared.out[4..].iter().zip(least) {
        out.fetch_add(least, Relaxed);
    }
}

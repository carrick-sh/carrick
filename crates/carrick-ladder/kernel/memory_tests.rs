//! The tests of `kernel/memory.rs`. Each runs on every CPU at once. `tests/fake_memory.rs` runs them on
//! the fake CPU too.
use crate::cx::Cx;
use carrick_arch::{Arch, Frame, KernelStack, PAGE, UserVa};
use carrick_ladder::one_each::{Cpu, OneEach};
use carrick_mem::{
    Array, Bytes, Counted, Map, Memory, NoMemory, Pool, Pooled, Ref, Space, Sys, Vacant, as_dyn,
};
use carrick_sync::{At, Drain, Keep, Law, Level, Locked, ObjectL};
use carrick_wire::Count;
use core::{
    array,
    ptr::{self, null_mut},
    sync::atomic::{
        AtomicPtr, AtomicU32, AtomicU64,
        Ordering::{Relaxed, SeqCst},
    },
};

/// False if `test` isn't in this file.
pub fn row(cx: &mut Cx, test: &str) -> bool {
    match test {
        "freed_frames_are_never_read" => freed_frames_are_never_read(cx),
        "control_written_after_it_was_freed" => control_written_after_it_was_freed(cx),
        "control_link_written_after_it_was_freed" => control_link_written_after_it_was_freed(cx),
        "control_piece_written_after_it_was_freed" => control_piece_written_after_it_was_freed(cx),
        "control_frame_given_back_twice" => control_frame_given_back_twice(cx),
        "a_frame_that_claims_to_be_free" => a_frame_that_claims_to_be_free(cx),
        "stacks_are_reused" => stacks_are_reused(cx),
        "neighbouring_frames_or_no_memory" => neighbouring_frames_or_no_memory(cx),
        "the_last_ref_ends_at_a_drain_point" => the_last_ref_ends_at_a_drain_point(cx),
        "a_pool_knows_who_is_live" => a_pool_knows_who_is_live(cx),
        "control_a_walk_after_a_stranger" => control_a_walk_after_a_stranger(cx),
        "collections_keep_what_they_hold" => collections_keep_what_they_hold(cx),
        "an_empty_space_gives_back_its_root" => an_empty_space_gives_back_its_root(cx),
        "stock_frames_are_zeros" => stock_frames_are_zeros(cx),
        "stock_coalesces_and_splits" => stock_coalesces_and_splits(cx),
        "stock_one_batch_for_host_check" => stock_one_batch_for_host_check(cx),
        "control_dropped_untouched_stock_batch" => control_dropped_untouched_stock_batch(cx),
        "control_dropped_touched_stock_batch" => control_dropped_touched_stock_batch(cx),
        "control_written_after_it_was_stocked" => control_written_after_it_was_stocked(cx),
        _ => return false,
    }
    true
}
/// After any test, once every CPU has come here.
pub fn check(cx: &mut Cx) {
    cx.drain();
    cx.meet();
    if cx.cpu.0 == 0 {
        // SAFETY: all the others wait for this one.
        assert_eq!(unsafe { memory().check(&mut cx.at.lend()) }, Ok(()));
    }
    cx.meet()
}
fn memory() -> &'static Memory<OneEach> {
    OneEach::memory()
}
/// How many are out: made, and not given back.
pub fn out(what: Count, back: Count) -> u64 {
    let counts = OneEach::counts();
    counts[what as usize] - counts[back as usize]
}

/// How many frames can still be had, one by one, beside the 64 for this list of them. All are written
/// to. For one CPU at a time.
pub fn free_frames(cx: &mut Cx) -> usize {
    cx.drain();
    let mut all = Array::<Counted<OneEach>, OneEach>::new();
    all.reserve(&mut cx.at, 1 << 15)
        .expect("room for all of them");
    while let Ok(mut frame) = memory().frames.take(&mut cx.at) {
        words(&mut frame).fill(u64::MAX);
        all.push(frame).ok().expect("there aren't that many")
    }
    let refused = long(cx, 2).is_err();
    assert!(refused, "every frame was out");
    let n = all.len();
    drop(all);
    cx.drain();
    n
}

/// What `free_frames` finds if no frame is missing: every one, but for the two tables and that list.
fn all_frames(cx: &Cx) -> usize {
    let stacks = Cpu::STACKS.div_ceil(8 * PAGE);
    let given = (cx.free.end.0 - cx.free.start.0) as usize - stacks;
    given - given.div_ceil(1 + PAGE / 4) - 64
}

/// The words of a frame that this CPU has to itself.
fn words(frame: &mut Counted<OneEach>) -> &mut [u64; PAGE / 8] {
    // SAFETY: its only count is the caller's, and nothing maps it.
    unsafe { Cpu::window(frame.frame()).cast().as_mut() }
}
/// The same for a stack.
fn stack_words(stack: &mut KernelStack) -> &mut [u64; KernelStack::LEN / 8] {
    // SAFETY: the stack is the caller's, and nothing runs on it.
    unsafe { stack.lowest().cast().as_mut() }
}
/// As much of it as a thread may use.
fn stack_in_use(stack: &mut KernelStack) -> &mut [u64] {
    &mut stack_words(stack)[(4 << 10) / 8..]
}
/// Every frame comes as zeros, though many had something else before. And while a CPU has one, nobody
/// else writes there.
fn freed_frames_are_never_read(cx: &mut Cx) {
    if cx.cpu.0 == 0 {
        // From here on, no frame is new.
        assert_eq!(free_frames(cx), all_frames(cx));
    }
    cx.meet();
    let mut held: [Option<(Counted<OneEach>, u64)>; 8] = [const { None }; 8];
    for round in 0..cx.rounds() {
        let slot = cx.below(held.len());
        if let Some((frame, mark)) = held[slot].take() {
            // One count is enough to keep it.
            let mut other = frame.clone();
            drop(frame);
            cx.drain();
            let same = words(&mut other).iter().all(|&w| w == mark);
            assert!(same, "somebody else wrote there");
        }
        // Some wait for the next drain point, and others don't.
        if cx.below(4) != 0 {
            cx.drain()
        }
        let mut frame = memory()
            .frames
            .take(&mut cx.at)
            .expect("most frames are free");
        assert!(
            words(&mut frame).iter().all(|&w| w == 0),
            "a frame wasn't zeroed"
        );
        let mark = u64::from(round) << 8 | u64::from(cx.cpu.0) | 1 << 63;
        words(&mut frame).fill(mark);
        held[slot] = Some((frame, mark));
        cx.round_done();
    }
    drop(held);
    cx.drain();
    cx.meet();
    assert_eq!(
        out(Count::FrameOut, Count::FrameBack),
        0,
        "frames were left behind"
    );
}

/// The allocator itself finds out who writes to a frame after it's free.
fn control_written_after_it_was_freed(cx: &mut Cx) {
    let frame = memory().frames.take(&mut cx.at).expect("a frame");
    let place = Cpu::window(frame.frame()).cast::<u64>();
    drop(frame);
    cx.drain();
    // SAFETY: none. That's the mistake.
    unsafe { place.add(cx.below(PAGE / 8)).write(7) };
    let _again = memory().frames.take(&mut cx.at);
}

/// The same for the seal of its link, which nothing else would miss.
fn control_link_written_after_it_was_freed(cx: &mut Cx) {
    let frame = memory().frames.take(&mut cx.at).expect("a frame");
    let place = Cpu::window(frame.frame()).cast::<u64>();
    drop(frame);
    cx.drain();
    // SAFETY: none. That's the mistake.
    unsafe { place.add(2).write(7) };
    let _again = memory().frames.take(&mut cx.at);
}
/// The same for a piece of the heap, past its link.
fn control_piece_written_after_it_was_freed(cx: &mut Cx) {
    let piece = Bytes::<OneEach>::new(&mut cx.at, &[1; 64]).expect("room");
    let place = piece.as_ptr().cast::<u64>().cast_mut();
    drop(piece);
    cx.drain();
    // SAFETY: none. That's the mistake.
    unsafe { place.add(3 + cx.below(5)).write(7) };
    let _again = Bytes::<OneEach>::new(&mut cx.at, &[1; 64]);
}
/// And it finds out who gives a frame back that isn't out any more.
fn control_frame_given_back_twice(cx: &mut Cx) {
    let frame = memory().frames.take(&mut cx.at).expect("a frame");
    #[expect(clippy::disallowed_methods, reason = "a second owner is the mistake")]
    // SAFETY: none. That's the mistake.
    let same = unsafe { ptr::from_ref(&frame).read() };
    drop(frame);
    drop(same);
}

/// A program can write anything in its page, also what a free one looks like. When its neighbour comes
/// back, the two mustn't join: only the table says what is free.
fn a_frame_that_claims_to_be_free(cx: &mut Cx) {
    for _ in 0..cx.rounds() {
        // One CPU at a time, so that it gets neighbours.
        for turn in 0..cx.cpus {
            if turn == cx.cpu.0 {
                claim_to_be_free(cx)
            }
            cx.meet()
        }
        cx.round_done()
    }
}
fn claim_to_be_free(cx: &mut Cx) {
    let mut take = || memory().frames.take(&mut cx.at).ok();
    let mut held: [_; 32] = array::from_fn(|_| take());
    let numbers = held
        .each_ref()
        .map(|f| f.as_ref().expect("a frame").frame().0);
    // Two that would join if both were free.
    let halves = |&(a, b): &(usize, usize)| numbers[a] ^ 1 == numbers[b];
    let all = (0..32).flat_map(|a| (0..32).map(move |b| (a, b)));
    let mut pairs = all.filter(halves);
    let ((free, copy), (goes, claims)) = (pairs.next().expect("two"), pairs.nth(1).expect("four"));

    // What a free frame looks like, because it is one.
    let model = Cpu::window(Frame(numbers[free])).cast::<[u64; PAGE / 8]>();
    held[free] = None;
    cx.drain();
    // SAFETY: nobody else takes memory now, so nobody changes it.
    let model = unsafe { model.as_ref() };
    assert!(
        model.iter().any(|&w| w != 0),
        "a free frame has its link, at least"
    );
    for to in [copy, claims] {
        words(held[to].as_mut().expect("ours")).copy_from_slice(model)
    }
    held[goes] = None;
    cx.drain();

    // If they had joined, two would have the one that claims.
    let runs: [_; 8] = array::from_fn(|_| long(cx, 2).expect("room"));
    let two = held.get_disjoint_mut([copy, claims]).expect("two frames");
    let [copy, same] = two.map(|frame| words(frame.as_mut().expect("ours")));
    let same = copy == same;
    let claims = Cpu::window(Frame(numbers[claims])).cast::<u64>();
    for mut run in runs {
        while run.push(1).is_ok() {}
        let run = run.as_ptr_range();
        assert!(
            !run.contains(&claims.as_ptr().cast_const()),
            "it was given out twice"
        );
    }
    assert!(same, "somebody wrote to a frame that is out");
    drop(held);
    cx.drain()
}

/// There are never more stacks than were out at once, and no two threads have the same one.
fn stacks_are_reused(cx: &mut Cx) {
    const HELD: usize = 3;
    if cx.cpu.0 == 0 {
        let mut first = memory().stacks.take(&mut cx.at).expect("a stack");
        let new = stack_words(&mut first)
            .iter()
            .all(|&w| w == KernelStack::UNUSED);
        assert!(new, "a new stack isn't filled");
        memory().stacks.give(&mut cx.at.lend(), first);
        // Four frames for each new one. The first page table covers these too.
        let before = free_frames(cx);
        let some: [_; HELD] = array::from_fn(|_| memory().stacks.take(&mut cx.at));
        for stack in some {
            memory()
                .stacks
                .give(&mut cx.at.lend(), stack.expect("a stack"))
        }
        let took = before - free_frames(cx);
        assert_eq!(took, (HELD - 1) * KernelStack::PAGES, "frames got lost");
    }
    cx.meet();
    let most = HELD * cx.cpus as usize;
    let mut held: [Option<(KernelStack, u64)>; HELD] = [const { None }; HELD];
    for round in 0..cx.rounds() {
        let slot = cx.below(HELD);
        if let Some((mut stack, mark)) = held[slot].take() {
            assert!(
                stack_in_use(&mut stack).iter().all(|&w| w == mark),
                "two have this stack"
            );
            memory().stacks.give(&mut cx.at.lend(), stack);
        }
        let mut stack = memory().stacks.take(&mut cx.at).expect("a stack");
        let place = (0..most).find(|&place| Cpu::stack_at(place) == stack.lowest());
        assert!(
            place.is_some(),
            "a new stack was made, though one was spare"
        );
        let mark = u64::from(round) << 8 | u64::from(cx.cpu.0) | 1 << 63;
        stack_in_use(&mut stack).fill(mark);
        held[slot] = Some((stack, mark));
        cx.round_done();
    }
    for (stack, _) in held.into_iter().flatten() {
        memory().stacks.give(&mut cx.at.lend(), stack)
    }
    cx.meet();
    assert_eq!(out(Count::StackOut, Count::StackBack), 0);
}

const LONGEST: usize = 512;
/// Neighbouring frames, seen as one long array of words.
type Long = Array<u64, OneEach>;
fn long(cx: &mut Cx, pages: usize) -> Result<Long, NoMemory> {
    let mut long = Long::new();
    long.reserve(&mut cx.at, pages * PAGE / 8)?;
    let at = long.as_ptr().addr();
    let aligned = at.is_multiple_of((pages * PAGE).next_power_of_two());
    assert!(aligned, "{pages} pages at {at:#x} aren't aligned");
    Ok(long)
}
/// As many of the longest as there are, given back at once.
fn how_many(cx: &mut Cx) -> usize {
    let mut all = Array::<Long, OneEach>::new();
    all.reserve(&mut cx.at, 64).expect("room for all of them");
    while let Ok(run) = long(cx, LONGEST) {
        all.push(run).ok().expect("there aren't that many")
    }
    let n = all.len();
    drop(all);
    cx.drain();
    n
}
/// Once every CPU has given back what it had, no frame is missing, and they have joined up. Only the
/// first CPU looks, and says how many of the longest runs there are.
fn all_is_there(cx: &mut Cx) -> usize {
    cx.drain();
    cx.meet();
    let mut runs = 0;
    if cx.cpu.0 == 0 {
        assert_eq!(out(Count::FrameOut, Count::FrameBack), 0);
        runs = how_many(cx);
        // Exactly, so it doesn't matter when one got lost. The heap keeps a page for `how_many`.
        assert_eq!(free_frames(cx) + 1, all_frames(cx), "memory got lost");
        // The two tables and the first few pages may lie in one of the longest.
        let long = LONGEST as u64;
        let whole = cx.free.end.0 / long - cx.free.start.0.div_ceil(long);
        let joined = runs as u64 + 1 >= whole;
        assert!(joined, "what came back didn't join up: {runs} of {whole}");
    }
    cx.meet();
    runs
}
/// Near the end of RAM, a run is free, but only its first frame was ever used. It counts as one run.
fn half_new(cx: &mut Cx) {
    let mut long_ones = Array::<Long, OneEach>::new();
    long_ones.reserve(&mut cx.at, 64).expect("room");
    let mut singles = Array::<Counted<OneEach>, OneEach>::new();
    singles.reserve(&mut cx.at, 1024).expect("room");
    // Up to the last place that has no room for a long one.
    let last_page = Cpu::window(Frame(cx.free.end.0 - 1)).cast::<u64>();
    let end = last_page.as_ptr().cast_const().wrapping_add(PAGE / 8);
    let last = loop {
        let run = long(cx, LONGEST).expect("room");
        let last = run.as_ptr().wrapping_add(LONGEST * PAGE / 8);
        long_ones.push(run).ok().expect("room");
        if last.wrapping_add(LONGEST * PAGE / 8) > end {
            break last;
        }
    };
    // Whatever is free before that, and then the first one there.
    loop {
        let frame = memory().frames.take(&mut cx.at).expect("room");
        if Cpu::window(frame.frame())
            .cast::<u64>()
            .as_ptr()
            .cast_const()
            == last
        {
            break;
        }
        singles.push(frame).ok().expect("room")
    }
    cx.drain();
    let run = long(cx, LONGEST / 2).expect("half of a long one is free");
    assert_eq!(run.as_ptr(), last);
    drop((run, singles, long_ones));
    cx.drain()
}
/// Runs of any length, aligned to their size, that never overlap. When there's none that long, it's
/// `NoMemory`. And what comes back joins up again.
fn neighbouring_frames_or_no_memory(cx: &mut Cx) {
    if cx.cpu.0 == 0 {
        half_new(cx)
    }
    cx.meet();
    let mut held: [Option<(Long, u64)>; 6] = [const { None }; 6];
    let runs = all_is_there(cx);
    for round in 0..cx.rounds() {
        let slot = cx.below(held.len());
        if let Some((run, mark)) = held[slot].take() {
            assert!(run.iter().all(|&w| w == mark), "two have this memory");
        }
        if cx.below(4) != 0 {
            cx.drain()
        }
        let most = 2 << cx.below(9);
        let pages = 1 + cx.below(most).max(1);
        let mut run = match long(cx, pages) {
            Ok(run) => run,
            Err(NoMemory) => {
                cx.shared.out[2].fetch_add(1, Relaxed);
                cx.round_done();
                continue;
            }
        };
        let mark = u64::from(round) << 8 | u64::from(cx.cpu.0) | 1 << 63;
        while run.push(mark).is_ok() {}
        let size = (pages * PAGE).next_power_of_two();
        assert_eq!(run.len() * 8, size);
        held[slot] = Some((run, mark));
        cx.round_done();
    }
    drop(held);
    let joined = all_is_there(cx);
    assert_eq!(joined, runs, "what came back didn't join up");
    if cx.cpu.0 == 0 {
        assert!(
            long(cx, LONGEST + 1).is_err(),
            "nothing is longer than 2 MiB"
        );
        cx.shared.out[3].store(runs as u64, Relaxed);
        for _ in 0..4 {
            // Every single frame, and then all of them back, in another order.
            let singles = free_frames(cx);
            cx.shared.out[4].store(singles as u64, Relaxed);
            assert_eq!(how_many(cx), runs, "what came back didn't join up again");
        }
    }
}

static ENDED: AtomicU32 = AtomicU32::new(0);
static LASTS: AtomicU32 = AtomicU32::new(0);
struct Part;
impl Drop for Part {
    fn drop(&mut self) {
        ENDED.fetch_add(1, SeqCst);
    }
}
/// The thing under test: `last` first, then its parts.
struct Whole {
    n: AtomicU64,
    _part: Part,
}
trait Numbered: Send + Sync {
    fn number(&self) -> u64;
}
impl Numbered for Whole {
    fn number(&self) -> u64 {
        self.n.load(Relaxed)
    }
}
impl Pooled for Whole {
    fn last(&mut self, at: &mut At<'_, Drain>) {
        assert_eq!(
            LASTS.load(SeqCst),
            ENDED.load(SeqCst),
            "a part went before `last`"
        );
        // If it ran on the spot, under the lock that somebody dropped it under, this would hang.
        shelf().with(at, |shelf, _| shelf.ended += 1);
        LASTS.fetch_add(1, SeqCst);
        self.n.store(0, Relaxed);
    }
}
/// How one CPU hands a `Ref` to the next.
struct Shelf {
    whole: Option<Ref<Whole>>,
    ended: u32,
}
impl Law for Shelf {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
type LockedShelf = Locked<Shelf, ObjectL, OneEach>;
/// The first CPU makes it, and keeps it for ever.
static SHELF: AtomicPtr<LockedShelf> = AtomicPtr::new(null_mut());
fn shelf() -> &'static LockedShelf {
    // SAFETY: it's there before the test begins, and never goes away.
    unsafe { SHELF.load(SeqCst).as_ref() }.expect("made")
}
static POOL: Pool<Whole> = Pool::new::<OneEach>();
/// However many CPUs share it, it ends once, and not before the last one's drain point.
fn the_last_ref_ends_at_a_drain_point(cx: &mut Cx) {
    if cx.cpu.0 == 0 {
        let new = LockedShelf::new(Shelf {
            whole: None,
            ended: 0,
        });
        let kept = memory().keep(&mut cx.at, new).expect("room");
        SHELF.store(ptr::from_ref(kept).cast_mut(), SeqCst);
    }
    cx.meet();
    for round in 0..cx.rounds() {
        if cx.cpu.0 == 0 {
            let whole = Whole {
                n: AtomicU64::new(u64::from(round) + 1),
                _part: Part,
            };
            let whole = Ref::new(&mut cx.at, &POOL, whole).expect("room for one");
            shelf().with(&mut cx.at, |shelf, _| shelf.whole = Some(whole));
        }
        cx.meet();
        // Everybody has one, and the shelf has none.
        let mine = shelf().with(&mut cx.at, |shelf, _| shelf.whole.clone());
        let mine = mine.expect("it's there");
        cx.meet();
        if cx.cpu.0 == 0 {
            let last = shelf().with(&mut cx.at, |shelf, _| shelf.whole.take());
            drop(last)
        }
        // SAFETY: straight back, once.
        let mine = unsafe { Ref::from_raw(mine.into_raw()) };
        cx.drain();
        cx.meet();
        assert_eq!((mine.number(), POOL.live()), (u64::from(round) + 1, 1));
        cx.meet();
        if round % 2 == 0 {
            // All at once.
            drop_under_the_lock(cx, mine, round);
            cx.meet();
            assert_eq!(ENDED.load(SeqCst), round, "it ended before a drain point");
            cx.meet();
            cx.drain();
        } else {
            // One after the other. Those that still have one keep it.
            let mut mine = Some(mine);
            for turn in 0..cx.cpus {
                if turn == cx.cpu.0 {
                    drop_under_the_lock(cx, mine.take().expect("mine"), round);
                    cx.drain();
                    let left = turn + 1 < cx.cpus;
                    assert_eq!(POOL.live(), usize::from(left), "after {turn} let go");
                }
                cx.meet();
            }
        }
        cx.meet();
        assert_eq!(
            (LASTS.load(SeqCst), ENDED.load(SeqCst)),
            (round + 1, round + 1)
        );
        assert_eq!(POOL.live(), 0);
        cx.round_done();
        // The next one isn't made before everybody has looked.
        cx.meet();
    }
    cx.meet();
    assert_eq!(out(Count::PieceOut, Count::PieceBack), 0);
    if cx.cpu.0 == 0 {
        let before = free_frames(cx);
        for _ in 0..200 {
            let whole = Whole {
                n: AtomicU64::new(0),
                _part: Part,
            };
            drop(Ref::new(&mut cx.at, &POOL, whole).expect("room for one"));
            cx.drain();
        }
        assert_eq!(free_frames(cx), before, "each object takes more memory");
    }
}

/// Its end takes the same lock.
fn drop_under_the_lock(cx: &mut Cx, mine: Ref<Whole>, round: u32) {
    shelf().with(&mut cx.at, |shelf, _| {
        let mine: Ref<dyn Numbered> = as_dyn!(mine, dyn Numbered);
        assert_eq!(mine.number(), u64::from(round) + 1, "it ended too early");
        drop(mine);
        assert_eq!(shelf.ended, round, "it ended under the lock");
    })
}

/// Made by one CPU, as its `n`th.
struct Mine {
    cpu: u32,
    n: u32,
}
impl Pooled for Mine {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
type Kept = &'static Pool<Mine>;
fn keep_a_list(cx: &mut Cx) -> Kept {
    let new = Pool::listed::<OneEach, _>(&mut cx.at).expect("room");
    memory().keep(&mut cx.at, new).expect("room")
}
const NOT_MINE: &str = "somebody is live who isn't what I have";
/// The first CPU makes it.
static LISTED: AtomicPtr<Pool<Mine>> = AtomicPtr::new(null_mut());
/// All CPUs make objects and drop them, and look meanwhile who is live. Each has a pool to itself, where it finds
/// what it has and no more, not even one that has yet to end. And they share one, where it finds others' too.
fn a_pool_knows_who_is_live(cx: &mut Cx) {
    let own = keep_a_list(cx);
    let gone = Mine {
        cpu: cx.cpu.0,
        n: 0,
    };
    drop(Ref::new(&mut cx.at, own, gone).expect("room for one"));
    // It ends at the next drain point. Whoever found it now would have it end twice.
    let found = own.after(&mut cx.at.lend(), None);
    assert!(found.is_none(), "{NOT_MINE}");
    if cx.cpu.0 == 0 {
        LISTED.store(ptr::from_ref(keep_a_list(cx)).cast_mut(), SeqCst);
    }
    cx.meet();
    // SAFETY: it's there now, and never goes away.
    let shared = unsafe { LISTED.load(SeqCst).as_ref() }.expect("made");
    let mut mine = [const { [const { None }; 6] }; 2];
    let mut others = 0;
    for n in 0..cx.rounds() {
        let [in_own, in_shared] = &mut mine;
        let more = change_and_look(cx, own, in_own, n);
        assert_eq!(more, 0, "{NOT_MINE}");
        others += change_and_look(cx, shared, in_shared, n);
        cx.round_done();
    }
    drop(mine);
    cx.drain();
    cx.meet();
    // The last to look at one may have been another CPU.
    for pool in [own, shared] {
        let first = pool.after(&mut cx.at.lend(), None);
        assert!(first.is_none(), "somebody is still in the list");
        assert_eq!(pool.live(), 0);
    }
    cx.shared.out[0].fetch_add(others, Relaxed);
}
/// An object of one pool isn't in the other's list.
fn control_a_walk_after_a_stranger(cx: &mut Cx) {
    let pools = [keep_a_list(cx), keep_a_list(cx)];
    let [_in_ours, stranger] = pools.map(|pool| {
        let new = Mine {
            cpu: cx.cpu.0,
            n: 0,
        };
        Ref::new(&mut cx.at, pool, new).expect("room for one")
    });
    let next = pools[0].after(&mut cx.at.lend(), Some(&stranger));
    panic!("it went on from there, to somebody: {}", next.is_some())
}
/// Checks that all of `mine` are found, in the order in which they were made. Says how many more there are.
fn change_and_look(cx: &mut Cx, pool: Kept, mine: &mut [Option<Ref<Mine>>; 6], n: u32) -> u64 {
    // Not always the oldest one goes, and sometimes none comes.
    let slot = cx.below(mine.len());
    mine[slot] = None;
    if cx.below(4) != 0 {
        let new = Mine { cpu: cx.cpu.0, n };
        mine[slot] = Some(Ref::new(&mut cx.at, pool, new).expect("room for one"));
    }
    if cx.below(4) == 0 {
        cx.drain()
    }
    let mut have = mine.each_ref().map(|r| r.as_ref().map(|r| r.n));
    have.sort_unstable();
    let mut have = have.into_iter().flatten().peekable();
    let (mut last, mut more) = (None::<Ref<Mine>>, 0);
    while let Some(next) = pool.after(&mut cx.at.lend(), last.as_ref()) {
        let is_next = |n: &u32| (next.cpu, next.n) == (cx.cpu.0, *n);
        more += u64::from(have.next_if(is_next).is_none());
        last = Some(next);
    }
    assert_eq!(have.next(), None, "one of mine wasn't found");
    more
}

/// A value that shows when it's lost, or dropped twice.
struct Tally<'a>(u64, &'a AtomicU64);
impl<'a> Tally<'a> {
    fn new(v: u64, all: &'a AtomicU64) -> Tally<'a> {
        all.fetch_add(v, Relaxed);
        Tally(v, all)
    }
}
impl Drop for Tally<'_> {
    fn drop(&mut self) {
        self.1.fetch_sub(self.0, Relaxed);
    }
}
fn collections_keep_what_they_hold(cx: &mut Cx) {
    if cx.cpu.0 == 0 {
        hold_things(cx);
        let before = free_frames(cx);
        for _ in 0..4 {
            hold_things(cx)
        }
        assert_eq!(free_frames(cx), before, "each time takes more memory");
    }
    cx.meet();
    for _ in 0..cx.rounds() {
        hold_things(cx);
        cx.round_done();
    }
    let zeros = memory()
        .keep_zeroed::<AtomicU64, _>(&mut cx.at, 300)
        .expect("room");
    assert!(zeros.len() == 300 && zeros.iter().all(|w| w.load(Relaxed) == 0));
    cx.meet();
    assert_eq!(out(Count::FrameOut, Count::FrameBack), 0);
}
fn hold_things(cx: &mut Cx) {
    let all = AtomicU64::new(0);
    // An array grows from nothing to more than a page, and nothing moves or gets lost.
    let mut array = Array::<Tally<'_>, OneEach>::new();
    assert!(
        array.push(Tally::new(1, &all)).is_err(),
        "there's no room yet"
    );
    for n in 0..600 {
        if array.push(Tally::new(n, &all)).is_err() {
            array.reserve(&mut cx.at, 1).expect("room");
            assert!(
                array.push(Tally::new(n, &all)).is_ok(),
                "`reserve` made room"
            );
        }
    }
    assert!(array.iter().map(|t| t.0).eq(0..600));
    assert_eq!(array.pop().map(|t| t.0), Some(599));
    assert_eq!(all.load(Relaxed), (0..599).sum::<u64>());
    assert!(array.reserve(&mut cx.at, usize::MAX).is_err());
    assert_eq!(array.len(), 599, "it keeps what it has");
    drop(array);
    assert_eq!(all.load(Relaxed), 0);
    // What has no size needs no room, but it is counted.
    let mut units = Array::<(), OneEach>::new();
    units.reserve(&mut cx.at, 1000).expect("room");
    assert!((0..1000).all(|_| units.push(()).is_ok()));

    // In order, which would make a tree without balance as deep as it's long, and overflow this
    // stack. Then by chance, beside a list that can't be wrong.
    const KEYS: usize = 2000;
    let mut map = Map::<usize, Tally<'_>, OneEach>::new();
    for key in 0..KEYS {
        let room = Vacant::new(&mut cx.at).expect("room");
        assert!(
            map.insert(room, key, Tally::new(key as u64, &all))
                .is_none()
        );
    }
    // How often each key came since it was last gone, and so what is there.
    let mut there = [1u8; KEYS];
    let value = |key: usize, n: u8| Some((key + KEYS * usize::from(n.checked_sub(1)?)) as u64);
    for _ in 0..KEYS {
        let key = cx.below(KEYS);
        if cx.below(3) == 0 {
            let room = Vacant::new(&mut cx.at).expect("room");
            let new = value(key, there[key] + 1).expect("it came");
            let old = map.insert(room, key, Tally::new(new, &all));
            assert_eq!(old.map(|t| t.0), value(key, there[key]));
            there[key] += 1;
        } else {
            let old = map.remove(&key);
            assert_eq!(old.map(|t| t.0), value(key, there[key]));
            there[key] = 0;
        }
        // So the same memory is used again, however often a key goes and comes.
        cx.drain();
    }
    let sum: u64 = (0..KEYS).filter_map(|key| value(key, there[key])).sum();
    assert_eq!(all.load(Relaxed), sum);
    for key in 0..KEYS {
        let want = value(key, there[key]);
        assert_eq!(map.get(&key).map(|t| t.0), want);
        assert_eq!(map.get_mut(&key).map(|t| t.0), want);
        // Its neighbours, itself included.
        let below = there[..=key].iter().rposition(|&n| n > 0);
        let above = there[key..].iter().position(|&n| n > 0).map(|n| key + n);
        let keys = [map.up_to(&key), map.starting_at(&key)].map(|e| e.map(|e| *e.0));
        assert_eq!(keys, [below, above]);
    }
    // Half of it comes one by one, from the highest down, and what is left goes with the rest.
    let mut apart = map.apart();
    for want in (KEYS / 2..KEYS)
        .rev()
        .filter_map(|key| value(key, there[key]))
    {
        let next = apart.next().map(|t| t.0);
        assert_eq!(next, Some(want), "a map that comes apart loses something");
    }
    drop(apart);
    assert_eq!(all.load(Relaxed), 0);
    cx.drain();

    // Bytes around every change of size, and memory that is kept, which starts as zeros.
    let mut from = Array::<u8, OneEach>::new();
    from.reserve(&mut cx.at, 9000).expect("room");
    while from.push(cx.below(256) as u8).is_ok() {}
    for len in [0, 1, 63, 64, 65, 4095, 4096, 4097, 9000] {
        let bytes = Bytes::<OneEach>::new(&mut cx.at, &from[..len]).expect("room");
        assert_eq!(bytes[..], from[..len]);
    }
    cx.drain();
}

/// Nothing is there, no CPU stays behind in a space that is gone, and its table comes back.
fn an_empty_space_gives_back_its_root(cx: &mut Cx) {
    let mut byte = 0u8;
    let mut reads = |page: usize| {
        let at = UserVa::new((page * PAGE) as u64).expect("a program's address");
        // SAFETY: into our own byte. The CPU refuses, because nothing is mapped.
        unsafe { Cpu::read_user(&raw mut byte, at, 1) == 0 }
    };
    // There are never more than a few at once. If their tables stay out, there is no memory left some day, for a new space or
    // for the page below: whoever comes first.
    const BACK: &str = "the tables of old spaces came back";
    let new = |cx: &mut Cx| Space::<OneEach>::new(&mut cx.at).expect(BACK);
    let mut spaces = [new(cx), new(cx)];
    for round in 0..cx.rounds() {
        // SAFETY: `spaces` keeps it until the next one is active.
        unsafe { spaces[0].activate() };
        assert_eq!(Cpu::cpu().space(), ptr::from_ref(&*spaces[0]).cast());
        assert!(!reads(cx.below(1 << 20)), "an empty space has a page");
        if round % 8 == 7 {
            Space::<OneEach>::deactivate();
            assert!(Cpu::cpu().space().is_null());
            spaces[0] = new(cx);
        }
        // This one isn't active any more, or never was.
        spaces[1] = new(cx);
        cx.drain();
        // If a CPU still used the old table, it would now find this in it.
        let mut frame = memory().frames.take(&mut cx.at).expect(BACK);
        words(&mut frame).fill(u64::MAX);
        assert!(!reads(cx.below(1 << 20)), "an old table is still in use");
        spaces.swap(0, 1);
        cx.round_done();
    }
    Space::<OneEach>::deactivate();
    drop(spaces);
    cx.drain();
    cx.meet();
    assert_eq!(
        out(Count::FrameOut, Count::FrameBack),
        0,
        "a table stayed behind"
    );
    assert_eq!(out(Count::PieceOut, Count::PieceBack), 0);
}

/// Stocked frames (both coalesced 2 MiB runs and split single frames) come back all zeros.
fn stock_frames_are_zeros(cx: &mut Cx) {
    if cx.cpu.0 == 0 {
        while let Some(batch) = memory().frames.claim_stock(&mut cx.at.lend()) {
            let touched = batch.touch();
            memory().frames.commit_stock(&mut cx.at.lend(), touched);
        }
        let stats = memory().frames.stock_stats(&mut cx.at.lend());
        assert!(stats.stocked.0 > 0, "stock filled");
        // SAFETY: all other CPUs wait at the barrier below.
        assert_eq!(unsafe { memory().check(&mut cx.at.lend()) }, Ok(()));
        // Take one whole 2 MiB run from stock if target filled at least 2 MiB, checking all 512 frames.
        let big =
            (stats.stocked.0 >= LONGEST).then(|| long(cx, LONGEST).expect("2 MiB from stock"));
        // Drain the remaining stocked frames one by one and verify every word is zero.
        let mut taken = Array::<Counted<OneEach>, OneEach>::new();
        let before_reserve = memory().frames.stock_stats(&mut cx.at.lend()).stocked.0;
        taken
            .reserve(&mut cx.at, before_reserve)
            .expect("room for list");
        let remaining = memory().frames.stock_stats(&mut cx.at.lend()).stocked.0;
        for _ in 0..remaining {
            let mut frame = memory().frames.take(&mut cx.at).expect("stocked frame");
            assert!(
                words(&mut frame).iter().all(|&w| w == 0),
                "PAGE: a stocked frame wasn't zero"
            );
            words(&mut frame).fill(u64::MAX);
            taken.push(frame).ok().expect("fits");
        }
        drop((taken, big));
        cx.drain();
    }
    cx.meet();
    for _ in 0..cx.rounds() {
        cx.round_done();
    }
}

/// Stock batches committed out of order coalesce up to longer runs, split without losing frames,
/// and pass `Memory::check` throughout.
fn stock_coalesces_and_splits(cx: &mut Cx) {
    if cx.cpu.0 == 0 {
        let mut claimed = [const { None }; 8];
        let mut count = 0usize;
        for slot in &mut claimed {
            let Some(batch) = memory().frames.claim_stock(&mut cx.at.lend()) else {
                break;
            };
            *slot = Some(batch.touch());
            count += 1;
        }
        assert!(count >= 2, "at least two stock batches claimed");
        // Commit out of order (odd indices, then even in reverse) as multiple idle CPUs would.
        for idx in [1, 3, 5, 7, 6, 4, 2, 0] {
            if let Some(touched) = claimed[idx].take() {
                memory().frames.commit_stock(&mut cx.at.lend(), touched);
            }
        }
        // SAFETY: other CPUs wait at the barrier below.
        assert_eq!(unsafe { memory().check(&mut cx.at.lend()) }, Ok(()));
        let held = if Cpu::STOCK_STEP.0 < LONGEST {
            let pair = Cpu::STOCK_STEP.0 * 2;
            let before = memory().frames.stock_stats(&mut cx.at.lend()).stocked.0;
            let run = long(cx, pair).expect("room for coalesced stock run");
            let after = memory().frames.stock_stats(&mut cx.at.lend()).stocked.0;
            assert!(
                before.saturating_sub(after) >= pair,
                "coalesced stocked batches should form a long run ({before} -> {after}, wanted {pair})"
            );
            Some(run)
        } else {
            None
        };
        // Split a remaining stocked run down to a single frame while `free.runs` is empty,
        // and check no half was lost.
        let one = memory().frames.take(&mut cx.at).expect("one frame");
        // SAFETY: other CPUs wait at the barrier below.
        assert_eq!(unsafe { memory().check(&mut cx.at.lend()) }, Ok(()));
        drop((one, held));
        cx.drain();
    }
    cx.meet();
    for _ in 0..cx.rounds() {
        cx.round_done();
    }
}

/// Claims, touches and commits stock batches until a full `Cpu::STOCK_STEP`-sized aligned batch is
/// touched (skipping any smaller unaligned tail at `end`). Rings the host doorbell RIGHT AFTER
/// `batch.touch()` and BEFORE `commit_stock` writes the free-list link into page 0, so the host
/// can inspect with `mincore` that `touch` itself mapped page 0 (and whether KVM supplied a 2 MiB
/// huge page or smaller pages).
fn stock_one_batch_for_host_check(cx: &mut Cx) {
    if cx.cpu.0 == 0 {
        loop {
            let batch = memory()
                .frames
                .claim_stock(&mut cx.at.lend())
                .expect("a full stock batch");
            let first = batch.first();
            let pages = batch.pages();
            let touched = batch.touch();
            if pages == Cpu::STOCK_STEP {
                cx.shared.out[0].store(first.start().0, Relaxed);
                cx.shared.out[1].store(pages.0 as u64, SeqCst);
                Cpu::doorbell();
                memory().frames.commit_stock(&mut cx.at.lend(), touched);
                break;
            }
            memory().frames.commit_stock(&mut cx.at.lend(), touched);
        }
    }
    cx.meet();
    for _ in 0..cx.rounds() {
        cx.round_done();
    }
}

/// Dropping an untouched stock batch without committing must stop the kernel.
fn control_dropped_untouched_stock_batch(cx: &mut Cx) {
    let batch = memory()
        .frames
        .claim_stock(&mut cx.at.lend())
        .expect("a stock batch");
    drop(batch);
}

/// Dropping a touched stock batch without committing must stop the kernel.
fn control_dropped_touched_stock_batch(cx: &mut Cx) {
    let batch = memory()
        .frames
        .claim_stock(&mut cx.at.lend())
        .expect("a stock batch");
    let touched = batch.touch();
    drop(touched);
}

/// Writing to a stocked frame past its list link must be caught when it is allocated.
fn control_written_after_it_was_stocked(cx: &mut Cx) {
    let batch = memory()
        .frames
        .claim_stock(&mut cx.at.lend())
        .expect("a stock batch");
    let first = batch.first();
    let touched = batch.touch();
    memory().frames.commit_stock(&mut cx.at.lend(), touched);
    let place = Cpu::window(first).cast::<u64>();
    // SAFETY: none. That's the mistake: byte 32 is past the 24-byte free-list link.
    unsafe { place.add(4).write(7) };
    let _again = memory().frames.take(&mut cx.at);
}

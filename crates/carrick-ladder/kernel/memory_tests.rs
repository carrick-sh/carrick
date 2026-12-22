//! The tests of `kernel/memory.rs`. Each runs on every CPU at once.
use crate::start::Cx;
use carrick_arch::{Arch, KernelStack, PAGE};
use carrick_ladder::{
    kernels::MEMORY,
    one_each::{Cpu, OneEach},
};
use carrick_mem::{
    Array, Bytes, Counted, Map, Memory, NoMemory, Pool, Pooled, Ref, Sys, Vacant, as_dyn,
};
use carrick_sync::{At, Drain, Keep, Law, Level, Locked, ObjectL};
use carrick_wire::Count;
use core::{
    ptr::{self, NonNull, null_mut},
    slice,
    sync::atomic::{
        AtomicPtr, AtomicU32, AtomicU64,
        Ordering::{Relaxed, SeqCst},
    },
};

pub fn run(cx: &mut Cx) {
    let test = MEMORY[cx.shared.test.load(Relaxed) as usize].name;
    match test {
        "freed_frames_are_never_read" => freed_frames_are_never_read(cx),
        "control_written_after_it_was_freed" => control_written_after_it_was_freed(cx),
        "stacks_are_reused" => stacks_are_reused(cx),
        "neighbouring_frames_or_no_memory" => neighbouring_frames_or_no_memory(cx),
        "the_last_ref_ends_at_a_drain_point" => the_last_ref_ends_at_a_drain_point(cx),
        "collections_keep_what_they_hold" => collections_keep_what_they_hold(cx),
        other => panic!("{other} isn't in this kernel file"),
    }
}
fn memory() -> &'static Memory<OneEach> {
    OneEach::memory()
}
/// How many are out: made, and not given back.
fn out(what: Count, back: Count) -> u64 {
    let counts = OneEach::counts();
    counts[what as usize] - counts[back as usize]
}

/// The words of a frame that this CPU has to itself.
fn words(frame: &Counted<OneEach>) -> &mut [u64] {
    // SAFETY: its only count is the caller's, and nothing maps it.
    unsafe { slice::from_raw_parts_mut(Cpu::window(frame.frame()).cast().as_ptr(), PAGE / 8) }
}
/// Every frame comes as zeros, though many had something else before. And while a CPU has one, nobody
/// else writes there.
fn freed_frames_are_never_read(cx: &mut Cx) {
    let mut held: [Option<(Counted<OneEach>, u64)>; 8] = [const { None }; 8];
    for round in 0..cx.rounds() {
        let slot = cx.below(held.len());
        if let Some((frame, mark)) = held[slot].take() {
            assert!(
                words(&frame).iter().all(|&w| w == mark),
                "somebody else wrote there"
            );
            drop(frame);
        }
        // Some wait for the next drain point, and others don't.
        if cx.below(4) != 0 {
            cx.drain()
        }
        let frame = memory()
            .frames
            .take(&mut cx.at)
            .expect("most frames are free");
        assert!(
            words(&frame).iter().all(|&w| w == 0),
            "a frame wasn't zeroed"
        );
        let mark = u64::from(round) << 8 | u64::from(cx.cpu.0) | 1 << 63;
        words(&frame).fill(mark);
        cx.shared.out[1].fetch_max(frame.frame().0, Relaxed);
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
    // Few places, so nearly all of them were used before.
    let highest = cx.shared.out[1].load(Relaxed) - memory_starts_at(cx);
    let takes = u64::from(cx.rounds()) * u64::from(cx.cpus);
    assert!(
        highest * 10 < takes,
        "{takes} takes went as far as frame {highest}"
    );
}
/// The first frame that anybody can have, or one shortly after it.
fn memory_starts_at(cx: &Cx) -> u64 {
    let page = NonNull::from(cx.shared).addr().get();
    let zero = Cpu::window(carrick_arch::Frame(0)).addr().get();
    ((page - zero) / PAGE) as u64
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

/// There are never more stacks than were out at once, and no two threads have the same one.
fn stacks_are_reused(cx: &mut Cx) {
    const HELD: usize = 3;
    let words = |stack: &KernelStack| {
        // SAFETY: the stack is ours, and nothing runs on it.
        unsafe {
            slice::from_raw_parts_mut(stack.lowest().cast::<u64>().as_ptr(), KernelStack::LEN / 8)
        }
    };
    if cx.cpu.0 == 0 {
        let first = memory().stacks.take(&mut cx.at).expect("a stack");
        let new = words(&first).iter().all(|&w| w == KernelStack::UNUSED);
        assert!(new, "a new stack isn't filled");
        memory().stacks.give(&mut cx.at.lend(), first);
    }
    cx.meet();
    let most = HELD * cx.cpus as usize;
    let mut held: [Option<(KernelStack, u64)>; HELD] = [const { None }; HELD];
    for round in 0..cx.rounds() {
        let slot = cx.below(HELD);
        if let Some((stack, mark)) = held[slot].take() {
            assert!(
                words(&stack).iter().all(|&w| w == mark),
                "two have this stack"
            );
            memory().stacks.give(&mut cx.at.lend(), stack);
        }
        let stack = memory().stacks.take(&mut cx.at).expect("a stack");
        let place = (0..most).find(|&place| Cpu::stack_at(place) == stack.lowest());
        assert!(
            place.is_some(),
            "a new stack was made, though one was spare"
        );
        let mark = u64::from(round) << 8 | u64::from(cx.cpu.0) | 1 << 63;
        words(&stack).fill(mark);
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
/// Runs of any length, aligned to their size, that never overlap. When there's none that long, it's
/// `NoMemory`. And what comes back joins up again.
fn neighbouring_frames_or_no_memory(cx: &mut Cx) {
    let mut held: [Option<(Long, u64)>; 6] = [const { None }; 6];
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
        let at = run.as_ptr().addr();
        assert!(
            at.is_multiple_of(size),
            "{pages} pages at {at:#x} aren't aligned"
        );
        held[slot] = Some((run, mark));
        cx.round_done();
    }
    drop(held);
    cx.drain();
    cx.meet();
    if cx.cpu.0 == 0 {
        assert_eq!(out(Count::FrameOut, Count::FrameBack), 0);
        assert!(
            long(cx, LONGEST + 1).is_err(),
            "nothing is longer than 2 MiB"
        );
        let first = how_many(cx);
        cx.shared.out[3].store(first as u64, Relaxed);
        for _ in 0..4 {
            // Every single frame, and then all of them back, in another order.
            let mut singles = Array::<Counted<OneEach>, OneEach>::new();
            singles
                .reserve(&mut cx.at, 1 << 15)
                .expect("room for all of them");
            while let Ok(frame) = memory().frames.take(&mut cx.at) {
                singles.push(frame).ok().expect("there aren't that many")
            }
            assert!(long(cx, 2).is_err(), "every frame was out");
            cx.shared.out[4].store(singles.len() as u64, Relaxed);
            drop(singles);
            cx.drain();
            assert_eq!(how_many(cx), first, "what came back didn't join up again");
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
        // Everybody has one, through its trait or as a raw pointer, and the shelf has none.
        let mine = shelf()
            .with(&mut cx.at, |shelf, _| shelf.whole.clone())
            .expect("it's there");
        cx.meet();
        if cx.cpu.0 == 0 {
            let last = shelf().with(&mut cx.at, |shelf, _| shelf.whole.take());
            drop(last)
        }
        // SAFETY: straight back, once.
        let mine = unsafe { Ref::from_raw(mine.into_raw()) };
        assert_eq!(mine.number(), u64::from(round) + 1);
        cx.meet();
        assert_eq!(POOL.live(), 1);
        // Under a lock that its end takes too.
        shelf().with(&mut cx.at, |shelf, _| {
            let mine: Ref<dyn Numbered> = as_dyn!(mine, dyn Numbered);
            assert_eq!(mine.number(), u64::from(round) + 1, "it ended too early");
            drop(mine);
            assert_eq!(shelf.ended, round, "it ended under the lock");
        });
        cx.meet();
        assert_eq!(ENDED.load(SeqCst), round, "it ended before a drain point");
        cx.meet();
        cx.drain();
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
    assert_eq!(out(Count::ObjectMade, Count::ObjectEnded), 0);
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
    for _ in 0..cx.rounds() {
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
        assert_eq!(all.load(Relaxed), (0..599).sum());
        drop(array);
        assert_eq!(all.load(Relaxed), 0);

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
        let mut there = [true; KEYS];
        for _ in 0..KEYS {
            let key = cx.below(KEYS);
            if cx.below(3) == 0 {
                let room = Vacant::new(&mut cx.at).expect("room");
                let old = map.insert(room, key, Tally::new(key as u64, &all));
                assert_eq!(old.is_some(), there[key]);
                there[key] = true;
            } else {
                let old = map.remove(&key);
                assert_eq!(old.map(|t| t.0), there[key].then_some(key as u64));
                there[key] = false;
            }
        }
        let sum = |there: &[bool]| (0..).zip(there).filter(|t| *t.1).map(|t| t.0).sum::<u64>();
        assert_eq!(all.load(Relaxed), sum(&there));
        for (key, &there) in there.iter().enumerate() {
            assert_eq!(map.get(&key).map(|t| t.0), there.then_some(key as u64));
        }
        drop(map);
        assert_eq!(all.load(Relaxed), 0);

        // Bytes around every change of size, and memory that is kept, which starts as zeros.
        let mut from = [0; 9000];
        for byte in &mut from {
            *byte = cx.below(256) as u8
        }
        for len in [0, 1, 63, 64, 65, 4095, 4096, 4097, 9000] {
            let bytes = Bytes::<OneEach>::new(&mut cx.at, &from[..len]).expect("room");
            assert_eq!(bytes[..], from[..len]);
        }
        cx.drain();
        cx.round_done();
    }
    let zeros = memory()
        .keep_zeroed::<AtomicU64, _>(&mut cx.at, 300)
        .expect("room");
    assert!(zeros.len() == 300 && zeros.iter().all(|w| w.load(Relaxed) == 0));
    cx.meet();
    assert_eq!(out(Count::FrameOut, Count::FrameBack), 0);
}

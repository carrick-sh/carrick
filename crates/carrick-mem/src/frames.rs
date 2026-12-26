//! Frames of RAM, and who counts them.
#![expect(
    clippy::disallowed_types,
    reason = "whoever drops a count releases, and the last one acquires"
)]
use crate::{
    Bytes, MemObject, Pool, Space, Stacks, Sys,
    free_list::{FreeList, check_poison, check_zeros, poison},
    heap::{Heap, Room},
    list::SLOTS,
    live::{Links, Live},
    space::{AT_ONCE, Looked},
};
use carrick_arch::{Arch, Frame, PAGE, Pages};
use carrick_sync::{
    At, AtomU64, Drain, Errand, Gate, HeapL, Level, Locked, MayAllocate, MaySleep, Prompt, State,
};
use carrick_wire::{
    Atomics, Count, Gpa, Racy, StartError, Stumble, check, index, laid_out, low_byte, must, order,
    stop, wrong,
};
use core::{
    alloc::Layout,
    array,
    cell::Cell,
    convert::Infallible,
    iter,
    marker::PhantomData,
    mem::{self, ManuallyDrop},
    ops::Range,
    ptr::NonNull,
    slice,
    sync::atomic::{
        AtomicU32,
        Ordering::{Acquire, Relaxed, Release},
        fence,
    },
};

/// Memory ran out. Always possible, and never fatal by itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoMemory;
impl From<NoMemory> for StartError {
    fn from(_: NoMemory) -> Self {
        StartError::NoMemory
    }
}

/// There is no memory at once, for somebody who has a space's list. That one can't wait for any there, nor look for pages that nobody
/// has used. So it hasn't been refused: it lets go of the list, takes the same thing the ordinary way, and comes back with it. Each time
/// it has one thing more, so it comes back at most once for each.
#[must_use]
#[derive(Debug)]
pub(crate) struct NotAtOnce {
    /// A test says that this one thing isn't there, and nobody asks it twice.
    is_refused: bool,
}
impl NotAtOnce {
    const FOR_NOW: NotAtOnce = NotAtOnce { is_refused: false };
    /// Whether anybody has to ask for it the ordinary way.
    pub(crate) fn may_come(self) -> Result<(), NoMemory> {
        if self.is_refused {
            Err(NoMemory)
        } else {
            Ok(())
        }
    }
}
impl From<NoMemory> for NotAtOnce {
    /// It's what a test says, and nobody else says it here.
    fn from(_: NoMemory) -> Self {
        NotAtOnce { is_refused: true }
    }
}

/// Goes wherever somebody wants memory, once for each thing: a page, a piece of the heap, a buffer, a stack. A test
/// has any of them fail. It is asked before anybody looks whether one is spare. So a program always has the same places,
/// whatever ran before it.
///
/// This is what whoever wants memory sees. What a single frame that is missing does in here, such as the third of a new
/// stack, is for the tests that refuse those: [`Sys::may_allocate`].
pub(crate) fn may_run_out<S: Sys>() -> Result<(), NoMemory> {
    if S::stumbles(Stumble::NoMemory) {
        Err(NoMemory)
    } else {
        Ok(())
    }
}

/// The machine's memory. There is one, at [`Sys::memory`].
pub struct Memory<S: Sys> {
    pub frames: Frames<S>,
    pub stacks: Stacks<S>,
    pub(crate) heap: Heap<S>,
    /// It can say which there are, for whoever looks for [`unused`](Memory::gives_back_unused) pages.
    pub(crate) spaces: Pool<Space<S>>,
    all_spaces: Live<S>,
    pub(crate) bytes: Pool<Bytes<S>>,
    pub(crate) objects: Pool<MemObject<S>>,
    /// Where [`ImageBytes`](crate::ImageBytes) may be.
    pub(crate) images: Range<Gpa>,
    /// Always-open gate for slice 3 file and object-page waits (3.12).
    #[cfg(carrick_planted)]
    pub later: crate::later::Later<S>,
}
impl<S: Sys> Memory<S> {
    /// Takes the start of `free` for two tables of its own: a bit for each place that a stack can have, and 4 bytes for
    /// each frame. `images` is what the boot record keeps for images.
    ///
    /// # Safety
    /// Called once in the life of the machine. `free` is whole frames of RAM that nobody has used,
    /// so they are zero. The result goes where [`Sys::memory`] finds it before it is used, and
    /// never moves again.
    pub unsafe fn new(free: Range<Gpa>, images: Range<Gpa>) -> Memory<S> {
        // SAFETY: the caller's.
        unsafe { Memory::with_stock(free, images, StockLimit::Default) }
    }
    /// As [`Memory::new`], with an explicit limit on how much memory idle CPUs may keep ready ahead of time (#4821).
    ///
    /// # Safety
    /// As for [`Memory::new`].
    pub unsafe fn with_stock(
        free: Range<Gpa>,
        images: Range<Gpa>,
        stock_limit: StockLimit,
    ) -> Memory<S> {
        let rest = Gpa(free.start.0 + Stacks::<S>::TABLE as u64);
        check(rest.0 <= free.end.0, "there is no free memory");
        Memory {
            // SAFETY: the caller's.
            stacks: unsafe { Stacks::new(free.start) },
            // SAFETY: the caller's.
            frames: unsafe { Frames::new(rest..free.end, stock_limit) },
            heap: Heap::new(),
            spaces: Pool::of_memory::<S>(|| &S::memory().all_spaces),
            all_spaces: Live(Locked::new(Links::new())),
            bytes: Pool::new::<S>(),
            objects: Pool::new::<S>(),
            images,
            #[cfg(carrick_planted)]
            later: crate::later::Later::new(),
        }
    }
    /// Looks for what isn't right here, and says what: a frame or a piece of the heap that is neither free nor
    /// in use, a free one that somebody wrote to, or a thread that has nearly filled its stack. It reads the
    /// frame table and every link, and no other free memory.
    ///
    /// What still waits for a drain point counts as lost, so every drain list has to be empty.
    ///
    /// # Safety
    /// Every other CPU is idle until this returns, or waits for this one. A stack that somebody is just making
    /// isn't mapped yet.
    pub unsafe fn check(&self, at: &mut At<'_, Drain>) -> Result<(), &'static str> {
        self.frames.check(at)?;
        self.heap.check(at, &self.frames)?;
        // SAFETY: the caller's.
        unsafe { self.stacks.check(at) }
    }
    /// For what lives as long as the machine, such as a personality. It is never freed, and no test
    /// counts it as a leak.
    pub fn keep<T: Send + Sync + 'static, H: MayAllocate>(
        &'static self,
        at: &mut At<'_, H>,
        v: T,
    ) -> Result<&'static T, NoMemory> {
        let place = Room::<S>::new(at, Layout::new::<T>())?.keep();
        let place = place.cast::<T>();
        // SAFETY: new memory of the right size, which nobody ever gives back.
        unsafe {
            place.write(v);
            Ok(place.as_ref())
        }
    }
    /// The same for what is too big for a stack, up to 2 MiB. It starts as zeros.
    ///
    /// Bare: a count of values.
    #[expect(
        clippy::disallowed_methods,
        reason = "an array of its own, not bytes that mean something"
    )]
    pub fn keep_zeroed<T: Atomics + 'static, H: MayAllocate>(
        &'static self,
        at: &mut At<'_, H>,
        n: usize,
    ) -> Result<&'static [T], NoMemory> {
        let what = Layout::array::<T>(n).map_err(|_| NoMemory)?;
        let place = Room::<S>::new(at, what)?.keep();
        // SAFETY: as above. Whatever bytes an `Atomics` has are a value, and so are zeros.
        unsafe {
            place.write_bytes(0, what.size());
            Ok(slice::from_raw_parts(place.cast().as_ptr(), n))
        }
    }
}

/// A run is at most 2 MiB.
const LARGEST: u8 = 9;
/// Minimum stock of ready (pre-touched or returned) frames when RAM allows (#4821).
/// 192 MiB holds the first use of memory (64 and 512 MiB) under twice Docker's time on an M4,
/// where each new 16 KiB stage-2 fault costs ~1.1 µs in macOS. It costs up to 192 MiB of host
/// RAM in each idle machine (capped at a quarter of RAM; embedders can set less or 0 with
/// `Builder::ready_memory`); see #5138 for the study and eight ideas to cut that idle cost.
pub const STOCK_FLOOR: Pages = Pages((192 << 20) / PAGE);
/// Maximum stock of ready frames (#4821); scales with `out / 2` up to this ceiling (still capped
/// at a quarter of RAM). See #5138.
pub const STOCK_CEILING: Pages = Pages((256 << 20) / PAGE);
/// How much memory idle CPUs may keep ready ahead of time (#4821).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StockLimit {
    /// The kernel's own default ([`STOCK_FLOOR`]..=[`STOCK_CEILING`], capped at a quarter of RAM).
    Default,
    /// At most this many pages (`Pages(0)` turns pre-touching off completely).
    Most(Pages),
}

/// A run's length as a power of two (`0..=LARGEST`, i.e. 1 to 512 frames).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Order(u8);
impl Order {
    const fn for_step(Pages(step): Pages) -> Order {
        Order(low_byte(step.ilog2() as u64))
    }
    const fn pages(self) -> Pages {
        Pages(1 << self.0)
    }
}
/// Where a stock batch sits and how long it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StockBatch {
    first: Frame,
    order: Order,
}
/// How many stock steps have been claimed since boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct StockSteps(pub u64);
/// How many times allocating transitioned the stock from rest to filling and woke helpers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct StockWakes(pub u64);
/// A snapshot of the frame stock, for tests and measurements.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StockStats {
    pub ready: Pages,
    pub target: Pages,
    pub stocked: Pages,
    pub in_flight: Pages,
    pub steps: StockSteps,
    pub wakes: StockWakes,
    pub filling: bool,
}
/// Whether idle CPUs should be filling the stock of pre-touched zero frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Filling {
    /// Target met (or no virgin memory left to stock); idle CPUs sleep.
    Rest,
    /// Below target; idle CPUs claim, touch and commit batches.
    Fill,
    /// Shutdown has begun; never fill again.
    Stopped,
}
/// What state a newly allocated run was in before leaving the allocator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StateOf {
    /// Came from `free.runs` (previously used, poisoned in test builds, must be cleared).
    Used,
    /// Came from `free.stock` (already touched and zeroed; link bytes cleared by `pop_clean`).
    Stocked,
    /// Came from `[untouched..top)` (never touched before, host gives zeros).
    Virgin,
}
/// Never-touched frames claimed by an idle CPU to fault in outside the allocator lock.
/// Must be turned into a [`TouchedBatch`] via [`touch`](Self::touch) and handed to [`Frames::commit_stock`].
#[must_use = "a claimed stock batch must be touched and committed back to Frames"]
pub struct UntouchedBatch<S: Sys> {
    batch: Option<StockBatch>,
    from: PhantomData<fn() -> S>,
}
impl<S: Sys> UntouchedBatch<S> {
    pub fn first(&self) -> Frame {
        must(self.batch, "stock batch already consumed").first
    }
    pub fn pages(&self) -> Pages {
        must(self.batch, "stock batch already consumed")
            .order
            .pages()
    }
    /// Faults this batch into the host by writing zero to its first word, outside any spinlock.
    ///
    /// On arm64 (`STOCK_STEP = 16 KiB`), one write faults the host granule. On x86-64 under KVM
    /// (`STOCK_STEP = 2 MiB`), one write faults a 2 MiB transparent huge page when the host supplies
    /// one, or only the first 4 KiB page when it does not; in the latter case the remaining pages
    /// stay anonymous zeros and fault lazily on first use, costing only time and never correctness.
    pub fn touch(mut self) -> TouchedBatch<S> {
        let batch = must(self.batch.take(), "stock batch already consumed");
        if !wrong!(StockTouchSkipped) {
            let place = S::A::window(batch.first);
            // Write first, never read first (so Linux never maps the shared zero page).
            // SAFETY: this batch is `Now::Stocking` and belongs exclusively to this `UntouchedBatch`.
            unsafe { place.cast::<u64>().write_volatile(0) }
        }
        TouchedBatch {
            batch: Some(batch),
            from: PhantomData,
        }
    }
}
impl<S: Sys> Drop for UntouchedBatch<S> {
    fn drop(&mut self) {
        check(
            self.batch.is_none(),
            "PAGE: an untouched stock batch was dropped without committing",
        )
    }
}
/// A stock batch whose host page(s) have been written and whose bytes are all zeros.
/// Must be handed to [`Frames::commit_stock`].
#[must_use = "a touched stock batch must be committed back to Frames"]
pub struct TouchedBatch<S: Sys> {
    batch: Option<StockBatch>,
    from: PhantomData<fn() -> S>,
}
impl<S: Sys> TouchedBatch<S> {
    pub fn first(&self) -> Frame {
        must(self.batch, "stock batch already consumed").first
    }
    pub fn pages(&self) -> Pages {
        must(self.batch, "stock batch already consumed")
            .order
            .pages()
    }
    fn into_batch(mut self) -> StockBatch {
        must(self.batch.take(), "stock batch already consumed")
    }
}
impl<S: Sys> Drop for TouchedBatch<S> {
    fn drop(&mut self) {
        check(
            self.batch.is_none(),
            "PAGE: a touched stock batch was dropped without committing",
        )
    }
}

/// Underlying sub-block tag of the first frame of a [`Now::Mixed`] run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Leaf {
    Free(Order),
    Stock(Order),
}
impl Leaf {
    const fn as_now(self) -> Now {
        match self {
            Leaf::Free(Order(n)) => Now::Free(n),
            Leaf::Stock(order) => Now::Stock(order),
        }
    }
    const fn order(self) -> Order {
        match self {
            Leaf::Free(order) | Leaf::Stock(order) => order,
        }
    }
    /// Classifies a half of a `Mixed` run (of size `2^half`) from its first frame's leaf tag.
    /// Pure `Free` or `Stock` sub-blocks always coalesce before entering `Mixed`, so a half is pure
    /// iff its first leaf spans the entire half.
    const fn kind_of_half(self, half: Order) -> Kind {
        match self {
            Leaf::Free(order) if order.0 == half.0 => Kind::Free,
            Leaf::Stock(order) if order.0 == half.0 => Kind::Stock,
            other @ (Leaf::Free(_) | Leaf::Stock(_)) => Kind::Mixed(other),
        }
    }
}
/// Whether a free buddy run is pure `Free`, pure `Stock`, or a `Mixed` combination of both.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Free,
    Stock,
    Mixed(Leaf),
}

/// What the table says about a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Now {
    /// Nobody has had it yet, or it isn't the first frame of its run. The word is 0.
    Nothing,
    /// A free run of 2ⁿ previously-used frames starts here.
    Free(
        /// Bare until #4616: how long a run is, as a power of two.
        u8,
    ),
    /// A stocked run of 2ⁿ pre-touched zero frames starts here.
    Stock(Order),
    /// A completely free run of `2^order` frames mixing `Free` and `Stock` sub-blocks starts here.
    /// `leaf` preserves the exact sub-block tag of this first frame (`leaf.order() < order`) so
    /// splitting and claiming keep `Free` (poisoned) and `Stock` (zeroed) sub-blocks intact.
    Mixed { order: Order, leaf: Leaf },
    /// A batch of 2ⁿ frames is currently being touched outside the lock by an idle CPU.
    Stocking(Order),
    /// Out. How many share it isn't said here, because this look sees nothing of what they have done.
    /// [`is_shared`](Frames::is_shared) does. A run that is out counts as one.
    Out,
}
impl Now {
    const FREE: u32 = 1 << 31;
    const STOCK: u32 = 1 << 30;
    const STOCKING: u32 = 1 << 29;
    const MIXED: u32 = 1 << 28;
    /// Bare: a word of the table, and this makes the type of it.
    const fn read(word: u32) -> Now {
        match word {
            0 => Now::Nothing,
            n if n & Now::MIXED != 0 => {
                let order = Order(low_byte((n >> 8) as u64));
                let sub = low_byte(n as u64);
                let leaf = if n & Now::STOCK != 0 {
                    Leaf::Stock(Order(sub))
                } else {
                    Leaf::Free(Order(sub))
                };
                Now::Mixed { order, leaf }
            }
            n if n & Now::FREE != 0 => Now::Free(low_byte(n as u64)),
            n if n & Now::STOCK != 0 => Now::Stock(Order(low_byte(n as u64))),
            n if n & Now::STOCKING != 0 => Now::Stocking(Order(low_byte(n as u64))),
            _ => Now::Out,
        }
    }
    /// Bare: a word of the table.
    const fn word(self) -> u32 {
        match self {
            Now::Nothing => 0,
            Now::Free(n) => Now::FREE | n as u32,
            Now::Stock(Order(n)) => Now::STOCK | n as u32,
            Now::Mixed {
                order: Order(m),
                leaf: Leaf::Free(Order(l)),
            } => Now::MIXED | Now::FREE | ((m as u32) << 8) | l as u32,
            Now::Mixed {
                order: Order(m),
                leaf: Leaf::Stock(Order(l)),
            } => Now::MIXED | Now::STOCK | ((m as u32) << 8) | l as u32,
            Now::Stocking(Order(n)) => Now::STOCKING | n as u32,
            Now::Out => 1,
        }
    }
}

const LOST: &str = "PAGE: a frame got lost";
const DIFFER: &str = "PAGE: the table and the lists of free frames don't agree";
/// Counts of runs by order (`0..=LARGEST`).
struct RunCounts([usize; LARGEST as usize + 1]);
/// Which set of buddy lists [`Frames::check_lists`] is verifying.
#[derive(Clone, Copy)]
enum ListKind {
    Free,
    Stock,
    Mixed,
}
/// All that the table says, added up.
struct Table {
    /// How many free runs there are of each length.
    runs: RunCounts,
    /// How many stocked runs there are of each length.
    stock_runs: RunCounts,
    /// How many mixed (`Free` + `Stock`) runs there are of each length.
    mixed_runs: RunCounts,
    /// So many frames are in free runs.
    ///
    /// Bare: a count of frames.
    spare: u64,
    /// So many frames are in stocked runs.
    stock_spare: Pages,
    /// How many runs are out.
    ///
    /// Bare: a count of runs.
    out: u64,
}
impl Table {
    fn empty() -> Table {
        Table {
            runs: RunCounts([0; LARGEST as usize + 1]),
            stock_runs: RunCounts([0; LARGEST as usize + 1]),
            mixed_runs: RunCounts([0; LARGEST as usize + 1]),
            spare: 0,
            stock_spare: Pages(0),
            out: 0,
        }
    }
}

/// Frames side by side, each of which has come back by itself. In one word, because a list that goes needs one for each place at
/// worst.
#[derive(Clone, Copy)]
#[repr(transparent)]
struct Neighbours(
    /// Ten bits say how many there are, and the others are the first one's number.
    u64,
);
impl Neighbours {
    const MANY: u64 = 1 << 10;
    fn new(Frame(first): Frame, Pages(many): Pages) -> Neighbours {
        let many = many as u64;
        check(many < Neighbours::MANY, "no more than a list has places");
        Neighbours(first * Neighbours::MANY + many)
    }
    fn first(self) -> Frame {
        Frame(self.0 / Neighbours::MANY)
    }
    fn many(self) -> Pages {
        Pages(index(self.0 % Neighbours::MANY))
    }
    /// All of them.
    fn each(self) -> impl Iterator<Item = Frame> {
        let Frame(first) = self.first();
        (first..first + self.many().0 as u64).map(Frame)
    }
    /// With this one too, if it's the next.
    fn and(self, frame: Frame) -> Option<Neighbours> {
        let Pages(many) = self.many();
        let is_next = self.first().0 + many as u64 == frame.0;
        (is_next && !wrong!(EachFrameGoesByItself))
            .then(|| Neighbours::new(self.first(), Pages(many + 1)))
    }
    /// In runs of 2ⁿ, each aligned to its own size, because only such a run can be free.
    fn runs(self) -> impl Iterator<Item = Neighbours> {
        let (Frame(mut next), Pages(mut left)) = (self.first(), self.many());
        iter::from_fn(move || {
            let longest = left.checked_ilog2()?.min(LARGEST.into());
            let many = 1 << longest.min(next.trailing_zeros());
            let run = Neighbours::new(Frame(next), Pages(many));
            next += many as u64;
            left -= many;
            if wrong!(NeighboursLoseTheirRest) {
                left = 0
            }
            Some(run)
        })
    }
}

/// Who has the frames of a run that goes out.
#[derive(Clone, Copy, Debug)]
enum Owners {
    /// One has them all, and they come back together.
    One,
    /// Each frame has an owner of its own, and comes back by itself. Only the first one is needed. So if there is little memory left,
    /// it comes alone.
    Each,
}

/// Only the table says whether a frame is free. What is written in a frame may be a program's.
pub struct Frames<S: Sys> {
    free: Gate<FreeFrames<S>, HeapL, S>,
    /// A bit for each CPU that has memory on its way back: [`Line`]. A CPU sets its own under whatever lock it has, and takes it back
    /// under the lock of `free`.
    gives: S::U64,
    is_gone: Gone<S>,
    /// One word for each frame, from `first` on.
    table: &'static [AtomicU32],
    first: Frame,
    /// Where the table itself is.
    start: Frame,
}
struct FreeFrames<S: Sys> {
    /// Runs of 2ⁿ previously-used neighbours, each aligned to its own size.
    runs: [FreeList; LARGEST as usize + 1],
    /// Runs of 2ⁿ pre-touched zero neighbours filled by idle CPUs, each aligned to its own size.
    stock: [FreeList; LARGEST as usize + 1],
    /// Runs of 2ⁿ free neighbours that combine `Free` and `Stock` sub-blocks, tracked directly in
    /// the buddy hierarchy so finding a mixed run of any order is an O(1) list lookup.
    mixed: [FreeList; LARGEST as usize + 1],
    /// Nobody has had this frame yet, nor any after it up to `top`. So they are still zero.
    ///
    /// Bare until #4616: a frame's number.
    untouched: u64,
    /// First frame already claimed for stock from the high end of RAM; virgin memory is `[untouched..top)`.
    top: Frame,
    /// Bare until #4616: a frame's number.
    end: u64,
    /// How many frames sit in `stock`.
    stock_frames: Pages,
    /// How many frames are currently in flight (`Now::Stocking`) outside the lock.
    stocking: Pages,
    /// How many stock steps have been claimed since boot.
    stock_steps: StockSteps,
    /// How many times allocating flipped `Rest -> Fill` to wake helpers.
    stock_wakes: StockWakes,
    /// Whether idle CPUs should keep filling stock.
    filling: Filling,
    /// Embedder-configured cap on ready memory, or [`StockLimit::Default`].
    stock_limit: StockLimit,
    /// How many somebody has, and in how many runs.
    ///
    /// Bare: a count of frames.
    out: u64,
    /// Bare: a count of runs.
    runs_out: u64,
    line: Line,
    /// How often pages have got a note so far that maybe nobody uses them.
    unused: CameAlong,
    /// A look that began at this count has found that nobody has such a page any more.
    all_used: CameAlong,
    /// So many have found no memory and look for such pages just now. Whoever is through with that gets in line.
    ///
    /// Bare: a count of threads.
    looking: u32,
    from: PhantomData<fn() -> S>,
}
/// Everybody who has found no frame stands in line, and this is all that decides when there is no memory (#4964):
///
/// 1. **What is on its way.** A frame has an owner, is free, or is on its way on a CPU whose bit in `gives` is set. The bit is there
///    before the frame leaves its owner ([`on_its_way`], [`gives_soon`]), and goes once that CPU's list is empty. A CPU neither
///    sleeps, nor changes to another thread, nor goes back to a program before that.
/// 2. **Who gets what comes back.** Whoever finds no frame gets in line in the same hold of the lock. What comes back goes to the
///    line in the hold that brings it, in order. So a giver that wants a frame again finds none, and gets in line at the back.
/// 3. **What decides.** Only the first in line can hear that there is no memory. As it becomes the first, it notes whose bits are
///    set, and it is refused once each of those CPUs has emptied its list. If one of them had had a frame that fits, the first in
///    line would have it. So when it became the first, each such frame had an owner.
///
///    Some of those may be pages that only came along with another one. Whoever finds no frame has them given back first, if nobody has
///    used them, and then gets in line ([`gives_back_unused`](Memory::gives_back_unused)). If more have come along since it looked, it
///    isn't refused and looks again. Only a thread that is killed is refused without that. Whoever has a space's list can't look. So
///    nobody asks here with one ([`MayAllocate`]): it hears whether there is a frame at once ([`NotAtOnce`]).
///
///    Nobody is refused while somebody else looks (`looking`). A look has a count on the space that it is in. If that program ends
///    meanwhile, all that it had goes with the look, on the CPU that lets go of the space. So as a look is over, the first in line waits
///    for that CPU too.
/// 4. **Nobody waits for ever.** Everybody waits at most for one emptying of each CPU, times its place in line, and for the ends of
///    those that are refused before it (5). That goes for the taker's own CPU too: it empties its list as the taker goes to sleep. An
///    emptying needs nothing that a sleeper can hold, so this is a [`Prompt`] wait. Nor does a look, which waits only for the lists of
///    spaces. Whoever is through with one stands in line itself. So each thread looks at most once while the others wait for it, unless
///    it has found something for them.
/// 5. **Who is refused, and ends of it.** A page fault without memory always ends its program. So the hold that refuses it notes that
///    (`ends`), and nobody else is refused until all has gone that goes with that program: [`Note`]. What comes back goes to the line
///    meanwhile. Only a piece of the heap can take a frame's place. If one has come back by now, the program goes on, and the note is
///    taken back in the same function (`take_or`). Whoever has asked for a call, or for a launch, may live on without the memory, so
///    nothing is noted for him.
///
/// The note is made and struck out under the lock of `free`, and so are the bits taken back. Only a CPU that sets its bit doesn't have
/// the lock. Whoever has heard of anything that it did after that sees the bit too, however weak the order is. Whoever
/// hasn't can't tell that the frame had left its owner.
///
/// **Why such an end always comes.** From the refusal on, the thread takes no memory and waits for nobody. It lets go of its own
/// space's locks. The roles of its program get a token that can neither sleep nor take a frame: `Exiting` and `LastOut` in the kernel
/// lend nothing else. A test build stops if the thread asks for memory all the same, or goes back to its program. It goes to the front
/// of the run queue, and whoever waits here has left a CPU for it. If nobody else has its space, only its process, a CPU, and whoever
/// looks for unused pages can still have a count on it. A CPU lets go before it sleeps or runs anybody else. Whoever looks has one space
/// at a time, waits for nothing but that one's list, and lets go before it stands in line. If another program has the space too, nobody
/// waits for it. So at most one program at a time is noted. If its memory isn't enough for the next one, that one is refused then, and
/// is the next to be noted.
///
/// This goes for a program with one thread. A second one could stand in line itself, behind the note of the first, and that would wait
/// for its own program's end. Whoever brings threads (slice 4) has to change that: SLICES.md,
/// "The builders' gap list".
///
/// A kill takes nobody out of the line, because the wait is short. Whatever the killed one gets, it gives back as it ends. And a kill
/// notes nothing: the killed one may itself stand in line, or wait for somebody who does.
///
/// Whoever wants a long run may be refused while single frames are free. Those behind it wait for that, and then have the frames.
struct Line {
    /// Bare: a count of those who stand here.
    long: u32,
    /// A bit for each CPU that the first in line still waits for.
    ///
    /// Bare: one bit for each CPU.
    waits_for: u64,
    /// A program has been refused, and ends of it. So many [`Note`]s of it are still there, and its memory isn't back before that.
    ///
    /// Bare: a count of notes, at most two.
    ends: u32,
}
impl Line {
    /// One more. If it's the first, it notes whose bits are set.
    ///
    /// Bare: a bit for each CPU.
    fn join(&mut self, gives: u64) {
        if self.long == 0 {
            self.waits_for = gives
        }
        self.long += 1
    }
    /// The first has its answer, and now the next one is the first.
    ///
    /// Bare: a bit for each CPU.
    fn next(&mut self, gives: u64) {
        self.long = must(self.long.checked_sub(1), "somebody left the line twice");
        if !wrong!(TheNextOneIsRefusedToo) {
            self.waits_for = gives
        }
    }
    /// This CPU's list is empty.
    ///
    /// Bare: one bit for each CPU.
    fn gave_all(&mut self, cpu: u64) {
        self.waits_for &= if wrong!(TheFirstToGiveWillDo) {
            0
        } else {
            !cpu
        }
    }
}
/// What a take has got.
pub(crate) enum Got<S: Sys, T> {
    Run(Run<S>),
    /// There was no memory, and this will do as well.
    Instead(T),
}
/// How long a run may be, from the shortest one that will do to the longest that is wanted, each as a power of two.
#[derive(Clone, Copy, Debug)]
struct Lengths([u8; 2]);
/// Whether a waiter in [`Line`] has already looked for unused pages that came along with others.
#[derive(Clone, Copy, Debug)]
enum UnusedLook {
    /// Cannot look because this thread was killed while looking.
    Cannot,
    /// Skipped looking once to wait for an in-flight stock batch first (#4821).
    NotYet,
    /// Looked through all spaces and saw this `CameAlong` count.
    Looked(CameAlong),
}
/// What somebody in line wants.
#[derive(Clone, Copy, Debug)]
struct Wish {
    lengths: Lengths,
    owners: Owners,
    /// It's for a program's page, and without it the program ends.
    or_ends: bool,
    /// What it knows of pages that came along, unless it's killed.
    unused_look: UnusedLook,
}
/// It's out from now on, along with whether it was previously used, stocked, or virgin.
type Found<S> = (Run<S>, StateOf);
/// Whether taking a run crossed the low-water mark and should wake sleeping helpers outside the lock.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Refill {
    Quiet,
    Wake,
}
/// What whoever stood in line hears.
enum Answer<S: Sys> {
    Has(Found<S>, Refill),
    /// There is nothing for it. But pages have come along with others since it looked for such.
    LooksAgain,
    Refused,
}
/// How often pages have come to a place with a note that maybe nobody uses them ([`PageSlot::unused`](crate::list::PageSlot::unused)).
/// They came along with another one, or have moved there.
///
/// It goes up in the hold of the space's list that puts them there. Not before that: a look that comes in between doesn't find them, and
/// has seen the new count. It never goes down, so whoever sees the same count twice knows that nothing came in between.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct CameAlong(u64);
impl<S: Sys> State for FreeFrames<S> {
    type Want = Wish;
    type Got = Answer<S>;
    const NAME: &'static str = "memory that is on its way back";
    const FIFO: bool = true;
    /// For the first in line. A frame is there, or none was on its way: [`Line`].
    ///
    /// All frames that nobody has had yet are on the lists by now: whoever wants a run and finds none has put them there.
    fn ready(&self, wish: &Wish) -> bool {
        let Lengths([least, _]) = wish.lengths;
        let in_runs = self
            .runs
            .iter()
            .skip(usize::from(least))
            .any(|runs| !runs.is_empty());
        let in_stock = !wrong!(ReadyIgnoresStock)
            && self
                .stock
                .iter()
                .skip(usize::from(least))
                .any(|runs| !runs.is_empty());
        let mixed_disabled =
            [wrong!(MixedRunNotFound), wrong!(MixedSearchUnbounded)].contains(&true);
        let in_mixed = !mixed_disabled
            && self
                .mixed
                .iter()
                .skip(usize::from(least))
                .any(|runs| !runs.is_empty());
        let frames = &S::memory().frames;
        let scanned_mixed = wrong!(MixedSearchUnbounded)
            && least > 0
            && !in_runs
            && !in_stock
            && frames
                .find_mixed_base_unbounded(self, Order(least))
                .is_some();
        let is_there = in_runs || in_stock || in_mixed || scanned_mixed;
        let mut waits_for = self.line.waits_for;
        if wrong!(WaitsUntilNobodyGives) {
            waits_for = frames.gives.load(Relaxed)
        }
        let stocking = if wrong!(LineRefusesWhileStocking) {
            0
        } else {
            self.stocking.0
        };
        let nobody_looks = self.looking == 0 || wrong!(NobodyWaitsForWhoLooks);
        is_there || (waits_for == 0 && self.line.ends == 0 && nobody_looks && stocking == 0)
    }
    fn take(&mut self, wish: &Wish) -> Answer<S> {
        let frames = &S::memory().frames;
        let found = self.longest(wish.lengths, wish.owners);
        self.line.next(frames.gives.load(Relaxed));
        let refill = if found.is_some() && self.maybe_start_filling(frames.all()) {
            Refill::Wake
        } else {
            Refill::Quiet
        };
        let needs_look = match wish.unused_look {
            UnusedLook::Cannot => false,
            UnusedLook::Looked(seen) => seen != self.unused && !wrong!(OneLookIsEnough),
            UnusedLook::NotYet => {
                self.unused != self.all_used && !wrong!(StockWaitSkipsUnusedFallback)
            }
        };
        match found {
            Some(found) => Answer::Has(found, refill),
            None if !needs_look => {
                if wish.or_ends && !wrong!(NobodyWaitsForItsEnd) {
                    self.line.ends = 1
                }
                Answer::Refused
            }
            None => {
                self.looking += 1;
                Answer::LooksAgain
            }
        }
    }
}
impl<S: Sys> Prompt for FreeFrames<S> {}
impl<S: Sys> FreeFrames<S> {
    /// Somebody is through with its look. A program may have ended meanwhile, and only the look still had its space. Then all that goes
    /// with that is on this CPU's list by now, and whoever stands in line waits for it.
    ///
    /// Bare: a bit for each CPU.
    fn has_looked(&mut self, gives: u64) {
        self.looking = must(self.looking.checked_sub(1), "somebody ends a look twice");
        if !wrong!(WhoHasLookedGivesNothing) {
            self.line.waits_for |= gives & 1 << S::A::cpu().id.0
        }
    }
    /// The same, but not if somebody stands in line for it.
    fn there_now(&mut self, lengths: Lengths, owners: Owners) -> Option<Found<S>> {
        (self.line.long == 0 || wrong!(PassesTheLine))
            .then(|| self.longest(lengths, owners))
            .flatten()
    }
    /// The longest of these that there is, which is out from now on. If each frame gets an owner of its own, only the shortest is
    /// needed, and [`for_a_wish`](FreeFrames::for_a_wish) says how much longer it may be.
    fn longest(&mut self, Lengths([least, most]): Lengths, owners: Owners) -> Option<Found<S>> {
        let frames = &S::memory().frames;
        let most = match owners {
            Owners::Each => {
                let spare = low_byte(self.for_a_wish(frames.all()).0.ilog2().into());
                most.min(spare).max(least)
            }
            Owners::One => most,
        };
        let (run, used) = (least..=most).rev().find_map(|n| {
            let (first, used) = frames.find(self, n)?;
            let from = PhantomData;
            Some((Run { first, n, from }, used))
        })?;
        self.out += 1 << run.n;
        self.runs_out += match owners {
            Owners::Each if !wrong!(ARunIsCountedOnce) => 1 << run.n,
            Owners::Each | Owners::One => 1,
        };
        if matches!(owners, Owners::Each) {
            let others = run.first.0 + 1..run.first.0 + (1 << run.n);
            others.for_each(|frame| frames.set(Frame(frame), Now::Out));
            if run.n > 0 && wrong!(PagesCountBeforeTheyAreThere) {
                self.unused.0 += 1
            }
        }
        Some((run, used))
    }
    /// Bare until #4616: how long a run is, as a power of two.
    fn runs(&mut self, n: u8) -> &mut FreeList {
        must(self.runs.get_mut(usize::from(n)), "no run is that long")
    }
    fn stock(&mut self, Order(n): Order) -> &mut FreeList {
        must(self.stock.get_mut(usize::from(n)), "no run is that long")
    }
    fn mixed(&mut self, Order(n): Order) -> &mut FreeList {
        must(self.mixed.get_mut(usize::from(n)), "no run is that long")
    }
    /// Updates the stocked-frame count and publishes it to the host gauge.
    fn set_stock_frames(&mut self, pages: Pages) {
        self.stock_frames = pages;
        if !wrong!(StockPagesNotReported) {
            S::stock_pages(pages);
        }
    }
    /// All touched frames that are not currently allocated (`free.runs + stock + stocking`).
    fn ready_frames(&self, Pages(all): Pages) -> Pages {
        let virgin = self.top.0.saturating_sub(self.untouched);
        let ready = if wrong!(StockIgnoresReturnedFrames) {
            self.stock_frames.0 as u64 + self.stocking.0 as u64
        } else {
            (all as u64).saturating_sub(virgin).saturating_sub(self.out)
        };
        Pages(index(ready))
    }
    /// Desired ready stock: half of `out`, clamped to `[floor, ceiling]` and capped at `all / 4`.
    fn stock_target(&self, Pages(all): Pages) -> Pages {
        let (floor, ceiling) = match self.stock_limit {
            StockLimit::Most(Pages(most)) if !wrong!(StockIgnoresLimit) => {
                (STOCK_FLOOR.0.min(most) as u64, most as u64)
            }
            StockLimit::Default | StockLimit::Most(_) => {
                let ceiling = if wrong!(DefaultStockStaysAtFloor) {
                    STOCK_FLOOR.0 as u64
                } else {
                    STOCK_CEILING.0 as u64
                };
                (STOCK_FLOOR.0 as u64, ceiling)
            }
        };
        let want = (self.out / 2).clamp(floor, ceiling);
        let cap = (all as u64) / 4;
        Pages(index(want.min(cap)))
    }
    /// Next aligned virgin batch to claim from `top` downward, if stocking should take another step.
    fn next_stock_batch(&self, all: Pages) -> Option<StockBatch> {
        let virgin = self.top.0.saturating_sub(self.untouched);
        if virgin == 0 || self.line.long != 0 {
            return None;
        }
        let step = Order::for_step(S::A::STOCK_STEP);
        let aligned = self.top.0.trailing_zeros().min(u32::from(step.0));
        let order = Order(low_byte(u64::from(aligned)));
        let size = 1u64 << order.0;
        if virgin < size {
            return None;
        }
        let free = (all.0 as u64)
            .saturating_sub(self.out)
            .saturating_sub(self.stocking.0 as u64);
        let reserve = (all.0 as u64) / 16;
        if !wrong!(StockIgnoresReserve) && free.saturating_sub(size) < reserve {
            return None;
        }
        let ready = self.ready_frames(all).0 as u64;
        let target = self.stock_target(all).0 as u64;
        if !wrong!(StockNeverRests) && target.saturating_sub(ready) < size {
            return None;
        }
        Some(StockBatch {
            first: Frame(self.top.0 - size),
            order,
        })
    }
    /// Transitions `Rest -> Fill` once ready frames drop below half the target and a batch is available.
    /// Returns `true` only on that transition so callers wake sleeping helpers at most once per cycle.
    fn maybe_start_filling(&mut self, all: Pages) -> bool {
        if self.filling != Filling::Rest {
            return false;
        }
        let target = self.stock_target(all).0;
        let ready = self.ready_frames(all).0;
        if ready < target / 2 && self.next_stock_batch(all).is_some() {
            self.filling = Filling::Fill;
            self.stock_wakes.0 += 1;
            return true;
        }
        false
    }
    /// So many frames, which were so many runs.
    ///
    /// Bare: a count of frames, and one of runs.
    fn came_back(&mut self, frames: u64, runs: u64) {
        let left = |out: u64, back| {
            let left = out.checked_sub(back);
            must(left, "PAGE: more frames came back than were out")
        };
        self.out = left(self.out, frames);
        self.runs_out = left(self.runs_out, runs)
    }
    /// How many frames there are at most for somebody who needs one, and only would like the others. A sixteenth of `all` stays free
    /// after that, for those who need theirs. If that much isn't free any more, it's one frame. A sixteenth is a guess.
    fn for_a_wish(&self, Pages(all): Pages) -> Pages {
        if wrong!(NobodyLooksHowMuchIsLeft) {
            return Pages(1 << LARGEST);
        }
        let free = (all as u64).saturating_sub(self.out);
        let spare = free.saturating_sub(all as u64 / 16);
        Pages(usize::try_from(spare).unwrap_or(all).max(1))
    }
}
impl<S: Sys> Frames<S> {
    /// # Safety
    /// As for [`Memory::new`].
    #[expect(
        clippy::disallowed_methods,
        reason = "a table of our own, not bytes that mean something"
    )]
    unsafe fn new(free: Range<Gpa>, stock_limit: StockLimit) -> Frames<S> {
        const {
            let Pages(step) = S::A::STOCK_STEP;
            check(
                step >= 1 && step <= (1 << LARGEST) && step.is_power_of_two(),
                "STOCK_STEP must be a power of two between 1 and 512 pages",
            );
        }
        const PAGE64: u64 = PAGE as u64;
        let whole = free.start.0.is_multiple_of(PAGE64) && free.end.0.is_multiple_of(PAGE64);
        check(whole, "free memory isn't whole frames");
        check(
            free.start.0 <= free.end.0,
            "free memory ends before it starts",
        );
        let (start, end) = (free.start.0 / PAGE64, free.end.0 / PAGE64);
        // A frame of the table has room for 1,024 others.
        let words = PAGE64 / 4;
        let first = start + end.saturating_sub(start).div_ceil(1 + words);
        let count = index(end.saturating_sub(first));
        let table = S::A::window(Frame(start)).cast::<AtomicU32>();
        let filling = match stock_limit {
            StockLimit::Most(Pages(0)) if !wrong!(StockIgnoresLimit) => Filling::Stopped,
            StockLimit::Default | StockLimit::Most(_) => Filling::Fill,
        };
        Frames {
            free: Gate::new(FreeFrames {
                runs: array::from_fn(|_| FreeList::new()),
                stock: array::from_fn(|_| FreeList::new()),
                mixed: array::from_fn(|_| FreeList::new()),
                untouched: first,
                top: Frame(end),
                end,
                stock_frames: Pages(0),
                stocking: Pages(0),
                stock_steps: StockSteps(0),
                stock_wakes: StockWakes(0),
                filling,
                stock_limit,
                out: 0,
                runs_out: 0,
                line: Line {
                    long: 0,
                    waits_for: 0,
                    ends: 0,
                },
                unused: CameAlong(0),
                all_used: CameAlong(0),
                looking: 0,
                from: PhantomData,
            }),
            gives: S::U64::new(0),
            is_gone: Gone {
                thread: S::U64::new(0),
                space: S::U64::new(0),
            },
            // SAFETY: these frames are nobody else's, and zero is a word.
            table: unsafe { slice::from_raw_parts(table.as_ptr(), count) },
            first: Frame(first),
            start: Frame(start),
        }
    }
    /// All that the machine has, whoever has them.
    pub fn all(&self) -> Pages {
        Pages(self.table.len())
    }
    /// So many nobody has now.
    pub fn free(&self, at: &mut At<'_, Drain>) -> Pages {
        let out = self.free.with(at, |free, _| index(free.out));
        Pages(self.table.len() - out)
    }
    /// Claims the next aligned virgin batch for an idle CPU to touch outside the lock, or `None` if
    /// stock is full, stopped, or memory is short.
    pub fn claim_stock(&self, at: &mut At<'_, Drain>) -> Option<UntouchedBatch<S>> {
        let all = self.all();
        let batch = self.free.with(at, |free, _| {
            if free.filling != Filling::Fill {
                return None;
            }
            let Some(batch) = free.next_stock_batch(all) else {
                free.filling = Filling::Rest;
                return None;
            };
            let size = 1u64 << batch.order.0;
            free.top = batch.first;
            free.stocking.0 += index(size);
            free.stock_steps.0 += 1;
            self.set(batch.first, Now::Stocking(batch.order));
            if free.next_stock_batch(all).is_none() {
                free.filling = Filling::Rest;
            }
            Some(batch)
        })?;
        Some(UntouchedBatch {
            batch: Some(batch),
            from: PhantomData,
        })
    }
    /// Commits a touched batch into the zeroed stock lists, coalescing with stocked buddies and waking
    /// any waiter in line for memory whose request can now proceed.
    pub fn commit_stock(&self, at: &mut At<'_, Drain>, batch: TouchedBatch<S>) {
        let StockBatch { first, order } = batch.into_batch();
        let size = index(1u64 << order.0);
        self.free.with(at, |free, _| {
            check(
                self.now(first) == Some(Now::Stocking(order)),
                "PAGE: a stock batch came back that wasn't stocking",
            );
            free.stocking.0 = must(
                free.stocking.0.checked_sub(size),
                "PAGE: more stock came back than was in flight",
            );
            if !wrong!(StockCommitLosesBatch) {
                self.give_stock(free, first, order);
                free.set_stock_frames(Pages(free.stock_frames.0 + size));
            }
        })
    }
    /// Whether an idle CPU should claim another stock step rather than sleeping.
    /// May be called under `CpuL` (while holding the run queue) or any lower rank; acquires `HeapL`.
    pub fn wants_stock<H: Level>(&self, at: &mut At<'_, H>) -> bool {
        let all = self.all();
        self.free.with(at, |free, _| {
            if free.filling != Filling::Fill {
                return false;
            }
            if free.next_stock_batch(all).is_some() {
                true
            } else {
                free.filling = Filling::Rest;
                false
            }
        })
    }
    /// Permanently stops stocking when the machine shuts down.
    pub fn stop_stocking(&self, at: &mut At<'_, Drain>) {
        if !wrong!(StopDoesNotEndStocking) {
            self.free
                .with(at, |free, _| free.filling = Filling::Stopped)
        }
    }
    /// A snapshot of the stock's current state, for tests and measurements.
    pub fn stock_stats(&self, at: &mut At<'_, Drain>) -> StockStats {
        let all = self.all();
        self.free.with(at, |free, _| StockStats {
            ready: free.ready_frames(all),
            target: free.stock_target(all),
            stocked: free.stock_frames,
            in_flight: free.stocking,
            steps: free.stock_steps,
            wakes: free.stock_wakes,
            filling: free.filling == Filling::Fill,
        })
    }
    /// For a test build, wherever this CPU goes on to another thread, to a program, or to sleep: others may wait for all that it
    /// has on its way, so it has nothing there.
    pub fn check_all_is_back(&self) {
        if cfg!(debug_assertions) {
            let gives = self.gives.load(Relaxed) & 1 << S::A::cpu().id.0;
            check(
                gives == 0,
                "PAGE: a CPU goes on, and memory is still on its way there",
            )
        }
    }
    /// What there has been of such pages so far, and whether somebody may still have one.
    pub(crate) fn may_have_unused<H: MaySleep>(&self, at: &mut At<'_, H>) -> (CameAlong, bool) {
        self.free
            .with(at, |free, _| (free.unused, free.unused != free.all_used))
    }
    /// Somebody has looked at all of them that there were when the count was this. So nobody looks again before there are more.
    pub(crate) fn has_no_unused<H: MaySleep>(&self, at: &mut At<'_, H>, seen: CameAlong) {
        if wrong!(EachRefusalLooksAgain) {
            return;
        }
        self.free.with(at, |free, _| {
            if wrong!(TheCountBeginsAnew) {
                if free.unused == seen {
                    (free.unused, free.all_used) = (CameAlong(0), CameAlong(0))
                }
                return;
            }
            // Another look that began later may be done already.
            free.all_used = free.all_used.max(seen)
        })
    }
    /// Pages come to a place where a look for them may have been already. Its caller has the space's list all the while.
    pub(crate) fn more_unused<H: MaySleep>(&self, at: &mut At<'_, H>) {
        self.free.with(at, |free, _| free.unused.0 += 1)
    }
    /// Already zeroed. Handed out densely, so that the host can back them with large pages.
    pub fn take<H: MayAllocate>(&self, at: &mut At<'_, H>) -> Result<Counted<S>, NoMemory> {
        may_run_out::<S>()?;
        Ok(self.counts(self.take_run(at, 0)?))
    }
    /// The same if one is there right now, for whoever has a space's list.
    pub(crate) fn take_at_once<H: MaySleep>(
        &self,
        at: &mut At<'_, H>,
    ) -> Result<Counted<S>, NotAtOnce> {
        may_run_out::<S>()?;
        Ok(self.counts(self.one_at_once(at)?))
    }
    /// It wasn't there at once, and now its taker has let go of the list.
    pub(crate) fn take_after<H: MayAllocate>(
        &self,
        at: &mut At<'_, H>,
        why: NotAtOnce,
    ) -> Result<Counted<S>, NoMemory> {
        why.may_come()?;
        Ok(self.counts(self.take_run(at, 0)?))
    }
    /// Of a single frame.
    fn counts(&self, run: Run<S>) -> Counted<S> {
        S::count(Count::FrameOut);
        Counted {
            frame: run.into_first(),
            from: PhantomData,
        }
    }
    /// Those that nobody has taken are free again when this returns. Nobody else has ever heard of them, so they need no drain point.
    pub(crate) fn give_back<H: MaySleep>(&self, at: &mut At<'_, H>, mut unused: Singles<S>) {
        let unused = Neighbours::new(unused.next, Pages(mem::take(&mut unused.left)));
        if unused.many() == Pages(0) {
            return;
        }
        for frame in unused.each() {
            check(
                self.let_go(frame),
                "PAGE: a frame that nobody took has two owners",
            );
            S::count(Count::FrameBack);
            // SAFETY: that was the only count.
            unsafe { poison(S::A::window(frame), PAGE) }
        }
        self.free.with(at, |free, _| self.give_all(free, unused))
    }
    /// 2ⁿ neighbours, already zeroed, aligned to their own size. `NoMemory` if there aren't that many
    /// side by side.
    ///
    /// Bare until #4616: how long a run is, as a power of two.
    pub(crate) fn take_run<H: MayAllocate>(
        &self,
        at: &mut At<'_, H>,
        n: u8,
    ) -> Result<Run<S>, NoMemory> {
        self.take_longest(at, Lengths([n, n]), Owners::One)
    }
    /// New frames for one who needs one, and would like so `many` side by side. Each is counted by itself, and already zeroed. There are
    /// fewer if there aren't that many neighbours, or if little memory is left. Then it's a shorter run, down to one frame.
    pub(crate) fn take_singles<H: MayAllocate>(
        &self,
        at: &mut At<'_, H>,
        many: Pages,
    ) -> Result<Singles<S>, NoMemory> {
        may_run_out::<S>()?;
        let n = low_byte(u64::from(many.0.max(1).ilog2())).min(LARGEST);
        let least = if wrong!(NewPagesAreNeeded) { n } else { 0 };
        let run = self.take_longest(at, Lengths([least, n]), Owners::Each)?;
        run.count(Count::FrameOut);
        Ok(Singles {
            left: run.frames(),
            next: run.into_first(),
            from: PhantomData,
        })
    }
    fn take_longest<H: MayAllocate>(
        &self,
        at: &mut At<'_, H>,
        lengths: Lengths,
        owners: Owners,
    ) -> Result<Run<S>, NoMemory> {
        match self.take_or(at, lengths, owners, |_| None::<Infallible>)? {
            Got::Run(run) => Ok(run),
            Got::Instead(never) => match never {},
        }
    }
    /// One frame. If there is none, whatever `instead` finds will do as well.
    pub(crate) fn take_one_or<H: MayAllocate, T>(
        &self,
        at: &mut At<'_, H>,
        instead: impl FnOnce(&mut At<'_, H>) -> Option<T>,
    ) -> Result<Got<S, T>, NoMemory> {
        self.take_or(at, Lengths([0, 0]), Owners::One, instead)
    }
    /// One frame, if it's there right now and nobody stands in line for it. It neither waits nor looks.
    pub(crate) fn one_at_once<H: MaySleep>(&self, at: &mut At<'_, H>) -> Result<Run<S>, NotAtOnce> {
        if !S::may_allocate() {
            return Err(NoMemory.into());
        }
        let mut wake = false;
        let found = self.free.with(at, |free, _| {
            let found = free.there_now(Lengths([0, 0]), Owners::One);
            if found.is_some() && free.maybe_start_filling(self.all()) {
                wake = true;
            }
            found
        });
        if wake && !wrong!(StockWakesNobody) {
            S::wake_helpers(&mut at.lend());
        }
        found
            .map(|found| self.begins(found))
            .ok_or(NotAtOnce::FOR_NOW)
    }
    /// A run of the greatest of these lengths that there is.
    ///
    /// This is the one place where memory runs out: [`Line`]. Whoever finds a frame, and nobody in line, is done after one hold.
    ///
    /// So whoever can do without the memory says here what else will do, and nowhere later: a program whose page fault hears
    /// `NoMemory` from here ends.
    fn take_or<H: MayAllocate, T>(
        &self,
        at: &mut At<'_, H>,
        lengths: Lengths,
        owners: Owners,
        instead: impl FnOnce(&mut At<'_, H>) -> Option<T>,
    ) -> Result<Got<S, T>, NoMemory> {
        if lengths.0[1] > LARGEST {
            return Err(NoMemory);
        }
        let gives = || self.gives.load(Relaxed);
        let before = Cell::new(0);
        // Not in the hold: a test may keep this CPU there until another one has done something, and that may want frames.
        let may_allocate = S::may_allocate();
        let may_wait = may_allocate && !wrong!(NobodyWaitsForMemory);
        let is_looking = Cell::new(false);
        let wake = Cell::new(false);
        let saw_stocking = Cell::new(false);
        let tries = |at: &mut At<'_, H>| {
            self.free.with(at, |free, _| {
                if !may_allocate {
                    return None;
                }
                if wrong!(NotesBeforeItsInLine) {
                    before.set(gives())
                }
                let found = free.there_now(lengths, owners);
                if found.is_some() && free.maybe_start_filling(self.all()) {
                    wake.set(true);
                }
                if found.is_none() {
                    saw_stocking.set(free.stocking > Pages(0));
                }
                match (is_looking.get(), found.is_none() && may_wait) {
                    (false, true) => free.looking += 1,
                    (true, false) => free.has_looked(gives()),
                    _ => (),
                }
                is_looking.set(found.is_none() && may_wait);
                found
            })
        };
        let (mut instead, mut other) = (Some(instead), None);
        let mut looks = |at: &mut At<'_, H>| instead.take().and_then(|instead| instead(at));
        let mut waited_for_stock = false;
        let mut found = tries(at);
        while found.is_none() && may_wait {
            // Nobody is refused as long as somebody has pages that nobody has used. If a stock
            // batch is already on its way, wait for it in line once before reclaiming unused pages (#4821).
            let wait_for_stock_first =
                saw_stocking.get() && !waited_for_stock && !wrong!(UnusedLookBeforeStockWait);
            let unused_look = if wait_for_stock_first {
                waited_for_stock = true;
                UnusedLook::NotYet
            } else {
                match S::memory().gives_back_unused(&mut at.lend()) {
                    Looked::GaveBack => {
                        found = tries(at);
                        continue;
                    }
                    Looked::AllAreUsed(seen) => UnusedLook::Looked(seen),
                    Looked::IsKilled => UnusedLook::Cannot,
                }
            };
            // From here on it's one hold in which it looks again, notes who gives, and stands in line.
            let joins = |free: &mut FreeFrames<S>| {
                let mut gives = gives();
                if wrong!(NotesBeforeItsInLine) {
                    gives &= before.get()
                }
                free.has_looked(gives);
                free.line.join(gives)
            };
            let answer = S::with_me(|me, note| {
                let or_ends = note.is_some();
                let wish = Wish {
                    lengths,
                    owners: if wrong!(AWishInLineIsOneRun) {
                        Owners::One
                    } else {
                        owners
                    },
                    or_ends,
                    unused_look,
                };
                let answer = self.free.wait_prompt_after(at, me, wish, joins);
                if matches!(answer, Answer::Refused) {
                    other = looks(at);
                    if let Some(note) = note {
                        // The hold that refused it has noted that a program ends. So it does, or that is taken back.
                        if other.is_none() || wrong!(WhoGoesOnStaysNoted) {
                            note.is_here.store(1, Relaxed)
                        } else {
                            self.free.with(at, |free, _| free.line.ends = 0)
                        }
                    }
                }
                answer
            });
            match answer {
                Some(Answer::Has(has, refill)) => {
                    found = Some(has);
                    if refill == Refill::Wake {
                        wake.set(true);
                    }
                }
                Some(Answer::LooksAgain) => (),
                Some(Answer::Refused) => break,
                // There is no thread, so nobody could wait.
                None => {
                    self.free.with(at, |free, _| free.has_looked(gives()));
                    break;
                }
            }
        }
        let Some(found) = found else {
            let other = other.or_else(|| looks(at));
            return other.map(Got::Instead).ok_or(NoMemory);
        };
        if wake.get() && !wrong!(StockWakesNobody) {
            S::wake_helpers(&mut at.lend());
        }
        Ok(Got::Run(self.begins(found)))
    }
    /// It's zeros from now on.
    fn begins(&self, (run, state): Found<S>) -> Run<S> {
        let place = S::A::window(run.first);
        match state {
            StateOf::Virgin => {
                if run.first.0.is_multiple_of(1 << LARGEST) && !wrong!(NewMemoryIsReadFirst) {
                    // The first of 2 MiB that nobody has touched. If the first look at them is a read, Linux as a host shows all of them as
                    // one page of zeros that everybody shares, and takes that apart at the first write. Then they come in 512 small pages.
                    // SAFETY: it's ours, and a word of it is one that anybody may have.
                    unsafe { place.cast::<u64>().write_volatile(0) }
                }
            }
            StateOf::Stocked => {
                // Already zeroed (its free-list link was cleared by `pop_clean`). Verify in test builds.
                // SAFETY: it was stocked, and now it's ours.
                unsafe { check_zeros(place, run.bytes()) }
            }
            StateOf::Used => {
                // SAFETY: it was free, and now it's ours.
                unsafe {
                    check_poison(place, run.bytes());
                    if !wrong!(FrameNotZeroed) {
                        S::A::clear(run.first, Pages(run.frames()))
                    }
                }
            }
        }
        run
    }
    /// The run is out from now on, along with where it came from (`Used`, `Stocked`, or `Virgin`).
    ///
    /// Bare until #4616: how long a run is, as a power of two.
    fn find(&self, free: &mut FreeFrames<S>, n: u8) -> Option<(Frame, StateOf)> {
        let size = 1 << n;
        loop {
            let longer = |m| free.runs(m).pop().map(|run| (run, m));
            if let Some((run, mut m)) = (n..=LARGEST).find_map(longer) {
                let first = self.frame_at(run);
                while m > n {
                    m -= 1;
                    if !wrong!(SplitLosesAHalf) {
                        self.link(free, Frame(first.0 + (1 << m)), m)
                    }
                }
                self.set(first, Now::Out);
                return Some((first, StateOf::Used));
            }
            let longer_stock = |m| free.stock(Order(m)).pop_clean().map(|run| (run, m));
            if let Some((run, mut m)) = (n..=LARGEST).find_map(longer_stock) {
                let first = self.frame_at(run);
                let left = must(
                    free.stock_frames.0.checked_sub(index(size)),
                    "PAGE: more stock went out than was there",
                );
                free.set_stock_frames(Pages(left));
                while m > n {
                    m -= 1;
                    if !wrong!(StockSplitLosesAHalf) {
                        self.link_stock(free, Frame(first.0 + (1 << m)), Order(m))
                    }
                }
                self.set(first, Now::Out);
                return Some((first, StateOf::Stocked));
            }
            let mixed_disabled =
                [wrong!(MixedRunNotFound), wrong!(MixedSearchUnbounded)].contains(&true);
            if !mixed_disabled && let Some(found) = self.take_mixed(free, Order(n)) {
                return Some(found);
            }
            let aligned = if wrong!(RunNotAligned) { 1 } else { size };
            let first = free.untouched.next_multiple_of(aligned);
            let top = free.top.0;
            let fits = first + size <= top;
            // Those before it are free. If it doesn't fit, all the rest is, and there may be a run that
            // is partly in the lists already.
            let until = if fits { first } else { top };
            if fits || free.untouched < top {
                while free.untouched < until {
                    let frame = Frame(free.untouched);
                    free.untouched += 1;
                    // SAFETY: nobody has had it.
                    unsafe { poison(S::A::window(frame), PAGE) };
                    self.give(free, frame, 0);
                }
                if fits {
                    free.untouched = first + size;
                    self.set(Frame(first), Now::Out);
                    return Some((Frame(first), StateOf::Virgin));
                }
                continue;
            }
            if n > 0
                && wrong!(MixedSearchUnbounded)
                && let Some(base) = self.find_mixed_base_unbounded(free, Order(n))
            {
                return Some((
                    self.claim_mixed_unbounded(free, base, Order(n)),
                    StateOf::Used,
                ));
            }
            return None;
        }
    }
    /// Pops a mixed (`Free + Stock`) run of order `>= want` in O(1), splits it down to `want`
    /// preferring pure `Stock` halves (so pre-zeroed sub-blocks stay zeroed), and claims the run.
    fn take_mixed(&self, free: &mut FreeFrames<S>, want: Order) -> Option<(Frame, StateOf)> {
        let (mut first, leaf, mut m) = (want.0..=LARGEST)
            .find_map(|m| self.pop_mixed(free, Order(m)).map(|(f, l)| (f, l, m)))?;
        let mut kind = Kind::Mixed(leaf);
        while m > want.0 {
            m -= 1;
            let half = Frame(first.0 + (1 << m));
            let half_order = Order(m);
            match kind {
                Kind::Free => {
                    if !wrong!(SplitLosesAHalf) {
                        self.link(free, half, m);
                    }
                }
                Kind::Stock => {
                    if !wrong!(StockSplitLosesAHalf) {
                        self.link_stock(free, half, half_order);
                    }
                }
                Kind::Mixed(low_leaf) => {
                    let low_kind = low_leaf.kind_of_half(half_order);
                    let high_kind = self.leaf_at(half).kind_of_half(half_order);
                    // Prefer keeping pure `Stock` (avoids clearing!), else pure `Free`, else `Mixed`.
                    let take_high = matches!(high_kind, Kind::Stock)
                        || (matches!(high_kind, Kind::Free) && matches!(low_kind, Kind::Mixed(_)));
                    if take_high {
                        self.link_kind(free, first, half_order, low_kind);
                        first = half;
                        kind = high_kind;
                    } else {
                        self.link_kind(free, half, half_order, high_kind);
                        kind = low_kind;
                    }
                }
            }
        }
        match kind {
            Kind::Free => {
                self.set(first, Now::Out);
                Some((first, StateOf::Used))
            }
            Kind::Stock => {
                let size = 1u64 << want.0;
                let left = must(
                    free.stock_frames.0.checked_sub(index(size)),
                    "PAGE: more stock went out than was there",
                );
                free.set_stock_frames(Pages(left));
                self.set(first, Now::Out);
                Some((first, StateOf::Stocked))
            }
            Kind::Mixed(_) => Some((self.claim_mixed(free, first, want), StateOf::Used)),
        }
    }
    fn pop_mixed(&self, free: &mut FreeFrames<S>, order: Order) -> Option<(Frame, Leaf)> {
        let piece = free.mixed(order).first()?;
        let frame = self.frame_at(piece);
        let Now::Mixed { order: got, leaf } = must(self.now(frame), "mixed frame in table") else {
            stop("PAGE: mixed list entry is not marked mixed");
        };
        check(got == order, "PAGE: mixed list order disagrees with table");
        self.unlink_mixed(free, frame, order, leaf);
        Some((frame, leaf))
    }
    fn unlink_mixed(&self, free: &mut FreeFrames<S>, frame: Frame, order: Order, leaf: Leaf) {
        let piece = S::A::window(frame);
        match leaf {
            // SAFETY: the table says `frame` is on `free.mixed(order)`.
            Leaf::Free(_) => unsafe { free.mixed(order).unlink(piece) },
            // SAFETY: as above; `unlink_clean` restores the 24-byte link to zeros.
            Leaf::Stock(_) => unsafe { free.mixed(order).unlink_clean(piece) },
        }
        self.set(frame, leaf.as_now());
    }
    fn leaf_at(&self, frame: Frame) -> Leaf {
        match must(self.now(frame), "mixed sub-block in table") {
            Now::Free(k) => Leaf::Free(Order(k)),
            Now::Stock(k) => Leaf::Stock(k),
            Now::Nothing | Now::Mixed { .. } | Now::Stocking(_) | Now::Out => {
                stop("PAGE: mixed sub-block is neither free nor stocked")
            }
        }
    }
    /// Claims an already-unlinked mixed run `[base .. base + 2^order)` (`<= 512` sub-blocks) and
    /// marks `base` as `Now::Out`. Every sub-block turn calls [`Sys::step`].
    fn claim_mixed(&self, free: &mut FreeFrames<S>, base: Frame, order: Order) -> Frame {
        let mut at = base.0;
        let end = base.0 + (1u64 << order.0);
        while at < end {
            S::step();
            let frame = Frame(at);
            let place = S::A::window(frame);
            match self.now(frame) {
                Some(Now::Free(k)) => {
                    self.set(frame, Now::Nothing);
                    at += 1 << k;
                }
                Some(Now::Stock(sub)) => {
                    let len = 1u64 << sub.0;
                    // SAFETY: this stocked sub-run is already unlinked; verify zeros and poison in
                    // test builds so `take_or`'s `check_poison` + `clear` sees a uniform run.
                    unsafe {
                        check_zeros(place, PAGE << sub.0);
                        poison(place, PAGE << sub.0);
                    }
                    let left = must(
                        free.stock_frames.0.checked_sub(index(len)),
                        "PAGE: more stock went out than was there",
                    );
                    free.set_stock_frames(Pages(left));
                    self.set(frame, Now::Nothing);
                    at += len;
                }
                _ => check(false, "PAGE: a mixed run wasn't all free"),
            }
        }
        self.set(base, Now::Out);
        base
    }
    /// Planted mistake (`MixedSearchUnbounded`): unbounded linear scan over `free.stock` instead
    /// of tracking mixed runs in `free.mixed`. Every loop turn calls [`Sys::step`].
    fn find_mixed_base_unbounded(&self, free: &FreeFrames<S>, order: Order) -> Option<Frame> {
        if order.0 == 0 || free.stock_frames == Pages(0) {
            return None;
        }
        let mask = !((1u64 << order.0) - 1);
        for list in free.stock.iter().take(usize::from(order.0)).rev() {
            let mut found = None;
            list.find(|piece| {
                S::step();
                let base = Frame(self.frame_at(piece).0 & mask);
                if self.is_all_free_or_stock_unbounded(free, base, order) {
                    found = Some(base);
                    true
                } else {
                    false
                }
            });
            if found.is_some() {
                return found;
            }
        }
        None
    }
    fn is_all_free_or_stock_unbounded(
        &self,
        free: &FreeFrames<S>,
        base: Frame,
        order: Order,
    ) -> bool {
        let size = 1u64 << order.0;
        if base.0 < self.first.0 || base.0 + size > free.end {
            return false;
        }
        let mut at = base.0;
        let end = base.0 + size;
        while at < end {
            S::step();
            match self.now(Frame(at)) {
                Some(Now::Free(k)) if k < order.0 => at += 1 << k,
                Some(Now::Stock(Order(k))) if k < order.0 => at += 1 << k,
                _ => return false,
            }
        }
        true
    }
    fn claim_mixed_unbounded(&self, free: &mut FreeFrames<S>, base: Frame, order: Order) -> Frame {
        let mut at = base.0;
        let end = base.0 + (1u64 << order.0);
        while at < end {
            S::step();
            let frame = Frame(at);
            let place = S::A::window(frame);
            match self.now(frame) {
                Some(Now::Free(k)) => {
                    // SAFETY: the table says it's on this free list.
                    unsafe { free.runs(k).unlink(place) };
                    self.set(frame, Now::Nothing);
                    at += 1 << k;
                }
                Some(Now::Stock(sub)) => {
                    let len = 1u64 << sub.0;
                    // SAFETY: the table says it's on this stock list.
                    unsafe {
                        free.stock(sub).unlink_clean(place);
                        check_zeros(place, PAGE << sub.0);
                        poison(place, PAGE << sub.0);
                    }
                    let left = must(
                        free.stock_frames.0.checked_sub(index(len)),
                        "PAGE: more stock went out than was there",
                    );
                    free.set_stock_frames(Pages(left));
                    self.set(frame, Now::Nothing);
                    at += len;
                }
                _ => check(false, "PAGE: a mixed run wasn't all free"),
            }
        }
        self.set(base, Now::Out);
        base
    }
    /// Joins the run to its other half, as long as that is free too. Then it is free.
    ///
    /// Bare until #4616: how long a run is, as a power of two.
    fn give(&self, free: &mut FreeFrames<S>, first: Frame, n: u8) {
        self.give_run(free, first, Order(n), Kind::Free);
    }
    /// Joins a clean stocked run with any neighbouring buddy up to `LARGEST`.
    fn give_stock(&self, free: &mut FreeFrames<S>, first: Frame, order: Order) {
        self.set(first, Now::Nothing);
        self.give_run(free, first, order, Kind::Stock);
    }
    /// Coalesces a `Free` or `Stock` run up the buddy tree in at most `LARGEST` steps. Pure
    /// `Free + Free` stays `Free`, pure `Stock + Stock` stays `Stock`, and any cross-kind merge
    /// produces a `Mixed` run that keeps every sub-block's exact `Free`/`Stock` tag intact.
    fn give_run(
        &self,
        free: &mut FreeFrames<S>,
        mut first: Frame,
        mut order: Order,
        mut kind: Kind,
    ) {
        let allow_mixed = ![
            wrong!(MixedRunNotFound),
            wrong!(MixedSearchUnbounded),
            wrong!(StockNeverCoalesces),
        ]
        .contains(&true);
        while order.0 < LARGEST {
            let other = Frame(first.0 ^ (1 << order.0));
            match self.now(other) {
                Some(Now::Free(k)) if k == order.0 => {
                    if kind != Kind::Free && !allow_mixed {
                        break;
                    }
                    // SAFETY: the table says `other` is on `free.runs(order.0)`.
                    unsafe { free.runs(order.0).unlink(S::A::window(other)) };
                    match kind {
                        Kind::Free => {
                            if !wrong!(AHalfStaysFree) {
                                self.set(other, Now::Nothing);
                            }
                            first = if wrong!(AJoinedRunBeginsInTheMiddle) {
                                first.max(other)
                            } else {
                                first.min(other)
                            };
                        }
                        Kind::Stock | Kind::Mixed(_) => {
                            let first_leaf = match kind {
                                Kind::Stock => Leaf::Stock(order),
                                Kind::Mixed(leaf) => leaf,
                                Kind::Free => Leaf::Free(order),
                            };
                            self.set(first, first_leaf.as_now());
                            let new_leaf = if first < other {
                                first_leaf
                            } else {
                                Leaf::Free(order)
                            };
                            first = first.min(other);
                            kind = Kind::Mixed(new_leaf);
                        }
                    }
                    order = Order(order.0 + 1);
                }
                Some(Now::Stock(k)) if k == order => {
                    if kind == Kind::Stock && wrong!(StockNeverCoalesces) {
                        break;
                    }
                    if kind != Kind::Stock && !allow_mixed {
                        break;
                    }
                    // SAFETY: the table says `other` is on `free.stock(order)`. `unlink_clean`
                    // zeroes its 24-byte link so the interior of the joined run stays all zeros.
                    unsafe { free.stock(order).unlink_clean(S::A::window(other)) };
                    match kind {
                        Kind::Stock => {
                            if !wrong!(StockHalfStaysMarked) {
                                self.set(other, Now::Nothing);
                            }
                            first = first.min(other);
                        }
                        Kind::Free | Kind::Mixed(_) => {
                            let first_leaf = match kind {
                                Kind::Free => Leaf::Free(order),
                                Kind::Mixed(leaf) => leaf,
                                Kind::Stock => Leaf::Stock(order),
                            };
                            self.set(first, first_leaf.as_now());
                            let new_leaf = if first < other {
                                first_leaf
                            } else {
                                Leaf::Stock(order)
                            };
                            first = first.min(other);
                            kind = Kind::Mixed(new_leaf);
                        }
                    }
                    order = Order(order.0 + 1);
                }
                Some(Now::Mixed {
                    order: k,
                    leaf: other_leaf,
                }) if k == order && allow_mixed => {
                    self.unlink_mixed(free, other, order, other_leaf);
                    let first_leaf = match kind {
                        Kind::Free => Leaf::Free(order),
                        Kind::Stock => Leaf::Stock(order),
                        Kind::Mixed(leaf) => leaf,
                    };
                    self.set(first, first_leaf.as_now());
                    let new_leaf = if first < other {
                        first_leaf
                    } else {
                        other_leaf
                    };
                    first = first.min(other);
                    kind = Kind::Mixed(new_leaf);
                    order = Order(order.0 + 1);
                }
                _ => break,
            }
        }
        self.link_kind(free, first, order, kind);
    }
    fn link_kind(&self, free: &mut FreeFrames<S>, first: Frame, order: Order, kind: Kind) {
        match kind {
            Kind::Free => self.link(free, first, order.0),
            Kind::Stock => self.link_stock(free, first, order),
            Kind::Mixed(leaf) => self.link_mixed(free, first, order, leaf),
        }
    }
    /// All of these are free. Each had an owner of its own.
    fn give_all(&self, free: &mut FreeFrames<S>, all: Neighbours) {
        for run in all.runs() {
            let n = low_byte(run.many().0.ilog2().into());
            self.give(free, run.first(), n)
        }
        let many = all.many().0 as u64;
        free.came_back(many, many)
    }
    /// Bare until #4616: how long a run is, as a power of two.
    fn link(&self, free: &mut FreeFrames<S>, first: Frame, n: u8) {
        self.set(first, Now::Free(n));
        if wrong!(AFreeFrameIsOnNoList) {
            return;
        }
        // SAFETY: a frame has room for a link, and nobody has this one.
        unsafe { free.runs(n).push(S::A::window(first)) }
    }
    fn link_stock(&self, free: &mut FreeFrames<S>, first: Frame, order: Order) {
        self.set(first, Now::Stock(order));
        // SAFETY: a frame has room for a link, and nobody else has this run.
        unsafe { free.stock(order).push(S::A::window(first)) }
    }
    fn link_mixed(&self, free: &mut FreeFrames<S>, first: Frame, order: Order, leaf: Leaf) {
        self.set(first, Now::Mixed { order, leaf });
        // SAFETY: a frame has room for a link, and nobody else has this run.
        unsafe { free.mixed(order).push(S::A::window(first)) }
    }
    /// Every frame is free, stocked or out, and the table and lists agree on all of them.
    fn check(&self, at: &mut At<'_, Drain>) -> Result<(), &'static str> {
        self.free.with(at, |free, _| {
            if free.untouched > free.top.0 || free.top.0 > free.end {
                return Err(DIFFER);
            }
            let mut table = Table::empty();
            self.look_through(free.untouched, free.top, Frame(free.end), &mut table)?;
            self.check_lists(&free.runs, &table.runs, ListKind::Free)?;
            self.check_lists(&free.stock, &table.stock_runs, ListKind::Stock)?;
            self.check_lists(&free.mixed, &table.mixed_runs, ListKind::Mixed)?;
            let touched = (free.untouched - self.first.0) + (free.end - free.top.0);
            let sums = free.stocking == Pages(0)
                && table.stock_spare == free.stock_frames
                && table.spare + table.stock_spare.0 as u64 + free.out == touched
                && table.out == free.runs_out;
            sums.then_some(()).ok_or(LOST)
        })
    }
    /// Verifies that every free, stocked, or mixed list matches the counts recorded in `table`.
    #[inline(never)]
    fn check_lists(
        &self,
        lists: &[FreeList; LARGEST as usize + 1],
        counts: &RunCounts,
        kind: ListKind,
    ) -> Result<(), &'static str> {
        for (n, (list, &runs)) in (0..).zip(lists.iter().zip(&counts.0)) {
            let listed = list.walk(|run| {
                let got = self.now(self.frame_at(run));
                let matches = match kind {
                    ListKind::Free => got == Some(Now::Free(n)),
                    ListKind::Stock => got == Some(Now::Stock(Order(n))),
                    ListKind::Mixed => {
                        matches!(got, Some(Now::Mixed { order: Order(m), .. }) if m == n)
                    }
                };
                matches.then_some(()).ok_or(DIFFER)
            });
            if listed? != runs {
                return Err(DIFFER);
            }
        }
        Ok(())
    }
    /// What the table says about all frames before `untouched` and from `top` to `end`, and that
    /// `[untouched..top)` is untouched.
    ///
    /// Bare until #4616: a frame's number.
    #[inline(never)]
    fn look_through(
        &self,
        untouched: u64,
        top: Frame,
        end: Frame,
        table: &mut Table,
    ) -> Result<(), &'static str> {
        if untouched == top.0 {
            self.look_range(self.first, end, table)?;
        } else {
            self.look_range(self.first, Frame(untouched), table)?;
            for frame in untouched..top.0 {
                if self.now(Frame(frame)) != Some(Now::Nothing) {
                    return Err(DIFFER);
                }
            }
            self.look_range(top, end, table)?;
        }
        Ok(())
    }
    fn look_range(
        &self,
        Frame(mut next): Frame,
        Frame(limit): Frame,
        table: &mut Table,
    ) -> Result<(), &'static str> {
        while next < limit {
            let start = next;
            next += 1;
            let (n, is_stock) = match self.now(Frame(start)).ok_or(DIFFER)? {
                Now::Free(n) => (n, false),
                Now::Stock(Order(n)) => (n, true),
                Now::Mixed { order, leaf } => {
                    next = self
                        .look_mixed(Frame(start), Frame(limit), order, leaf, table)?
                        .0;
                    continue;
                }
                Now::Stocking(_) => return Err("PAGE: a stock batch is still in flight"),
                Now::Out => {
                    table.out += 1;
                    continue;
                }
                // It belongs to a run that is out, or it got lost. The sums tell.
                Now::Nothing => continue,
            };
            let len = 1u64 << n;
            if is_stock {
                *table.stock_runs.0.get_mut(usize::from(n)).ok_or(DIFFER)? += 1;
                table.stock_spare.0 += index(len);
            } else {
                *table.runs.0.get_mut(usize::from(n)).ok_or(DIFFER)? += 1;
                table.spare += len;
            }
            let end = start + len;
            if !start.is_multiple_of(len) || end > limit {
                return Err(if is_stock {
                    "PAGE: a stocked run is where none can be"
                } else {
                    "PAGE: a free run is where none can be"
                });
            }
            while next < end {
                if self.now(Frame(next)) != Some(Now::Nothing) {
                    return Err(if is_stock {
                        "PAGE: a stocked run has a frame that isn't"
                    } else {
                        "PAGE: a free run has a frame that isn't"
                    });
                }
                next += 1
            }
        }
        Ok(())
    }
    /// Verifies a `Now::Mixed` run's alignment, bounds, and every `Free`/`Stock` sub-block inside it.
    fn look_mixed(
        &self,
        Frame(start): Frame,
        Frame(limit): Frame,
        Order(n): Order,
        first_leaf: Leaf,
        table: &mut Table,
    ) -> Result<Frame, &'static str> {
        let len = 1u64 << n;
        let end = start + len;
        if n == 0 || !start.is_multiple_of(len) || end > limit {
            return Err("PAGE: a mixed run is where none can be");
        }
        *table.mixed_runs.0.get_mut(usize::from(n)).ok_or(DIFFER)? += 1;
        let (mut at, mut saw_free, mut saw_stock) = (start, false, false);
        while at < end {
            let leaf = if at == start {
                first_leaf
            } else {
                match self.now(Frame(at)).ok_or(DIFFER)? {
                    Now::Free(k) => Leaf::Free(Order(k)),
                    Now::Stock(k) => Leaf::Stock(k),
                    Now::Nothing | Now::Mixed { .. } | Now::Stocking(_) | Now::Out => {
                        return Err("PAGE: a mixed run has a frame that isn't");
                    }
                }
            };
            let Order(sub) = leaf.order();
            let sub_len = 1u64 << sub;
            let sub_end = at + sub_len;
            if sub >= n || !at.is_multiple_of(sub_len) || sub_end > end {
                return Err("PAGE: a mixed run has a frame that isn't");
            }
            match leaf {
                Leaf::Free(_) => {
                    saw_free = true;
                    table.spare += sub_len;
                }
                Leaf::Stock(_) => {
                    saw_stock = true;
                    table.stock_spare.0 += index(sub_len);
                }
            }
            for inner in (at + 1)..sub_end {
                if self.now(Frame(inner)) != Some(Now::Nothing) {
                    return Err("PAGE: a mixed run has a frame that isn't");
                }
            }
            at = sub_end;
        }
        if !(saw_free && saw_stock) {
            return Err("PAGE: a mixed run isn't mixed");
        }
        Ok(Frame(end))
    }
    /// All of RAM is in one window, so a place in it says which frame it is.
    pub fn frame_at(&self, place: NonNull<u8>) -> Frame {
        let from = S::A::window(self.start).addr().get();
        Frame(self.start.0 + ((place.addr().get() - from) / PAGE) as u64)
    }
    /// The same for a page of the kernel's own file. That is in the window too, in front of all that is ever free.
    pub(crate) fn frame_of_the_kernel(&self, page: NonNull<u8>) -> Frame {
        let end = S::A::window(self.start).addr().get();
        Frame(self.start.0 - ((end - page.addr().get()) / PAGE) as u64)
    }
    fn word(&self, frame: Frame) -> Option<&'static AtomicU32> {
        self.table.get(index(frame.0.checked_sub(self.first.0)?))
    }
    /// `None` if it isn't one of ours.
    fn now(&self, frame: Frame) -> Option<Now> {
        Some(Now::read(self.word(frame)?.load(Relaxed)))
    }
    /// It is in a free run, so the poison is in it. That comes some time after its last count has gone.
    #[cfg(carrick_planted)]
    pub(crate) fn is_free(&self, frame: Frame) -> bool {
        let run = |n: u8| Frame(frame.0 >> n << n);
        (0..=LARGEST).any(|n| {
            matches!(
                self.now(run(n)),
                Some(Now::Free(k)) | Some(Now::Mixed { leaf: Leaf::Free(Order(k)), .. }) if k == n
            )
        })
    }
    fn set(&self, frame: Frame, now: Now) {
        self.count_of(frame).store(now.word(), Relaxed)
    }
    fn count_of(&self, frame: Frame) -> &'static AtomicU32 {
        must(self.word(frame), "this frame isn't ours to count")
    }
    /// One less has it. True if that was the last one.
    pub(crate) fn let_go(&self, frame: Frame) -> bool {
        // As for a `Ref`: the next owner's writes come after all of ours.
        let order = order!(Release, AFrameGoesInSilence);
        let old = self.count_of(frame).fetch_sub(1, order);
        check(
            Now::read(old) == Now::Out,
            "PAGE: a frame came back that wasn't out",
        );
        if old == 1 && !wrong!(TheLastOnAFrameLooksAtNothing) {
            fence(Acquire);
        }
        old == 1
    }
    /// One more has it.
    pub(crate) fn share(&self, frame: Frame) {
        let old = self.count_of(frame).fetch_add(1, Relaxed);
        let fits = Now::read(old) == Now::Out && old < Now::MIXED - 1;
        check(fits, "PAGE: a frame's count is wrong")
    }
    /// Only for whoever has it. It acquires what [`let_go`](Frames::let_go) releases, so the only one left may write
    /// there.
    pub(crate) fn is_shared(&self, frame: Frame) -> bool {
        let order = order!(Acquire, TheLastOwnerDoesntLook);
        self.count_of(frame).load(order) > 1
    }
}

/// 2ⁿ neighbouring frames with one owner. Dropped, it goes back at the next drain point.
pub(crate) struct Run<S: Sys> {
    first: Frame,
    /// Bare until #4616: how long a run is, as a power of two.
    n: u8,
    from: PhantomData<fn() -> S>,
}
impl<S: Sys> Run<S> {
    pub(crate) fn first(&self) -> Frame {
        self.first
    }
    /// Bare: a count of frames.
    pub(crate) fn frames(&self) -> usize {
        1 << self.n
    }
    /// Bare: a count of bytes.
    fn bytes(&self) -> usize {
        self.frames() * PAGE
    }
    /// Each of its frames, for whoever counts them.
    pub(crate) fn count(&self, what: Count) {
        for _ in 0..self.frames() {
            S::count(what)
        }
    }
    /// Its owner keeps the frames from now on.
    pub(crate) fn into_first(self) -> Frame {
        ManuallyDrop::new(self).first
    }
    /// # Safety
    /// `first` came from `into_first` of a single frame, and nobody else uses it.
    pub(crate) unsafe fn from_first(first: Frame) -> Run<S> {
        Run {
            first,
            n: 0,
            from: PhantomData,
        }
    }
}
impl<S: Sys> Drop for Run<S> {
    fn drop(&mut self) {
        let last = S::memory().frames.let_go(self.first);
        check(last, "PAGE: a run has one owner");
        // SAFETY: that was it.
        unsafe { bury::<S>(self.first, self.n) }
    }
}

/// New frames side by side, each for an owner of its own. Those that nobody takes go back.
pub(crate) struct Singles<S: Sys> {
    next: Frame,
    /// Bare: a count of frames.
    left: usize,
    from: PhantomData<fn() -> S>,
}
impl<S: Sys> Singles<S> {
    pub(crate) const fn none() -> Singles<S> {
        Singles {
            next: Frame(0),
            left: 0,
            from: PhantomData,
        }
    }
    /// Only this one.
    pub(crate) fn of(page: Counted<S>) -> Singles<S> {
        Singles {
            next: page.into_frame(),
            left: 1,
            from: PhantomData,
        }
    }
    /// So many nobody has taken yet.
    pub(crate) fn left(&self) -> Pages {
        Pages(self.left)
    }
    /// Keeps the first ones, and gives all others.
    pub(crate) fn all_but(&mut self, keeps: Pages) -> Singles<S> {
        let keeps = keeps.0.min(self.left);
        let rest = Singles {
            next: Frame(self.next.0 + keeps as u64),
            left: self.left - keeps,
            from: PhantomData,
        };
        self.left = keeps;
        rest
    }
}
impl<S: Sys> Iterator for Singles<S> {
    type Item = Counted<S>;
    fn next(&mut self) -> Option<Counted<S>> {
        self.left = self.left.checked_sub(1)?;
        let frame = self.next;
        self.next = Frame(frame.0 + 1);
        Some(Counted {
            frame,
            from: PhantomData,
        })
    }
}
impl<S: Sys> Drop for Singles<S> {
    fn drop(&mut self) {
        self.for_each(drop)
    }
}

/// Neighbouring frames for bytes on their way between a program and the host.
pub struct Buffer<S: Sys>(Run<S>);
impl<S: Sys> Buffer<S> {
    /// 2ⁿ frames, or fewer if there aren't that many side by side. So this needs only one, however long the machine has
    /// run and whatever pieces its memory is in. But it takes all 2ⁿ if they are there, and leaves nothing for
    /// whoever comes next.
    ///
    /// Bare until #4616: how long a run is, as a power of two.
    pub fn new<H: MayAllocate>(at: &mut At<'_, H>, n: u8) -> Result<Buffer<S>, NoMemory> {
        let least = if wrong!(ABufferIsAllOrNothing) { n } else { 0 };
        may_run_out::<S>()?;
        let run = (S::memory().frames).take_longest(at, Lengths([least, n]), Owners::One)?;
        run.count(Count::FrameOut);
        Ok(Buffer(run))
    }
    pub fn start(&self) -> Gpa {
        self.0.first().start()
    }
    /// How many it holds.
    ///
    /// Bare: a count of bytes.
    pub fn bytes(&self) -> usize {
        self.0.bytes()
    }
}
impl<S: Sys> Drop for Buffer<S> {
    fn drop(&mut self) {
        self.0.count(Count::FrameBack)
    }
}

/// Takes no token, because `Drop` has none. The run goes back at this CPU's next drain point.
///
/// # Safety
/// Nobody uses the run any more: the last count has gone, and with it every page-table entry (PAGE).
///
/// Bare until #4616: how long a run is, as a power of two.
unsafe fn bury<S: Sys>(first: Frame, n: u8) {
    /// What a dead run says about itself, in its own first bytes.
    #[repr(C)]
    struct Dead {
        errand: Errand,
        first: Frame,
        n: u8,
    }
    unsafe fn give_back<S: Sys>(dead: NonNull<Errand>, at: &mut At<'_, Drain>) {
        #[expect(clippy::disallowed_methods, reason = "what `bury` wrote there")]
        // SAFETY: it was written below, and an errand runs once.
        let Dead { first, n, .. } = unsafe { dead.cast::<Dead>().read() };
        // SAFETY: nobody uses the run.
        unsafe { poison(dead.cast(), PAGE << n) };
        let frames = &S::memory().frames;
        frames.free.with(at, |free, _| {
            frames.give(free, first, n);
            free.came_back(1 << n, 1);
            // The ordinary page is the last on the list, and then this is the only hold.
            // SAFETY: looking doesn't sleep.
            if unsafe { S::drain_list(|list| list.is_the_end()) } {
                gave_all(free)
            }
        })
    }
    let errand = Errand {
        next: Cell::new(None),
        run: give_back::<S>,
    };
    // SAFETY: the caller's, and the errand comes first.
    unsafe { leave_errand::<S, _>(first, Dead { errand, first, n }) }
}
/// Puts it into the frame, for this CPU's next drain point.
///
/// # Safety
/// Nobody uses the frame, and `dead` begins with its errand.
unsafe fn leave_errand<S: Sys, T>(frame: Frame, dead: T) {
    const { laid_out(size_of::<T>() <= PAGE) };
    let place = S::A::window(frame).cast::<T>();
    // SAFETY: the caller's. A frame is aligned, and large enough. `push` doesn't sleep.
    unsafe {
        place.write(dead);
        on_its_way::<S>(place.cast())
    }
}
/// All memory that comes back goes on this CPU's drain list here: a run, a piece of the heap, or an object, with all that ends
/// with it. A space has nearly all that its program had.
///
/// # Safety
/// As for [`DrainList::push`](carrick_sync::DrainList::push).
pub(crate) unsafe fn on_its_way<S: Sys>(errand: NonNull<Errand>) {
    gives_soon::<S>();
    // SAFETY: the caller's. Nothing here sleeps.
    unsafe { S::drain_list(|list| list.push(errand)) }
}
/// This CPU is about to take frames from their owner, and they come on its list later: after a flush, for one. Whoever finds no memory
/// before the list is empty waits for that: [`Line`]. The caller neither sleeps nor drains until they are on the list.
pub(crate) fn gives_soon<S: Sys>() {
    // SAFETY: nothing here sleeps.
    let first = unsafe { S::drain_list(|list| list.at_the_end(all_is_back::<S>)) };
    if first {
        (S::memory().frames.gives).set_bits(1 << S::A::cpu().id.0, Relaxed);
    }
}
/// This CPU's list is empty.
fn all_is_back<S: Sys>(at: &mut At<'_, Drain>) {
    S::memory().frames.free.with(at, |free, _| gave_all(free))
}
fn gave_all<S: Sys>(free: &mut FreeFrames<S>) {
    let frames = &S::memory().frames;
    let id = S::A::cpu().id.0;
    let cpu = 1 << id;
    if !wrong!(ACpuGivesForEver) {
        frames.gives.clear_bits(cpu, Relaxed);
    }
    for whose in [Whose::AThreads, Whose::ASpaces] {
        let is_gone = frames.is_gone.of(whose);
        if is_gone.load(Relaxed) == u64::from(id) + 1 {
            is_gone.store(0, Relaxed);
            let less = free.line.ends.checked_sub(1);
            check(
                less.is_some() || wrong!(NobodyWaitsForItsEnd),
                "PAGE: a note is struck out, and there was none",
            );
            free.line.ends = less.unwrap_or(0)
        }
    }
    if !wrong!(NobodySaysThatAllIsBack) {
        free.line.gave_all(cpu)
    }
}
/// A program ends because it was refused a page, and nobody else is refused before all has gone that goes with it. This says
/// what that is. There is one such program at a time, and it has up to two of these:
///
/// 1. The program's thread has one from the refusal on. It goes once the thread's stack is back.
/// 2. If nobody else has the program's space, that gets one too, in the hold in which the thread lets go of it:
///    [`Space::lets_go`](crate::Space::lets_go). It goes with the last of the space, perhaps on another CPU.
///
/// If the owner of one goes, and the list of the CPU that it goes on is empty, that one is struck out. The next in line is refused once
/// both are.
pub struct Note<S: Sys> {
    /// 1 if this one has it.
    is_here: S::U64,
    whose: Whose,
}
#[derive(Clone, Copy, Debug)]
enum Whose {
    AThreads,
    ASpaces,
}
/// For each of the two [`Note`]s the number of the CPU that has just put the last of its owner on its list, plus 1. Only that CPU does
/// anything with it.
struct Gone<S: Sys> {
    thread: S::U64,
    space: S::U64,
}
impl<S: Sys> Gone<S> {
    fn of(&self, whose: Whose) -> &S::U64 {
        match whose {
            _ if wrong!(OneNoteHidesTheOther) => &self.thread,
            Whose::AThreads => &self.thread,
            Whose::ASpaces => &self.space,
        }
    }
}
/// A thread's.
impl<S: Sys> Default for Note<S> {
    fn default() -> Self {
        Note::of(Whose::AThreads)
    }
}
impl<S: Sys> Note<S> {
    fn of(whose: Whose) -> Self {
        let is_here = S::U64::new(0);
        Note { is_here, whose }
    }
    /// Then its owner's program asks for no more memory, and never goes on.
    pub fn is_here(&self) -> bool {
        self.is_here.load(Relaxed) != 0
    }
    /// Its owner goes, and all that it had is on this CPU's list. If that was a thread, its stack is too.
    pub fn goes(&self) {
        if self.is_here() && !wrong!(NobodySaysThatItsGone) {
            self.is_here.store(0, Relaxed);
            gives_soon::<S>();
            let cpu = u64::from(S::A::cpu().id.0) + 1;
            let is_gone = S::memory().frames.is_gone.of(self.whose);
            is_gone.store(cpu, Relaxed)
        }
    }
}
/// The last field of a [`Space`](crate::Space). When it goes, all else that the space had is on this CPU's list.
pub(crate) struct Last<S: Sys> {
    /// How many programs have the space. It changes only under the lock of the free frames.
    programs: S::U64,
    note: Note<S>,
}
impl<S: Sys> Last<S> {
    pub(crate) fn new() -> Last<S> {
        let programs = S::U64::new(0);
        let note = Note::of(Whose::ASpaces);
        Last { programs, note }
    }
    pub(crate) fn one_more<H: Level>(&self, at: &mut At<'_, H>) {
        S::memory().frames.free.with(at, |_, _| {
            let all = self.programs.load(Relaxed) + 1;
            self.programs.store(all, Relaxed)
        })
    }
    /// It counts, finds out whether that was the last one, and gets a note of its own then, all in one hold. So if two let go at the same
    /// moment, exactly one of them was the last.
    pub(crate) fn one_less<H: Level>(&self, at: &mut At<'_, H>, note: Option<&Note<S>>) {
        #[cfg(carrick_planted)]
        if wrong!(TwoHoldsForOneCount) {
            let free = &S::memory().frames.free;
            let all = free.with(at, |_, _| self.programs.load(Relaxed));
            return free.with(at, |_, _| self.programs.store(all - 1, Relaxed));
        }
        S::memory().frames.free.with(at, |free, _| {
            let rest = self.programs.load(Relaxed).checked_sub(1);
            let rest = must(rest, "a program lets go of a space twice");
            self.programs.store(rest, Relaxed);
            let is_the_last = rest == 0 && !wrong!(TheLastKeepsTheNote);
            if let Some(note) = note.filter(|note| note.is_here())
                && (is_the_last || wrong!(TheNoteWaitsForASharedSpace))
            {
                if wrong!(TheThreadPassesItsNoteOn) {
                    note.is_here.store(0, Relaxed)
                } else {
                    free.line.ends += 1
                }
                self.note.is_here.store(1, Relaxed)
            }
        })
    }
}
impl<S: Sys> Drop for Last<S> {
    fn drop(&mut self) {
        check(
            self.programs.load(Relaxed) == 0,
            "LEAVE: a space goes, and a program still has it",
        );
        self.note.goes()
    }
}
/// One less has each of the `pages`, which are those of a list that nobody has any more. The frames that nobody else has go back at
/// this CPU's next drain point, and the list's own after them.
///
/// Most are side by side, because new memory comes in groups. So they go back as neighbours, and nobody looks at a frame to give
/// it back, but at the first one. What there is to say stands in the list's own frame, which has a word for each place.
///
/// # Safety
/// The last count of `list` has gone. Its places are read only through `pages`, in their order, and each just before its page comes
/// out. So nobody reads one again after a word was written there. Each page is a count that goes with this.
pub(crate) unsafe fn bury_list<S: Sys>(list: Frame, pages: impl Iterator<Item = Frame>) {
    /// It's in the first frame that goes.
    #[repr(C)]
    struct Dead {
        errand: Errand,
        list: Frame,
        /// Bare: a count of [`Neighbours`].
        many: usize,
    }
    unsafe fn give_back<S: Sys>(dead: NonNull<Errand>, at: &mut At<'_, Drain>) {
        #[expect(clippy::disallowed_methods, reason = "what `bury_list` wrote there")]
        // SAFETY: it was written below, and an errand runs once.
        let Dead { list, many, .. } = unsafe { dead.cast::<Dead>().read() };
        // SAFETY: nobody uses that frame.
        unsafe { poison(dead.cast(), PAGE) };
        if wrong!(AListGoesBeforeItsPages) {
            // SAFETY: none. That's the mistake.
            unsafe { poison(S::A::window(list), PAGE) }
        }
        let all = S::A::window(list).cast::<Neighbours>();
        #[expect(clippy::disallowed_methods, reason = "what `bury_list` wrote there")]
        // SAFETY: so many were written, and nobody else has the list's frame until it's buried below.
        let all = unsafe { slice::from_raw_parts(all.as_ptr(), many) };
        let frames = &S::memory().frames;
        let in_one_hold = if wrong!(AllGoInOneHold) {
            SLOTS
        } else {
            AT_ONCE
        };
        for some in all.chunks(in_one_hold) {
            frames.free.with(at, |free, _| {
                some.iter().for_each(|all| frames.give_all(free, *all))
            })
        }
        // SAFETY: that was the last look at it.
        unsafe { bury::<S>(list, 0) }
    }
    // Up to 512 pages leave their owner below, one after the other, and they are on this CPU's list only at the end. Most lists come out
    // of a block that was flushed, and whoever did that has said so already. But one also goes at a copy, without a flush.
    if !wrong!(AListTellsNobody) {
        gives_soon::<S>()
    }
    let frames = &S::memory().frames;
    let words = S::A::window(list).cast::<Neighbours>();
    let (mut many, mut last, mut first) = (0, None::<Neighbours>, None);
    for frame in pages {
        if !frames.let_go(frame) && !wrong!(WhatOthersHaveGoesToo) {
            continue;
        }
        S::count(Count::FrameBack);
        if first.is_none() {
            first = Some(frame)
        } else {
            // SAFETY: that was its last count. The first one is filled later, because the errand is there.
            unsafe { poison(S::A::window(frame), PAGE) }
        }
        let joined = last.and_then(|last| last.and(frame));
        if joined.is_none() {
            many += 1
        }
        let now = joined.unwrap_or(Neighbours::new(frame, Pages(1)));
        // SAFETY: at most as many as pages have come out, and those places have been read.
        unsafe { words.add(many - 1).write(now) }
        last = Some(now)
    }
    S::count(Count::FrameBack);
    let Some(first) = first else {
        // SAFETY: the caller's.
        return unsafe { bury::<S>(list, 0) };
    };
    let errand = Errand {
        next: Cell::new(None),
        run: give_back::<S>,
    };
    // SAFETY: that was the frame's last count, and the errand comes first.
    unsafe { leave_errand::<S, _>(first, Dead { errand, list, many }) }
}

/// One count on a frame of RAM. The last one gives the frame back at the next drain point.
pub struct Counted<S: Sys> {
    frame: Frame,
    from: PhantomData<fn() -> S>,
}
impl<S: Sys> Counted<S> {
    pub fn frame(&self) -> Frame {
        self.frame
    }
    /// All that is in it. Whoever else has the frame may write there at the same moment.
    pub fn bytes(&self) -> Racy<'_> {
        // SAFETY: the count keeps the frame, and whoever has one never makes a reference to what is in it.
        unsafe { Racy::new(S::A::window(self.frame), PAGE) }
    }
    /// Does somebody else have the frame, too? If not, whatever the others did with it is over, and this sees it.
    pub fn is_shared(&self) -> bool {
        S::memory().frames.is_shared(self.frame)
    }
    /// Its owner keeps the count from now on.
    pub(crate) fn into_frame(self) -> Frame {
        ManuallyDrop::new(self).frame
    }
    /// # Safety
    /// `frame` came from `into_frame`, and this is that count's only use.
    pub(crate) unsafe fn from_frame(frame: Frame) -> Counted<S> {
        Counted {
            frame,
            from: PhantomData,
        }
    }
}
impl<S: Sys> Clone for Counted<S> {
    fn clone(&self) -> Self {
        S::memory().frames.share(self.frame);
        Counted {
            frame: self.frame,
            from: PhantomData,
        }
    }
}
impl<S: Sys> Drop for Counted<S> {
    /// One less has it. If that was the last one, the frame goes back.
    fn drop(&mut self) {
        if S::memory().frames.let_go(self.frame) {
            S::count(Count::FrameBack);
            if wrong!(TheLastCountForgetsTheFrame) {
                return;
            }
            // SAFETY: that was the last count.
            unsafe { bury::<S>(self.frame, 0) }
        }
    }
}

/// What a page map holds for one page. An image's page is never written, counted or freed.
pub enum PageRef<S: Sys> {
    Ram(Counted<S>),
    /// A page of an object that has its own. All who have it may write there, and nobody ever copies it.
    Everybodys(Counted<S>),
    Image(Frame),
}
impl<S: Sys> PageRef<S> {
    pub(crate) fn frame(&self) -> Frame {
        match self {
            PageRef::Ram(page) | PageRef::Everybodys(page) => page.frame(),
            PageRef::Image(frame) => *frame,
        }
    }
}

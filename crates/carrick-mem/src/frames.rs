//! Frames of RAM, and who counts them.
#![expect(
    clippy::disallowed_types,
    reason = "whoever drops a count releases, and the last one acquires"
)]
use crate::{
    Bytes, MemObject, Owners, Pool, Ref, Space, Stacks, Sys, Tally,
    free_list::{FreeList, check_poison, check_zeroed, poison},
    heap::{Few, Pieces, Size, Sizes},
    heap::{Heap, Room},
    list::SLOTS,
    live::{Ends, Live},
    soon::Wanted,
    space::{AT_ONCE, Looked},
};
use carrick_arch::{Arch, CpuId, Frame, OwnerCount, PAGE, Pages};
use carrick_sync::{
    At, AtomU64, Current, Drain, Errand, Gate, HeapL, Hears, Killed, Level, Locked, MayAllocate,
    MaySleep, State, Stood, Top, UnlessKilled,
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
        AtomicU32, AtomicU64,
        Ordering::{self, AcqRel, Acquire, Relaxed, Release},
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

/// Why somebody goes on without the memory that it wanted, although it was ready to wait for it.
///
/// The two are never the same. If a program lacks a page, its whole process ends. But a kill may be for this one thread alone, as when
/// another one of the process calls `execve`, and then the process goes on.
#[derive(Debug, PartialEq, Eq)]
pub enum TakeError {
    /// There is none: [`NoMemory`].
    NoMemory,
    /// Somebody has killed the thread, and it has left the line. Nobody knows whether there would have been any.
    Killed(Killed),
}
impl From<NoMemory> for TakeError {
    fn from(_: NoMemory) -> Self {
        TakeError::NoMemory
    }
}
impl From<Killed> for TakeError {
    fn from(why: Killed) -> Self {
        TakeError::Killed(why)
    }
}
impl From<TakeError> for StartError {
    fn from(why: TakeError) -> Self {
        match why {
            TakeError::NoMemory => StartError::NoMemory,
            TakeError::Killed(_) => StartError::Killed,
        }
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

/// Another one for each space, container, and new piece of shared memory. Nobody ever gets one that somebody had before, however long ago
/// that was: at a billion in a second it would take 584 years.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Nr(pub(crate) u64);
impl Nr {
    pub fn new<S: Sys>() -> Nr {
        // Nobody finds anything by it that another CPU has written.
        Nr(S::memory().numbers.fetch_add(1, Relaxed))
    }
    /// Bare: it only tells one from all others.
    pub const fn get(self) -> u64 {
        self.0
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
    pub(crate) owners: Pool<Owners<S>>,
    all_owners: Live<S>,
    pub(crate) tallies: Pool<Tally<S>>,
    pub(crate) rooms: Pool<crate::TreeRoom<S>>,
    /// So many pages and lists of pages have all files in memory together, and it's never more than [`TreeRoom::of_all`](crate::TreeRoom::of_all).
    pub(crate) in_files: S::U64,
    /// Only for a mistake: so many threads and processes have all containers together.
    #[cfg(carrick_planted)]
    pub(crate) threads: S::U64,
    /// How many [numbers](Nr) somebody has already.
    numbers: AtomicU64,
    /// How many [`Walk`](crate::Walk)s there are now: one or none.
    pub(crate) walks: AtomicU64,
    /// Where [`ImageBytes`](crate::ImageBytes) may be.
    pub(crate) images: Range<Gpa>,
    wanted: Wanted<S>,
    /// Always-open gate for slice 3 file and object-page waits (3.12).
    #[cfg(carrick_planted)]
    pub later: crate::later::Later<S>,
}
/// Memory for one value that lives as long as the machine. Nobody ever gives it back, also if it gets none.
pub struct Place<T>(NonNull<T>);
impl<T: Send + Sync + 'static> Place<T> {
    /// It stays here. It comes straight from where it was, and so this is a function of its own.
    #[inline(never)]
    pub fn gets(self, v: T) -> &'static T {
        // SAFETY: new memory of the right size, which nobody ever gives back.
        unsafe {
            self.0.write(v);
            self.0.as_ref()
        }
    }
}
impl<S: Sys> Memory<S> {
    /// Takes the start of `free` for three tables of its own: a bit for each place that a stack can have, one for each stretch of
    /// the images, and 4 bytes for each frame. `images` is what the boot record keeps for images.
    ///
    /// # Safety
    /// Called once in the life of the machine. `free` is whole frames of RAM that nobody has used,
    /// so they are zero. The result goes where [`Sys::memory`] finds it before it is used, and
    /// never moves again.
    pub unsafe fn new(free: Range<Gpa>, images: Range<Gpa>) -> Memory<S> {
        let wanted = Gpa(free.start.0 + Stacks::<S>::TABLE as u64);
        let rest = Gpa(wanted.0 + Wanted::<S>::TABLE as u64);
        check(rest.0 <= free.end.0, "there is no free memory");
        Memory {
            // SAFETY: the caller's.
            stacks: unsafe { Stacks::new(free.start) },
            // SAFETY: the caller's.
            frames: unsafe { Frames::new(rest..free.end) },
            heap: Heap::new(),
            spaces: Pool::of_memory::<S>(|| &S::memory().all_spaces),
            all_spaces: Live(Locked::new(Ends::new())),
            bytes: Pool::new::<S>(),
            objects: Pool::new::<S>(),
            owners: Pool::of_memory::<S>(|| &S::memory().all_owners),
            all_owners: Live(Locked::new(Ends::new())),
            tallies: Pool::new::<S>(),
            rooms: Pool::new::<S>(),
            in_files: S::U64::new(0),
            #[cfg(carrick_planted)]
            threads: S::U64::new(0),
            numbers: AtomicU64::new(0),
            walks: AtomicU64::new(0),
            images,
            // SAFETY: the caller's.
            wanted: unsafe { Wanted::new(wanted) },
            #[cfg(carrick_planted)]
            later: crate::later::Later::new(),
        }
    }
    /// Somebody will soon use this place, which may be an image's.
    pub(crate) fn wanted_soon(&self, at: &mut At<'_, Top>, place: Gpa) {
        self.wanted.soon(at, &self.images, place)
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
    ) -> Result<&'static T, TakeError> {
        Ok(self.place(at)?.gets(v))
    }
    /// The place alone. Whoever has something large asks for it first, because what waits for a place needs room on the stack for that
    /// long.
    #[inline(never)]
    pub fn place<T: Send + Sync + 'static, H: MayAllocate>(
        &'static self,
        at: &mut At<'_, H>,
    ) -> Result<Place<T>, TakeError> {
        let place = Room::<S>::new(at, Layout::new::<T>())?.keep();
        Ok(Place(place.cast()))
    }
    /// The same for `n` of them side by side, up to 2 MiB. Each is made where it stays, so no stack ever holds more than one.
    ///
    /// Bare: a count of values.
    #[expect(
        clippy::disallowed_methods,
        reason = "an array of its own, not bytes that mean something"
    )]
    pub fn keep_each<T: Send + Sync + 'static, H: MayAllocate>(
        &'static self,
        at: &mut At<'_, H>,
        n: usize,
        mut make: impl FnMut() -> T,
    ) -> Result<&'static [T], TakeError> {
        let what = Layout::array::<T>(n).map_err(|_| NoMemory)?;
        let place = Room::<S>::new(at, what)?.keep().cast::<T>();
        for nr in 0..n {
            // SAFETY: new memory with room for `n`, which nobody ever gives back.
            unsafe { place.add(nr).write(make()) }
        }
        // SAFETY: as above, and all of them are values now.
        Ok(unsafe { slice::from_raw_parts(place.as_ptr(), n) })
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
    ) -> Result<&'static [T], TakeError> {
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
pub(crate) const LONGEST_RUN: Pages = Pages(1 << LARGEST);
/// What the table says about a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Now {
    /// Nobody has had it yet, or it isn't the first frame of its run. The word is 0.
    Nothing,
    /// A free run of 2ⁿ frames starts here.
    Free(
        /// Bare until #4616: how long a run is, as a power of two.
        u8,
    ),
    /// Out. How many share it isn't said here, because this look sees nothing of what they have done.
    /// [`is_shared`](Frames::is_shared) does. A run that is out counts as one.
    Out,
}
/// One word of [`Frames::table`]: a frame's state, or its count of owners together with [`Word::MARKED`].
///
/// Only this type and the [`FrameWord`] helpers below touch [`Word::MARKED`].
/// Invariant: a frame with count 1 is never marked (`MARKED` is only set while count >= 2, and cleared atomically on 2 -> 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Word(u32);
impl Word {
    const FREE: u32 = 1 << 31;
    /// Set on a shared [`List`](crate::list::List) frame when an unmap without memory left pages behind in it (#5045).
    const MARKED: u32 = 1 << 30;
    const COUNT: u32 = Self::MARKED - 1;
    const fn read(self) -> Now {
        match self.0 {
            0 => Now::Nothing,
            n if n & Self::FREE != 0 => Now::Free(low_byte(n as u64)),
            n if n & Self::COUNT != 0 => Now::Out,
            _ => Now::Nothing,
        }
    }
    /// As many owners as it can count.
    const MOST: OwnerCount = OwnerCount(Word::COUNT);
    const fn of(now: Now) -> Word {
        Word(match now {
            Now::Nothing => 0,
            Now::Free(n) => Self::FREE | n as u32,
            Now::Out => 1,
        })
    }
}
/// An atomic table word: [`AtomicU32`] in the kernel, and loom's in the model.
trait FrameWord {
    fn load(&self, order: Ordering) -> Word;
    fn fetch_add(&self, delta: Word, order: Ordering) -> Word;
    fn compare_exchange_weak(
        &self,
        current: Word,
        new: Word,
        success: Ordering,
        failure: Ordering,
    ) -> Result<Word, Word>;
    fn fence(order: Ordering);
}
impl FrameWord for AtomicU32 {
    #[inline]
    fn load(&self, order: Ordering) -> Word {
        Word(self.load(order))
    }
    #[inline]
    fn fetch_add(&self, delta: Word, order: Ordering) -> Word {
        Word(self.fetch_add(delta.0, order))
    }
    #[inline]
    fn compare_exchange_weak(
        &self,
        current: Word,
        new: Word,
        success: Ordering,
        failure: Ordering,
    ) -> Result<Word, Word> {
        self.compare_exchange_weak(current.0, new.0, success, failure)
            .map(Word)
            .map_err(Word)
    }
    #[inline]
    fn fence(order: Ordering) {
        fence(order)
    }
}
/// What [`Frames::mark_list`] found when marking a shared list frame for left-behind pages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Marked {
    /// Another space dropped its count concurrently and this space is now alone; the caller must notify [`Frames::more_unused`].
    Alone,
    /// The mark is set while at least two spaces still share the list; whoever drops it from 2 to 1 will clear it and notify.
    Shared,
}
/// What [`let_go_list_word`] found when dropping one owner from a list frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ListDrop {
    /// That was the last owner (1 -> 0).
    Last,
    /// A marked list just dropped from 2 owners to 1 (`MARKED | 2 -> 1`).
    MarkedAlone,
    /// Either still shared (>= 2), or dropped from 2 to 1 without a mark.
    Other,
}
/// Marks a shared list frame as holding left-behind pages (only while count >= 2).
fn mark_list_word<W: FrameWord>(atom: &W) -> Marked {
    let load = order!(Acquire, AMarkIsRelaxed);
    let success = order!(AcqRel, AMarkIsRelaxed);
    let failure = order!(Acquire, AMarkIsRelaxed);
    let mut cur = atom.load(load);
    loop {
        check(cur.read() == Now::Out, "PAGE: a frame's count is wrong");
        let count = cur.0 & Word::COUNT;
        if count == 1 && !wrong!(AMarkIgnoresAlone) {
            return Marked::Alone;
        }
        if cur.0 & Word::MARKED != 0 {
            return Marked::Shared;
        }
        match atom.compare_exchange_weak(cur, Word(cur.0 | Word::MARKED), success, failure) {
            Ok(_) => return Marked::Shared,
            Err(now) => cur = now,
        }
    }
}
/// One less has the frame. True if that was the last one, and then all that the others did with it is seen here.
///
/// A page can go from here into this CPU's [`Pocket`] and to its next owner without any lock. So nothing else orders the two.
#[inline]
fn let_go_word<W: FrameWord>(atom: &W) -> bool {
    // As for a `Ref`: the next owner's writes come after all of ours.
    let order = order!(Release, AFrameGoesInSilence);
    let one_less = Word(u32::MAX);
    let old = atom.fetch_add(one_less, order);
    check(
        old.read() == Now::Out && old.0 & Word::MARKED == 0,
        "PAGE: a frame came back that wasn't out",
    );
    if old.0 == 1 && !wrong!(TheLastOnAFrameLooksAtNothing) {
        W::fence(Acquire);
    }
    old.0 == 1
}
/// Drops one owner from a list frame, clearing [`Word::MARKED`] atomically on 2 -> 1.
fn let_go_list_word<W: FrameWord>(atom: &W) -> ListDrop {
    let order = order!(Release, AFrameGoesInSilence);
    let mut cur = atom.load(Relaxed);
    loop {
        check(
            cur.read() == Now::Out,
            "PAGE: a frame came back that wasn't out",
        );
        let count = cur.0 & Word::COUNT;
        let was_marked = cur.0 & Word::MARKED != 0;
        let clears = count == 1 || (count == 2 && !wrong!(ADropToOneLeavesMark));
        let next = if clears {
            Word(count - 1)
        } else {
            Word(cur.0 - 1)
        };
        match atom.compare_exchange_weak(cur, next, order, Relaxed) {
            Ok(_) => {
                if count == 1 {
                    if !wrong!(TheLastOnAFrameLooksAtNothing) {
                        W::fence(Acquire);
                    }
                    return ListDrop::Last;
                }
                if count == 2 && was_marked && !wrong!(ADropToOneIgnoresMark) {
                    W::fence(Acquire);
                    return ListDrop::MarkedAlone;
                }
                return ListDrop::Other;
            }
            Err(now) => cur = now,
        }
    }
}
/// What the word becomes with one more owner, if there aren't `most` already.
fn one_more(now: Word, most: OwnerCount) -> Result<Word, NoMemory> {
    let is_out = now.read() == Now::Out;
    check(is_out, "PAGE: a frame's count is wrong");
    let has_room = now.0 & Word::COUNT < most.0 || wrong!(ACountHasNoLimit);
    has_room.then_some(Word(now.0 + 1)).ok_or(NoMemory)
}
/// One more owner on a list frame, only if another space still has it too (count >= 2, preserving [`Word::MARKED`]).
/// Returns `false` if this space is now alone (count == 1), acquiring what the last dropper released.
fn share_if_shared_word<W: FrameWord>(atom: &W, most: OwnerCount) -> Result<bool, NoMemory> {
    if wrong!(AShareDoesntCheckIfStillShared) {
        return share_word(atom, most).map(|()| true);
    }
    let mut cur = atom.load(Acquire);
    loop {
        let next = one_more(cur, most);
        if cur.0 & Word::COUNT == 1 {
            return Ok(false);
        }
        let next = next?;
        match atom.compare_exchange_weak(cur, next, Relaxed, Acquire) {
            Ok(_) => return Ok(true),
            Err(now) => cur = now,
        }
    }
}
/// One more owner on a frame (preserving [`Word::MARKED`]). With `most` of them already it's refused, and the count stays as it was.
fn share_word<W: FrameWord>(atom: &W, most: OwnerCount) -> Result<(), NoMemory> {
    let mut cur = atom.load(Relaxed);
    loop {
        let next = one_more(cur, most)?;
        match atom.compare_exchange_weak(cur, next, Relaxed, Relaxed) {
            Ok(_) => return Ok(()),
            Err(now) => cur = now,
        }
    }
}
/// Whether more than one owner has the frame (masking out [`Word::MARKED`]).
fn is_shared_word<W: FrameWord>(atom: &W) -> bool {
    let order = order!(Acquire, TheLastOwnerDoesntLook);
    let cur = atom.load(order);
    check(cur.read() == Now::Out, "PAGE: a frame's count is wrong");
    (cur.0 & Word::COUNT) > 1
}

const LOST: &str = "PAGE: a frame got lost";
const DIFFER: &str = "PAGE: the table and the lists of free frames don't agree";
/// All that the table says, added up.
#[derive(Default)]
struct Table {
    /// How many free runs there are of each length.
    ///
    /// Bare: a count of runs for each length.
    runs: [usize; LARGEST as usize + 1],
    /// So many frames are in them.
    ///
    /// Bare: a count of frames.
    spare: u64,
    /// How many runs are out.
    ///
    /// Bare: a count of runs.
    out: u64,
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
enum Whom {
    /// One has them all, and they come back together.
    One,
    /// Each frame has an owner of its own, and comes back by itself. Only the first one is needed. So if there is little memory left,
    /// it comes alone.
    Each,
}

/// Only the table says whether a frame is free. What is written in a frame may be a program's.
pub struct Frames<S: Sys> {
    free: Gate<FreeFrames<S>, HeapL, S>,
    /// A bit for each CPU that has memory on its way back, and no [`Pocket`]: [`Line`]. A CPU sets its own under whatever lock it has, and
    /// takes it back under the lock of `free`.
    gives: S::U64,
    /// A bit for each CPU on which a marked shared list just dropped from 2 owners to 1, with no frame freed.
    /// Set outside `free`'s lock; cleared under it in [`gave_all`], which bumps `free.unused` so waiters look again.
    alone: S::U64,
    /// A bit for each CPU that a waiter has asked to empty its [`Pocket`]. Set and
    /// cleared under `free`'s lock.
    asks_pocket: S::U64,
    /// One word for each frame, from `first` on.
    table: &'static [AtomicU32],
    first: Frame,
    /// Where the table itself is.
    start: Frame,
}
/// Some of the machine's CPUs, used to track pockets and waiters on them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PocketCpus(u64);
impl PocketCpus {
    pub const EMPTY: PocketCpus = PocketCpus(0);
    pub const fn of(cpu: CpuId) -> PocketCpus {
        PocketCpus(1u64 << cpu.0)
    }
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
    pub const fn has(self, cpu: CpuId) -> bool {
        self.0 & (1u64 << cpu.0) != 0
    }
    pub const fn insert(&mut self, cpu: CpuId) {
        self.0 |= 1u64 << cpu.0;
    }
    pub const fn remove(&mut self, cpu: CpuId) {
        self.0 &= !(1u64 << cpu.0);
    }
    /// The lowest number comes first.
    pub fn each(self) -> impl Iterator<Item = CpuId> + Clone {
        (0..u64::BITS).map(CpuId).filter(move |cpu| self.has(*cpu))
    }
}
/// The answer of [`Sys::may_allocate`] for one allocation request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MayAllocateNow {
    Yes,
    No,
}
/// Whoever hasn't been asked yet is asked now.
fn is_allowed<S: Sys>(may: Option<MayAllocateNow>) -> bool {
    match may {
        Some(MayAllocateNow::Yes) => true,
        Some(MayAllocateNow::No) => false,
        None => S::may_allocate(),
    }
}
/// Outcome of trying this CPU's [`Pocket`] before entering `FreeFrames`.
enum PocketTry<S: Sys> {
    /// No pocket is wired on this machine; `Sys::may_allocate` has not been asked yet.
    NoPocket,
    /// A frame was served from the pocket.
    Got(Counted<S>),
    /// A pocket is wired, `Sys::may_allocate` was asked once and returned this answer, and the
    /// pocket could not serve the request.
    Fallback(MayAllocateNow),
}
struct FreeFrames<S: Sys> {
    /// Runs of 2ⁿ neighbours, each aligned to its own size.
    runs: [FreeList; LARGEST as usize + 1],
    /// Nobody has had this frame yet, nor any after it up to `end`. So they are still zero.
    ///
    /// Bare until #4616: a frame's number.
    untouched: u64,
    /// Bare until #4616: a frame's number.
    end: u64,
    /// How many somebody has, and in how many runs. Includes frames resting in CPU [`Pocket`]s.
    ///
    /// Bare: a count of frames.
    out: u64,
    /// Bare: a count of runs.
    runs_out: u64,
    /// CPUs whose [`Pocket`] may hold something. Changed only under `free`'s lock.
    pockets: PocketCpus,
    line: Line,
    /// The heap had a spare piece of these sizes as the first in line became that, or as a CPU has said since that its list or its pocket is
    /// empty. Whoever hears of a piece that has gone meanwhile finds none, and gets in line again.
    pieces: Sizes,
    /// How often pages have got a note so far that maybe nobody uses them.
    unused: CameAlong,
    /// A look that began at this count has found that nobody has such a page any more.
    all_used: CameAlong,
    /// So many have found no memory and look for such pages just now, or cut a frame into pieces. Whoever has looked gets in line.
    ///
    /// Bare: a count of threads.
    looking: u32,
    /// What the picker has chosen, from one hold to the next.
    chosen: Option<Ref<Owners<S>>>,
    from: PhantomData<fn() -> S>,
}
/// Everybody who has found no frame stands in line, and this is all that decides when there is no memory (#4964, #4980):
///
/// 1. **What is on its way.** A frame has an owner, is free, or is on its way on a CPU whose bit in `gives` is set. The bit is there
///    before the frame leaves its owner ([`on_its_way`], [`gives_soon`]), and goes once that CPU's list is empty. A CPU neither
///    sleeps, nor changes to another thread, nor goes back to a program before that.
///
///    A CPU with a bit in `pockets` sets none in `gives`, and so the end of its list needs no lock. Whoever finds no frame waits for that
///    bit too, and it goes only when the list is empty as well: [`Frames::empty_pocket`]. Two things still need a hold at the end of the
///    list, whatever bits there are: a list of pages that has only one owner now (`alone`), and a [`Note`].
/// 2. **Who gets what comes back.** Whoever finds no frame gets in line in the same hold of the lock. What comes back goes to the
///    line in the hold that brings it, in order. So a giver that wants a frame again finds none, and gets in line at the back.
/// 3. **When the line is dry.** As somebody becomes the first in line, it notes whose bits are set. Once each of those CPUs has emptied its
///    list, no memory [ends](Owners), and nobody looks for unused pages, nothing can come any more by itself
///    ([`is_dry`](FreeFrames::is_dry)). If one of those CPUs had had a frame that fits, the first in line would have it.
///
///    Some frames may hold pages that only came along with another one. Whoever finds no frame has them given back first, if nobody has
///    used them, and then gets in line ([`gives_back_unused`](Memory::gives_back_unused)). If more have come along since it looked, it
///    looks again. A thread that is killed doesn't look, so the picker looks once more. Whoever has a space's list can't look, and
///    nobody asks here with one ([`MayAllocate`]): it hears whether there is a frame at once ([`NotAtOnce`]).
///
///    A look has a count on the space that it is in. If that program ends meanwhile, all that it had goes with the look, on the CPU that
///    lets go of the space. So as a look is over, the first in line waits for that CPU too.
///
///    Whoever wants a piece of the heap stands here for a frame to cut, and a piece will do as well. So a CPU that says that its list is empty
///    also says of which sizes the heap has a spare piece ([`notes_pieces`](FreeFrames::notes_pieces)). The first in line goes then and looks
///    for it. If somebody was faster, it gets in line again, at the back, and notes the sizes anew: it would go round for ever by the old ones.
///    Whoever takes a frame to cut it counts as somebody who looks until the pieces are there ([`has_cut`](Frames::has_cut)), because the next
///    one may need no more than one of those.
///
///    Nobody else has to note them. A pocket's pieces are in the heap before its CPU answers, and whoever has waited for an answer gets in
///    line once more after that.
/// 4. **Who hears that there is no memory.** Whoever [can do without](Need::CanDoWithout), as soon as the line is dry. It undoes what it has
///    begun, and its program goes on. Nobody ends for that, and nothing is noted.
/// 5. **Who ends.** Whoever [can't do without](Need::CantDoWithout) only waits. It never hears that its program has to end: that it's the
///    one who asks says nothing about who has the memory. One thread of the kernel, the picker, waits beside the line until it's dry, and
///    [chooses](Memory::who_ends) a memory, which ends with every program that has it. Until the last of them has closed, the line isn't
///    dry. So one memory ends at a time, and the next is chosen only if that wasn't enough.
///
///    Choosing takes many holds, and the line goes on meanwhile. So the hold that marks the memory [looks again](Frames::marks): whether the
///    same one is the first, whether the line is still dry, and whether that memory still has a program that could end. If not, the
///    picker begins anew. And if the heap has a spare piece by then that is enough for the first in line, that one goes on, and nobody ends.
///
///    It goes from the newest memory to the oldest. A fork or an `execve` may give the newest one its program once the picker has passed it,
///    and the old one may have gone before the picker is there. Then it has met neither, and there may be no
///    bit yet for what the old one had: that comes a moment after its last count. So the picker looks again too if any memory has lost its
///    last program since it found the line dry. That comes before the memory goes, and after the new one has its program, so the next look
///    meets that one. No program can keep the picker looking like this: each such memory brings the line at least its root,
///    and to make another one takes a frame, for which its maker stands in line too.
///
///    If there is no memory to end, the first in line hears that there is none, and only that one. It's the same before the picker has come for
///    the first time.
/// 6. **Nobody waits for ever.** Everybody waits at most for one emptying of each CPU and one end of a memory, times its place in line. An
///    emptying needs nothing that a sleeper can hold, and the taker's own CPU empties its list as the taker goes to sleep. A look waits only
///    for the lists of spaces. An end always comes: its threads are killed, so those that stand here leave the line (7), and so do
///    those of them that stay for a last word.
/// 7. **A kill ends the wait** ([`UnlessKilled`]). The killed thread leaves the line wherever it stands, in the hold that ends its wait, and
///    hears [`TakeError::Killed`]. That is never "no memory": its process may go on, as with a sibling's `execve`. If it was the first, the
///    next one becomes the first only then, and notes the bits anew.
///
///    Only a thread that is leaving its space for good stays although it has been killed ([`Hears::OnlyAtOnce`]): it still has a last word for
///    that memory, and whoever sleeps there would sleep for ever without it. If its memory ends as a whole, it
///    leaves the line too, and says what it can with the pages that are there.
///
/// The note is made and struck out under the lock of `free`, and so are the bits taken back. Only a CPU that sets its bit doesn't have
/// the lock. Whoever has heard of anything that it did after that sees the bit too, however weak the order is. Whoever
/// hasn't can't tell that the frame had left its owner.
///
/// Whoever wants a long run may be refused while single frames are free. Those behind it wait for that, and then have the frames.
pub(crate) struct Line {
    /// Bare: a count of those who stand here.
    long: u32,
    /// A bit for each CPU that the first in line still waits for (`gives`).
    ///
    /// Bare: one bit for each CPU.
    waits_for: u64,
    /// CPUs whose [`Pocket`] the first in line still waits for (`pockets`). Kept separate from
    /// `waits_for` so emptying a drain list never clears a pocket wait and vice versa.
    waits_pockets: PocketCpus,
    /// So many memories end as a whole, and somebody of theirs hasn't closed yet: [`Owners`].
    ///
    /// Bare: a count of memories.
    pub(crate) ending: u32,
    /// How often somebody else has become the first, or a memory has lost its last program.
    turn: LineTurn,
    /// The picker has found nobody who could end. So the first in line hears that there is no memory, once.
    nobody_is_left: bool,
    /// The picker has come here once, and always comes again. Before that nobody ends for a page: there is no program while a kernel boots, and
    /// none at all in a machine without a kernel. So whoever finds the line dry then hears at once that there is no memory.
    somebody_picks: bool,
}
/// The picker has found the line dry at this turn. If another one has come since, what it has chosen is old.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LineTurn(u64);
impl Line {
    /// One more. If it's the first, it notes whose bits are set.
    ///
    /// Bare: a bit for each CPU.
    fn join(&mut self, gives: u64, pockets: PocketCpus) {
        if self.long == 0 {
            self.waits_for = gives;
            self.waits_pockets = pockets;
        }
        self.long += 1
    }
    /// The first has its answer, and now the next one is the first.
    ///
    /// Bare: a bit for each CPU.
    fn next(&mut self, gives: u64, pockets: PocketCpus) {
        self.one_less();
        self.another_turn();
        self.nobody_is_left &= wrong!(NobodyIsLeftForAnybody);
        if !wrong!(TheNextOneIsRefusedToo) {
            self.waits_for = gives;
            self.waits_pockets = pockets;
        }
    }
    fn another_turn(&mut self) {
        self.turn.0 = self.turn.0.wrapping_add(1)
    }
    /// A memory has lost its last program. The picker may have missed that one, and another that a program has got since.
    pub(crate) fn a_memory_goes(&mut self) {
        self.another_turn()
    }
    /// Somebody has gone. The first one is still the first.
    fn one_less(&mut self) {
        self.long = must(self.long.checked_sub(1), "somebody left the line twice")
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
    /// Somebody stands here, and nothing is on its way that the first one still waits for.
    fn has_nothing_to_wait_for(&self) -> bool {
        self.long > 0
            && self.waits_for == 0
            && self.waits_pockets.is_empty()
            && (self.ending == 0 || wrong!(NobodyWaitsForAnEnd))
    }
    /// All that has left its owner by now may be what the first one needs, though it stood here before that.
    ///
    /// Bare: a bit for each CPU.
    pub(crate) fn waits_for_these_too(&mut self, gives: u64) {
        if self.long > 0 {
            self.waits_for |= gives
        }
    }
    /// This CPU's pocket is empty.
    fn emptied_pocket(&mut self, cpu: CpuId) {
        self.waits_pockets.remove(cpu)
    }
}
/// What a take has got.
pub(crate) enum Got<S: Sys, T> {
    Run(Run<S>),
    /// There was no memory, and this will do as well.
    Instead(T),
}
/// How long a run is, as a power of two.
#[derive(Clone, Copy, Debug)]
struct Length(u8);
/// How long a run may be, from the shortest one that will do to the longest that is wanted, each as a power of two.
#[derive(Clone, Copy, Debug)]
struct Lengths([u8; 2]);
/// Whether whoever asks for memory goes on without it. Each says so itself, and no default hides it.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Need {
    /// It undoes what it has begun, and its program hears of it: `mmap`, a fork, a pipe's buffer.
    CanDoWithout,
    /// A page that a program touches or that a call reads or writes for it, a signal's frame, a last word. A single frame is always
    /// enough for it, so it never waits for neighbours while there are free frames.
    CantDoWithout(Hears),
}
impl Need {
    fn hears(self) -> Hears {
        match self {
            Need::CanDoWithout => Hears::EachKill,
            Need::CantDoWithout(hears) => hears,
        }
    }
}
/// How long the run is that somebody in line wants.
#[derive(Clone, Copy, Debug)]
enum Wants {
    /// One of these, or it goes on without: [`Need::CanDoWithout`].
    IfThereIs(Lengths),
    /// It can't go on without a frame. It only would like neighbours, up to this many.
    AFrame {
        /// Bare: a power of two, as in [`Lengths`].
        most: u8,
    },
}
impl Wants {
    fn new(need: Need, Lengths([least, most]): Lengths) -> Wants {
        match need {
            Need::CanDoWithout => Wants::IfThereIs(Lengths([least, most])),
            Need::CantDoWithout(_) => {
                check(least == 0, "PAGE: somebody can't do without a long run");
                Wants::AFrame { most }
            }
        }
    }
    fn lengths(self) -> Lengths {
        match self {
            Wants::IfThereIs(lengths) => lengths,
            Wants::AFrame { most } => Lengths([0, most]),
        }
    }
}
/// What somebody waits for here.
#[derive(Clone, Copy, Debug)]
enum Wish {
    /// In line.
    Frames(Asks),
    /// The picker, beside the line: that it's [dry](FreeFrames::is_dry).
    Dry,
    /// The picker too. It has [chosen](FreeFrames::chosen) at this turn.
    Marks(LineTurn),
}
/// What somebody in line wants.
#[derive(Clone, Copy, Debug)]
struct Asks {
    wants: Wants,
    owners: Whom,
    /// True while waiting for other CPUs' pockets to empty before looking for unused pages.
    before_unused: bool,
    /// What it knows of pages that came along, unless it's killed.
    has_looked: Option<CameAlong>,
    /// A piece of the heap of this size will do as well.
    or_a_piece: Option<Size>,
}
/// It's out from now on. True if somebody may have had it before.
type Found<S> = (Run<S>, bool);
/// What whoever stood in line hears.
enum Answer<S: Sys> {
    Has(Found<S>),
    /// Pockets are empty now, and no page matched yet: look for unused pages before refusing.
    CheckUnused,
    /// There is nothing for it. But pages have come along with others since it looked for such.
    LooksAgain,
    /// There is no frame, but the heap has or had a piece that will do.
    LooksForAPiece,
    Refused,
    /// The picker's.
    IsDry(LineTurn),
    Picked(Picked<S>),
}
const NOT_FOR_IT: &str = "PAGE: somebody hears an answer that isn't for it";
/// What the picker hears once it has chosen.
pub enum Picked<S: Sys> {
    /// This memory ends as a whole from now on, and its programs have to hear of it.
    Ends(Ref<Owners<S>>),
    /// The first in line hears that there is no memory.
    NobodyIsLeft,
    /// It chooses anew: somebody else is the first by now, or all of that memory's programs have gone.
    IsOld(Option<Ref<Owners<S>>>),
}
/// How often pages have come to a place with a note that maybe nobody uses them ([`PageSlot::unused`](crate::list::PageSlot::unused)).
/// They came along with another one, or have moved there.
///
/// It goes up in the hold of the space's list that puts them there. Not before that: a look that comes in between doesn't find them, and
/// has seen the new count. It never goes down, so whoever sees the same count twice knows that nothing came in between.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct CameAlong(u64);
impl<S: Sys> State for FreeFrames<S> {
    type Shared = ();
    type Want = Wish;
    type Got = Answer<S>;
    const NAME: &'static str = "memory that is on its way back";
    const FIFO: bool = true;
    const KNOWS_ITS_LINE: bool = true;
    fn in_line(&self) -> u32 {
        self.line.long
    }
    /// A kill has ended its wait. If it was the first, the next one notes anew who has something on its way: it became the first only now.
    fn left(&mut self, _: &(), _: &Wish, stood: Stood) {
        match stood {
            Stood::First if wrong!(TheNextOneGoesByOldNotes) => self.line.one_less(),
            Stood::First => {
                // Whoever leaves takes no question back. So a pocket that hasn't answered still counts for the next one.
                let pockets = if wrong!(AKillForgetsTheQuestion) {
                    PocketCpus::EMPTY
                } else {
                    self.pockets
                };
                (self.line).next(S::memory().frames.gives.load(Relaxed), pockets)
            }
            Stood::Behind => self.line.one_less(),
        }
    }
    /// For the first in line. A frame is there, or none was on its way: [`Line`].
    ///
    /// All frames that nobody has had yet are on the lists by now: whoever wants a run and finds none has put them there.
    fn ready(&self, _: &(), wish: &Wish) -> bool {
        let wish = match wish {
            Wish::Frames(wish) => wish,
            Wish::Dry => return self.is_dry(),
            Wish::Marks(at) => return self.is_dry() || *at != self.line.turn,
        };
        let Lengths([least, _]) = wish.wants.lengths();
        let mut enough = self.runs.iter().skip(usize::from(least));
        let is_there = enough.any(|runs| !runs.is_empty());
        if wish.before_unused {
            return is_there || self.line.waits_pockets.is_empty();
        }
        let looks_again =
            wish.has_looked.is_some_and(|seen| seen != self.unused) && !wrong!(OneLookIsEnough);
        let has_a_piece = wish.or_a_piece.is_some_and(|size| self.pieces.has(size));
        is_there
            || looks_again
            || has_a_piece && !wrong!(APieceEndsNoWait)
            || self.is_refused(wish.wants)
    }
    fn take(&mut self, _: &(), wish: &Wish) -> Answer<S> {
        let wish = match wish {
            Wish::Frames(wish) => wish,
            Wish::Dry => return Answer::IsDry(self.line.turn),
            Wish::Marks(at) => return Answer::Picked(self.marks(*at)),
        };
        let found = self.longest(wish.wants.lengths(), wish.owners);
        let is_refused = self.is_refused(wish.wants);
        self.line
            .next(S::memory().frames.gives.load(Relaxed), self.pockets);
        let has_missed_some = |seen| seen != self.unused && !wrong!(OneLookIsEnough);
        match found {
            Some(found) => {
                if wish.or_a_piece.is_some() {
                    self.begins_a_cut()
                }
                Answer::Has(found)
            }
            None if wish.before_unused => {
                // Keep `looking` raised while the caller runs `gives_back_unused`, so nobody refills
                // a pocket or gets refused in between.
                self.looking += 1;
                Answer::CheckUnused
            }
            None if wish.has_looked.is_some_and(has_missed_some) => {
                self.looking += 1;
                Answer::LooksAgain
            }
            // Somebody may have been faster. Then this one is no worse off than before, so it never hears that there is no memory.
            None if wish.or_a_piece.is_some() && !is_refused => {
                self.looking += 1;
                Answer::LooksForAPiece
            }
            None => Answer::Refused,
        }
    }
}
impl<S: Sys> UnlessKilled for FreeFrames<S> {}
impl<S: Sys> FreeFrames<S> {
    /// Somebody stands in line, no frame is there for the first one, and none is on its way. No memory ends, and nobody looks for pages that
    /// nobody has used.
    ///
    /// Whoever can do without its frame hears so now. For whoever can't, the picker ends a memory. It's asked only if nobody in line can go,
    /// so there is no frame then.
    fn is_dry(&self) -> bool {
        let nobody_gives =
            !wrong!(WaitsUntilNobodyGives) || S::memory().frames.gives.load(Relaxed) == 0;
        let nobody_looks = self.looking == 0 || wrong!(NobodyWaitsForWhoLooks);
        self.line.has_nothing_to_wait_for() && nobody_gives && nobody_looks
    }
    /// The heap gets this frame and cuts it. Until that [is done](Frames::has_cut), the line isn't dry: what is left over may be all that the
    /// first in line needs.
    fn begins_a_cut(&mut self) {
        if !wrong!(ACutTellsNobody) {
            self.looking += 1
        }
    }
    /// A piece of the heap may have become spare. That took another lock, so whoever stands in line hears of it only here.
    fn notes_pieces(&mut self) {
        self.pieces = S::memory().heap.spare_sizes()
    }
    /// Whether the first in line hears that there is no memory, if this is what it wants.
    fn is_refused(&self, wants: Wants) -> bool {
        match wants {
            Wants::AFrame { .. } => {
                let nobody_picks = !self.line.somebody_picks || wrong!(WhoeverAsksEnds);
                self.line.nobody_is_left || nobody_picks && self.is_dry()
            }
            Wants::IfThereIs(_) => self.is_dry(),
        }
    }
    /// The hold in which the picker's choice counts, if it isn't old. The line is dry then, or the turn is another one: `ready` has just said so,
    /// for [`Wish::Marks`]. It's the picker's own `take`, so the first in line hasn't been killed:
    /// a gate asks nobody beside its queue as long as the first one is only about to leave.
    fn marks(&mut self, chosen_at: LineTurn) -> Picked<S> {
        let chosen = self.chosen.take();
        if chosen_at != self.line.turn && !wrong!(TheMarkDoesntLookAgain) {
            return Picked::IsOld(chosen);
        }
        match chosen {
            Some(memory) if memory.ends_from_now_on(&mut self.line) => Picked::Ends(memory),
            Some(memory) => Picked::IsOld(Some(memory)),
            None => {
                self.line.nobody_is_left = !wrong!(NobodySaysThatNobodyIsLeft);
                Picked::NobodyIsLeft
            }
        }
    }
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
    fn there_now(&mut self, lengths: Lengths, owners: Whom) -> Option<Found<S>> {
        (self.line.long == 0 || wrong!(PassesTheLine))
            .then(|| self.longest(lengths, owners))
            .flatten()
    }
    /// Nobody stands in line or looks for unused pages. So a CPU without a bit in `pockets` may have one now.
    fn may_fill_a_pocket(&self) -> bool {
        let line_ok = self.line.long == 0 || wrong!(RefillWhileLineWaits);
        let look_ok = self.looking == 0 || wrong!(RefillWhileLooking);
        line_ok && look_ok
    }
    /// One page for whoever wants it, and as many more as its CPU's empty [`Pocket`] has room for. They are in there then, but the CPU has yet to
    /// mark it. [`for_a_wish`](FreeFrames::for_a_wish) says how many it may be. None while anybody stands in line or looks for unused pages,
    /// so that no pocket appears beside a waiter.
    ///
    /// Pages that somebody has had come first, side by side or not. New ones only make up for what is missing then: the host has yet to find
    /// memory for them.
    fn pocket_there_now(&mut self, most: Pages) -> Option<Refill> {
        if !self.may_fill_a_pocket() {
            return None;
        }
        let most = most.min(self.for_a_wish(S::memory().frames.all()));
        let mut all = Refill {
            first: Frame(0),
            contents: Contents::Used,
            many: Pages(0),
        };
        while all.many < most {
            let Length(n) = whole_runs(Pages(most.0 - all.many.0));
            let used = if wrong!(ARefillWantsNeighbours) {
                None
            } else {
                (0..=n).rev().find_map(|n| self.used(Length(n)))
            };
            let run = match used {
                Some(run) => Some((run, true)),
                None => self.longest(Lengths([0, n]), Whom::Each),
            };
            let (run, contents) = match run {
                Some((run, true)) => (run, Contents::Used),
                Some((run, false)) => (run, Contents::Untouched),
                None => break,
            };
            all.adds(run, contents)
        }
        (all.many > Pages(0)).then_some(all)
    }
    /// So many neighbours that somebody has had before, each with an owner of its own from now on.
    fn used(&mut self, long: Length) -> Option<Run<S>> {
        let first = S::memory().frames.find_used(self, long)?;
        let run = Run {
            first,
            n: long.0,
            from: PhantomData,
        };
        self.goes_out(&run, Whom::Each);
        Some(run)
    }
    /// The longest of these that there is, which is out from now on. If each frame gets an owner of its own, only the shortest is
    /// needed, and [`for_a_wish`](FreeFrames::for_a_wish) says how much longer it may be.
    fn longest(&mut self, Lengths([least, most]): Lengths, owners: Whom) -> Option<Found<S>> {
        let frames = &S::memory().frames;
        let most = match owners {
            Whom::Each => {
                let spare = low_byte(self.for_a_wish(frames.all()).0.ilog2().into());
                most.min(spare).max(least)
            }
            Whom::One => most,
        };
        let (run, used) = (least..=most).rev().find_map(|n| {
            let (first, used) = frames.find(self, n)?;
            let from = PhantomData;
            Some((Run { first, n, from }, used))
        })?;
        self.goes_out(&run, owners);
        Some((run, used))
    }
    fn goes_out(&mut self, run: &Run<S>, owners: Whom) {
        let frames = &S::memory().frames;
        self.out += 1 << run.n;
        self.runs_out += match owners {
            Whom::Each if !wrong!(ARunIsCountedOnce) => 1 << run.n,
            Whom::Each | Whom::One => 1,
        };
        if matches!(owners, Whom::Each) {
            let others = run.first.0 + 1..run.first.0 + (1 << run.n);
            others.for_each(|frame| frames.set(Frame(frame), Now::Out));
            if run.n > 0 && wrong!(PagesCountBeforeTheyAreThere) {
                self.unused.0 += 1
            }
        }
    }
    /// Bare until #4616: how long a run is, as a power of two.
    fn runs(&mut self, n: u8) -> &mut FreeList {
        must(self.runs.get_mut(usize::from(n)), "no run is that long")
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
/// A look at a list of free runs, or a change of one. Whoever makes it has the lock of all of them.
fn counts_a_step<S: Sys>() {
    if !wrong!(NobodyCountsFreePages) {
        S::step()
    }
}
impl<S: Sys> Frames<S> {
    /// # Safety
    /// As for [`Memory::new`].
    #[expect(
        clippy::disallowed_methods,
        reason = "a table of our own, not bytes that mean something"
    )]
    unsafe fn new(free: Range<Gpa>) -> Frames<S> {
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
        Frames {
            free: Gate::new(FreeFrames {
                runs: array::from_fn(|_| FreeList::new()),
                untouched: first,
                end,
                out: 0,
                runs_out: 0,
                pockets: PocketCpus::EMPTY,
                line: Line {
                    long: 0,
                    waits_for: 0,
                    waits_pockets: PocketCpus::EMPTY,
                    ending: 0,
                    turn: LineTurn(0),
                    nobody_is_left: false,
                    somebody_picks: false,
                },
                pieces: Sizes::NONE,
                unused: CameAlong(0),
                all_used: CameAlong(0),
                looking: 0,
                chosen: None,
                from: PhantomData,
            }),
            gives: S::U64::new(0),
            alone: S::U64::new(0),
            asks_pocket: S::U64::new(0),
            // SAFETY: these frames are nobody else's, and zero is a word.
            table: unsafe { slice::from_raw_parts(table.as_ptr(), count) },
            first: Frame(first),
            start: Frame(start),
        }
    }
    /// A bit for each CPU that has memory on its way back.
    ///
    /// Bare: one bit for each CPU.
    pub(crate) fn gives(&self) -> u64 {
        self.gives.load(Relaxed)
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
    /// The same, once no CPU has a page in its [`Pocket`]. `None` if one still has, and then it has been asked. So whoever compares two
    /// counts asks again.
    pub fn free_without_pockets(&self, at: &mut At<'_, Drain>) -> Option<Pages> {
        self.empty_pocket(at);
        self.free.with(at, |free, _| {
            self.ask_pockets(free);
            let is_all = free.pockets.is_empty() || wrong!(CountsBesidePockets);
            is_all.then(|| Pages(self.table.len() - index(free.out)))
        })
    }
    /// For a test build, wherever this CPU goes on to another thread, to a program, or to sleep: others may wait for all that it
    /// has on its way, so it has nothing there.
    pub fn check_all_is_back(&self) {
        if cfg!(debug_assertions) {
            let gives = self.gives.load(Relaxed) & 1 << S::A::cpu().id.0;
            // A CPU with a pocket has no bit there, so its list says it.
            // SAFETY: looking doesn't sleep.
            let is_over = unsafe { S::drain_list(|list| list.is_over()) };
            check(
                gives == 0 && (is_over || wrong!(OnlyTheBitSaysWhatIsOnItsWay)),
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
    /// Lends what the line knows, for counts that change together with it.
    pub(crate) fn in_line<H: Level, R>(
        &self,
        at: &mut At<'_, H>,
        f: impl FnOnce(&mut Line) -> R,
    ) -> R {
        self.free.with(at, |free, _| f(&mut free.line))
    }
    /// The picker says that it's there, before its first wait. From now on nobody hears "no memory" for a page as long as somebody could end.
    pub fn somebody_picks<H: Level>(&self, at: &mut At<'_, H>) {
        self.in_line(at, |line| line.somebody_picks = true)
    }
    /// The picker's wait. When it's over, [`marks`](Frames::marks) wants to know whom it has chosen.
    ///
    /// Pages that nobody has used come before anybody's end. A thread that is killed and stays for its last word doesn't look for those, so the
    /// picker does.
    pub fn waits_until_dry(&self, at: &mut At<'_, Top>, me: &Current<'_, S>) -> LineTurn {
        loop {
            let Answer::IsDry(turn) = self.free.wait_beside(at, me, Wish::Dry) else {
                stop(NOT_FOR_IT)
            };
            if !wrong!(ThePickerDoesntLook)
                && let Looked::GaveBack = S::memory().gives_back_unused(&mut at.lend())
            {
                continue;
            }
            return turn;
        }
    }
    /// The picker has chosen this memory, or has found nobody. If the line has been dry all the while and still is, that memory ends as a whole
    /// from now on.
    ///
    /// It took many holds to choose, and what the first in line had noted is as old as that. So this notes once more who gives something, and
    /// waits for that. Only once: somebody always gives something.
    pub fn marks(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        turn: LineTurn,
        chosen: Option<Ref<Owners<S>>>,
    ) -> Picked<S> {
        self.free.with(at, |free, _| {
            free.chosen = chosen;
            if !wrong!(ThePickerGoesByOldNotes) {
                let mut gives = self.gives.load(Relaxed);
                if wrong!(TheMarkForgetsItsOwnCpu) {
                    gives &= !(1 << S::A::cpu().id.0)
                }
                free.line.waits_for_these_too(gives)
            }
        });
        let answer = self.free.wait_beside(at, me, Wish::Marks(turn));
        let Answer::Picked(picked) = answer else {
            stop(NOT_FOR_IT)
        };
        picked
    }
    /// For a test build, as this CPU puts the stack of a thread that has gone on its list. The thread has said before that it [will](gives_soon):
    /// whoever has heard since that its process has closed waits for this CPU.
    pub fn check_says_that_it_gives(&self) {
        if cfg!(debug_assertions) {
            let gives = self.gives.load(Relaxed) & 1 << S::A::cpu().id.0;
            // A CPU with a pocket has no bit there. Whoever waits for its answer waits for its list too.
            // SAFETY: looking doesn't sleep.
            let is_over = unsafe { S::drain_list(|list| list.is_over()) };
            let has_a_pocket = S::with_pocket(|its| its.is_marked) == Some(true);
            check(
                gives != 0 || has_a_pocket && !is_over,
                "PAGE: a process has closed, and nobody knows that a stack of it is on its way",
            )
        }
    }
    /// So many memories end just now, with all that have them: [`Owners`]. What such a memory had is on its way back once it isn't one of
    /// these any more.
    ///
    /// Bare: a count of memories.
    pub fn memories_that_end<H: Level>(&self, at: &mut At<'_, H>) -> u32 {
        self.in_line(at, |line| line.ending)
    }
    /// Already zeroed. Handed out densely, so that the host can back them with large pages.
    pub fn take<H: MayAllocate>(&self, at: &mut At<'_, H>) -> Result<Counted<S>, TakeError> {
        self.take_as(at, Need::CanDoWithout)
    }
    /// The same for a page that a program touches: it can't go on without. A space takes its own, so this is for the models of the line.
    pub fn take_needed<H: MayAllocate>(&self, at: &mut At<'_, H>) -> Result<Counted<S>, TakeError> {
        self.take_as(at, Need::CantDoWithout(Hears::EachKill))
    }
    /// The same for somebody who may be killed already, and stays for this.
    pub(crate) fn take_as<H: MayAllocate>(
        &self,
        at: &mut At<'_, H>,
        need: Need,
    ) -> Result<Counted<S>, TakeError> {
        may_run_out::<S>()?;
        let may = match self.take_from_pocket(at) {
            PocketTry::Got(frame) => return Ok(frame),
            PocketTry::NoPocket => None,
            PocketTry::Fallback(may) => Some(may),
        };
        Ok(self.counts(self.take_longest_with(at, Lengths([0, 0]), Whom::One, may, need)?))
    }
    /// The same if one is there right now, for whoever has a space's list.
    pub(crate) fn take_at_once<H: MaySleep>(
        &self,
        at: &mut At<'_, H>,
    ) -> Result<Counted<S>, NotAtOnce> {
        may_run_out::<S>()?;
        Ok(self.counts(self.one_at_once(at, None)?))
    }
    /// It wasn't there at once, and now its taker has let go of the list.
    pub(crate) fn take_after<H: MayAllocate>(
        &self,
        at: &mut At<'_, H>,
        why: NotAtOnce,
    ) -> Result<Counted<S>, TakeError> {
        why.may_come()?;
        Ok(self.counts(self.take_run(at, 0, Need::CanDoWithout)?))
    }
    /// Takes one frame from this CPU's [`Pocket`]. If that is empty and nobody stands in line, one hold of `HeapL` fills it first, with pages
    /// side by side or not ([`pocket_there_now`](FreeFrames::pocket_there_now)). Checks whether a pocket is wired before asking
    /// `Sys::may_allocate`, so every request asks `may_allocate` at most once.
    fn take_from_pocket<H: MaySleep>(&self, at: &mut At<'_, H>) -> PocketTry<S> {
        let Some(has_one) = S::with_pocket(|pocket| !pocket.is_empty()) else {
            return PocketTry::NoPocket;
        };
        let may = if S::may_allocate() {
            MayAllocateNow::Yes
        } else {
            return PocketTry::Fallback(MayAllocateNow::No);
        };
        let (frame, used) = if has_one {
            match S::with_pocket(Pocket::pop) {
                Some(Some((frame, contents))) => (frame, contents == Contents::Used),
                _ => return PocketTry::Fallback(may),
            }
        } else {
            let limit = self.pocket_limit();
            if limit.0 <= 1 {
                return PocketTry::Fallback(may);
            }
            let cpu = S::A::cpu().id;
            let Some(refilled) = self.free.with(at, |free, _| {
                let refill = free.pocket_there_now(limit)?;
                let forgets = refill.many == Pages(2) && wrong!(ARefillOfTwoIsntNoted);
                if refill.many > Pages(1) && !forgets {
                    free.pockets.insert(cpu);
                }
                Some(refill)
            }) else {
                return if wrong!(PocketRefillAsksMayAllocateTwice) {
                    PocketTry::NoPocket
                } else {
                    PocketTry::Fallback(may)
                };
            };
            if refilled.many > Pages(1) {
                S::before_pocket_fill();
                let _ = S::with_pocket(|pocket| pocket.is_marked = true);
            }
            (refilled.first, refilled.contents == Contents::Used)
        };
        let run = Run {
            first: frame,
            n: 0,
            from: PhantomData,
        };
        let run = self.begins((run, used));
        if !used {
            // Test builds only (`cfg!(debug_assertions)` inside `check_zeroed`): checks an
            // untouched pocket frame is really all zeros. Runs after `begins` so a 2 MiB-aligned
            // untouched page is written before it is read.
            // SAFETY: this CPU owns the frame exclusively and it has not been handed out yet.
            unsafe { check_zeroed(S::A::window(run.first), PAGE) };
        }
        PocketTry::Got(self.counts(run))
    }
    /// Gives all in this CPU's [`Pocket`] back, and its bit with it. False if it has no bit, because then it has nothing either.
    ///
    /// Whoever has asked waits for the bit, and is refused after that if nothing was there. So by then all has to be back that this CPU
    /// has, and that takes four steps, always in this order:
    ///
    /// 1. No piece goes into the pocket any more.
    /// 2. The pieces go back to the heap, in one hold for each size. That may leave whole pages, which go on this CPU's list.
    /// 3. The list runs to its end.
    /// 4. The pages go back and the bit with them, all in one hold.
    ///
    /// An errand of the third step may take long, and come here from `catch_up`. The pocket is shut then, and whoever has shut it goes on
    /// here after that.
    pub fn empty_pocket(&self, at: &mut At<'_, Drain>) -> bool {
        if S::with_pocket(Pocket::shuts) != Some(true) {
            return false;
        }
        if wrong!(PagesGoBeforePieces) {
            self.gives_the_bit_back(at)
        }
        S::memory().heap.empties_pocket(at);
        if wrong!(TheBitGoesBeforeTheList) {
            self.gives_the_bit_back(at)
        }
        if !wrong!(AnAnswerLeavesItsList) {
            S::drains(at)
        }
        // SAFETY: looking doesn't sleep.
        let all_ran = unsafe { S::drain_list(|list| list.is_over()) };
        check(
            all_ran,
            "PAGE: a CPU says that its pocket is empty, and something is on its list",
        );
        self.gives_the_bit_back(at);
        true
    }
    /// For a machine that is there to run out of memory: `tests/stumble.rs`. Whoever finds none empties the pocket, and that runs this CPU's
    /// list in the middle of a call, where the stack may be deep already. Here every wish does that, and the test measures the stacks.
    pub(crate) fn empties_as_without_memory<H: MayAllocate>(&self, at: &mut At<'_, H>) {
        if carrick_wire::memory_may_run_out() {
            self.empty_pocket(&mut at.lend());
            #[cfg(carrick_planted)]
            if wrong!(APocketNeedsMuchStack) {
                crate::stacks::needs_much_stack::<S>()
            }
        }
    }
    /// Whether somebody may wait to hear that this CPU's list is empty. Only this CPU ever sets any of these for itself.
    fn has_to_say(&self) -> bool {
        let id = S::A::cpu().id.0;
        let has = |bits: &S::U64| bits.load(Relaxed) & 1 << id != 0;
        let hides =
            wrong!(ARefillHidesTheList) && S::with_pocket(|its| its.is_marked).unwrap_or(false);
        has(&self.gives) && !hides || has(&self.alone) && !wrong!(APocketsCpuHidesAList)
    }
    fn gives_the_bit_back(&self, at: &mut At<'_, Drain>) {
        let cpu = S::A::cpu().id;
        self.free.with(at, |free, _| {
            let many = S::with_pocket(|its| its.many).unwrap_or(Pages(0));
            self.gives_of_pocket(free, many);
            if !wrong!(PocketsBitStaysSet) {
                free.pockets.remove(cpu);
            }
            let _ = S::with_pocket(Pocket::is_over);
            let nobody_hears = free.line.long == 0 && wrong!(AnAnswerToNobodyDoesntCount);
            if !wrong!(AsksPocketStaysSet) && !nobody_hears {
                (self.asks_pocket).clear_bits(PocketCpus::of(cpu).0, Relaxed);
            }
            free.line.emptied_pocket(cpu)
        })
    }
    /// So many of this CPU's [`Pocket`] are free again. Nobody outside has them, so they need no drain point.
    fn gives_of_pocket(&self, free: &mut FreeFrames<S>, many: Pages) {
        let mut gone = 0;
        while gone < many.0
            && let Some(Some((frame, contents))) = S::with_pocket(Pocket::pop)
        {
            check(
                self.let_go(frame),
                "PAGE: a frame in a pocket has two owners",
            );
            if contents == Contents::Untouched {
                // SAFETY: that was the only count.
                unsafe { poison(S::A::window(frame), PAGE) }
            }
            self.give(free, frame, 0);
            gone += 1
        }
        let gone = gone as u64;
        free.came_back(gone, gone)
    }
    /// A single page has come back, and nobody uses it. True if it stays with this CPU, without the lock.
    ///
    /// That needs only this CPU's bit and room. Nobody else can take the bit away, and whoever stands in line waits for all that is in
    /// the pocket and asks for it. So it doesn't matter whether somebody has asked meanwhile.
    ///
    /// The page is still on its way until this CPU's list is empty (`gives`), here and in [`pockets_in_a_hold`](Self::pockets_in_a_hold).
    fn pockets_it(&self, page: Frame) -> bool {
        let limit = self.pocket_limit();
        let may = |its: &mut Pocket<S>| {
            (its.is_marked || wrong!(APageGoesInUnmarked)) && its.many < limit
        };
        let may = S::with_pocket(may).unwrap_or(false);
        if may {
            self.puts_back(page)
        }
        may
    }
    /// The same if the pocket is full, and that needs the lock. False if the page goes to all.
    ///
    /// Half of the pocket goes back, and that serves the line as the hold ends. The bit stays, because the other half does.
    fn pockets_in_a_hold(&self, free: &mut FreeFrames<S>, page: Frame) -> bool {
        let limit = self.pocket_limit();
        if limit <= Pages(1) || S::with_pocket(|its| its.is_marked) != Some(true) {
            return false;
        }
        self.gives_of_pocket(free, Pages(limit.0 / 2));
        if wrong!(AFullPocketSaysItsEmpty) {
            let cpu = S::A::cpu().id;
            free.pockets.remove(cpu);
            free.line.emptied_pocket(cpu)
        }
        self.puts_back(page);
        true
    }
    /// This CPU's list has just become empty, in this hold. If the CPU has no bit in `pockets`, it gets one here, and that needs no hold of its
    /// own.
    ///
    /// Whoever stands in line or looks for unused pages comes first. And while memory is short, all goes to all, as a refill would take
    /// only one page then ([`for_a_wish`](FreeFrames::for_a_wish)). Otherwise a program that needs the last page again and again would wake
    /// every CPU that has had one, each time.
    ///
    /// Somebody who wants a long run may find none although more than that is free. So each such wish asks every CPU that has let go of
    /// something since the last one. It looks through all programs' pages too, so it was never cheap.
    fn begins_a_pocket(&self, free: &mut FreeFrames<S>) {
        let there_is_enough =
            free.for_a_wish(self.all()) > Pages(1) || wrong!(TheLastPageBeginsAPocket);
        let nobody_wants_it = free.may_fill_a_pocket()
            || free.looking == 0 && wrong!(APocketBeginsBesideALine)
            || free.line.long == 0 && wrong!(APocketBeginsBesideALook);
        if S::pocket_size() == PocketSize::NONE || !there_is_enough || !nobody_wants_it {
            return;
        }
        if S::with_pocket(|its| !mem::replace(&mut its.is_marked, true)) == Some(true) {
            free.pockets.insert(S::A::cpu().id)
        }
    }
    fn puts_back(&self, page: Frame) {
        // It has just lost its last owner. The table says again that it has one, and `out` never heard that it had none.
        if !wrong!(APocketPageHasNoOwner) {
            self.set(page, Now::Out)
        }
        let contents = if wrong!(APageComesBackUntouched) {
            Contents::Untouched
        } else {
            Contents::Used
        };
        S::with_pocket(|its| its.put(page, contents));
    }
    fn pocket_limit(&self) -> Pages {
        S::pocket_size().pages.min(POCKET_CAP)
    }
    /// Somebody in line has asked a CPU for its [`Pocket`], and that one hasn't answered yet. It will: it has been woken.
    ///
    /// Whoever asks has a spinlock of the kernel, and so has whoever asks for a pocket or answers. So the answer is as new as it can be.
    pub fn a_question_is_out<L: Level>(&self, _: &At<'_, L>) -> bool {
        self.asks_pocket.load(Relaxed) != 0
    }
    /// The same if another CPU has asked for it. That's for `catch_up`, which comes here after each look at what others want.
    /// True if somebody has.
    pub fn empty_pocket_if_asked(&self, at: &mut At<'_, Drain>) -> bool {
        if wrong!(EachLookBeginsAPocket) {
            self.free.with(at, |free, _| self.begins_a_pocket(free))
        }
        let cpu_bit = PocketCpus::of(S::A::cpu().id).0;
        self.asks_pocket.load(Relaxed) & cpu_bit != 0 && self.empty_pocket(at)
    }
    /// Whether at least one thread stands in `free.line`.
    #[cfg(not(target_os = "none"))]
    pub fn has_waiters<H: Level>(&self, at: &mut At<'_, H>) -> bool {
        self.free.with(at, |free, _| free.line.long > 0)
    }
    /// Set of CPUs whose pocket may hold something.
    #[cfg(not(target_os = "none"))]
    pub fn pocket_mask<H: Level>(&self, at: &mut At<'_, H>) -> PocketCpus {
        self.free.with(at, |free, _| free.pockets)
    }
    /// Marks every CPU in `free.pockets` not yet asked in `asks_pocket` and wakes each one once.
    fn ask_pockets(&self, free: &FreeFrames<S>) {
        let to_wake = PocketCpus(free.pockets.0 & !self.asks_pocket.load(Relaxed));
        if to_wake.is_empty() {
            return;
        }
        self.asks_pocket.set_bits(to_wake.0, Relaxed);
        if !wrong!(NobodyWakesPocketHolder) {
            for cpu in to_wake.each() {
                #[cfg(carrick_planted)]
                if wrong!(OnlyABusyCpuIsWoken) && S::sleeps(cpu) {
                    continue;
                }
                S::A::wake(cpu);
            }
        }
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
        need: Need,
    ) -> Result<Run<S>, TakeError> {
        self.take_longest_with(at, Lengths([n, n]), Whom::One, None, need)
    }
    /// New frames for one who needs one, and would like so `many` side by side. Each is counted by itself, and already zeroed. There are
    /// fewer if there aren't that many neighbours, or if little memory is left. Then it's a shorter run, down to one frame.
    pub(crate) fn take_singles<H: MayAllocate>(
        &self,
        at: &mut At<'_, H>,
        many: Pages,
        need: Need,
    ) -> Result<Singles<S>, TakeError> {
        may_run_out::<S>()?;
        let may = if many == Pages(1) {
            match self.take_from_pocket(at) {
                PocketTry::Got(frame) => return Ok(Singles::of(frame)),
                PocketTry::NoPocket => None,
                PocketTry::Fallback(may) => Some(may),
            }
        } else {
            None
        };
        let n = low_byte(u64::from(many.0.max(1).ilog2())).min(LARGEST);
        let least = if wrong!(NewPagesAreNeeded) { n } else { 0 };
        let run = self.take_longest_with(at, Lengths([least, n]), Whom::Each, may, need)?;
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
        owners: Whom,
    ) -> Result<Run<S>, TakeError> {
        self.take_longest_with(at, lengths, owners, None, Need::CanDoWithout)
    }
    fn take_longest_with<H: MayAllocate>(
        &self,
        at: &mut At<'_, H>,
        lengths: Lengths,
        owners: Whom,
        may: Option<MayAllocateNow>,
        need: Need,
    ) -> Result<Run<S>, TakeError> {
        let instead = (None, |_: &mut At<'_, H>| None::<Infallible>);
        match self.take_or_with(at, lengths, owners, may, need, instead)? {
            Got::Run(run) => Ok(run),
            Got::Instead(never) => match never {},
        }
    }
    /// One frame. If there is none, whatever `instead` finds will do as well: it looks for a piece of this size.
    pub(crate) fn take_one_or<H: MayAllocate, T>(
        &self,
        at: &mut At<'_, H>,
        need: Need,
        size: Size,
        instead: impl FnMut(&mut At<'_, H>) -> Option<T>,
    ) -> Result<Got<S, T>, TakeError> {
        let lengths = Lengths([0, 0]);
        self.take_or_with(at, lengths, Whom::One, None, need, (Some(size), instead))
    }
    /// One frame, if it's there right now and nobody stands in line for it. It neither waits nor looks. With a size, the heap cuts it into
    /// pieces of that, and says so after that: [`has_cut`](Frames::has_cut).
    pub(crate) fn one_at_once<H: MaySleep>(
        &self,
        at: &mut At<'_, H>,
        cuts: Option<Size>,
    ) -> Result<Run<S>, NotAtOnce> {
        if !S::may_allocate() {
            return Err(NoMemory.into());
        }
        let found = self.free.with(at, |free, _| {
            let found = free.there_now(Lengths([0, 0]), Whom::One);
            if found.is_some() && cuts.is_some() {
                free.begins_a_cut()
            }
            found
        });
        found
            .map(|found| self.begins(found))
            .ok_or(NotAtOnce::FOR_NOW)
    }
    /// Whoever has looked goes on without getting in line.
    fn ends_a_look<H: MaySleep>(&self, at: &mut At<'_, H>) {
        self.free.with(at, |free, _| free.has_looked(self.gives()))
    }
    /// The heap has cut the frame that it got here, and the pieces that are left are spare.
    pub(crate) fn has_cut<H: MaySleep>(&self, at: &mut At<'_, H>) {
        self.free.with(at, |free, _| {
            if !wrong!(ACutTellsNobody) {
                free.has_looked(self.gives())
            }
            free.notes_pieces()
        })
    }
    /// A run of the greatest of these lengths that there is.
    ///
    /// This is the one place where memory runs out: [`Line`]. Whoever finds a frame, and nobody in line, is done after one hold.
    ///
    /// So whoever can do without the memory says here what else will do, and nowhere later: a program whose page fault hears
    /// `NoMemory` from here ends.
    fn take_or_with<H: MayAllocate, T>(
        &self,
        at: &mut At<'_, H>,
        lengths: Lengths,
        owners: Whom,
        may: Option<MayAllocateNow>,
        need: Need,
        (or_a_piece, mut looks): (Option<Size>, impl FnMut(&mut At<'_, H>) -> Option<T>),
    ) -> Result<Got<S, T>, TakeError> {
        if lengths.0[1] > LARGEST {
            return Err(NoMemory.into());
        }
        let hears = if wrong!(NobodyLeavesTheLine) {
            Hears::OnlyAtOnce
        } else {
            need.hears()
        };
        let gives = || self.gives();
        let before = Cell::new(0);
        // Not in the hold: a test may keep this CPU there until another one has done something, and that may want frames.
        let may_allocate = is_allowed::<S>(may);
        self.empties_as_without_memory(at);
        let may_wait = may_allocate && !wrong!(NobodyWaitsForMemory);
        let is_looking = Cell::new(false);
        let has_pockets = Cell::new(false);
        let tries = |at: &mut At<'_, H>| {
            self.free.with(at, |free, _| {
                if !may_allocate {
                    return None;
                }
                if wrong!(NotesBeforeItsInLine) {
                    before.set(gives())
                }
                let found = free.there_now(lengths, owners);
                match (is_looking.get(), found.is_none() && may_wait) {
                    (false, true) => free.looking += 1,
                    (true, false) => free.has_looked(gives()),
                    _ => (),
                }
                is_looking.set(found.is_none() && may_wait);
                if found.is_some() && or_a_piece.is_some() {
                    free.begins_a_cut()
                }
                has_pockets.set(!free.pockets.is_empty());
                found
            })
        };
        let mut other = None;
        let wait_for = |at: &mut At<'_, H>,
                        before_unused: bool,
                        has_looked: Option<CameAlong>,
                        other: &mut Option<T>,
                        looks: &mut dyn FnMut(&mut At<'_, H>) -> Option<T>| {
            S::with_me(|me| {
                let wish = Asks {
                    wants: Wants::new(need, lengths),
                    owners: if wrong!(AWishInLineIsOneRun) {
                        Whom::One
                    } else {
                        owners
                    },
                    before_unused,
                    has_looked,
                    or_a_piece,
                };
                let answer =
                    self.free
                        .wait_unless_killed(at, me, Wish::Frames(wish), hears, |free| {
                            let mut gives = gives();
                            if wrong!(NotesBeforeItsInLine) {
                                gives &= before.get()
                            }
                            if before_unused || wrong!(LooksUnusedBeforePockets) {
                                self.ask_pockets(free);
                            } else {
                                // Pockets were emptied before looking, and `looking` stayed up since.
                                check(
                                    free.pockets.is_empty(),
                                    "PAGE: a pocket appeared while looking for unused pages",
                                );
                            }
                            free.has_looked(gives);
                            free.line.join(gives, free.pockets);
                            if !wrong!(WhoeverGetsInLineGoesByOldNotes) {
                                free.notes_pieces()
                            }
                        });
                if answer.is_err() && wrong!(AKillIsNoMemory) {
                    return Ok(Answer::Refused);
                }
                if !before_unused && matches!(answer, Ok(Answer::Refused | Answer::LooksForAPiece))
                {
                    *other = looks(at)
                }
                answer
            })
        };
        if wrong!(OwnPocketEmptiedBeforeFirstTry) {
            self.empty_pocket(&mut at.lend());
        }
        let mut found = tries(at);
        // Empty this CPU's own pocket only after the first try fails, so untouched pocket pages
        // aren't thrown back on every multi-page request when the free list already has room.
        if found.is_none()
            && may_wait
            && !wrong!(OwnPocketNotEmptiedBeforeWait)
            && self.empty_pocket(&mut at.lend())
        {
            found = tries(at);
        }
        let mut pockets_checked = false;
        while found.is_none() && may_wait {
            // Reclaim other CPUs' pockets before dropping unused program pages, so no program loses
            // pages while free frames still sit idle in pockets. `has_pockets` from `tries` stays
            // sound because `free.looking` is raised and blocks any new pocket refill.
            if !pockets_checked && !wrong!(LooksUnusedBeforePockets) && has_pockets.get() {
                match wait_for(at, true, None, &mut other, &mut looks).transpose()? {
                    Some(Answer::Has(has)) => found = Some(has),
                    Some(Answer::CheckUnused) => {
                        pockets_checked = true;
                        continue;
                    }
                    Some(Answer::LooksAgain | Answer::LooksForAPiece) => continue,
                    Some(Answer::Refused) => break,
                    Some(Answer::IsDry(_) | Answer::Picked(_)) => stop(NOT_FOR_IT),
                    None => {
                        self.ends_a_look(at);
                        break;
                    }
                }
                continue;
            }
            pockets_checked = true;
            // Nobody is refused as long as somebody has pages that nobody has used.
            let has_looked = match S::memory().gives_back_unused(&mut at.lend()) {
                Looked::GaveBack => {
                    found = tries(at);
                    continue;
                }
                Looked::AllAreUsed(seen) => Some(seen),
                Looked::IsKilled => None,
            };
            // From here on it's one hold in which it looks again, notes who gives, and stands in line.
            match wait_for(at, false, has_looked, &mut other, &mut looks).transpose()? {
                Some(Answer::Has(has)) => found = Some(has),
                Some(Answer::CheckUnused | Answer::LooksAgain) => (),
                Some(Answer::LooksForAPiece) if other.is_none() => (),
                Some(Answer::Refused) => break,
                Some(Answer::IsDry(_) | Answer::Picked(_)) => stop(NOT_FOR_IT),
                // It has found a piece. Or there is no thread, so nobody could wait.
                Some(Answer::LooksForAPiece) | None => {
                    self.ends_a_look(at);
                    break;
                }
            }
        }
        match found {
            Some(found) => Ok(Got::Run(self.begins(found))),
            None => {
                let other = other.or_else(|| looks(at));
                other.map(Got::Instead).ok_or(TakeError::NoMemory)
            }
        }
    }
    /// It's zeros from now on.
    fn begins(&self, (run, used): Found<S>) -> Run<S> {
        let place = S::A::window(run.first);
        if !used && run.first.0.is_multiple_of(1 << LARGEST) && !wrong!(NewMemoryIsReadFirst) {
            // The first of 2 MiB that nobody has touched. If the first look at them is a read, Linux as a host shows all of them as
            // one page of zeros that everybody shares, and takes that apart at the first write. Then they come in 512 small pages.
            // SAFETY: it's ours, and a word of it is one that anybody may have.
            unsafe { place.cast::<u64>().write_volatile(0) }
        }
        if used {
            // SAFETY: it was free, and now it's ours.
            unsafe {
                check_poison(S::A::window(run.first), run.bytes());
                if !wrong!(FrameNotZeroed) {
                    S::A::clear(run.first, Pages(run.frames()))
                }
            }
        }
        run
    }
    /// The run is out from now on. True if somebody may have had it before.
    ///
    /// Bare until #4616: how long a run is, as a power of two.
    fn find(&self, free: &mut FreeFrames<S>, n: u8) -> Option<(Frame, bool)> {
        let size = 1 << n;
        loop {
            if let Some(first) = self.find_used(free, Length(n)) {
                return Some((first, true));
            }
            let aligned = if wrong!(RunNotAligned) { 1 } else { size };
            let first = free.untouched.next_multiple_of(aligned);
            let fits = first + size <= free.end;
            // Those before it are free. If it doesn't fit, all the rest is, and there may be a run that
            // is partly in the lists already.
            let until = if fits { first } else { free.end };
            if !fits && free.untouched == free.end {
                return None;
            }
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
                return Some((Frame(first), false));
            }
        }
    }
    /// The same, and only if somebody has had it before.
    fn find_used(&self, free: &mut FreeFrames<S>, Length(n): Length) -> Option<Frame> {
        let longer = |m| {
            counts_a_step::<S>();
            free.runs(m).pop().map(|run| (run, m))
        };
        let (run, mut m) = (n..=LARGEST).find_map(longer)?;
        let first = self.frame_at(run);
        while m > n {
            m -= 1;
            if !wrong!(SplitLosesAHalf) {
                self.link(free, Frame(first.0 + (1 << m)), m)
            }
        }
        self.set(first, Now::Out);
        Some(first)
    }
    /// Joins the run to its other half, as long as that is free too. Then it is free.
    ///
    /// Bare until #4616: how long a run is, as a power of two.
    fn give(&self, free: &mut FreeFrames<S>, mut first: Frame, mut n: u8) {
        while n < LARGEST {
            let other = Frame(first.0 ^ 1 << n);
            if self.now(other) != Some(Now::Free(n)) {
                break;
            }
            if !wrong!(AJoinIsNoStep) {
                counts_a_step::<S>()
            }
            // SAFETY: the table says that it's on this list.
            unsafe { free.runs(n).unlink(S::A::window(other)) };
            if !wrong!(AHalfStaysFree) {
                self.set(other, Now::Nothing)
            }
            first = if wrong!(AJoinedRunBeginsInTheMiddle) {
                first.max(other)
            } else {
                first.min(other)
            };
            n += 1;
        }
        self.link(free, first, n)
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
        counts_a_step::<S>();
        self.set(first, Now::Free(n));
        if wrong!(AFreeFrameIsOnNoList) {
            return;
        }
        // SAFETY: a frame has room for a link, and nobody has this one.
        unsafe { free.runs(n).push(S::A::window(first)) }
    }
    /// Every frame is free or out, and the table and the lists agree on which are free.
    fn check(&self, at: &mut At<'_, Drain>) -> Result<(), &'static str> {
        self.free.with(at, |free, _| {
            // All CPUs sleep. One that has been asked is woken for that, and nobody else knows that somebody waits.
            let not_asked = free.pockets.0 & !self.asks_pocket.load(Relaxed);
            if free.line.long > 0 && not_asked != 0 {
                return Err(
                    "PAGE: somebody waits for memory, and nobody has asked a CPU for its pocket",
                );
            }
            let Table { runs, spare, out } = self.look_through(free.untouched)?;
            for (n, (list, runs)) in (0..).zip(free.runs.iter().zip(runs)) {
                let listed = list.walk(|run| {
                    let there = self.now(self.frame_at(run)) == Some(Now::Free(n));
                    there.then_some(()).ok_or(DIFFER)
                });
                if listed? != runs {
                    return Err(DIFFER);
                }
            }
            let all = free.untouched - self.first.0;
            let sums = spare + free.out == all && out == free.runs_out;
            sums.then_some(()).ok_or(LOST)
        })
    }
    /// What it says about all frames before `untouched`.
    ///
    /// Bare until #4616: a frame's number.
    fn look_through(&self, untouched: u64) -> Result<Table, &'static str> {
        let mut table = Table::default();
        let mut next = self.first.0;
        while next < untouched {
            let start = next;
            next += 1;
            let n = match self.now(Frame(start)).ok_or(DIFFER)? {
                Now::Free(n) => n,
                Now::Out => {
                    table.out += 1;
                    continue;
                }
                // It belongs to a run that is out, or it got lost. The sums tell.
                Now::Nothing => continue,
            };
            *table.runs.get_mut(usize::from(n)).ok_or(DIFFER)? += 1;
            table.spare += 1 << n;
            let end = start + (1 << n);
            if !start.is_multiple_of(1 << n) || end > untouched {
                return Err("PAGE: a free run is where none can be");
            }
            while next < end {
                if self.now(Frame(next)) != Some(Now::Nothing) {
                    return Err("PAGE: a free run has a frame that isn't");
                }
                next += 1
            }
        }
        Ok(table)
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
        Some(Word(self.word(frame)?.load(Relaxed)).read())
    }
    /// It is in a free run, so the poison is in it. That comes some time after its last count has gone.
    #[cfg(carrick_planted)]
    pub(crate) fn is_free(&self, frame: Frame) -> bool {
        let run = |n: u8| Frame(frame.0 >> n << n);
        (0..=LARGEST).any(|n| self.now(run(n)) == Some(Now::Free(n)))
    }
    fn set(&self, frame: Frame, now: Now) {
        self.count_of(frame).store(Word::of(now).0, Relaxed)
    }
    fn count_of(&self, frame: Frame) -> &'static AtomicU32 {
        must(self.word(frame), "this frame isn't ours to count")
    }
    /// One less has it. True if that was the last one.
    pub(crate) fn let_go(&self, frame: Frame) -> bool {
        let was_last = let_go_word(self.count_of(frame));
        // Only after this does the CPU say that a frame is on its way. Whoever has the object's lock should be quick between the two.
        check(
            !cfg!(debug_assertions) || !was_last || !S::has_an_object(),
            "PAGE: its last count goes while an object is locked",
        );
        was_last
    }
    /// Marks a shared list frame as having left-behind pages. Returns [`Marked::Alone`] if the other owner dropped
    /// concurrently so the caller notifies [`Frames::more_unused`]; otherwise [`Word::MARKED`] is set while shared.
    pub(crate) fn mark_list(&self, list: &ListCount<S>) -> Marked {
        mark_list_word(self.count_of(list.frame))
    }
    /// One less has a shared list. True if that was the last one; if a marked list dropped from 2 to 1, notes that this CPU
    /// made it unshared so waiters in line look again at drain time even when no frame comes free.
    pub(crate) fn let_go_list(&self, list: &ListCount<S>) -> bool {
        match let_go_list_word(self.count_of(list.frame)) {
            ListDrop::Last => true,
            ListDrop::MarkedAlone => {
                let cpu = 1 << S::A::cpu().id.0;
                if !wrong!(AListAloneDoesntCount) {
                    self.alone.set_bits(cpu, Relaxed);
                }
                if !wrong!(AListAloneDoesntWake) {
                    gives_soon::<S>();
                }
                false
            }
            ListDrop::Other => false,
        }
    }
    /// So many owners a page or a list may have. One more is refused, as if there were no memory.
    fn most_owners() -> OwnerCount {
        S::fewer_owners().map_or(Word::MOST, |fewer| fewer.min(Word::MOST))
    }
    /// One more has it, unless as many have it as [may](Self::most_owners).
    pub(crate) fn share(&self, frame: Frame) -> Result<(), NoMemory> {
        share_word(self.count_of(frame), Self::most_owners())
    }
    /// One more piece of this page of the heap is out. A page has far fewer pieces than its count can say.
    pub(crate) fn has_a_piece_out(&self, frame: Frame) {
        let done = share_word(self.count_of(frame), Word::MOST);
        check(done.is_ok(), "PAGE: a frame's count is wrong")
    }
    /// One more space has this list, handing out the proof of its count.
    pub(crate) fn share_list(&self, list: &ListCount<S>) -> Result<ListCount<S>, NoMemory> {
        self.share(list.frame)?;
        Ok(ListCount {
            frame: list.frame,
            from: PhantomData,
        })
    }
    /// One more space has this list, only if another space still has it too (count >= 2). `None` if this one is alone.
    pub(crate) fn share_list_if_shared(
        &self,
        list: &ListCount<S>,
    ) -> Result<Option<ListCount<S>>, NoMemory> {
        let word = self.count_of(list.frame);
        let is_shared = share_if_shared_word(word, Self::most_owners())?;
        Ok(is_shared.then_some(ListCount {
            frame: list.frame,
            from: PhantomData,
        }))
    }
    /// Only for whoever has it. It acquires what [`let_go`](Frames::let_go) releases, so the only one left may write
    /// there.
    pub(crate) fn is_shared(&self, frame: Frame) -> bool {
        is_shared_word(self.count_of(frame))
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

/// So many pages a [`Pocket`] holds at most.
pub const POCKET_CAP: Pages = Pages(32);
/// How much each CPU may keep in its [`Pocket`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PocketSize {
    pub pages: Pages,
    /// Of each size that the heap has.
    pub pieces: Pieces,
}
impl PocketSize {
    pub const NONE: PocketSize = PocketSize {
        pages: Pages(0),
        pieces: Pieces(0),
    };
    /// For a machine with so many pages in `all`.
    ///
    /// Each CPU's share is a sixteenth of the memory, and fewer than 8 pages aren't worth a pocket. It may keep half as many free pages, and as
    /// many pieces of each size, but at most 32 and 16. A piece keeps its whole page. So all pockets together have at most a quarter of the
    /// memory, and on a large machine far less.
    ///
    /// Bare: a count of CPUs.
    pub fn of(all: Pages, cpus: u32) -> PocketSize {
        let share = Pages(all.0 / 16 / cpus.max(1) as usize);
        if share < Pages(8) && !wrong!(ASmallMachineHasPockets) {
            return PocketSize::NONE;
        }
        let half = share.0 / 2;
        PocketSize {
            pages: if wrong!(NoPageStaysWithItsCpu) {
                Pages(0)
            } else {
                Pages(half).min(POCKET_CAP)
            },
            pieces: Pieces(half.min(POCKET_CAP.0 / 2)),
        }
    }
}
/// Whether a frame in a [`Pocket`] may hold previous bytes and must be poison-checked and cleared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Contents {
    Untouched,
    Used,
}

/// A CPU's own few free frames, and pieces of the heap. Frames come in one hold, and single pages that come back on this CPU go in too.
/// Pieces only ever come back.
///
/// Only the CPU that owns it ever touches it, so neither way needs a lock or an atomic. Who may put a page or a piece in without the lock of
/// `free` is decided by `is_marked` alone: `Frames::pockets_it` and `Heap::pockets_it`. Without that bit nothing is in here.
///
/// **No piece comes in advance.** Whoever is refused a page looks once more for a piece, and that look needs no lock around both: a piece
/// is in a pocket only because its owner has let go of it there.
///
/// To the table and to `FreeFrames::out`, each frame in here is out and has one owner, the pocket. `Count::FrameOut` is counted when
/// a frame gets an owner outside, and `Count::FrameBack` when it loses the last of those. To the heap a piece in here is out, and its
/// counts go by its owner too.
pub struct Pocket<S: Sys> {
    frames: [Frame; POCKET_CAP.0],
    /// How many of them are there. The last one goes first.
    many: Pages,
    /// Those that nobody has had yet, by their place in `frames`.
    ///
    /// Bare: a bit for each place.
    untouched: u32,
    /// This CPU's bit in [`FreeFrames::pockets`], which only this CPU changes, in a hold of `free`. So it needs no lock to know it.
    is_marked: bool,
    /// All goes back just now, so no piece comes in: [`Frames::empty_pocket`].
    is_shut: bool,
    pub(crate) pieces: Few,
    from: PhantomData<fn() -> S>,
}
impl<S: Sys> Pocket<S> {
    pub const fn empty() -> Pocket<S> {
        const { laid_out(POCKET_CAP.0 <= u32::BITS as usize) };
        Pocket {
            frames: [Frame(0); POCKET_CAP.0],
            many: Pages(0),
            untouched: 0,
            is_marked: false,
            is_shut: false,
            pieces: Few::NONE,
            from: PhantomData,
        }
    }
    /// From now on no piece comes in. False if nothing is in here, or if all goes back already.
    fn shuts(&mut self) -> bool {
        self.is_marked && !mem::replace(&mut self.is_shut, true)
    }
    /// All has gone back, and so has the bit.
    fn is_over(&mut self) {
        check(
            self.is_empty() && self.pieces.is_empty() || wrong!(PagesGoBeforePieces),
            "PAGE: a CPU says that its pocket is empty, and something is in it",
        );
        (self.is_marked, self.is_shut) = (false, false)
    }
    pub(crate) fn takes_pieces(&self) -> bool {
        let is_open = !self.is_shut || wrong!(AShutPocketTakesPieces);
        (self.is_marked || wrong!(APieceGoesInUnmarked)) && is_open
    }
    pub fn is_empty(&self) -> bool {
        self.many == Pages(0)
    }
    fn put(&mut self, frame: Frame, contents: Contents) {
        let place = self.many.0;
        let slot = must(self.frames.get_mut(place), "PAGE: a pocket is too full");
        *slot = frame;
        self.untouched &= !(1 << place);
        if contents == Contents::Untouched {
            self.untouched |= 1 << place
        }
        self.many = Pages(place + 1)
    }
    /// One frame, and what it holds.
    fn pop(&mut self) -> Option<(Frame, Contents)> {
        let place = self.many.0.checked_sub(1)?;
        let frame = *self.frames.get(place)?;
        self.many = Pages(place);
        let contents = if self.untouched & 1 << place != 0 {
            Contents::Untouched
        } else {
            Contents::Used
        };
        Some((frame, contents))
    }
}
/// What one hold brought to a CPU that had no page: one for whoever wants it, and the others are in its [`Pocket`].
struct Refill {
    first: Frame,
    /// Of the first one.
    contents: Contents,
    /// With the first one.
    many: Pages,
}
impl Refill {
    /// The first frame of a run is the first to go, so that the host sees new memory in order.
    fn adds<S: Sys>(&mut self, run: Run<S>, contents: Contents) {
        let many = run.frames();
        let first = run.into_first();
        let is_first = self.many == Pages(0);
        if is_first {
            (self.first, self.contents) = (first, contents)
        }
        let contents = if wrong!(PocketForgetsUsed) {
            Contents::Untouched
        } else {
            contents
        };
        for nth in (usize::from(is_first)..many).rev() {
            let frame = Frame(first.0 + nth as u64);
            let _ = S::with_pocket(|its| its.put(frame, contents));
        }
        self.many = Pages(self.many.0 + many)
    }
}
/// The longest run that isn't more than that.
fn whole_runs(pages: Pages) -> Length {
    Length(low_byte(u64::from(pages.0.max(1).ilog2())).min(LARGEST))
}
impl<S: Sys> Default for Pocket<S> {
    fn default() -> Self {
        Self::empty()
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
    pub fn new<H: MayAllocate>(at: &mut At<'_, H>, n: u8) -> Result<Buffer<S>, TakeError> {
        let least = if wrong!(ABufferIsAllOrNothing) { n } else { 0 };
        may_run_out::<S>()?;
        let run = (S::memory().frames).take_longest(at, Lengths([least, n]), Whom::One)?;
        run.count(Count::FrameOut);
        Ok(Buffer(run))
    }
    /// Like [`Buffer::new`], but requires all `pages` neighbouring frames instead of falling back.
    #[cfg(not(target_os = "none"))]
    pub fn new_exact<H: MayAllocate>(
        at: &mut At<'_, H>,
        pages: Pages,
    ) -> Result<Buffer<S>, TakeError> {
        check(
            pages.0 > 0 && pages.0.is_power_of_two(),
            "new_exact wants a power of two",
        );
        let n = low_byte(u64::from(pages.0.ilog2()));
        may_run_out::<S>()?;
        let run = (S::memory().frames).take_longest(at, Lengths([n, n]), Whom::One)?;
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
        // "All is back" is a hold of its own then, at the end of the list. So it's one for each drain, however many pages go in.
        if n == 0 && frames.pockets_it(first) {
            return;
        }
        frames.free.with(at, |free, _| {
            if n > 0 || !frames.pockets_in_a_hold(free, first) {
                frames.give(free, first, n);
                free.came_back(1 << n, 1);
            }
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
/// before the list is empty waits for that: `Line`. The caller neither sleeps nor drains until they are on the list.
pub fn gives_soon<S: Sys>() {
    // SAFETY: nothing here sleeps.
    let first = unsafe { S::drain_list(|list| list.at_the_end(all_is_back::<S>)) };
    let has_a_pocket = S::with_pocket(|its| its.is_marked) == Some(true);
    if first && (!has_a_pocket || wrong!(APocketsCpuGivesToo)) {
        (S::memory().frames.gives).set_bits(1 << S::A::cpu().id.0, Relaxed);
    }
}
/// This CPU's list is empty. Whoever waits for a CPU with a pocket waits for its answer, and so there is mostly nothing to say here.
fn all_is_back<S: Sys>(at: &mut At<'_, Drain>) {
    let frames = &S::memory().frames;
    // A CPU without a pocket has set its bit in [`gives_soon`], so it has no need to look.
    let has_a_pocket = S::with_pocket(|its| its.is_marked) == Some(true);
    if !has_a_pocket || frames.has_to_say() {
        frames.free.with(at, |free, _| gave_all(free))
    }
}
fn gave_all<S: Sys>(free: &mut FreeFrames<S>) {
    let frames = &S::memory().frames;
    let id = S::A::cpu().id.0;
    let cpu = 1 << id;
    if !wrong!(ACpuGivesForEver) {
        frames.gives.clear_bits(cpu, Relaxed);
    }
    if frames.alone.load(Relaxed) & cpu != 0 {
        frames.alone.clear_bits(cpu, Relaxed);
        free.unused.0 += 1;
    }
    if !wrong!(NobodySaysThatAllIsBack) {
        free.line.gave_all(cpu);
        if !wrong!(AnEmptyListTellsOfNoPiece) {
            free.notes_pieces()
        }
    }
    frames.begins_a_pocket(free)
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
    /// One more owner, unless as many have it as may.
    pub fn for_one_more(&self) -> Result<Counted<S>, NoMemory> {
        S::memory().frames.share(self.frame)?;
        Ok(Counted {
            frame: self.frame,
            from: PhantomData,
        })
    }
    /// Its owner keeps the count from now on.
    pub(crate) fn into_frame(self) -> Frame {
        ManuallyDrop::new(self).frame
    }
    /// Turns the first count of a new frame into a list's own proof of ownership.
    pub(crate) fn into_list(self) -> ListCount<S> {
        ListCount {
            frame: self.into_frame(),
            from: PhantomData,
        }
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

/// Proof that one owner count has been taken on a [`List`](crate::list::List)'s frame.
///
/// Only the three constructors in this module ([`Counted::into_list`], [`Frames::share_list`], and
/// [`Frames::share_list_if_shared`]) hand one out, so no [`List`](crate::list::List) can be built without
/// first taking its count. Has no `Drop` of its own, and is neither `Copy` nor `Clone`.
#[must_use = "holds one owner count on a list frame; pass it to List"]
pub(crate) struct ListCount<S: Sys> {
    frame: Frame,
    from: PhantomData<fn() -> S>,
}
impl<S: Sys> ListCount<S> {
    pub(crate) fn frame(&self) -> Frame {
        self.frame
    }
    /// For planted mistakes only: fabricates a list handle without taking a count.
    #[cfg(carrick_planted)]
    pub(crate) fn uncounted(frame: Frame) -> ListCount<S> {
        ListCount {
            frame,
            from: PhantomData,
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

/// The `MARKED` bit protocol on a list frame's table word under loom (#5045).
///
/// Runs the exact [`mark_list_word`], [`let_go_list_word`], [`share_if_shared_word`], [`share_word`], and
/// [`is_shared_word`] helpers that ship in the kernel against loom's atomics, in every order.
#[cfg(test)]
mod model {
    extern crate std;
    use super::{
        FrameWord, ListDrop, Marked, Word, is_shared_word, let_go_list_word, let_go_word,
        mark_list_word, share_if_shared_word, share_word,
    };
    use loom::{
        cell::UnsafeCell,
        sync::{
            Arc,
            atomic::{
                AtomicU32,
                Ordering::{self, Relaxed},
                fence,
            },
        },
        thread,
    };

    mod holds {
        carrick_model::scenarios! {
            mark_beside_drop_to_one = super::mark_beside_drop_to_one, None;
            mark_beside_two_drops = super::mark_beside_two_drops, None;
            fork_beside_drop_to_one = super::fork_beside_drop_to_one, None;
            two_last_owners_and_a_pocket = super::two_last_owners_and_a_pocket, None;
        }
    }

    impl FrameWord for AtomicU32 {
        fn load(&self, order: Ordering) -> Word {
            Word(self.load(order))
        }
        fn fetch_add(&self, delta: Word, order: Ordering) -> Word {
            Word(self.fetch_add(delta.0, order))
        }
        fn compare_exchange_weak(
            &self,
            current: Word,
            new: Word,
            success: Ordering,
            failure: Ordering,
        ) -> Result<Word, Word> {
            self.compare_exchange_weak(current.0, new.0, success, failure)
                .map(Word)
                .map_err(Word)
        }
        fn fence(order: Ordering) {
            fence(order)
        }
    }

    struct Race {
        word: AtomicU32,
        left_behind: UnsafeCell<bool>,
        other_done: UnsafeCell<bool>,
        notified: AtomicU32,
    }
    // SAFETY: `left_behind` is written by the marker before `mark_list_word` and read only when `let_go_list_word`
    // sees `MarkedAlone`; `other_done` is written by the dropper before `let_go_list_word` and read only when
    // `mark_list_word` sees `Alone`. That synchronization is what this model checks.
    unsafe impl Sync for Race {}

    /// An unmap marks a shared list while the other owner drops its count from 2 to 1.
    /// In every order: either the marker sees `Alone` and notifies, or the dropper sees `MarkedAlone` and notifies,
    /// with release-acquire visibility of the other side's state and no stale `MARKED` bit left on count 1.
    fn mark_beside_drop_to_one() {
        let race = Arc::new(Race {
            word: AtomicU32::new(2),
            left_behind: UnsafeCell::new(false),
            other_done: UnsafeCell::new(false),
            notified: AtomicU32::new(0),
        });
        let dropper = {
            let race = race.clone();
            thread::spawn(move || {
                // SAFETY: only the dropper writes `other_done`, before dropping its count from 2 to 1.
                race.other_done.with_mut(|done| unsafe { *done = true });
                match let_go_list_word(&race.word) {
                    ListDrop::Last => panic!("two owners started, dropper cannot be last"),
                    ListDrop::MarkedAlone => {
                        // SAFETY: synchronized with the marker's AcqRel CAS via `let_go_list_word`'s Acquire fence.
                        let saw = race.left_behind.with(|lb| unsafe { *lb });
                        assert!(saw, "dropper saw mark without marker's left_behind");
                        race.notified.fetch_add(1, Relaxed);
                    }
                    ListDrop::Other => {}
                }
            })
        };
        // SAFETY: only the marker writes `left_behind`, before calling `mark_list_word`.
        race.left_behind.with_mut(|lb| unsafe { *lb = true });
        match mark_list_word(&race.word) {
            Marked::Alone => {
                // SAFETY: synchronized with the dropper's Release CAS via `mark_list_word`'s Acquire load.
                let saw = race.other_done.with(|done| unsafe { *done });
                assert!(saw, "marker saw alone without dropper's work");
                race.notified.fetch_add(1, Relaxed);
            }
            Marked::Shared => {}
        }
        dropper.join().expect("dropper finishes");
        assert_eq!(
            race.notified.load(Relaxed),
            1,
            "either mark or drop-to-one notifies, exactly once"
        );
        assert_eq!(
            race.word.load(Relaxed),
            1,
            "an alone list carries no stale mark"
        );
        assert!(!is_shared_word(&race.word), "one owner left is not shared");
        assert_eq!(
            let_go_list_word(&race.word),
            ListDrop::Last,
            "final drop frees the list"
        );
        assert_eq!(race.word.load(Relaxed), 0);
    }

    /// Three owners share a list: one marks it while the other two drop (3 -> 2 -> 1).
    /// `MARKED` survives 3 -> 2 and is cleared atomically on 2 -> 1, notifying exactly once.
    fn mark_beside_two_drops() {
        let word = Arc::new(AtomicU32::new(3));
        let notified = Arc::new(AtomicU32::new(0));
        let drops = [0, 1].map(|_| {
            let word = word.clone();
            let notified = notified.clone();
            thread::spawn(move || match let_go_list_word(&*word) {
                ListDrop::Last => panic!("marker still holds a count"),
                ListDrop::MarkedAlone => {
                    notified.fetch_add(1, Relaxed);
                }
                ListDrop::Other => {}
            })
        });
        if mark_list_word(&*word) == Marked::Alone {
            notified.fetch_add(1, Relaxed);
        }
        for drop in drops {
            drop.join().expect("dropper finishes");
        }
        assert_eq!(
            notified.load(Relaxed),
            1,
            "mark or the drop from 2 to 1 notifies, once"
        );
        assert_eq!(word.load(Relaxed), 1, "an alone list carries no stale mark");
        assert_eq!(let_go_list_word(&*word), ListDrop::Last);
        assert_eq!(word.load(Relaxed), 0);
    }

    /// A fork attempts `share_if_shared_word` on a shared marked block (`MARKED | 2`) while the other owner
    /// drops to 1 (`MARKED | 2 -> 1`). Either the fork keeps the mark while sharing (`MARKED | 3`), or it sees
    /// count 1, settles its left-behind turns first, and shares cleanly (`1 -> 2`).
    fn fork_beside_drop_to_one() {
        struct ForkRace {
            word: AtomicU32,
            other_done: UnsafeCell<bool>,
            notified: AtomicU32,
        }
        // SAFETY: `other_done` is written before Child 1 drops and read only if Parent observes count 1 via Acquire.
        unsafe impl Sync for ForkRace {}

        let race = Arc::new(ForkRace {
            word: AtomicU32::new(Word::MARKED | 2),
            other_done: UnsafeCell::new(false),
            notified: AtomicU32::new(0),
        });
        let child1 = {
            let race = race.clone();
            thread::spawn(move || {
                // SAFETY: only Child 1 writes `other_done`, before dropping its count.
                race.other_done.with_mut(|done| unsafe { *done = true });
                match let_go_list_word(&race.word) {
                    ListDrop::Last => panic!("parent still holds a count"),
                    ListDrop::MarkedAlone => {
                        race.notified.fetch_add(1, Relaxed);
                    }
                    ListDrop::Other => {}
                }
            })
        };
        let shared_marked = share_if_shared_word(&race.word, Word::MOST).expect("there is room");
        if shared_marked {
            // While Child 2 is alive alongside Parent, count >= 2, so `MARKED` must still be set.
            assert_ne!(
                race.word.load(Relaxed) & Word::MARKED,
                0,
                "a shared left-behind block lost its mark"
            );
        } else {
            // Child 1 already dropped to 1; Parent acquires its work, settles left_behind, then shares cleanly.
            // SAFETY: synchronized with Child 1's Release CAS via `share_if_shared_word`'s Acquire load.
            let saw = race.other_done.with(|done| unsafe { *done });
            assert!(saw, "fork saw alone without child1's work");
            share_word(&race.word, Word::MOST).expect("there is room");
        }
        // Now Child 2 drops its count.
        match let_go_list_word(&race.word) {
            ListDrop::Last => panic!("parent still holds a count"),
            ListDrop::MarkedAlone => {
                race.notified.fetch_add(1, Relaxed);
            }
            ListDrop::Other => {}
        }
        child1.join().expect("child1 finishes");
        assert_eq!(
            race.notified.load(Relaxed),
            1,
            "the marked list notifies once when it becomes alone"
        );
        assert_eq!(
            race.word.load(Relaxed),
            1,
            "an alone list carries no stale mark"
        );
        assert_eq!(let_go_list_word(&race.word), ListDrop::Last);
        assert_eq!(race.word.load(Relaxed), 0);
    }

    /// Two CPUs have a page, use it, and let go of it. Whichever is the last keeps it in its pocket and gives it to its next owner at once.
    /// Nobody takes a lock in between, so the count alone has to order the other one's use before the next one's writes.
    fn two_last_owners_and_a_pocket() {
        struct Page {
            word: AtomicU32,
            bytes: UnsafeCell<u32>,
        }
        // SAFETY: whoever has a count may read `bytes`, and only the last one writes there. That's what this model checks.
        unsafe impl Sync for Page {}
        fn uses_and_lets_go(page: &Page) -> bool {
            // SAFETY: it has a count.
            assert_eq!(page.bytes.with(|its| unsafe { *its }), 1);
            let last = let_go_word(&page.word);
            if last {
                // SAFETY: that was the last count, so this CPU alone has it.
                page.bytes.with_mut(|its| unsafe { *its = 2 });
            }
            last
        }
        let page = Arc::new(Page {
            word: AtomicU32::new(2),
            bytes: UnsafeCell::new(1),
        });
        let other = {
            let page = page.clone();
            thread::spawn(move || uses_and_lets_go(&page))
        };
        let here = uses_and_lets_go(&page);
        let there = other.join().expect("it finishes");
        assert!(here != there, "one of the two is the last");
    }
}

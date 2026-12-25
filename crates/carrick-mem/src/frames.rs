//! Frames of RAM, and who counts them.
#![expect(
    clippy::disallowed_types,
    reason = "whoever drops a count releases, and the last one acquires"
)]
use crate::{
    Bytes, MemObject, Pool, Space, Stacks, Sys,
    free_list::{FreeList, check_poison, poison},
    heap::{Heap, Room},
};
use carrick_arch::{Arch, Frame, PAGE, Pages};
use carrick_sync::{At, Drain, Errand, Gate, HeapL, MaySleep, Prompt, State};
use carrick_wire::{
    Atomics, Count, Gpa, Racy, StartError, Stumble, check, index, low_byte, must, order, wrong,
};
use core::{
    alloc::Layout,
    array,
    cell::Cell,
    marker::PhantomData,
    mem::ManuallyDrop,
    ops::{Range, RangeInclusive},
    ptr::NonNull,
    slice,
    sync::atomic::{
        AtomicU32, AtomicU64,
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
    pub(crate) spaces: Pool<Space<S>>,
    pub(crate) bytes: Pool<Bytes<S>>,
    #[expect(dead_code, reason = "nothing makes a `MemObject` yet")]
    pub(crate) objects: Pool<MemObject<S>>,
    /// Where [`ImageBytes`](crate::ImageBytes) may be.
    pub(crate) images: Range<Gpa>,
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
        let rest = Gpa(free.start.0 + Stacks::<S>::TABLE as u64);
        check(rest.0 <= free.end.0, "there is no free memory");
        Memory {
            // SAFETY: the caller's.
            stacks: unsafe { Stacks::new(free.start) },
            // SAFETY: the caller's.
            frames: unsafe { Frames::new(rest..free.end) },
            heap: Heap::new(),
            spaces: Pool::new::<S>(),
            bytes: Pool::new::<S>(),
            objects: Pool::new::<S>(),
            images,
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
    pub fn keep<T: Send + Sync + 'static, H: MaySleep>(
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
    pub fn keep_zeroed<T: Atomics + 'static, H: MaySleep>(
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
impl Now {
    const FREE: u32 = 1 << 31;
    /// Bare: a word of the table, and this makes the type of it.
    const fn read(word: u32) -> Now {
        match word {
            0 => Now::Nothing,
            n if n & Now::FREE != 0 => Now::Free(low_byte(n as u64)),
            _ => Now::Out,
        }
    }
    /// Bare: a word of the table.
    const fn word(self) -> u32 {
        match self {
            Now::Nothing => 0,
            Now::Free(n) => Now::FREE | n as u32,
            Now::Out => 1,
        }
    }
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

/// Only the table says whether a frame is free. What is written in a frame may be a program's.
pub struct Frames<S: Sys> {
    free: Gate<FreeFrames<S>, HeapL, S>,
    /// A bit for each CPU that has memory on its drain list, and hasn't given all of it back yet. A CPU sets its own as the first
    /// comes there, under whatever lock that is, and takes it back under the lock of `free`.
    gives: AtomicU64,
    pub dbg: [AtomicU64; 6],
    /// One word for each frame, from `first` on.
    table: &'static [AtomicU32],
    first: Frame,
    /// Where the table itself is.
    start: Frame,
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
    /// How many somebody has, and in how many runs.
    ///
    /// Bare: a count of frames.
    out: u64,
    /// Bare: a count of runs.
    runs_out: u64,
    /// Memory comes back in turns, for whoever waits for it. A turn is for some CPUs, and is over once each of them has given back
    /// all that was on its list. The next one begins at once, with those that have something there by then. So many are over.
    ///
    /// Bare: a count of turns.
    turns: u64,
    /// A bit for each CPU that this turn still waits for. 0 if there is no turn, and then nobody waits.
    ///
    /// Bare: one bit for each CPU.
    turn: u64,
    from: PhantomData<fn() -> S>,
}
/// Somebody wants frames, and there were none. But some CPUs had memory on their lists just then, so it waits for those.
///
/// **Only for those.** On a busy machine some CPU has something there at any moment, and whoever waited for a moment without any
/// might wait for ever. And each of these is done soon: a CPU neither sleeps nor goes back to a program before its list is empty, and
/// a thread that has to wait leaves its CPU, which then sees to the list. So this is a [`Prompt`] wait, whatever lock its thread
/// holds, and a kill needn't end it.
#[derive(Clone, Copy, Debug)]
struct Lack {
    /// Runs of at least 2ⁿ frames, and at most.
    ///
    /// Bare until #4616: how long a run is, as a power of two.
    least: u8,
    /// Bare until #4616: how long a run is, as a power of two.
    most: u8,
    /// So many turns have to be over.
    ///
    /// Bare: a count of turns.
    turns: u64,
}
/// Its first frame, whether somebody may have had it before, and how long it is.
///
/// Bare until #4616: how long a run is, as a power of two.
type Found = ((Frame, bool), u8);
impl<S: Sys> State for FreeFrames<S> {
    type Want = Lack;
    type Got = Option<Found>;
    const NAME: &'static str = "memory that is on its way back";
    /// Frames are there, or whoever had any on its list has given them back, and others have them.
    ///
    /// All frames that nobody has had yet are on the lists by now: whoever wants a run and finds none has put them there.
    fn ready(&self, want: &Lack) -> bool {
        let mut enough = self.runs.iter().skip(usize::from(want.least));
        let is_there = enough.any(|runs| !runs.is_empty());
        let mut over = self.turns >= want.turns;
        if wrong!(WaitsUntilNobodyGives) {
            over = S::memory().frames.gives.load(Relaxed) == 0
        }
        is_there || over
    }
    fn take(&mut self, want: &Lack) -> Option<Found> {
        self.longest(want.least..=want.most)
    }
}
impl<S: Sys> Prompt for FreeFrames<S> {}
impl<S: Sys> FreeFrames<S> {
    /// After so many turns, each CPU that has memory on its list now has given that back. `None` if there is no such CPU.
    ///
    /// Bare: a bit for each CPU, and a count of turns.
    fn turns_for(&mut self, gives: u64) -> Option<u64> {
        if gives == 0 {
            return None;
        }
        if self.turn == 0 {
            self.turn = gives;
            return Some(self.turns + 1);
        }
        // This one may have begun before some of them had anything.
        Some(self.turns + if wrong!(AnyTurnWillDo) { 1 } else { 2 })
    }
    /// This CPU has given all back, and these still have something.
    ///
    /// Bare: one bit for each CPU.
    fn gave_all(&mut self, cpu: u64, gives: u64) {
        if self.turn == 0 {
            return;
        }
        self.turn &= !cpu;
        if self.turn == 0 || wrong!(TheFirstToGiveWillDo) {
            // If nobody has anything, the next turn is over too.
            self.turns += if gives == 0 { 2 } else { 1 };
            self.turn = gives
        }
    }
    /// The longest of these that there is, which is out from now on.
    ///
    /// Bare until #4616: how long a run is, as a power of two.
    fn longest(&mut self, lengths: RangeInclusive<u8>) -> Option<Found> {
        let frames = &S::memory().frames;
        let found = lengths
            .rev()
            .find_map(|n| frames.find(self, n).map(|found| (found, n)))?;
        self.out += 1 << found.1;
        self.runs_out += 1;
        Some(found)
    }
    /// Bare until #4616: how long a run is, as a power of two.
    fn runs(&mut self, n: u8) -> &mut FreeList {
        must(self.runs.get_mut(usize::from(n)), "no run is that long")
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
                turns: 0,
                turn: 0,
                from: PhantomData,
            }),
            gives: AtomicU64::new(0),
            dbg: [const { AtomicU64::new(0) }; 6],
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
    /// Already zeroed. Handed out densely, so that the host can back them with large pages.
    pub fn take<H: MaySleep>(&self, at: &mut At<'_, H>) -> Result<Counted<S>, NoMemory> {
        may_run_out::<S>()?;
        let frame = self.take_run(at, 0)?.into_first();
        S::count(Count::FrameOut);
        Ok(Counted {
            frame,
            from: PhantomData,
        })
    }
    /// 2ⁿ neighbours, already zeroed, aligned to their own size. `NoMemory` if there aren't that many
    /// side by side.
    ///
    /// Bare until #4616: how long a run is, as a power of two.
    pub(crate) fn take_run<H: MaySleep>(
        &self,
        at: &mut At<'_, H>,
        n: u8,
    ) -> Result<Run<S>, NoMemory> {
        self.take_longest(at, n..=n)
    }
    /// The same, for the greatest of these `n` that there is.
    ///
    /// All memory comes from here, so this is the one place where it runs out. That's only so if none is on its way back either:
    /// if a CPU has some on its list, this waits for it ([`Lack`]).
    ///
    /// Bare until #4616: how long a run is, as a power of two.
    fn take_longest<H: MaySleep>(
        &self,
        at: &mut At<'_, H>,
        lengths: RangeInclusive<u8>,
    ) -> Result<Run<S>, NoMemory> {
        if *lengths.end() > LARGEST {
            return Err(NoMemory);
        }
        let lengths2 = lengths.clone();
        let found = self.free.with(at, |free, _| {
            if !S::may_allocate() {
                return Err(None);
            }
            let (least, most) = (*lengths.start(), *lengths.end());
            free.longest(lengths).ok_or_else(|| {
                if wrong!(NobodyWaitsForMemory) {
                    return None;
                }
                let turns = free.turns_for(self.gives.load(Relaxed))?;
                Some(Lack { least, most, turns })
            })
        });
        let waited = matches!(found, Err(Some(_)));
        let found = match found {
            Ok(found) => Some(found),
            Err(None) => None,
            Err(Some(lack)) => S::with_me(|me| self.free.wait_prompt(at, me, lack)).flatten(),
        };
        if found.is_none() {
            let d = self.dbg.each_ref().map(|d| d.load(Relaxed));
            let (o, t, tu) = self.free.with(at, |free, _| (free.out, free.turns, free.turn));
            if !(d[0] & 1 == 1 || waited || o != self.table.len() as u64) {
                panic!("DBG cpu {} waited {waited} overs {} pieces {} buried {} ends {} | out {o} of {} turns {t} turn {tu} gives {} want {:?}", S::A::cpu().id.0, d[0], d[1], d[2], d[3], self.table.len(), self.gives.load(Relaxed), lengths2)
            }
        }
        let ((first, used), n) = found.ok_or(NoMemory)?;
        let run = Run {
            first,
            n,
            from: PhantomData,
        };
        if used {
            let place = S::A::window(first);
            // SAFETY: it was free, and now it's ours.
            unsafe {
                check_poison(place, run.bytes());
                if !wrong!(FrameNotZeroed) {
                    place.write_bytes(0, run.bytes())
                }
            }
        }
        Ok(run)
    }
    /// The run is out from now on. True if somebody may have had it before.
    ///
    /// Bare until #4616: how long a run is, as a power of two.
    fn find(&self, free: &mut FreeFrames<S>, n: u8) -> Option<(Frame, bool)> {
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
    /// Joins the run to its other half, as long as that is free too. Then it is free.
    ///
    /// Bare until #4616: how long a run is, as a power of two.
    fn give(&self, free: &mut FreeFrames<S>, mut first: Frame, mut n: u8) {
        while n < LARGEST {
            let other = Frame(first.0 ^ 1 << n);
            if self.now(other) != Some(Now::Free(n)) {
                break;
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
    /// Bare until #4616: how long a run is, as a power of two.
    fn link(&self, free: &mut FreeFrames<S>, first: Frame, n: u8) {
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
        (0..=LARGEST).any(|n| self.now(run(n)) == Some(Now::Free(n)))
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
        let fits = Now::read(old) == Now::Out && old < Now::FREE - 1;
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

/// Neighbouring frames for bytes on their way between a program and the host.
pub struct Buffer<S: Sys>(Run<S>);
impl<S: Sys> Buffer<S> {
    /// 2ⁿ frames, or fewer if there aren't that many side by side. So this needs only one, however long the machine has
    /// run and whatever pieces its memory is in. But it takes all 2ⁿ if they are there, and leaves nothing for
    /// whoever comes next.
    ///
    /// Bare until #4616: how long a run is, as a power of two.
    pub fn new<H: MaySleep>(at: &mut At<'_, H>, n: u8) -> Result<Buffer<S>, NoMemory> {
        let least = if wrong!(ABufferIsAllOrNothing) { n } else { 0 };
        may_run_out::<S>()?;
        let run = S::memory().frames.take_longest(at, least..=n)?;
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
            let left = |out: u64, back| {
                let left = out.checked_sub(back);
                must(left, "PAGE: more frames came back than were out")
            };
            free.out = left(free.out, 1 << n);
            free.runs_out = left(free.runs_out, 1)
        })
    }
    let errand = Errand {
        next: Cell::new(None),
        run: give_back::<S>,
    };
    let dead = S::A::window(first).cast::<Dead>();
    // SAFETY: the caller's. A frame is aligned, and large enough. `push` doesn't sleep.
    unsafe {
        dead.write(Dead { errand, first, n });
        on_its_way::<S>(dead.cast())
    }
}
/// All memory that comes back goes on this CPU's drain list here: a run, a piece of the heap, or an object, with all that ends
/// with it. A space has nearly all that its program had.
///
/// Whoever finds no memory before the list is empty waits for that. Whoever hears of anything that this CPU does later sees the bit
/// in `gives` too. If one doesn't, it's as if it had come before.
///
/// # Safety
/// As for [`DrainList::push`](carrick_sync::DrainList::push).
pub(crate) unsafe fn on_its_way<S: Sys>(errand: NonNull<Errand>) {
    // SAFETY: the caller's. Nothing here sleeps.
    unsafe {
        S::drain_list(|list| {
            if list.at_the_end(all_is_back::<S>) {
                let gives = &S::memory().frames.gives;
                gives.fetch_or(1 << S::A::cpu().id.0, Relaxed);
            }
            S::memory().frames.dbg[2].fetch_add(1, Relaxed);
            list.push(errand)
        })
    }
}
/// This CPU's list is empty.
fn all_is_back<S: Sys>(at: &mut At<'_, Drain>) {
    if wrong!(NobodySaysThatAllIsBack) {
        return;
    }
    let frames = &S::memory().frames;
    frames.free.with(at, |free, _| {
        let cpu = 1 << S::A::cpu().id.0;
        let gives = frames.gives.fetch_and(!cpu, Relaxed) & !cpu;
        frames.dbg[3].fetch_add(1, Relaxed);
        free.gave_all(cpu, gives)
    })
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
    /// One less has it. If that was the last one, the frame goes back, and `before` that somebody may see to what is in it.
    pub(crate) fn let_go(self, before: impl FnOnce(Frame)) {
        let frame = self.into_frame();
        if S::memory().frames.let_go(frame) {
            before(frame);
            S::count(Count::FrameBack);
            if wrong!(TheLastCountForgetsTheFrame) {
                return;
            }
            // SAFETY: that was the last count.
            unsafe { bury::<S>(frame, 0) }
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
    fn drop(&mut self) {
        // SAFETY: the count goes with this, and nobody uses it again.
        let count = unsafe { Counted::<S>::from_frame(self.frame) };
        count.let_go(|_| ())
    }
}

/// What a page map holds for one page. An image's page is never written, counted or freed.
pub enum PageRef<S: Sys> {
    Ram(Counted<S>),
    Image(Frame),
}

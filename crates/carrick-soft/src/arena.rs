//! The shared code arena (#3710): translated blocks are published into large
//! shared regions instead of one mapping each.
//!
//! **Shape.** A region is [`REGION_BYTES`] of anonymous shared memory (a
//! `memfd`), mapped once, read and execute only, for its whole life. A block
//! takes a slot of whole [`SLOT_QUANTUM`]s in a region. Dropping its
//! [`ArenaCode`] returns the slot for reuse at once (adjacent free slots
//! merge), and a region with no live block is unmapped and its memory handed
//! back to the host; at most one empty region is kept, so a working set that
//! sits on a region boundary does not map and unmap on every block.
//!
//! **What a block has besides its code** lies in regions too ([`CodeArena::place`]), in others that can be written and never
//! run. It could be on the heap. But the heap keeps what it once got from the host, so a guest that fills it with small blocks
//! and then comes with long code would have both (#4592). Here everything counts, by whole regions, and goes back by whole
//! regions. The caller says with each piece how much all of it may be ([`CodeArena::bytes`]).
//!
//! **W^X.** Code bytes reach a region through `pwrite` on its backing
//! descriptor, never through a store. The arena therefore holds no writable
//! mapping of code at all, at any time: not a second alias, and not a
//! transient one. This is stronger than the per-block `mprotect` it replaces
//! (which made each mapping writable while its block was copied in) and
//! stronger than a permanent writable alias (which an arbitrary-write
//! primitive could use to change live code from user mode). Changing arena
//! code takes a system call on a descriptor only this arena holds
//! (`O_CLOEXEC`, never handed out), and no `mprotect` is ever made, so no
//! page is writable and executable through one mapping or through two.
//!
//! **Cost.** Publishing a block is one `pwrite` and, on arm64, the
//! instruction-cache maintenance for its bytes. It edits no mapping, so it
//! sends no TLB shootdown to sibling threads. A region costs one `mmap` when
//! it is created and one `munmap` when it is released.
//!
//! **Host fork.** A region is shared memory, so a child of a host `fork`
//! sees the parent's regions and holds its backing descriptors: it must not
//! publish or drop blocks, or it would write the parent's code. No soft CPU
//! forks the host: a guest `fork` creates no host process.
//!
//! **Reuse is safe because a slot is owned.** A slot is free only once its
//! [`ArenaCode`] has dropped, and whoever may still run a block holds its
//! `ArenaCode` (the block cache entry, or a native link's owner slot). New
//! bytes in a reused slot are published to instruction fetch before their
//! address is returned.

mod buffer;
mod publish;
mod sys;

use crate::budget::HostBytes;
use crate::count::Tally as _;
pub use buffer::{JitCodeBuffer, PublicationWork};
use carrick_wire::wrong;
pub use publish::PublishError;
use publish::publish_instructions;
use std::marker::PhantomData;
use std::ops::{Deref, DerefMut};
use std::os::fd::OwnedFd;
use std::ptr::NonNull;
use std::sync::atomic::{
    AtomicUsize,
    Ordering::{Acquire, Relaxed, Release},
    fence,
};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
pub use sys::MappingCalls;

/// Bytes in one shared region. A block larger than this gets a region of
/// its own, rounded up to [`REGION_GRAIN`].
pub const REGION_BYTES: usize = 2 << 20;
/// The same for what isn't code. There is less of it.
pub const DATA_REGION_BYTES: usize = 512 << 10;
/// Slot size and alignment: a host cache line, so two blocks never share one.
pub const SLOT_QUANTUM: usize = 64;
/// Size grain of an oversized block's own region: a multiple of every host
/// page size this crate publishes on (4, 16 and 64 KiB).
pub const REGION_GRAIN: usize = 64 << 10;
/// The largest block the arena takes.
pub const MAX_BLOCK_BYTES: usize = 1 << 30;

/// Why a block was not published. No slot is taken in any case; a region
/// mapped for the attempt stays as the arena's one empty region.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArenaError {
    /// No bytes, or more than [`MAX_BLOCK_BYTES`].
    Size,
    /// The host refused a region (no anonymous executable shared memory on
    /// this host, or it is out of memory or address space).
    Allocate,
    /// The caller allows no more memory. There will be room when other blocks have gone.
    Full,
    /// The bytes could not be written, or this host has no instruction
    /// publication (`PublishError::UnsupportedHost`).
    Publish,
}

/// What the arena holds now.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ArenaCensus {
    /// Regions mapped, the kept empty one included.
    pub regions: usize,
    /// Bytes mapped executable: what the arena holds of the host's address
    /// space for code, and the bound on what it holds of its memory.
    pub mapped_bytes: usize,
    /// High-water mark of `mapped_bytes`.
    pub peak_mapped_bytes: usize,
    /// Bytes mapped for what isn't code. Those regions aren't in the other numbers.
    pub data_bytes: usize,
    /// Bytes in live slots.
    pub live_bytes: usize,
    /// Live blocks.
    pub live_blocks: usize,
    /// Regions created over the arena's life (one `mmap` each).
    pub regions_created: u64,
    /// Regions released over the arena's life (one `munmap` each).
    pub regions_released: u64,
}

/// What a region is for. No region is for both.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum For {
    /// It can run, and nobody can write it but through `Region::backing`.
    Code,
    /// It can be written, and never runs.
    Data,
}

impl For {
    /// How large a region is, if nothing larger has to fit in.
    const fn region(self) -> usize {
        match self {
            For::Code => REGION_BYTES,
            For::Data => DATA_REGION_BYTES,
        }
    }
}

struct Region {
    start: NonNull<u8>,
    size: usize,
    /// Only code has this.
    backing: Option<OwnedFd>,
    live: usize,
    /// A bit for each quantum: somebody has it.
    taken: Box<[u64]>,
    /// No hole is longer than so many quanta. So nobody looks again where nothing was found.
    longest: usize,
    calls: Arc<sys::Counter>,
}

impl Region {
    fn new(kind: For, size: usize, calls: &Arc<sys::Counter>) -> Option<Self> {
        let backing = match kind {
            For::Code => Some(backing::create(size)?),
            For::Data => None,
        };
        let start = match &backing {
            Some(backing) => backing::map_executable(calls, backing, size)?,
            None => backing::map_writable(calls, size)?,
        };
        Some(Self {
            start,
            size,
            backing,
            live: 0,
            taken: vec![0; Self::words(size)].into_boxed_slice(),
            longest: size / SLOT_QUANTUM,
            calls: Arc::clone(calls),
        })
    }
    fn is_for(&self, kind: For) -> bool {
        self.backing.is_some() == (kind == For::Code)
    }
    const fn words(size: usize) -> usize {
        (size / SLOT_QUANTUM).div_ceil(64)
    }
    /// What a region of `size` bytes takes of the host's memory, with what the arena knows about it.
    const fn bytes(size: usize) -> HostBytes {
        HostBytes::new(size).plus(HostBytes::piece(
            Self::words(size).strict_mul(size_of::<u64>()),
        ))
    }

    /// The first quantum from `from` on that somebody has, or that nobody has. The end, if there is none.
    fn next(&self, from: usize, somebody: bool) -> usize {
        let end = self.size / SLOT_QUANTUM;
        let mut wanted = u64::MAX << (from % 64);
        for (word, &taken) in self.taken.iter().enumerate().skip(from / 64) {
            wanted &= if somebody { taken } else { !taken };
            if wanted != 0 {
                let bit = wanted.trailing_zeros() as usize;
                return end.min(word.strict_mul(64).strict_add(bit));
            }
            wanted = u64::MAX;
        }
        end
    }
    fn turn(&mut self, first: usize, quanta: usize) {
        for at in (first..).take(quanta) {
            self.taken[at / 64] ^= 1 << (at % 64);
        }
    }
    /// The first hole that is long enough.
    fn take(&mut self, quanta: usize) -> Option<usize> {
        if quanta > self.longest {
            return None;
        }
        let (mut from, mut longest) = (0, 0);
        loop {
            let first = self.next(from, false);
            let end = self.next(first, true);
            let hole = end.strict_sub(first);
            if hole >= quanta {
                self.turn(first, quanta);
                self.live = self.live.strict_add(1);
                return Some(first.strict_mul(SLOT_QUANTUM));
            }
            if first == end {
                self.longest = longest;
                return None;
            }
            longest = longest.max(hole);
            from = end;
        }
    }
    /// Where in the region this is.
    fn offset(&self, at: NonNull<u8>) -> usize {
        at.addr().get().strict_sub(self.start.addr().get())
    }
    fn give_back(&mut self, offset: usize, len: usize) {
        self.turn(offset / SLOT_QUANTUM, len / SLOT_QUANTUM);
        self.live = self.live.strict_sub(1);
        self.longest = self.size / SLOT_QUANTUM;
    }
}

impl Drop for Region {
    fn drop(&mut self) {
        // SAFETY: `start` and `size` are this region's own mapping, and no
        // `ArenaCode` points into it: a region is dropped only with no live
        // slot.
        unsafe { sys::munmap(&self.calls, self.start.as_ptr(), self.size) };
    }
}

#[derive(Default)]
struct Inner {
    regions: Vec<Option<Region>>,
    /// What all of them take.
    bytes: HostBytes,
    census: ArenaCensus,
    /// For code, and for everything else.
    calls: [Arc<sys::Counter>; 2],
    /// What a test wants to fail next.
    #[cfg(test)]
    refuse: Option<ArenaError>,
}

// SAFETY: a region's pointer is to its own mapping, which lives until the region drops. Code is never written through it, and
// a piece of data belongs to its `Placed`. All bookkeeping is behind the arena's mutex.
unsafe impl Send for Inner {}

impl Inner {
    fn region(&mut self, id: usize) -> Option<&mut Region> {
        self.regions.get_mut(id)?.as_mut()
    }

    /// All that the arena takes of the host's memory, with a new region of so many bytes.
    fn bytes(&self, new: Option<usize>) -> HostBytes {
        let another = new.is_some() && self.regions.iter().all(Option::is_some);
        let places = self.regions.len().strict_add(usize::from(another));
        self.bytes
            .plus(new.map_or(HostBytes::default(), Region::bytes))
            .plus(HostBytes::piece(
                places.strict_mul(size_of::<Option<Region>>()),
            ))
    }

    /// Takes a slot for so many bytes: the region, and where in it. The arena takes no more than `most` then.
    fn allocate(
        &mut self,
        kind: For,
        need: usize,
        most: HostBytes,
    ) -> Result<(usize, usize), ArenaError> {
        // The caller may have less room than the last time.
        self.make_room(None, most)?;
        let quanta = need / SLOT_QUANTUM;
        for (id, region) in self.regions.iter_mut().enumerate() {
            if let Some(region) = region.as_mut().filter(|region| region.is_for(kind))
                && let Some(offset) = region.take(quanta)
            {
                return Ok((id, offset));
            }
        }
        let size = need
            .checked_next_multiple_of(REGION_GRAIN)
            .ok_or(ArenaError::Size)?
            .max(kind.region());
        self.make_room(Some(size), most)?;
        #[cfg(test)]
        if self.refuse == Some(ArenaError::Allocate) {
            return Err(ArenaError::Allocate);
        }
        let mut region =
            Region::new(kind, size, &self.calls[kind as usize]).ok_or(ArenaError::Allocate)?;
        let offset = region.take(quanta).ok_or(ArenaError::Size)?;
        let id = match self.regions.iter().position(Option::is_none) {
            Some(id) => id,
            None => {
                let id = self.regions.len();
                self.regions.reserve_exact(1);
                self.regions.push(None);
                id
            }
        };
        self.regions[id] = Some(region);
        if !(wrong!(DataCountsNothing) && kind == For::Data) {
            self.bytes = self.bytes.plus(Region::bytes(size));
        }
        let census = &mut self.census;
        match kind {
            For::Code => {
                census.regions = census.regions.strict_add(1);
                census.regions_created.up(1);
                census.mapped_bytes = census.mapped_bytes.strict_add(size);
                census.peak_mapped_bytes = census.peak_mapped_bytes.max(census.mapped_bytes);
            }
            For::Data => census.data_bytes = census.data_bytes.strict_add(size),
        }
        Ok((id, offset))
    }

    /// Room for a new region. Those that are kept empty for later go first.
    fn make_room(&mut self, new: Option<usize>, most: HostBytes) -> Result<(), ArenaError> {
        while self.bytes(new) > most {
            let empty = |region: &Option<Region>| region.as_ref().is_some_and(|r| r.live == 0);
            let id = self.regions.iter().position(empty);
            self.unmap(id.ok_or(ArenaError::Full)?);
        }
        Ok(())
    }

    fn release(&mut self, id: usize, start: NonNull<u8>, len: usize) {
        let Some(region) = self.region(id) else {
            return;
        };
        region.give_back(region.offset(start), len);
        if region.live > 0 {
            return;
        }
        let kind = if region.is_for(For::Code) {
            For::Code
        } else {
            For::Data
        };
        let ordinary = region.size == kind.region();
        let another_is_empty = self.regions.iter().enumerate().any(|(other, region)| {
            let empty = |r: &Region| r.is_for(kind) && r.live == 0;
            other != id && region.as_ref().is_some_and(empty)
        });
        // Keep one ordinary empty region of each kind; hand every other one back.
        if another_is_empty || !ordinary {
            self.unmap(id);
        }
    }

    fn unmap(&mut self, id: usize) {
        if let Some(region) = self.regions[id].take() {
            self.bytes = self.bytes.less(Region::bytes(region.size));
            let census = &mut self.census;
            if region.is_for(For::Code) {
                census.regions = census.regions.strict_sub(1);
                census.regions_released.up(1);
                census.mapped_bytes = census.mapped_bytes.strict_sub(region.size);
            } else {
                census.data_bytes = census.data_bytes.strict_sub(region.size);
            }
        }
    }
}

/// A soft CPU's executable memory for translated blocks. Cloning shares the
/// arena.
#[derive(Clone, Default)]
pub struct CodeArena {
    inner: Arc<Mutex<Inner>>,
}

fn bookkeeping(inner: &Mutex<Inner>) -> MutexGuard<'_, Inner> {
    // The bookkeeping is updated only after each step that can fail, so a
    // panic elsewhere while the lock was held leaves it consistent.
    inner.lock().unwrap_or_else(PoisonError::into_inner)
}

impl CodeArena {
    /// An empty arena. It maps nothing until the first block is published.
    pub fn new() -> Self {
        Self::default()
    }

    /// Publish `bytes` and return the block's owner. Its
    /// [`entry`](ArenaCode::entry) is executable and stays unchanged until
    /// the owner drops. On an error no slot is taken.
    pub fn publish(&self, bytes: &[u8]) -> Result<ArenaCode, ArenaError> {
        self.publish_within(bytes, HostBytes::UNBOUNDED)
    }

    /// As [`publish`](Self::publish), but only if [`bytes`](Self::bytes) isn't more than `most` then.
    pub fn publish_within(&self, bytes: &[u8], most: HostBytes) -> Result<ArenaCode, ArenaError> {
        let code = self.slot(For::Code, bytes.len(), most)?;
        let mut inner = bookkeeping(&self.inner);
        #[cfg(test)]
        if inner.refuse == Some(ArenaError::Publish) {
            return Err(ArenaError::Publish);
        }
        let written = inner.region(code.region).and_then(|region| {
            backing::put(region.backing.as_ref()?, bytes, region.offset(code.start))?;
            publish_instructions(code.start.as_ptr(), bytes.len()).ok()
        });
        drop(inner);
        written.map(|()| code).ok_or(ArenaError::Publish)
    }

    /// Room for a `T` that isn't code, under the same condition.
    pub fn room<T>(&self, most: HostBytes) -> Result<Room<T>, ArenaError> {
        const { assert!(align_of::<T>() <= SLOT_QUANTUM) };
        let slot = self.slot(For::Data, size_of::<T>(), most)?;
        Ok(Room(slot, PhantomData))
    }

    /// A copy of `values` in the arena's memory for what isn't code, under the same condition.
    pub fn place<T: Copy>(&self, values: &[T], most: HostBytes) -> Result<Placed<[T]>, ArenaError> {
        const { assert!(align_of::<T>() <= SLOT_QUANTUM) };
        // Even no values at all get a slot, so that there is something to own.
        let slot = self.slot(For::Data, size_of_val(values).max(1), most)?;
        let start = slot.start.cast::<T>();
        // SAFETY: the slot is new, so nobody else has it. It's as large as the values, and starts at a quantum, which is
        // enough for a `T`.
        unsafe { start.copy_from_nonoverlapping(NonNull::from(values).cast(), values.len()) };
        Ok(Placed {
            value: NonNull::slice_from_raw_parts(start, values.len()),
            slot,
        })
    }

    /// Room for a `T` that several may hold, under the same condition.
    pub fn room_to_hold<T>(&self, most: HostBytes) -> Result<RoomToHold<T>, ArenaError> {
        self.room(most).map(RoomToHold)
    }

    fn slot(&self, kind: For, bytes: usize, most: HostBytes) -> Result<ArenaCode, ArenaError> {
        if bytes == 0 || bytes > MAX_BLOCK_BYTES {
            return Err(ArenaError::Size);
        }
        let len = bytes.checked_next_multiple_of(SLOT_QUANTUM);
        let len = len.ok_or(ArenaError::Size)?;
        let mut inner = bookkeeping(&self.inner);
        let (region, offset) = inner.allocate(kind, len, most)?;
        let start = inner.region(region).ok_or(ArenaError::Allocate)?.start;
        if kind == For::Code {
            let census = &mut inner.census;
            census.live_blocks = census.live_blocks.strict_add(1);
            census.live_bytes = census.live_bytes.strict_add(len);
        }
        Ok(ArenaCode {
            arena: Arc::clone(&self.inner),
            // SAFETY: the slot lies inside the region's mapping.
            start: unsafe { start.add(offset) },
            region,
            len,
        })
    }

    pub fn census(&self) -> ArenaCensus {
        bookkeeping(&self.inner).census
    }

    /// All that the arena takes of the host's memory now: its regions, and what it knows about them.
    pub fn bytes(&self) -> HostBytes {
        bookkeeping(&self.inner).bytes(None)
    }

    /// What this arena has asked the host to map and unmap for code.
    pub fn mapping_calls(&self) -> MappingCalls {
        bookkeeping(&self.inner).calls[For::Code as usize].now()
    }

    /// The same for everything else.
    pub fn data_mapping_calls(&self) -> MappingCalls {
        bookkeeping(&self.inner).calls[For::Data as usize].now()
    }

    /// The `[start, end)` host address range of every region with code.
    pub fn region_spans(&self) -> Vec<(usize, usize)> {
        bookkeeping(&self.inner)
            .regions
            .iter()
            .flatten()
            .filter(|region| region.is_for(For::Code))
            .map(|region| {
                let start = region.start.as_ptr() as usize;
                (start, start.strict_add(region.size))
            })
            .collect()
    }
}

/// One published block: the owner of its slot. Dropping it returns the slot
/// to the arena, so nothing may run the block afterwards.
///
/// Only [`CodeArena::publish`] makes one, and it cannot be duplicated: a
/// second owner could free a slot that is still running.
/// ```compile_fail,E0509
/// fn forge(code: carrick_soft::arena::ArenaCode, arena: carrick_soft::arena::CodeArena) {
///     let _ = carrick_soft::arena::ArenaCode { start: std::ptr::NonNull::dangling(), ..code };
/// }
/// ```
/// ```compile_fail,E0308
/// fn duplicate(code: &carrick_soft::arena::ArenaCode) {
///     let _: carrick_soft::arena::ArenaCode = code.clone();
/// }
/// ```
pub struct ArenaCode {
    arena: Arc<Mutex<Inner>>,
    start: NonNull<u8>,
    region: usize,
    len: usize,
}

// SAFETY: the block's bytes are immutable for the owner's life and the
// bookkeeping it reaches on drop is behind the arena's mutex.
unsafe impl Send for ArenaCode {}
// SAFETY: as above; a shared reference only reads the entry address and size.
unsafe impl Sync for ArenaCode {}

impl ArenaCode {
    /// The block's executable host address.
    pub fn entry(&self) -> u64 {
        self.start.as_ptr() as u64
    }

    /// Bytes of the arena this block holds: its length rounded up to
    /// [`SLOT_QUANTUM`]. This is its residency footprint.
    pub fn slot_bytes(&self) -> usize {
        self.len
    }
}

impl Drop for ArenaCode {
    fn drop(&mut self) {
        let mut inner = bookkeeping(&self.arena);
        if inner
            .region(self.region)
            .is_some_and(|r| r.is_for(For::Code))
        {
            let census = &mut inner.census;
            census.live_blocks = census.live_blocks.strict_sub(1);
            census.live_bytes = census.live_bytes.strict_sub(self.len);
        }
        inner.release(self.region, self.start, self.len);
    }
}

/// Room for a `T` in an arena.
pub struct Room<T>(ArenaCode, PhantomData<T>);

impl<T> Room<T> {
    pub fn put(self, value: T) -> Placed<T> {
        let place = self.0.start.cast::<T>();
        // SAFETY: the slot is new, so nobody else has it. `CodeArena::room` has made it large enough, and it starts at a
        // quantum, which is enough for a `T`.
        unsafe { place.write(value) };
        Placed {
            value: place,
            slot: self.0,
        }
    }
}

/// Something that isn't code, in an arena. It's the only owner, as a `Box` is.
pub struct Placed<T: ?Sized> {
    value: NonNull<T>,
    /// It goes back after the value has gone.
    slot: ArenaCode,
}

impl<T: ?Sized> Placed<T> {
    /// Bytes of the arena that it holds.
    pub fn slot_bytes(this: &Placed<T>) -> usize {
        this.slot.len
    }
}

impl<T: ?Sized> Deref for Placed<T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: the value is there until `self` drops, and only `self` leads to it.
        unsafe { self.value.as_ref() }
    }
}

impl<T: ?Sized> DerefMut for Placed<T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: as above, and nobody else has `self` now.
        unsafe { self.value.as_mut() }
    }
}

impl<T: ?Sized> Drop for Placed<T> {
    fn drop(&mut self) {
        // SAFETY: as above, and nobody will ask for the value again.
        unsafe { self.value.drop_in_place() };
    }
}

// SAFETY: it owns its value, as a `Box` does, and the slot may go anywhere.
unsafe impl<T: ?Sized + Send> Send for Placed<T> {}
// SAFETY: as above.
unsafe impl<T: ?Sized + Sync> Sync for Placed<T> {}

struct Counted<T> {
    holders: AtomicUsize,
    value: T,
    slot: ArenaCode,
}

/// Room for a `T` that several may hold.
pub struct RoomToHold<T>(Room<Counted<T>>);

impl<T> RoomToHold<T> {
    pub fn put(self, value: T) -> Held<T> {
        let Room(slot, _) = self.0;
        let place = slot.start.cast::<Counted<T>>();
        let counted = Counted {
            holders: AtomicUsize::new(1),
            value,
            slot,
        };
        // SAFETY: the slot is new, so nobody else has it. `CodeArena::room` has made it large enough, and it starts at a
        // quantum, which is enough for it.
        unsafe { place.write(counted) };
        Held(place)
    }
}

/// Something in an arena that isn't code, and that several may hold, as an `Arc` lets them. The last one gives it back.
pub struct Held<T>(NonNull<Counted<T>>);

impl<T> Held<T> {
    /// Bytes of the arena that it takes, however many hold it.
    pub fn slot_bytes(this: &Held<T>) -> usize {
        this.counted().slot.len
    }
    /// Whether both are the same thing, and not only equal.
    pub fn is(this: &Held<T>, other: &Held<T>) -> bool {
        this.0 == other.0
    }
    fn counted(&self) -> &Counted<T> {
        // SAFETY: it's there until the last holder drops, and `self` is one.
        unsafe { self.0.as_ref() }
    }
}

impl<T> Clone for Held<T> {
    fn clone(&self) -> Held<T> {
        // Whoever has one may make another one, so nothing has to be ordered.
        self.counted().holders.fetch_add(1, Relaxed);
        Held(self.0)
    }
}

impl<T> Deref for Held<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.counted().value
    }
}

impl<T> Drop for Held<T> {
    fn drop(&mut self) {
        // `Release` and then `Acquire`: what the others did with it comes before its end.
        if self.counted().holders.fetch_sub(1, Release) != 1 {
            return;
        }
        fence(Acquire);
        // SAFETY: this was the last holder, so nobody will look there again. The slot goes back after the value has gone.
        let Counted { value, slot, .. } = unsafe { self.0.read() };
        drop(value);
        drop(slot);
    }
}

// SAFETY: as for an `Arc`: whoever holds it can look at the value, and the last one drops it.
unsafe impl<T: Send + Sync> Send for Held<T> {}
// SAFETY: as above.
unsafe impl<T: Send + Sync> Sync for Held<T> {}

/// The host leaf: anonymous shared memory that can be mapped executable and
/// written through its descriptor.
mod backing {
    use super::sys;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::ptr::NonNull;

    pub(super) fn create(size: usize) -> Option<OwnedFd> {
        let name = c"carrick-jit";
        // Linux 6.3 added MFD_EXEC and the vm.memfd_noexec sysctl, under
        // which a memfd created without the flag cannot be mapped
        // executable. Older kernels refuse the flag with EINVAL.
        let fd = {
            const MFD_EXEC: libc::c_uint = 0x10;
            // SAFETY: a valid NUL-terminated name and flags.
            let fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC | MFD_EXEC) };
            if fd < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL) {
                // SAFETY: as above.
                unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) }
            } else {
                fd
            }
        };
        if fd < 0 {
            return None;
        }
        // SAFETY: `fd` is a descriptor this call just created and owns.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let len = libc::off_t::try_from(size).ok()?;
        // SAFETY: `fd` is a live descriptor.
        (unsafe { libc::ftruncate(fd.as_raw_fd(), len) } == 0).then_some(fd)
    }

    /// The region's only mapping: shared, readable and executable, never
    /// writable.
    pub(super) fn map_executable(
        calls: &sys::Counter,
        backing: &OwnedFd,
        size: usize,
    ) -> Option<NonNull<u8>> {
        // SAFETY: a new shared mapping of this arena's own descriptor at a
        // kernel-chosen address.
        unsafe {
            sys::mmap(
                calls,
                size,
                libc::PROT_READ | libc::PROT_EXEC,
                libc::MAP_SHARED,
                backing.as_raw_fd(),
            )
        }
    }

    /// Memory of this process alone, for what isn't code.
    pub(super) fn map_writable(calls: &sys::Counter, size: usize) -> Option<NonNull<u8>> {
        // SAFETY: a new private mapping at a kernel-chosen address.
        unsafe {
            sys::mmap(
                calls,
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
            )
        }
    }

    pub(super) fn put(backing: &OwnedFd, bytes: &[u8], offset: usize) -> Option<()> {
        let mut done = 0;
        while done < bytes.len() {
            let at = libc::off_t::try_from(offset.checked_add(done)?).ok()?;
            let rest = &bytes[done..];
            // SAFETY: `rest` is a live buffer of `rest.len()` bytes.
            let wrote =
                unsafe { libc::pwrite(backing.as_raw_fd(), rest.as_ptr().cast(), rest.len(), at) };
            match usize::try_from(wrote) {
                Ok(0) => return None,
                Ok(wrote) => done = done.strict_add(wrote),
                Err(_)
                    if std::io::Error::last_os_error().kind()
                        == std::io::ErrorKind::Interrupted => {}
                Err(_) => return None,
            }
        }
        Some(())
    }
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::little_endian_bytes,
        reason = "machine code, as the assembler writes it"
    )]
    use super::*;

    /// A host function returning `value`: the arena's blocks are run, not
    /// only read back.
    fn returning(value: u16) -> Vec<u8> {
        if cfg!(target_arch = "x86_64") {
            // mov eax, imm32; ret
            let mut code = vec![0xb8];
            code.extend_from_slice(&u32::from(value).to_le_bytes());
            code.push(0xc3);
            code
        } else {
            // MOVZ W0, #imm16 (C6.2.193); RET (C6.2.219).
            let mut code = (0x5280_0000u32 | (u32::from(value) << 5))
                .to_le_bytes()
                .to_vec();
            code.extend_from_slice(&0xd65f_03c0u32.to_le_bytes());
            code
        }
    }

    fn call(code: &ArenaCode) -> u32 {
        // SAFETY: `code` is a live published C function taking no arguments
        // and returning a 32-bit value; its owner outlives the call.
        let f =
            unsafe { std::mem::transmute::<usize, extern "C" fn() -> u32>(code.entry() as usize) };
        f()
    }

    /// The backing object of each of `arena`'s regions, by inode: what names
    /// a region in the host's table whatever address it is mapped at. An
    /// address does not: a region unmapped here can have its range taken by
    /// another test's region at once.
    fn region_objects(arena: &CodeArena) -> Vec<u64> {
        use std::os::fd::AsRawFd;
        bookkeeping(&arena.inner)
            .regions
            .iter()
            .flatten()
            .map(|region| {
                // SAFETY: an all-zero `stat` is a valid value to overwrite.
                let mut stat: libc::stat = unsafe { std::mem::zeroed() };
                // SAFETY: a live descriptor and a writable `stat`.
                let said =
                    unsafe { libc::fstat(region.backing.as_ref().unwrap().as_raw_fd(), &mut stat) };
                assert_eq!(said, 0);
                stat.st_ino
            })
            .collect()
    }

    /// The inode of every arena backing object mapped in this process.
    fn mapped_objects() -> Vec<u64> {
        std::fs::read_to_string("/proc/self/maps")
            .unwrap()
            .lines()
            .filter(|line| line.contains("memfd:carrick-jit"))
            .map(|line| line.split_whitespace().nth(4).unwrap().parse().unwrap())
            .collect()
    }

    /// `(start, end, perms)` of every mapping of an arena backing object in
    /// this process, from the host's own table.
    fn arena_mappings() -> Vec<(usize, usize, String)> {
        std::fs::read_to_string("/proc/self/maps")
            .unwrap()
            .lines()
            .filter(|line| line.contains("memfd:carrick-jit"))
            .map(|line| {
                let mut fields = line.split_whitespace();
                let (start, end) = fields.next().unwrap().split_once('-').unwrap();
                (
                    usize::from_str_radix(start, 16).unwrap(),
                    usize::from_str_radix(end, 16).unwrap(),
                    fields.next().unwrap().to_string(),
                )
            })
            .collect()
    }

    /// W^X, read from the host: every mapping of a region is `r-x`, shared,
    /// and there is exactly one per region (no writable alias), before and
    /// after blocks are published, replaced and run. No call changed a
    /// protection.
    #[test]
    fn a_region_is_never_mapped_writable() {
        let arena = CodeArena::new();
        let before = arena.mapping_calls();
        let first = arena.publish(&returning(0x1234)).unwrap();
        assert_eq!(call(&first), 0x1234);
        let spans = arena.region_spans();
        assert_eq!(spans.len(), 1);
        let ours = |maps: Vec<(usize, usize, String)>| -> Vec<_> {
            maps.into_iter()
                .filter(|&(start, end, _)| start < spans[0].1 && end > spans[0].0)
                .collect()
        };
        assert_eq!(
            ours(arena_mappings()),
            [(spans[0].0, spans[0].1, "r-xs".to_string())]
        );
        // Every mapping of any arena object in the process, this one's
        // included: none is writable.
        assert!(
            arena_mappings().iter().all(|(_, _, perms)| perms == "r-xs"),
            "{:?}",
            arena_mappings()
        );
        drop(first);
        let second = arena.publish(&returning(0xbeef)).unwrap();
        assert_eq!(call(&second), 0xbeef);
        assert_eq!(
            ours(arena_mappings()),
            [(spans[0].0, spans[0].1, "r-xs".to_string())]
        );
        let calls = arena.mapping_calls().since(before);
        assert_eq!((calls.mmap, calls.mprotect, calls.munmap), (1, 0, 0));
    }

    /// A dropped block's slot is reused at once, and the new owner's entry
    /// runs the new bytes, never the old block's.
    #[test]
    fn a_reused_slot_runs_the_new_block() {
        let arena = CodeArena::new();
        let keep = arena.publish(&returning(1)).unwrap();
        let old = arena.publish(&returning(0x1111)).unwrap();
        let old_entry = old.entry();
        assert_eq!(call(&old), 0x1111);
        drop(old);
        let new = arena.publish(&returning(0x2222)).unwrap();
        assert_eq!(new.entry(), old_entry);
        assert_eq!(call(&new), 0x2222);
        assert_eq!(call(&keep), 1);
        assert_eq!(new.entry() - keep.entry(), SLOT_QUANTUM as u64);
    }

    /// Freed neighbours merge: in a full region, two adjacent one-quantum
    /// slots serve one two-quantum block (no second region is mapped), below
    /// a block that stays live and unchanged.
    #[test]
    fn freed_neighbours_merge_under_a_live_block() {
        let arena = CodeArena::new();
        let a = arena.publish(&returning(0xa)).unwrap();
        let b = arena.publish(&returning(0xb)).unwrap();
        let c = arena.publish(&returning(0xc)).unwrap();
        // Fill the rest of the region: only freed slots can serve what follows.
        let filler = arena
            .publish(&vec![0xc3u8; REGION_BYTES - 3 * SLOT_QUANTUM])
            .unwrap();
        let base = a.entry();
        drop(b);
        drop(a);
        let mut wide = returning(0xd);
        wide.resize(SLOT_QUANTUM + 1, 0);
        let d = arena.publish(&wide).unwrap();
        assert_eq!(d.slot_bytes(), 2 * SLOT_QUANTUM);
        assert_eq!(d.entry(), base);
        assert_eq!((call(&d), call(&c)), (0xd, 0xc));
        let census = arena.census();
        assert_eq!(
            (census.live_blocks, census.live_bytes, census.regions),
            (3, REGION_BYTES, 1)
        );
        drop(filler);
    }

    /// Eviction returns memory: three regions' worth of blocks, dropped,
    /// leave one empty region mapped; the other two are unmapped (gone from
    /// the host's table) with one `munmap` each. An oversized block's own
    /// region goes back when the block does.
    #[test]
    fn empty_regions_are_unmapped() {
        let arena = CodeArena::new();
        let block = vec![0xc3u8; 64 << 10];
        let per_region = REGION_BYTES / block.len();
        let before = arena.mapping_calls();
        let mut blocks: Vec<_> = (0..3 * per_region)
            .map(|_| arena.publish(&block).unwrap())
            .collect();
        let full = arena.census();
        assert_eq!(
            (full.regions, full.mapped_bytes, full.live_bytes),
            (3, 3 * REGION_BYTES, 3 * REGION_BYTES)
        );
        let objects = region_objects(&arena);
        assert_eq!(objects.len(), 3);
        // One region's blocks go: with no other empty region, it is kept.
        blocks.drain(..per_region);
        assert_eq!(arena.census().regions, 3);
        blocks.clear();
        let after = arena.census();
        assert_eq!(
            (
                after.regions,
                after.mapped_bytes,
                after.live_bytes,
                after.live_blocks
            ),
            (1, REGION_BYTES, 0, 0)
        );
        assert_eq!((after.regions_created, after.regions_released), (3, 2));
        assert_eq!(after.peak_mapped_bytes, 3 * REGION_BYTES);
        let mapped = mapped_objects();
        let still: Vec<_> = objects
            .iter()
            .filter(|object| mapped.contains(object))
            .collect();
        assert_eq!(still.len(), 1, "{still:?}");
        let calls = arena.mapping_calls().since(before);
        assert_eq!((calls.mmap, calls.mprotect, calls.munmap), (3, 0, 2));

        let huge = arena.publish(&vec![0xc3u8; REGION_BYTES + 1]).unwrap();
        assert_eq!(arena.census().mapped_bytes, 2 * REGION_BYTES + REGION_GRAIN);
        drop(huge);
        assert_eq!(arena.census().mapped_bytes, REGION_BYTES);
        // The last handle unmaps the kept region too.
        let last = region_objects(&arena);
        assert_eq!(last.len(), 1);
        drop(arena);
        assert!(!mapped_objects().contains(&last[0]));
    }

    /// A block keeps its region mapped after every `CodeArena` handle is
    /// gone, and still runs.
    #[test]
    fn a_block_outlives_the_arena_handle() {
        let arena = CodeArena::new();
        let code = arena.publish(&returning(0x77)).unwrap();
        drop(arena);
        assert_eq!(call(&code), 0x77);
    }

    /// With a limit, the arena takes no more of the host's memory than that. If there is no room, it says so, and has taken
    /// nothing. A block that goes makes room for another one as large.
    #[test]
    fn a_limit_holds() {
        let arena = CodeArena::new();
        let block = vec![0xcc; REGION_BYTES / 8];
        // As much as two regions of blocks take, and not a byte more.
        let most = {
            let arena = CodeArena::new();
            let _blocks: Vec<_> = (0..16).map(|_| arena.publish(&block).unwrap()).collect();
            arena.bytes()
        };
        let mut blocks: Vec<_> = (0..16)
            .map(|_| arena.publish_within(&block, most).unwrap())
            .collect();
        let full = arena.census();
        assert_eq!((full.regions, full.live_blocks), (2, 16));
        assert_eq!(arena.bytes(), most);
        let another = arena.publish_within(&block, most).err();
        assert_eq!(another, Some(ArenaError::Full));
        assert_eq!(arena.place(&[1_u8], most).err(), Some(ArenaError::Full));
        assert_eq!(arena.census(), full);
        blocks.swap_remove(5);
        blocks.push(arena.publish_within(&block, most).unwrap());
        assert_eq!(arena.census(), full);

        // The limit may come down. Then even a hole is no room, until a region has gone. The arena doesn't keep an empty one
        // then, and it makes no difference whether it was for code.
        let less = most.less(HostBytes::new(REGION_BYTES));
        blocks.sort_by_key(ArenaCode::entry);
        blocks.pop();
        let another = arena.publish_within(&block, less).err();
        assert_eq!(another, Some(ArenaError::Full));
        blocks.truncate(8);
        assert_eq!(arena.census().regions, 2);
        let number = arena.place(&[1_u8], most).unwrap();
        assert_eq!(arena.census().regions, 1);
        drop(number);
        blocks.pop();
        assert!(arena.census().data_bytes > 0);
        blocks.push(arena.publish_within(&block, less).unwrap());
        assert_eq!((arena.census().regions, arena.census().data_bytes), (1, 0));
        assert!(arena.bytes() <= less);
    }

    /// Slots of all lengths come and go. No two of them may overlap, and one that fits into a hole must find it. The arena is
    /// compared with a plain list of who has which quantum.
    #[test]
    fn no_two_slots_overlap() {
        let arena = CodeArena::new();
        let quanta = DATA_REGION_BYTES / SLOT_QUANTUM;
        let first = arena.place(&[0_u8], HostBytes::UNBOUNDED).unwrap();
        let start = first.as_ptr().addr();
        // One region, and nothing more.
        let most = arena.bytes();
        let mut who = vec![0_u32; quanta];
        who[0] = u32::MAX;
        let mut slots: Vec<(u32, Placed<[u32]>)> = Vec::new();
        let mut random = 1_u64;
        let (mut found, mut full) = (0, 0);
        for name in 1..20_000 {
            random = random
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            let some = (random >> 33) as usize;
            if some % 5 < 2 && !slots.is_empty() {
                let (name, slot) = slots.swap_remove(some / 5 % slots.len());
                assert!(slot.iter().all(|&word| word == name));
                who.iter_mut()
                    .filter(|who| **who == name)
                    .for_each(|who| *who = 0);
                continue;
            }
            // Mostly short ones, and now and then up to 256 quanta.
            let words = 1 + some / 5 % (16 << (some / 64 % 9));
            let need = (words * 4).div_ceil(SLOT_QUANTUM);
            let hole = who
                .windows(need)
                .position(|hole| hole.iter().all(|&who| who == 0));
            match arena.place(&vec![name; words], most) {
                Ok(slot) => {
                    let at = (slot.as_ptr().addr() - start) / SLOT_QUANTUM;
                    assert_eq!(Some(at), hole, "slot {name}, of {need} quanta");
                    who[at..at + need].fill(name);
                    slots.push((name, slot));
                    found += 1;
                }
                Err(refused) => {
                    assert_eq!((refused, hole), (ArenaError::Full, None));
                    full += 1;
                }
            }
        }
        assert!(
            found > 5_000 && full > 100,
            "{found} found room, {full} didn't"
        );
    }

    /// What isn't code can't run, and what is code can't be written. A value in the arena ends when its owner does.
    #[test]
    fn data_has_its_own_regions() {
        let arena = CodeArena::new();
        let code = arena.publish(&returning(0x99)).unwrap();
        let owner = Arc::new(5);
        let room = arena.room::<(Arc<i32>, u8)>(HostBytes::UNBOUNDED).unwrap();
        let mut value = room.put((Arc::clone(&owner), 6));
        value.1 += 1;
        assert_eq!((*value.0, value.1), (5, 7));
        assert_eq!(call(&code), 0x99);
        let at = std::ptr::from_ref(&*value).addr();
        let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
        let line = maps
            .lines()
            .find(|line| {
                let (start, rest) = line.split_once('-').unwrap();
                let (end, _) = rest.split_once(' ').unwrap();
                let [start, end] = [start, end].map(|n| usize::from_str_radix(n, 16).unwrap());
                (start..end).contains(&at)
            })
            .unwrap();
        assert!(line.contains(" rw-p "), "{line}");
        drop(value);
        assert_eq!(Arc::strong_count(&owner), 1);
        assert_eq!(arena.census().live_blocks, 1);
    }

    /// Several may hold one thing. It ends with the last of them, and so does its slot.
    #[test]
    fn the_last_holder_gives_it_back() {
        let arena = CodeArena::new();
        let owner = Arc::new(5);
        let hold = |n| {
            let room = arena.room_to_hold(HostBytes::UNBOUNDED).unwrap();
            room.put((Arc::clone(&owner), n))
        };
        let (first, other) = (hold(1), hold(2));
        let second = first.clone();
        assert!(Held::is(&first, &second) && !Held::is(&first, &other));
        let place = std::ptr::from_ref::<(Arc<i32>, i32)>(&first);
        // Several threads let go of it at the same moment.
        for _ in 0..1_000 {
            let mine: Vec<_> = (0..3).map(|_| first.clone()).collect();
            std::thread::scope(|s| {
                for one in mine {
                    s.spawn(move || assert_eq!(*Held::deref(&one).0, 5));
                }
            });
        }
        drop(first);
        assert_eq!((second.1, Arc::strong_count(&owner)), (1, 3));
        drop(second);
        assert_eq!(Arc::strong_count(&owner), 2);
        // Its slot is free again.
        let next = hold(3);
        assert_eq!(std::ptr::from_ref::<(Arc<i32>, i32)>(&next), place);
        assert_eq!((next.1, other.1), (3, 2));
    }

    /// Refusals leave the arena as it was: a bad size, a host that refuses a
    /// region, and a write that fails (its slot goes back and is the next
    /// one handed out).
    #[test]
    fn refusals_leave_the_arena_unchanged() {
        let arena = CodeArena::new();
        assert_eq!(arena.publish(&[]).err(), Some(ArenaError::Size));
        assert_eq!(arena.census(), ArenaCensus::default());
        bookkeeping(&arena.inner).refuse = Some(ArenaError::Allocate);
        let refused = arena.publish(&returning(1)).err();
        bookkeeping(&arena.inner).refuse = None;
        assert_eq!(refused, Some(ArenaError::Allocate));
        assert_eq!(arena.census(), ArenaCensus::default());

        // A first block whose write fails: the region mapped for it stays as
        // the one empty region, and holds nothing.
        bookkeeping(&arena.inner).refuse = Some(ArenaError::Publish);
        let refused = arena.publish(&returning(0x50)).err();
        bookkeeping(&arena.inner).refuse = None;
        assert_eq!(refused, Some(ArenaError::Publish));
        let empty = arena.census();
        assert_eq!(
            (
                empty.regions,
                empty.mapped_bytes,
                empty.live_blocks,
                empty.live_bytes
            ),
            (1, REGION_BYTES, 0, 0)
        );

        let live = arena.publish(&returning(0x51)).unwrap();
        assert_eq!(live.entry() as usize, arena.region_spans()[0].0);
        let census = arena.census();
        assert_eq!(census.regions_created, 1);
        bookkeeping(&arena.inner).refuse = Some(ArenaError::Publish);
        let refused = arena.publish(&returning(0x52)).err();
        bookkeeping(&arena.inner).refuse = None;
        assert_eq!(refused, Some(ArenaError::Publish));
        assert_eq!(arena.census(), census);
        assert_eq!(call(&live), 0x51);
        let next = arena.publish(&returning(0x53)).unwrap();
        assert_eq!(next.entry() - live.entry(), SLOT_QUANTUM as u64);
        assert_eq!((call(&next), call(&live)), (0x53, 0x51));
    }
}

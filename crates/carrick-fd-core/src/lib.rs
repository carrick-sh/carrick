//! Descriptor/OFD authority as shared records; no allocator or host dependencies.
//!
//! [`Core`] is plain `repr(C)` atomics with no pointers, so one instance can
//! live in memory shared by the host and EL1; both venues operate on it
//! through an [`Authority`] view that supplies descriptor-slot resolution
//! ([`SlotBacking`]) and a lock-wait policy ([`LockWait`]). Synchronization is
//! per table (a lock word in each [`TableRecord`]) plus lock-free OFD
//! reference/pin words and free lists; there is no whole-core lock. Threads
//! with CLONE_FILES use the same TableId; fork copies a table but shares its
//! OFDs. See README.md for lifecycle, locking and publication rules.
#![no_std]

pub use carrick_sched_core::{BoundedSpin, LockWait};
#[cfg(not(all(test, feature = "loom")))]
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
#[cfg(all(test, feature = "loom"))]
use loom::sync::atomic::{AtomicU32, AtomicU64, Ordering};

pub mod exec;
pub mod handle;
pub mod record_lock;
pub mod reservation;
pub mod storage;

#[cfg(any(test, feature = "test-support"))]
extern crate std;

/// Witness seams for a pin that races a close and reuse. Built only with
/// `test-support`; the ABI image never has them.
#[cfg(feature = "test-support")]
pub mod test_hooks {
    use std::boxed::Box;
    use std::cell::RefCell;

    type Hook = Box<dyn FnMut(super::TableId, super::Fd) -> bool>;

    std::thread_local! {
        static BEFORE_PIN_RETAIN: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }

    /// Run `hook` on this thread at each [`super::Authority::pin`] that has
    /// read a settled slot and its description's generation and is about to
    /// retain it: the window in which a concurrent close and reuse of that
    /// record turns the pin into [`super::Error::PinRaced`]. The hook is
    /// disarmed once it returns `true` (it acted on the `(table, fd)` it
    /// wanted).
    pub fn before_pin_retain(hook: impl FnMut(super::TableId, super::Fd) -> bool + 'static) {
        BEFORE_PIN_RETAIN.with(|slot| {
            assert!(
                slot.borrow_mut().replace(Box::new(hook)).is_none(),
                "one pin-race hook at a time"
            );
        });
    }

    pub(crate) fn run_before_pin_retain(table: super::TableId, fd: super::Fd) {
        let Some(mut hook) = BEFORE_PIN_RETAIN.with(|slot| slot.borrow_mut().take()) else {
            return;
        };
        if !hook(table, fd) {
            BEFORE_PIN_RETAIN.with(|slot| *slot.borrow_mut() = Some(hook));
        }
    }
}
#[cfg(all(test, not(feature = "loom")))]
mod tests;

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
impl carrick_sched_core::host_shared_abi::HostSharedAbiLayout for TableRecord {
    fn describe_host_shared_abi<
        S: carrick_sched_core::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |v: &Self| {
            let Self {
                lock: _,
                state: _,
                generation: _,
                limit: _,
                extent_token: _,
                extent_capacity: _,
                next_free: _,
                seq: _,
                retired: _,
            } = v;
        };
        carrick_sched_core::host_shared_abi::describe_field_via(
            |value: &Self| &value.lock,
            base_offset + ::core::mem::offset_of!(Self, lock) as u64,
            sink,
        );
        carrick_sched_core::host_shared_abi::describe_field_via(
            |value: &Self| &value.state,
            base_offset + ::core::mem::offset_of!(Self, state) as u64,
            sink,
        );
        carrick_sched_core::host_shared_abi::describe_field_via(
            |value: &Self| &value.generation,
            base_offset + ::core::mem::offset_of!(Self, generation) as u64,
            sink,
        );
        carrick_sched_core::host_shared_abi::describe_field_via(
            |value: &Self| &value.limit,
            base_offset + ::core::mem::offset_of!(Self, limit) as u64,
            sink,
        );
        carrick_sched_core::host_shared_abi::describe_field_via(
            |value: &Self| &value.extent_token,
            base_offset + ::core::mem::offset_of!(Self, extent_token) as u64,
            sink,
        );
        carrick_sched_core::host_shared_abi::describe_field_via(
            |value: &Self| &value.extent_capacity,
            base_offset + ::core::mem::offset_of!(Self, extent_capacity) as u64,
            sink,
        );
        carrick_sched_core::host_shared_abi::describe_field_via(
            |value: &Self| &value.next_free,
            base_offset + ::core::mem::offset_of!(Self, next_free) as u64,
            sink,
        );
        carrick_sched_core::host_shared_abi::describe_field_via(
            |value: &Self| &value.seq,
            base_offset + ::core::mem::offset_of!(Self, seq) as u64,
            sink,
        );
        carrick_sched_core::host_shared_abi::describe_field_via(
            |value: &Self| &value.retired,
            base_offset + ::core::mem::offset_of!(Self, retired) as u64,
            sink,
        );
    }
}

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
impl carrick_sched_core::host_shared_abi::HostSharedAbiLayout for OfdRecord {
    fn describe_host_shared_abi<
        S: carrick_sched_core::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |v: &Self| {
            let Self {
                generation: _,
                holds: _,
                backing: _,
                offset: _,
                mode: _,
                immutable: _,
                next_free: _,
                close_effects: _,
            } = v;
        };
        carrick_sched_core::host_shared_abi::describe_field_via(
            |value: &Self| &value.generation,
            base_offset + ::core::mem::offset_of!(Self, generation) as u64,
            sink,
        );
        carrick_sched_core::host_shared_abi::describe_field_via(
            |value: &Self| &value.holds,
            base_offset + ::core::mem::offset_of!(Self, holds) as u64,
            sink,
        );
        carrick_sched_core::host_shared_abi::describe_field_via(
            |value: &Self| &value.backing,
            base_offset + ::core::mem::offset_of!(Self, backing) as u64,
            sink,
        );
        carrick_sched_core::host_shared_abi::describe_field_via(
            |value: &Self| &value.offset,
            base_offset + ::core::mem::offset_of!(Self, offset) as u64,
            sink,
        );
        carrick_sched_core::host_shared_abi::describe_field_via(
            |value: &Self| &value.mode,
            base_offset + ::core::mem::offset_of!(Self, mode) as u64,
            sink,
        );
        carrick_sched_core::host_shared_abi::describe_field_via(
            |value: &Self| &value.immutable,
            base_offset + ::core::mem::offset_of!(Self, immutable) as u64,
            sink,
        );
        carrick_sched_core::host_shared_abi::describe_field_via(
            |value: &Self| &value.next_free,
            base_offset + ::core::mem::offset_of!(Self, next_free) as u64,
            sink,
        );
        carrick_sched_core::host_shared_abi::describe_field_via(
            |value: &Self| &value.close_effects,
            base_offset + ::core::mem::offset_of!(Self, close_effects) as u64,
            sink,
        );
    }
}

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
impl<const T: usize> carrick_sched_core::host_shared_abi::HostSharedAbiLayout for Core<T> {
    fn describe_host_shared_abi<
        S: carrick_sched_core::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |v: &Self| {
            let Self {
                identity: _,
                free_tables: _,
                free_ofds: _,
                ofd_count: _,
                free_objects: _,
                object_count: _,
                retired_tables: _,
                retired_ofds: _,
                tables: _,
                ofd_publication: _,
                ofd_published: _,
            } = v;
        };
        carrick_sched_core::host_shared_abi::describe_field_via(
            |value: &Self| &value.identity,
            base_offset + ::core::mem::offset_of!(Self, identity) as u64,
            sink,
        );
        carrick_sched_core::host_shared_abi::describe_field_via(
            |value: &Self| &value.free_tables,
            base_offset + ::core::mem::offset_of!(Self, free_tables) as u64,
            sink,
        );
        carrick_sched_core::host_shared_abi::describe_field_via(
            |value: &Self| &value.free_ofds,
            base_offset + ::core::mem::offset_of!(Self, free_ofds) as u64,
            sink,
        );
        carrick_sched_core::host_shared_abi::describe_field_via(
            |value: &Self| &value.ofd_count,
            base_offset + ::core::mem::offset_of!(Self, ofd_count) as u64,
            sink,
        );
        carrick_sched_core::host_shared_abi::describe_field_via(
            |value: &Self| &value.free_objects,
            base_offset + ::core::mem::offset_of!(Self, free_objects) as u64,
            sink,
        );
        carrick_sched_core::host_shared_abi::describe_field_via(
            |value: &Self| &value.object_count,
            base_offset + ::core::mem::offset_of!(Self, object_count) as u64,
            sink,
        );
        carrick_sched_core::host_shared_abi::describe_field_via(
            |value: &Self| &value.retired_tables,
            base_offset + ::core::mem::offset_of!(Self, retired_tables) as u64,
            sink,
        );
        carrick_sched_core::host_shared_abi::describe_field_via(
            |value: &Self| &value.retired_ofds,
            base_offset + ::core::mem::offset_of!(Self, retired_ofds) as u64,
            sink,
        );
        carrick_sched_core::host_shared_abi::describe_field_via(
            |value: &Self| &value.tables,
            base_offset + ::core::mem::offset_of!(Self, tables) as u64,
            sink,
        );
        carrick_sched_core::host_shared_abi::describe_field_via(
            |value: &Self| &value.ofd_publication,
            base_offset + ::core::mem::offset_of!(Self, ofd_publication) as u64,
            sink,
        );
        carrick_sched_core::host_shared_abi::describe_field_via(
            |value: &Self| &value.ofd_published,
            base_offset + ::core::mem::offset_of!(Self, ofd_published) as u64,
            sink,
        );
    }
}

#[cfg(all(test, feature = "loom"))]
mod loom_models;

#[cfg(not(all(test, feature = "loom")))]
static NEXT_AUTHORITY: AtomicU64 = AtomicU64::new(1);
#[cfg(all(test, feature = "loom"))]
loom::lazy_static! {
    static ref NEXT_AUTHORITY: AtomicU64 = AtomicU64::new(1);
}

/// Guest descriptor number, including invalid negative syscall arguments.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Fd(pub i32);
/// Opaque venue-owned backing resource. Never interpreted as a host fd here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BackingToken(pub u64);
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Offset(pub u64);
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccessMode {
    ReadOnly,
    WriteOnly,
    ReadWrite,
    Path,
}
/// Neutral flag representation. The personality translates architecture bits.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct StatusFlags {
    pub append: bool,
    pub nonblock: bool,
    pub asynchronous: bool,
    pub direct: bool,
    pub noatime: bool,
    pub dsync: bool,
    pub sync: bool,
    /// Additional immutable F_GETFL bits, interpreted only by the personality.
    pub immutable: u64,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    BadFd,
    /// An exact replacement target is owned by another in-flight operation.
    Busy,
    InvalidArgument,
    TooManyFiles,
    /// Authority storage exhausted (not the process's RLIMIT_NOFILE).
    NoMemory,
    /// Every published open-file-description record is in use. The venue
    /// publishes more ([`Authority::publish_ofds`]) outside any lock and
    /// retries, or reports its zone-wide file limit (ENFILE). An internal
    /// storage request: never EMFILE, and never ENOMEM by itself.
    NeedsOfds,
    StaleTable,
    /// Supply at least this many descriptor slots and their bitmap, then retry.
    /// This is an internal storage request, never EMFILE.
    NeedsBacking {
        descriptors: usize,
    },
    /// The lock-wait policy gave up before any effect (EL1 forwards the
    /// syscall to the host). Never a guest errno.
    Contended,
    /// The venue could not resolve a table's backing extent. A venue bug;
    /// fail closed, never a guest errno.
    BadBacking,
    /// A pin that does not name a live pinned description (released twice,
    /// forged, or from another authority). A venue ownership bug.
    StalePin,
    /// A lock-free [`Authority::pin`] raced a close that freed and reused the
    /// description record: the pin it took holds the reuse, which the fd did
    /// not name. Its ownership moves to the caller (rebuild it with
    /// [`OfdPin::from_raw`]), who releases it through its normal unpin path
    /// (which may be that description's final release) and may retry.
    PinRaced(RawOfdPin),
}
/// Generation-checked identity; IDs from another Core are rejected.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct TableId {
    pub(crate) authority: u64,
    pub(crate) index: usize,
    pub(crate) generation: u64,
}
/// Plain-data form of a [`TableId`] for shared records (e.g. a task's
/// published file table). [`TableId::from_raw`] rebuilds the id; every use
/// still authenticates authority, index and generation.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RawTableId {
    pub authority: u64,
    pub index: u64,
    pub generation: u64,
}
impl TableId {
    pub const fn to_raw(self) -> RawTableId {
        RawTableId {
            authority: self.authority,
            index: self.index as u64,
            generation: self.generation,
        }
    }
    pub const fn from_raw(raw: RawTableId) -> Self {
        Self {
            authority: raw.authority,
            index: raw.index as usize,
            generation: raw.generation,
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Description {
    pub backing: BackingToken,
    pub offset: Offset,
    pub access: AccessMode,
    pub flags: StatusFlags,
}
impl Description {
    pub const fn new(backing: BackingToken, access: AccessMode, flags: StatusFlags) -> Self {
        Self {
            backing,
            offset: Offset(0),
            access,
            flags,
        }
    }
}

/// Host-owned work that Linux requires on every numeric close of this open
/// description. The ring may remove the fd first, but must retain the original
/// close for the host authority whenever this set is nonempty.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CloseEffects(u64);

impl CloseEffects {
    pub const NONE: Self = Self(0);
    pub const POSIX_RECORD_LOCKS: Self = Self(1 << 0);
    pub const EPOLL_DETACH: Self = Self(1 << 1);
    pub const INOTIFY_CLOSE: Self = Self(1 << 2);

    pub const fn bits(self) -> u64 {
        self.0
    }

    pub const fn from_bits(bits: u64) -> Self {
        Self(bits)
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

/// Final-reference outcome when a venue defers selected physical releases
/// (`retired_ofds`) to a host boundary.
#[must_use = "an immediate final description owns backing resources to release"]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeferredRelease {
    None,
    Now(Description),
    /// The final hold of this exact description; its physical release
    /// waits on the retirement queue. Its OFD and flock(2) locks end here.
    Deferred(OfdKey),
}

/// One descriptor retired under its table's lock (close(2), or the one a
/// dup2(2)/dup3(2) replaced): its description's final-reference outcome
/// and the file that description named, read in the same acquisition.
/// fcntl(2): a close of any descriptor of a file ends its table's record
/// locks on that file, so the venue releases them for exactly this file,
/// never for one sampled apart from the retirement.
#[must_use = "a retired descriptor owes its description's release and its file's record locks"]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Retired {
    pub release: DeferredRelease,
    pub file: Option<record_lock::FileIdentity>,
}
impl Retired {
    /// Nothing was retired (an empty slot, a same-number dup2).
    pub const NONE: Self = Self {
        release: DeferredRelease::None,
        file: None,
    };
}

/// Exact identity of one open file description incarnation. Copyable:
/// naming a description does not retain it (an [`OfdPin`] does).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OfdKey {
    pub index: u32,
    pub generation: u64,
}

/// An owned retention of one open file description (a blocked or in-flight
/// syscall's lease). While any pin exists the description is not finalized,
/// even if every descriptor naming it is closed and the numbers reused.
/// Not `Clone`/`Copy`: exactly one owner releases it with
/// [`Authority::unpin`]. To keep it in a shared continuation record, move it
/// out with [`OfdPin::into_raw`] and back with [`OfdPin::from_raw`].
#[must_use = "a pin retains its description until unpin"]
#[derive(Debug, Eq, PartialEq)]
pub struct OfdPin {
    authority: u64,
    key: OfdKey,
}
/// Plain-data form of an [`OfdPin`] held in an owned continuation.
/// Converting either way transfers the one ownership; a copy of the raw
/// value is not a second pin.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RawOfdPin {
    pub authority: u64,
    pub index: u64,
    pub generation: u64,
}
impl OfdPin {
    pub fn key(&self) -> OfdKey {
        self.key
    }
    pub fn into_raw(self) -> RawOfdPin {
        RawOfdPin {
            authority: self.authority,
            index: u64::from(self.key.index),
            generation: self.key.generation,
        }
    }
    /// Reclaim the ownership moved out by [`OfdPin::into_raw`].
    pub fn from_raw(raw: RawOfdPin) -> Self {
        Self {
            authority: raw.authority,
            key: OfdKey {
                index: raw.index.min(u64::from(u32::MAX)) as u32,
                generation: raw.generation,
            },
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Entry {
    ofd: u32,
    cloexec: bool,
}
const SLOT_CLOEXEC: u64 = 1 << 63;
const SLOT_RESERVED: u64 = 1 << 62;
const SLOT_INDEX: u64 = u32::MAX as u64;
const fn encode_entry(entry: Option<Entry>) -> u64 {
    match entry {
        None => 0,
        Some(e) => (e.ofd as u64 + 1) | if e.cloexec { SLOT_CLOEXEC } else { 0 },
    }
}
const fn decode_entry(word: u64) -> Option<Entry> {
    let index = word & SLOT_INDEX;
    if index == 0 {
        None
    } else {
        Some(Entry {
            ofd: (index - 1) as u32,
            cloexec: word & SLOT_CLOEXEC != 0,
        })
    }
}

/// Owns queued physical table retirement. The table is no longer a guest
/// namespace; its unclosed slots retain physical releases until completion.
#[must_use]
pub struct RetiredTable<'view, 'core, B: SlotBacking, W: LockWait, const T: usize> {
    authority: &'view Authority<'core, B, W, T>,
    id: TableId,
    capacity: usize,
    finished: bool,
}
impl<B: SlotBacking, W: LockWait, const T: usize> RetiredTable<'_, '_, B, W, T> {
    pub fn capacity(&self) -> usize {
        self.capacity
    }
    pub fn finish(&mut self, release: impl FnMut(Description)) -> Result<Extent, Error> {
        if self.finished {
            return Err(Error::StaleTable);
        }
        let extent = self
            .authority
            .destroy_table_in_states(self.id, release, &[TABLE_RETIRED])?;
        self.finished = true;
        Ok(extent)
    }
}
impl<B: SlotBacking, W: LockWait, const T: usize> Drop for RetiredTable<'_, '_, B, W, T> {
    fn drop(&mut self) {
        if !self.finished {
            push(
                &self.authority.core.retired_tables,
                self.id.index,
                &self.authority.core.tables[self.id.index].retired,
            );
        }
    }
}

/// One descriptor slot in venue-provided (possibly shared) memory:
/// Low 32 bits = OFD index + 1 (zero means no descriptor); bit 63 is
/// FD_CLOEXEC and bit 62 is a pending numeric claim. A claim may coexist with
/// a readable descriptor. Accessed only under the owning table's lock.
#[repr(transparent)]
#[derive(Debug, Default)]
pub struct DescriptorSlot(pub(crate) AtomicU64);

// Representation limit of the signed descriptor ABI, not a resource policy.
pub(crate) const MAX_DESCRIPTORS: usize = i32::MAX as usize + 1;
const MAX_LEVELS: usize = usize::BITS as usize / 6 + 1;

/// Number of u64 words needed for all levels of a 64-way free-slot bitmap.
/// A venue allocates these words along with `capacity` DescriptorSlots.
pub const fn bitmap_words(mut capacity: usize) -> usize {
    let mut words = 0;
    while capacity > 0 {
        capacity = capacity.div_ceil(64);
        words += capacity;
        if capacity == 1 {
            break;
        }
    }
    words
}

/// A venue-provisioned descriptor backing extent: an opaque token the venue
/// resolves to `capacity` [`DescriptorSlot`]s plus `bitmap_words(capacity)`
/// words. Stored in the table record, never as a pointer. The all-zero
/// extent is "no backing" and is never resolved.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Extent {
    pub token: u64,
    pub capacity: u64,
}
impl Extent {
    pub const EMPTY: Self = Self {
        token: 0,
        capacity: 0,
    };
}

/// How a venue turns an [`Extent`] into memory in its own address space
/// (host pointer or EL1 VA). Must return exactly `capacity` slots and at
/// least `bitmap_words(capacity)` words, or `None` (fails closed as
/// [`Error::BadBacking`]). Allocation of extents happens outside this
/// authority, never under a table lock.
///
/// Lifetime rule (lock-free lookups): an extent's memory must stay mapped,
/// and be accessed only as `DescriptorSlot`/`AtomicU64` words by every
/// party, for as long as the core lives, including after the extent is
/// retired (`grow_table`, `destroy_table`). A lookup may still read a
/// retired extent's words before `seq` rejects them, so the venue may reuse
/// that memory only as another extent (type-stable reclamation), never as
/// anything written non-atomically.
///
/// The venue also holds the open-file-description records: `ofd(index)`
/// resolves record `index` for every index below the core's published
/// count ([`Core::ofd_count`], grown by [`Authority::publish_ofds`]). The
/// core never asks for an unpublished index; `None` fails closed.
///
/// A venue may answer "no such descriptor" without consulting any table from
/// a conservative, monotone ceiling over every descriptor number it ever
/// made live (the ARM EL1 vector's close/fstat fast return does). Every
/// number this core makes live is therefore offered to
/// [`SlotBacking::cover_descriptor`] before its slot is published, whichever
/// venue publishes it; a slot can only be installed through the
/// `Covered` proof that call produces.
pub trait SlotBacking {
    /// The carrier's admitted release venue, borrowed by table lock guards.
    /// Views without a scheduler (including standalone authorities) omit it.
    fn table_lock_release(
        &self,
    ) -> Option<&dyn carrick_sched_core::object_wait::ipc_release::IpcLockRelease> {
        None
    }
    /// Whether the holder of a contended table lock can still release it.
    /// `false` refuses the acquisition (`Error::Contended`) whatever the
    /// venue's lock policy says: a guest that stopped for good never will.
    fn lock_holders_run(&self) -> bool {
        true
    }
    fn resolve(&self, extent: Extent) -> Option<(&[DescriptorSlot], &[AtomicU64])>;
    fn ofd(&self, index: usize) -> Option<&OfdRecord>;
    /// Raise the venue's descriptor ceiling to at least `fd` before `fd`
    /// becomes visible in any table, and report whether the ceiling now
    /// covers it. `false` refuses the install (`Error::BadBacking`) before
    /// any effect. Lock-free or holding only the ceiling's own short lock;
    /// it must not reenter this authority.
    fn cover_descriptor(&self, fd: usize) -> bool;
    fn object(&self, _index: usize) -> Option<&handle::ObjectRecord> {
        None
    }
    /// The [`record_lock::OfdIdentityRecord`] parallel to OFD record
    /// `index`. A venue without file identities omits it: its descriptions
    /// are never stamped, so no lock names their file.
    fn ofd_identity(&self, _index: usize) -> Option<&record_lock::OfdIdentityRecord> {
        None
    }
}

#[cfg(test)]
std::thread_local! {
    /// Descriptor-slot reads, for structural lookup budgets.
    static SLOT_READS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
    static BITMAP_READS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// A view of one table's slots and free bitmap. Built per operation from the
/// resolved extent while the table's lock is held; never persisted.
pub struct TableStorage<'a> {
    pub(crate) entries: &'a [DescriptorSlot],
    pub(crate) bitmap: &'a [AtomicU64],
    offsets: [usize; MAX_LEVELS],
    sizes: [usize; MAX_LEVELS],
    pub(crate) levels: usize,
}
impl<'a> TableStorage<'a> {
    pub fn new(entries: &'a [DescriptorSlot], bitmap: &'a [AtomicU64]) -> Result<Self, Error> {
        if entries.len() > MAX_DESCRIPTORS || bitmap.len() < bitmap_words(entries.len()) {
            return Err(Error::InvalidArgument);
        }
        let mut result = Self::empty();
        let mut count = entries.len();
        let mut offset = 0;
        while count > 0 {
            count = count.div_ceil(64);
            result.offsets[result.levels] = offset;
            result.sizes[result.levels] = count;
            result.levels += 1;
            offset += count;
            if count == 1 {
                break;
            }
        }
        result.entries = entries;
        result.bitmap = bitmap;
        Ok(result)
    }
    pub fn capacity(&self) -> usize {
        self.entries.len()
    }
    pub(crate) fn empty() -> Self {
        Self {
            entries: &[],
            bitmap: &[],
            offsets: [0; MAX_LEVELS],
            sizes: [0; MAX_LEVELS],
            levels: 0,
        }
    }
    fn get(&self, fd: usize) -> Option<Entry> {
        #[cfg(test)]
        SLOT_READS.with(|n| n.set(n.get() + 1));
        self.entries
            .get(fd)
            .and_then(|slot| decode_entry(slot.0.load(Ordering::Relaxed)))
    }
    fn reserved(&self, fd: usize) -> bool {
        self.entries
            .get(fd)
            .is_some_and(|slot| slot.0.load(Ordering::Relaxed) & SLOT_RESERVED != 0)
    }
    fn reserve(&self, fd: usize) {
        self.entries[fd]
            .0
            .fetch_or(SLOT_RESERVED, Ordering::Relaxed);
        self.mark_free(fd, false);
    }
    fn unreserve(&self, fd: usize) {
        let word = self.entries[fd]
            .0
            .fetch_and(!SLOT_RESERVED, Ordering::Relaxed);
        self.mark_free(fd, word & SLOT_INDEX == 0);
    }
    pub(crate) fn clear(&self) {
        for slot in self.entries {
            slot.0.store(0, Ordering::Relaxed);
        }
        self.rebuild();
    }
    pub(crate) fn rebuild(&self) {
        for word in &self.bitmap[..bitmap_words(self.capacity())] {
            word.store(0, Ordering::Relaxed);
        }
        for (fd, slot) in self.entries.iter().enumerate() {
            if slot.0.load(Ordering::Relaxed) & (SLOT_INDEX | SLOT_RESERVED) == 0 {
                self.bitmap[fd / 64].fetch_or(1 << (fd % 64), Ordering::Relaxed);
            }
        }
        for level in 1..self.levels {
            for word in 0..self.sizes[level - 1] {
                if self.bitmap[self.offsets[level - 1] + word].load(Ordering::Relaxed) != 0 {
                    self.bitmap[self.offsets[level] + word / 64]
                        .fetch_or(1 << (word % 64), Ordering::Relaxed);
                }
            }
        }
    }
    pub(crate) fn mark_free(&self, mut bit: usize, mut free: bool) {
        for level in 0..self.levels {
            let word = bit / 64;
            let cell = &self.bitmap[self.offsets[level] + word];
            let mask = 1u64 << (bit % 64);
            let value = if free {
                cell.load(Ordering::Relaxed) | mask
            } else {
                cell.load(Ordering::Relaxed) & !mask
            };
            cell.store(value, Ordering::Relaxed);
            free = value != 0;
            bit = word;
        }
    }
    // Search one partial word, ascend to a nonempty sibling and descend.
    // At most 2*levels-1 word reads, independent of occupancy or hole position.
    pub(crate) fn next_bit(&self, level: usize, min: usize, reads: &mut usize) -> Option<usize> {
        let word = min / 64;
        if level >= self.levels || word >= self.sizes[level] {
            return None;
        }
        *reads += 1;
        #[cfg(test)]
        BITMAP_READS.with(|n| n.set(n.get() + 1));
        let bits = self.bitmap[self.offsets[level] + word].load(Ordering::Relaxed)
            & (u64::MAX << (min % 64));
        if bits != 0 {
            return Some(word * 64 + bits.trailing_zeros() as usize);
        }
        let next = self.next_bit(level + 1, word + 1, reads)?;
        *reads += 1;
        #[cfg(test)]
        BITMAP_READS.with(|n| n.set(n.get() + 1));
        Some(
            next * 64
                + self.bitmap[self.offsets[level] + next]
                    .load(Ordering::Relaxed)
                    .trailing_zeros() as usize,
        )
    }
}
/// The only writers of a descriptor slot's entry. `set` is private to this
/// module, so a number can become live only through [`TableStorage::install`]
/// and its [`Covered`] proof (#1398).
mod slot_writes {
    use super::{Covered, Entry, Ordering, SLOT_RESERVED, TableStorage, encode_entry};

    impl TableStorage<'_> {
        fn set(&self, fd: usize, entry: Option<Entry>) {
            let reserved = self.entries[fd].0.load(Ordering::Relaxed) & SLOT_RESERVED;
            self.entries[fd]
                .0
                .store(encode_entry(entry) | reserved, Ordering::Relaxed);
            self.mark_free(fd, entry.is_none() && reserved == 0);
        }
        /// Make a covered descriptor number live with `entry`.
        pub(super) fn install(&self, fd: Covered, entry: Entry) {
            self.set(fd.0, Some(entry));
        }
        /// Remove a descriptor number's entry.
        pub(super) fn vacate(&self, fd: usize) {
            self.set(fd, None);
        }
        /// Rewrite the flags of a descriptor that is already live; its number
        /// was covered when it was installed.
        pub(super) fn update(&self, fd: usize, entry: Entry) {
            debug_assert!(self.get(fd).is_some(), "update of a vacant descriptor");
            self.set(fd, Some(entry));
        }
    }
}

/// A descriptor number the venue's ceiling already covers
/// ([`SlotBacking::cover_descriptor`]). Only [`Authority::cover`] makes one,
/// so no slot can become live without first raising the ceiling.
#[derive(Clone, Copy, Debug)]
struct Covered(usize);

struct Table<'a> {
    storage: TableStorage<'a>,
    limit: usize,
}
impl Table<'_> {
    /// One past the last descriptor of an inclusive range ending at `last`,
    /// bounded by storage even for `last = u32::MAX`.
    fn range_end(&self, last: u32) -> usize {
        (u64::from(last) + 1).min(self.storage.capacity() as u64) as usize
    }
    fn lowest(&self, min: usize) -> (Option<usize>, usize) {
        if min >= self.limit {
            return (None, 0);
        }
        let mut reads = 0;
        let fd = self
            .storage
            .next_bit(0, min, &mut reads)
            .filter(|fd| *fd < self.limit);
        (fd, reads)
    }
    fn allocate(&self, min: usize) -> Result<usize, Error> {
        if let Some(fd) = self.lowest(min).0 {
            return Ok(fd);
        }
        let next = min.max(self.storage.capacity());
        if next < self.limit {
            Err(Error::NeedsBacking {
                descriptors: next + 1,
            })
        } else {
            Err(Error::TooManyFiles)
        }
    }
    fn entry(&self, fd: Fd) -> Result<Entry, Error> {
        usize::try_from(fd.0)
            .ok()
            .and_then(|fd| self.storage.get(fd))
            .ok_or(Error::BadFd)
    }
}

pub(crate) const TABLE_FREE: u32 = 0;
pub(crate) const TABLE_LIVE: u32 = 1;
pub(crate) const TABLE_LIVE_HANDLES: u32 = 2;
const TABLE_RETIRED: u32 = 3;
pub(crate) const TABLE_BOUND_TASK: u32 = 4;
pub(crate) const FREE_INDEX: u64 = u32::MAX as u64;
const REF: u64 = 1 << 32;
const PIN: u64 = 1;

#[cfg(not(all(test, feature = "loom")))]
pub(crate) use carrick_core_abi::SeqWord;
#[cfg(all(test, feature = "loom"))]
pub(crate) type SeqWord = carrick_core_abi::SeqWord<handle::LoomAtomicU64>;

/// One table identity in shared memory. `lock` serializes every operation
/// that changes the table's slots; the other words are written only under
/// it. `seq` covers `state`, `generation`, the extent and multi-slot pair
/// publication (odd while a writer changes them): descriptor lookups ([`Authority::get`],
/// [`Authority::pin`]) take no lock, they read those words and the slot and
/// validate `seq`, so a lock holder stopped mid-section (a vCPU the host
/// took out of the guest) never stalls or refuses a lookup.
#[repr(C, align(64))]
#[derive(Debug, Default)]
pub struct TableRecord {
    pub(crate) lock: AtomicU32,
    pub(crate) state: AtomicU32,
    pub(crate) generation: AtomicU64,
    pub(crate) limit: AtomicU64,
    pub(crate) extent_token: AtomicU64,
    pub(crate) extent_capacity: AtomicU64,
    pub(crate) next_free: AtomicU64,
    pub(crate) seq: SeqWord,
    pub(crate) retired: AtomicU64,
}
impl TableRecord {
    /// Under the table lock, before changing `state`, `generation` or the
    /// extent: lookups from here on retry.
    pub(crate) fn begin_write(&self) {
        self.seq.begin_write();
    }
    /// Under the table lock, after the change: publish it.
    pub(crate) fn end_write(&self) {
        self.seq.end_write();
    }
    /// A lookup that began at `seq` saw no concurrent writer.
    pub(crate) fn unchanged_since(&self, seq: u64) -> bool {
        self.seq.unchanged_since(seq)
    }
}

/// One open file description in shared memory. `holds` packs descriptor
/// references (high 32 bits) and pins (low 32 bits): whoever moves it to
/// zero performs the one final release. `generation` advances when the
/// record is freed, so stale keys and pins never match a reuse.
#[repr(C, align(64))]
#[derive(Debug, Default)]
pub struct OfdRecord {
    generation: AtomicU64,
    holds: AtomicU64,
    backing: AtomicU64,
    offset: AtomicU64,
    mode: AtomicU64,
    immutable: AtomicU64,
    next_free: AtomicU64,
    close_effects: AtomicU64,
}

const MODE_ACCESS: u64 = 3;
const MODE_APPEND: u64 = 1 << 8;
const MODE_NONBLOCK: u64 = 1 << 9;
const MODE_ASYNC: u64 = 1 << 10;
const MODE_DIRECT: u64 = 1 << 11;
const MODE_NOATIME: u64 = 1 << 12;
const MODE_DSYNC: u64 = 1 << 13;
const MODE_SYNC: u64 = 1 << 14;
const MODE_MUTABLE: u64 = MODE_APPEND | MODE_NONBLOCK | MODE_ASYNC | MODE_DIRECT | MODE_NOATIME;

fn encode_mode(access: AccessMode, f: StatusFlags) -> u64 {
    let access = match access {
        AccessMode::ReadOnly => 0,
        AccessMode::WriteOnly => 1,
        AccessMode::ReadWrite => 2,
        AccessMode::Path => 3,
    };
    let bit = |set: bool, bit: u64| if set { bit } else { 0 };
    access
        | bit(f.append, MODE_APPEND)
        | bit(f.nonblock, MODE_NONBLOCK)
        | bit(f.asynchronous, MODE_ASYNC)
        | bit(f.direct, MODE_DIRECT)
        | bit(f.noatime, MODE_NOATIME)
        | bit(f.dsync, MODE_DSYNC)
        | bit(f.sync, MODE_SYNC)
}
fn decode_mode(mode: u64, immutable: u64) -> (AccessMode, StatusFlags) {
    let access = match mode & MODE_ACCESS {
        0 => AccessMode::ReadOnly,
        1 => AccessMode::WriteOnly,
        2 => AccessMode::ReadWrite,
        _ => AccessMode::Path,
    };
    let has = |bit: u64| mode & bit != 0;
    (
        access,
        StatusFlags {
            append: has(MODE_APPEND),
            nonblock: has(MODE_NONBLOCK),
            asynchronous: has(MODE_ASYNC),
            direct: has(MODE_DIRECT),
            noatime: has(MODE_NOATIME),
            dsync: has(MODE_DSYNC),
            sync: has(MODE_SYNC),
            immutable,
        },
    )
}

/// Venue-backed descriptor capacity and T table identities as one `repr(C)`
/// object of atomics. Open file descriptions live in venue memory
/// ([`SlotBacking::ofd`]) and grow elastically: the core records how many
/// the venue has published and keeps their free list. All-zero memory is a
/// valid *unpublished* core; exactly one initialization venue calls
/// [`Core::initialize`] (in shared memory: the host, before EL1 attaches).
/// Not Clone: copying the authority would duplicate backing ownership.
#[repr(C, align(64))]
pub struct Core<const T: usize> {
    pub(crate) identity: AtomicU64,
    pub(crate) free_tables: AtomicU64,
    pub(crate) free_ofds: AtomicU64,
    /// OFD records published by the venue ([`Authority::publish_ofds`]):
    /// indices below it resolve; it only grows.
    pub(crate) ofd_count: AtomicU64,
    pub(crate) free_objects: AtomicU64,
    /// Personality object records published by the venue
    /// ([`Authority::publish_objects`]): indices below it resolve; it only grows.
    pub(crate) object_count: AtomicU64,
    retired_tables: AtomicU64,
    retired_ofds: AtomicU64,
    pub(crate) tables: [TableRecord; T],
    ofd_publication: storage::PublicationLock,
    ofd_published: AtomicU64,
}

const fn str_eq(a: &str, b: &str) -> bool {
    let a = a.as_bytes();
    let b = b.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Named layout facts a shared-memory venue folds into its ABI layout hash.
pub const NAMED_LAYOUT_FACTS: [(&str, u64); 62] = [
    (
        "Core.ofd_publication",
        core::mem::offset_of!(Core<1>, ofd_publication) as u64,
    ),
    (
        "Core.ofd_published",
        core::mem::offset_of!(Core<1>, ofd_published) as u64,
    ),
    ("TABLE_RETIRED", TABLE_RETIRED as u64),
    (
        "Core.retired_tables",
        core::mem::offset_of!(Core<1>, retired_tables) as u64,
    ),
    (
        "Core.retired_ofds",
        core::mem::offset_of!(Core<1>, retired_ofds) as u64,
    ),
    (
        "TableRecord.size",
        core::mem::size_of::<TableRecord>() as u64,
    ),
    (
        "TableRecord.align",
        core::mem::align_of::<TableRecord>() as u64,
    ),
    ("OfdRecord.size", core::mem::size_of::<OfdRecord>() as u64),
    ("OfdRecord.align", core::mem::align_of::<OfdRecord>() as u64),
    (
        "DescriptorSlot.size",
        core::mem::size_of::<DescriptorSlot>() as u64,
    ),
    (
        "TableRecord.extent_capacity",
        core::mem::offset_of!(TableRecord, extent_capacity) as u64,
    ),
    (
        "OfdRecord.holds",
        core::mem::offset_of!(OfdRecord, holds) as u64,
    ),
    (
        "OfdRecord.mode",
        core::mem::offset_of!(OfdRecord, mode) as u64,
    ),
    ("SLOT_CLOEXEC", SLOT_CLOEXEC),
    ("SLOT_RESERVED", SLOT_RESERVED),
    ("MODE_MUTABLE", MODE_MUTABLE),
    (
        "Core.ofd_count",
        core::mem::offset_of!(Core<1>, ofd_count) as u64,
    ),
    (
        "TableRecord.seq",
        core::mem::offset_of!(TableRecord, seq) as u64,
    ),
    ("Core.tables", core::mem::offset_of!(Core<1>, tables) as u64),
    (
        "Core.free_objects",
        core::mem::offset_of!(Core<1>, free_objects) as u64,
    ),
    (
        "Core.object_count",
        core::mem::offset_of!(Core<1>, object_count) as u64,
    ),
    (
        "TableRecord.retired",
        core::mem::offset_of!(TableRecord, retired) as u64,
    ),
    ("TABLE_LIVE_HANDLES", TABLE_LIVE_HANDLES as u64),
    ("TABLE_BOUND_TASK", TABLE_BOUND_TASK as u64),
    (
        "ObjectRecord.size",
        core::mem::size_of::<handle::ObjectRecord>() as u64,
    ),
    (
        "ObjectRecord.align",
        core::mem::align_of::<handle::ObjectRecord>() as u64,
    ),
    (
        "ObjectRecord.lifetime",
        core::mem::offset_of!(handle::ObjectRecord, lifetime) as u64,
    ),
    (
        "ObjectRecord.incarnation",
        core::mem::offset_of!(handle::ObjectRecord, incarnation) as u64,
    ),
    (
        "ObjectRecord.backing",
        core::mem::offset_of!(handle::ObjectRecord, backing) as u64,
    ),
    (
        "ObjectRecord.next_free",
        core::mem::offset_of!(handle::ObjectRecord, next_free) as u64,
    ),
    (
        "RawObjectGuard.size",
        core::mem::size_of::<handle::RawObjectGuard>() as u64,
    ),
    (
        "RawObjectGuard.align",
        core::mem::align_of::<handle::RawObjectGuard>() as u64,
    ),
    (
        "RawObjectGuard.authority",
        core::mem::offset_of!(handle::RawObjectGuard, authority) as u64,
    ),
    (
        "RawObjectGuard.incarnation",
        core::mem::offset_of!(handle::RawObjectGuard, incarnation) as u64,
    ),
    (
        "RawObjectGuard.backing",
        core::mem::offset_of!(handle::RawObjectGuard, backing) as u64,
    ),
    (
        "RawObjectGuard.object_index",
        core::mem::offset_of!(handle::RawObjectGuard, object_index) as u64,
    ),
    (
        "RawObjectGuard.slot",
        core::mem::offset_of!(handle::RawObjectGuard, slot) as u64,
    ),
    (
        "RawObjectGuard.slot_generation",
        core::mem::offset_of!(handle::RawObjectGuard, slot_generation) as u64,
    ),
    (
        "RawObjectGuard.flags_bits",
        core::mem::offset_of!(handle::RawObjectGuard, flags_bits) as u64,
    ),
    ("HANDLE_SLOT_CLOEXEC", handle::HANDLE_SLOT_CLOEXEC),
    ("HANDLE_SLOT_INHERITABLE", handle::HANDLE_SLOT_INHERITABLE),
    ("HANDLE_SLOT_RETIRED", handle::HANDLE_SLOT_RETIRED),
    ("HANDLE_SLOT_OBJECT_MASK", handle::HANDLE_SLOT_OBJECT_MASK),
    (
        "HANDLE_SLOT_GENERATION_SHIFT",
        handle::HANDLE_SLOT_GENERATION_SHIFT,
    ),
    (
        "TaskBucket.size",
        core::mem::size_of::<handle::TaskBucket>() as u64,
    ),
    (
        "TaskBucket.align",
        core::mem::align_of::<handle::TaskBucket>() as u64,
    ),
    (
        "TaskBucket.head",
        core::mem::offset_of!(handle::TaskBucket, head) as u64,
    ),
    (
        "TaskBucket.seq",
        core::mem::offset_of!(handle::TaskBucket, seq) as u64,
    ),
    (
        "TaskBindingRecord.size",
        core::mem::size_of::<handle::TaskBindingRecord>() as u64,
    ),
    (
        "TaskBindingRecord.align",
        core::mem::align_of::<handle::TaskBindingRecord>() as u64,
    ),
    (
        "TaskBindingRecord.task_id",
        core::mem::offset_of!(handle::TaskBindingRecord, task_id) as u64,
    ),
    (
        "TaskBindingRecord.hash_next",
        core::mem::offset_of!(handle::TaskBindingRecord, hash_next) as u64,
    ),
    (
        "TaskBindingRecord.task_serial",
        core::mem::offset_of!(handle::TaskBindingRecord, task_serial) as u64,
    ),
    (
        "TaskBindingRecord.table_authority",
        core::mem::offset_of!(handle::TaskBindingRecord, table_authority) as u64,
    ),
    (
        "TaskBindingRecord.table_index",
        core::mem::offset_of!(handle::TaskBindingRecord, table_index) as u64,
    ),
    (
        "TaskBindingRecord.table_generation",
        core::mem::offset_of!(handle::TaskBindingRecord, table_generation) as u64,
    ),
    (
        "TaskBindingRecord.next_free",
        core::mem::offset_of!(handle::TaskBindingRecord, next_free) as u64,
    ),
    (
        "TaskHandleCore.size",
        core::mem::size_of::<handle::TaskHandleCore<1>>() as u64,
    ),
    (
        "TaskHandleCore.align",
        core::mem::align_of::<handle::TaskHandleCore<1>>() as u64,
    ),
    (
        "TaskHandleCore.free_bindings",
        core::mem::offset_of!(handle::TaskHandleCore<1>, free_bindings) as u64,
    ),
    (
        "TaskHandleCore.buckets",
        core::mem::offset_of!(handle::TaskHandleCore<1>, buckets) as u64,
    ),
    (
        "TaskHandleCore.bindings",
        core::mem::offset_of!(handle::TaskHandleCore<1>, bindings) as u64,
    ),
];

/// Look up a layout fact in [`NAMED_LAYOUT_FACTS`] by name at compile time.
pub const fn layout_fact(name: &str) -> Option<u64> {
    let mut i = 0;
    while i < NAMED_LAYOUT_FACTS.len() {
        if str_eq(NAMED_LAYOUT_FACTS[i].0, name) {
            return Some(NAMED_LAYOUT_FACTS[i].1);
        }
        i += 1;
    }
    None
}

/// Layout facts a shared-memory venue folds into its ABI layout hash.
pub const LAYOUT_FACTS: [u64; NAMED_LAYOUT_FACTS.len()] = {
    let mut out = [0u64; NAMED_LAYOUT_FACTS.len()];
    let mut i = 0;
    while i < NAMED_LAYOUT_FACTS.len() {
        out[i] = NAMED_LAYOUT_FACTS[i].1;
        i += 1;
    }
    out
};

#[cfg(not(all(test, feature = "loom")))]
const _: () = {
    assert!(matches!(layout_fact("TableRecord.size"), Some(64)));
    assert!(matches!(layout_fact("TableRecord.align"), Some(64)));
    assert!(matches!(layout_fact("TableRecord.retired"), Some(56)));
    assert!(matches!(layout_fact("Core.free_objects"), Some(32)));
    assert!(matches!(layout_fact("Core.object_count"), Some(40)));
    assert!(matches!(layout_fact("Core.tables"), Some(64)));
    assert!(matches!(layout_fact("TABLE_LIVE_HANDLES"), Some(2)));
    assert!(matches!(layout_fact("TABLE_BOUND_TASK"), Some(4)));
};

/// A tagged lock-free stack of free record indices, for venue record arrays
/// in shared memory: `head` holds the ABA tag (high 32 bits) and the top
/// index + 1 (low 32 bits, 0 = empty); each record's `link` holds the next
/// index + 1. Push and pop never block, so a final release can always free
/// its record, even from EL1.
pub mod free_list {
    use super::{AtomicU64, Ordering};
    const INDEX: u64 = u32::MAX as u64;

    /// Pop the top index; `link(i)` reads record `i`'s link (None: out of range).
    pub fn pop(head: &AtomicU64, link: impl Fn(usize) -> Option<u64>) -> Option<usize> {
        loop {
            let current = head.load(Ordering::Acquire);
            let top = current & INDEX;
            if top == 0 {
                return None;
            }
            let index = (top - 1) as usize;
            let successor = link(index)? & INDEX;
            let tag = (current >> 32).wrapping_add(1) << 32;
            if head
                .compare_exchange(
                    current,
                    tag | successor,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                return Some(index);
            }
        }
    }
    /// Push `index`, whose record link is `link`.
    pub fn push(head: &AtomicU64, index: usize, link: &AtomicU64) {
        loop {
            let current = head.load(Ordering::Acquire);
            link.store(current & INDEX, Ordering::Relaxed);
            let tag = (current >> 32).wrapping_add(1) << 32;
            if head
                .compare_exchange(
                    current,
                    tag | (index as u64 + 1),
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                return;
            }
        }
    }
}
use free_list::{pop, push};

impl<const T: usize> Core<T> {
    /// A published core for a single address space (host-only venues and
    /// tests), with a process-unique identity and no OFD records yet.
    pub fn new() -> Result<Self, Error> {
        let core = Self {
            identity: AtomicU64::new(0),
            free_tables: AtomicU64::new(0),
            free_ofds: AtomicU64::new(0),
            ofd_count: AtomicU64::new(0),
            ofd_publication: storage::PublicationLock::new(),
            ofd_published: AtomicU64::new(0),
            free_objects: AtomicU64::new(0),
            object_count: AtomicU64::new(0),
            retired_tables: AtomicU64::new(0),
            retired_ofds: AtomicU64::new(0),
            tables: core::array::from_fn(|_| TableRecord::default()),
        };
        let identity = NEXT_AUTHORITY
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .map_err(|_| Error::NoMemory)?;
        core.initialize(identity)?;
        Ok(core)
    }

    /// Publish a zeroed core in place with a nonzero `identity` chosen by the
    /// one initialization venue (unique among authorities it serves). Links
    /// the table free list, then publishes the identity with Release; a core
    /// whose identity reads zero is unpublished and every operation fails
    /// closed. OFD records are published separately, as the venue grows
    /// ([`Authority::publish_ofds`]).
    pub fn initialize(&self, identity: u64) -> Result<(), Error> {
        if identity == 0
            || T >= FREE_INDEX as usize
            || T.checked_mul(MAX_DESCRIPTORS)
                .is_none_or(|n| n == usize::MAX)
            || self.identity.load(Ordering::Acquire) != 0
        {
            return Err(Error::InvalidArgument);
        }
        for i in (0..T).rev() {
            push(&self.free_tables, i, &self.tables[i].next_free);
        }
        self.identity.store(identity, Ordering::Release);
        Ok(())
    }

    pub fn identity(&self) -> u64 {
        self.identity.load(Ordering::Acquire)
    }

    /// Fully linked OFD inventory, observed before a potentially failing allocation.
    /// Authentication uses the separate resolvable count during publication.
    pub fn ofd_count(&self) -> usize {
        self.ofd_published.load(Ordering::Acquire) as usize
    }

    /// Personality object records the venue has published (indices `0..object_count`).
    pub fn object_count(&self) -> usize {
        self.object_count.load(Ordering::Acquire) as usize
    }

    /// Operate on this core with a venue's slot resolution and lock policy.
    pub fn bind<'a, B: SlotBacking, W: LockWait>(
        &'a self,
        backing: &'a B,
        wait: W,
    ) -> Authority<'a, B, W, T> {
        Authority {
            core: self,
            backing,
            wait,
        }
    }
}

/// A venue's view of a [`Core`]: every descriptor operation. Operations lock
/// exactly the tables they touch; OFD references, pins and free lists are
/// lock-free words. No operation allocates, sleeps or calls out except the
/// release callbacks documented per method.
pub struct Authority<'a, B: SlotBacking, W: LockWait, const T: usize> {
    pub(crate) core: &'a Core<T>,
    pub(crate) backing: &'a B,
    pub(crate) wait: W,
}

impl<B: SlotBacking, W: LockWait, const T: usize> record_lock::LockOwners
    for Authority<'_, B, W, T>
{
    fn exists(&self, owner: record_lock::LockOwner) -> bool {
        self.lock_owner_exists(owner)
    }
}

/// An authenticated slot-table mutation scope. Drop releases its one table
/// lock; no host types or storage references escape. Keep the scope strictly
/// around descriptor mutation, never user copy, I/O, service or suspension.
/// Each method commits wholly or refuses before publishing any slot.
#[must_use = "drop releases the table mutation lock"]
pub struct SlotTableTransaction<'view, 'core, B: SlotBacking, W: LockWait, const T: usize> {
    authority: &'view Authority<'core, B, W, T>,
    guard: Locked<'core>,
    table: Table<'core>,
    #[cfg(test)]
    after_first_publication: Option<fn(&Self)>,
}

impl<B: SlotBacking, W: LockWait, const T: usize> SlotTableTransaction<'_, '_, B, W, T> {
    /// Publish two prepared descriptions in the lowest free slots at or above
    /// `min` (reader then writer for pipe2). The pins remain caller-owned on
    /// both success and refusal. Provision backing and prepare user copy
    /// outside this scope; release the preparation pins after publication.
    /// Lock-free lookups cannot observe a half-published pair.
    pub fn install_pair(
        &mut self,
        min: Fd,
        pins: [&OfdPin; 2],
        cloexec: bool,
    ) -> Result<[Fd; 2], Error> {
        if min.0 < 0 {
            return Err(Error::InvalidArgument);
        }
        let c = self.authority;
        c.check_pin(pins[0])?;
        c.check_pin(pins[1])?;
        let first = self.table.allocate(min.0 as usize)?;
        // No bitmap/slot change during preparation: the next lowest hole is
        // strictly above the first, so two searches suffice without a scan.
        let second = self.table.allocate(first + 1)?;
        let covered = [c.cover(first)?, c.cover(second)?];
        c.retain(pins[0].key.index, REF)?;
        if let Err(error) = c.retain(pins[1].key.index, REF) {
            // The preparation pin prevents this rollback being a final hold.
            c.drop_hold(pins[0].key.index, REF)?;
            return Err(error);
        }
        self.guard.record.begin_write();
        for (fd, pin) in [(covered[0], pins[0]), (covered[1], pins[1])] {
            self.table.storage.install(
                fd,
                Entry {
                    ofd: pin.key.index,
                    cloexec,
                },
            );
            #[cfg(test)]
            if fd.0 == first
                && let Some(probe) = self.after_first_publication
            {
                probe(self);
            }
        }
        self.guard.record.end_write();
        Ok([Fd(first as i32), Fd(second as i32)])
    }
}

pub(crate) struct Locked<'a> {
    pub(crate) record: &'a TableRecord,
    release: Option<(
        &'a dyn carrick_sched_core::object_wait::ipc_release::IpcLockRelease,
        carrick_sched_core::object_wait::ipc_release::IpcLockIndex,
    )>,
}
impl Drop for Locked<'_> {
    fn drop(&mut self) {
        self.record.lock.store(0, Ordering::Release);
        if let Some((release, index)) = self.release {
            release.released(index);
        }
    }
}

impl<'a, B: SlotBacking, W: LockWait, const T: usize> Authority<'a, B, W, T> {
    /// Raise the venue's descriptor ceiling over `fd` and require that it
    /// covers it: the only constructor of [`Covered`]. Call before any
    /// effect of the install, so a refusal leaves nothing to roll back.
    fn cover(&self, fd: usize) -> Result<Covered, Error> {
        if self.backing.cover_descriptor(fd) {
            Ok(Covered(fd))
        } else {
            Err(Error::BadBacking)
        }
    }

    /// Authenticate and lock one table for a typed mutation transaction.
    /// CLONE_FILES clients use the same TableId; no second table is created.
    pub fn transaction(
        &self,
        table: TableId,
    ) -> Result<SlotTableTransaction<'_, 'a, B, W, T>, Error> {
        let (guard, table) = self.lock(table)?;
        Ok(SlotTableTransaction {
            authority: self,
            guard,
            table,
            #[cfg(test)]
            after_first_publication: None,
        })
    }
    pub(crate) fn identity(&self) -> Result<u64, Error> {
        match self.core.identity.load(Ordering::Acquire) {
            0 => Err(Error::StaleTable),
            id => Ok(id),
        }
    }

    /// Wait for a table's writer after the `attempt`-th failed try; `false`
    /// gives up.
    pub(crate) fn wait_for_holder(&self, attempt: u32) -> bool {
        self.backing.lock_holders_run() && self.wait.wait(attempt)
    }

    pub(crate) fn acquire(&self, index: usize) -> Result<Locked<'a>, Error> {
        let record = self.core.tables.get(index).ok_or(Error::StaleTable)?;
        let mut attempt: u32 = 0;
        loop {
            if record
                .lock
                .compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                let release = self.backing.table_lock_release().map(|release| {
                    let Some(index) =
                        carrick_sched_core::object_wait::ipc_release::IpcLockIndex::table(index)
                    else {
                        unreachable!("IPC table outside its release domain");
                    };
                    (release, index)
                });
                return Ok(Locked { record, release });
            }
            attempt = attempt.saturating_add(1);
            if !self.wait_for_holder(attempt) {
                return Err(Error::Contended);
            }
        }
    }

    pub(crate) fn storage(&self, extent: Extent) -> Result<TableStorage<'a>, Error> {
        if extent.capacity == 0 {
            return Ok(TableStorage::empty());
        }
        let (entries, bitmap) = self.backing.resolve(extent).ok_or(Error::BadBacking)?;
        if entries.len() as u64 != extent.capacity {
            return Err(Error::BadBacking);
        }
        TableStorage::new(entries, bitmap).map_err(|_| Error::BadBacking)
    }

    pub(crate) fn record_extent(record: &TableRecord) -> Extent {
        Extent {
            token: record.extent_token.load(Ordering::Relaxed),
            capacity: record.extent_capacity.load(Ordering::Relaxed),
        }
    }

    /// Lock `id`'s table and resolve its storage; authenticates authority,
    /// index, liveness and generation after the lock is held.
    fn lock(&self, id: TableId) -> Result<(Locked<'a>, Table<'a>), Error> {
        self.lock_in_states(id, &[TABLE_LIVE])
    }

    fn lock_in_states(
        &self,
        id: TableId,
        states: &[u32],
    ) -> Result<(Locked<'a>, Table<'a>), Error> {
        if id.authority != self.identity()? {
            return Err(Error::StaleTable);
        }
        let record = self.core.tables.get(id.index).ok_or(Error::StaleTable)?;
        let guard = self.acquire(id.index)?;
        if !states.contains(&record.state.load(Ordering::Acquire))
            || record.generation.load(Ordering::Relaxed) != id.generation
        {
            return Err(Error::StaleTable);
        }
        let table = Table {
            storage: self.storage(Self::record_extent(record))?,
            limit: record.limit.load(Ordering::Relaxed) as usize,
        };
        Ok((guard, table))
    }

    /// A published OFD record. Indices come from slots this authority wrote,
    /// from checked pins or from its free list, so a failure is a venue bug
    /// (fail closed).
    fn ofd(&self, index: u32) -> Result<&'a OfdRecord, Error> {
        if u64::from(index) >= self.core.ofd_count.load(Ordering::Acquire) {
            return Err(Error::BadBacking);
        }
        self.backing.ofd(index as usize).ok_or(Error::BadBacking)
    }

    fn snapshot(&self, index: u32) -> Result<Description, Error> {
        let ofd = self.ofd(index)?;
        let (access, flags) = decode_mode(
            ofd.mode.load(Ordering::Acquire),
            ofd.immutable.load(Ordering::Relaxed),
        );
        Ok(Description {
            backing: BackingToken(ofd.backing.load(Ordering::Relaxed)),
            offset: Offset(ofd.offset.load(Ordering::Acquire)),
            access,
            flags,
        })
    }

    /// Publish `count` more OFD records: the venue has made records
    /// `ofd_count()..ofd_count() + count` resolvable, zero-filled and used by
    /// nothing else. The count is published (Release) before the records
    /// join the free list, so every index the list hands out resolves. The
    /// shared publication lock serializes venues through the last free-list
    /// push. Admission observes a separate completed count, never a segment
    /// still being linked. O(count), outside every table lock.
    pub fn publish_ofds(&self, count: usize) -> Result<(), Error> {
        let _guard = self
            .core
            .ofd_publication
            .acquire(&self.wait)
            .map_err(|_| Error::Contended)?;
        self.publish_ofds_locked(count)
    }

    /// Grow once from the failed allocation's observation. A completed peer
    /// publication is success even at the ceiling: its free list is now ready.
    pub fn grow_ofds(&self, seen: usize, segment: usize, limit: usize) -> Result<usize, Error> {
        let _guard = self
            .core
            .ofd_publication
            .acquire(&self.wait)
            .map_err(|_| Error::Contended)?;
        let first = self.core.ofd_count.load(Ordering::Acquire) as usize;
        if first != seen {
            return Ok(0);
        }
        let count = segment.min(limit.saturating_sub(first));
        if count == 0 {
            return Err(Error::TooManyFiles);
        }
        self.publish_ofds_locked(count)?;
        Ok(count)
    }

    fn publish_ofds_locked(&self, count: usize) -> Result<(), Error> {
        self.identity()?;
        let first = self.core.ofd_count.load(Ordering::Acquire);
        let end = first
            .checked_add(count as u64)
            .filter(|end| *end < FREE_INDEX)
            .ok_or(Error::InvalidArgument)?;
        if count == 0 {
            return Ok(());
        }
        for index in [first, end - 1] {
            let record = self.backing.ofd(index as usize).ok_or(Error::BadBacking)?;
            if record.holds.load(Ordering::Relaxed) != 0 {
                return Err(Error::BadBacking);
            }
        }
        self.core.ofd_count.store(end, Ordering::Release);
        #[cfg(all(test, not(feature = "loom")))]
        tests::observe_ofd_publication(first as usize, self.core.ofd_count());
        for index in (first..end).rev() {
            let record = self.ofd(index as u32)?;
            push(&self.core.free_ofds, index as usize, &record.next_free);
        }
        self.core.ofd_published.store(end, Ordering::Release);
        Ok(())
    }

    fn alloc_ofd(&self, description: Description) -> Result<u32, Error> {
        let index = pop(&self.core.free_ofds, |i| {
            self.ofd(u32::try_from(i).ok()?)
                .ok()
                .map(|o| o.next_free.load(Ordering::Relaxed))
        })
        .ok_or(Error::NeedsOfds)?;
        let index = u32::try_from(index).map_err(|_| Error::BadBacking)?;
        let ofd = self.ofd(index)?;
        ofd.backing.store(description.backing.0, Ordering::Relaxed);
        ofd.offset.store(description.offset.0, Ordering::Relaxed);
        ofd.immutable
            .store(description.flags.immutable, Ordering::Relaxed);
        ofd.mode.store(
            encode_mode(description.access, description.flags),
            Ordering::Relaxed,
        );
        ofd.close_effects.store(0, Ordering::Relaxed);
        if let Some(identity) = self.backing.ofd_identity(index as usize) {
            identity.clear();
        }
        ofd.holds.store(REF, Ordering::Release);
        Ok(index)
    }

    fn free_ofd(&self, index: u32) -> Result<(), Error> {
        let ofd = self.ofd(index)?;
        ofd.close_effects.store(0, Ordering::Relaxed);
        // A generation that cannot advance retires the record (fail closed).
        if ofd.generation.fetch_add(1, Ordering::AcqRel) < u64::MAX - 1 {
            push(&self.core.free_ofds, index as usize, &ofd.next_free);
        }
        Ok(())
    }

    /// Add one descriptor reference or pin; refuses to resurrect a finalized
    /// description or overflow either half.
    fn retain(&self, index: u32, amount: u64) -> Result<(), Error> {
        let holds = &self.ofd(index)?.holds;
        let mut current = holds.load(Ordering::Relaxed);
        loop {
            let half = if amount == REF {
                current >> 32
            } else {
                current & FREE_INDEX
            };
            if current == 0 || half == FREE_INDEX {
                return Err(Error::NoMemory);
            }
            match holds.compare_exchange_weak(
                current,
                current + amount,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Ok(()),
                Err(seen) => current = seen,
            }
        }
    }

    /// [`Self::retain`] for a lookup that may race the final release:
    /// `Ok(false)` when the record was already finalized (nothing changed),
    /// `NoMemory` only when the live description's half is saturated.
    fn retain_unless_final(&self, index: u32, amount: u64) -> Result<bool, Error> {
        let holds = &self.ofd(index)?.holds;
        let mut current = holds.load(Ordering::Relaxed);
        loop {
            if current == 0 {
                return Ok(false);
            }
            let half = if amount == REF {
                current >> 32
            } else {
                current & FREE_INDEX
            };
            if half == FREE_INDEX {
                return Err(Error::NoMemory);
            }
            match holds.compare_exchange_weak(
                current,
                current + amount,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Ok(true),
                Err(seen) => current = seen,
            }
        }
    }

    /// Drop one reference or pin; the caller that reaches zero receives the
    /// description and frees the record (exactly once).
    fn drop_hold(&self, index: u32, amount: u64) -> Result<Option<Description>, Error> {
        let holds = &self.ofd(index)?.holds;
        let mut current = holds.load(Ordering::Relaxed);
        loop {
            let half = if amount == REF {
                current >> 32
            } else {
                current & FREE_INDEX
            };
            if half == 0 {
                return Err(Error::StalePin);
            }
            match holds.compare_exchange_weak(
                current,
                current - amount,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(seen) => current = seen,
            }
        }
        if current != amount {
            return Ok(None);
        }
        let released = self.snapshot(index)?;
        self.free_ofd(index)?;
        Ok(Some(released))
    }

    fn close_locked(&self, table: &Table<'a>, fd: Fd) -> Result<Option<Description>, Error> {
        let entry = table.entry(fd)?;
        table.storage.vacate(fd.0 as usize);
        self.drop_hold(entry.ofd, REF)
    }

    fn drop_hold_filtered(
        &self,
        index: u32,
        amount: u64,
        release_here: impl FnOnce(Description) -> bool,
    ) -> Result<DeferredRelease, Error> {
        let ofd = self.ofd(index)?;
        let mut current = ofd.holds.load(Ordering::Relaxed);
        loop {
            let half = if amount == REF {
                current >> 32
            } else {
                current & FREE_INDEX
            };
            if half == 0 {
                return Err(Error::StalePin);
            }
            match ofd.holds.compare_exchange_weak(
                current,
                current - amount,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(seen) => current = seen,
            }
        }
        if current != amount {
            return Ok(DeferredRelease::None);
        }
        let released_generation = ofd.generation.load(Ordering::Acquire);
        let released = self.snapshot(index)?;
        if release_here(released) {
            self.free_ofd(index)?;
            Ok(DeferredRelease::Now(released))
        } else {
            push(&self.core.retired_ofds, index as usize, &ofd.next_free);
            Ok(DeferredRelease::Deferred(OfdKey {
                index,
                generation: released_generation,
            }))
        }
    }

    fn close_locked_filtered(
        &self,
        table: &Table<'a>,
        fd: Fd,
        release_here: impl FnOnce(Description) -> bool,
    ) -> Result<Retired, Error> {
        let entry = table.entry(fd)?;
        self.retire_entry_filtered(table, fd, entry.ofd, release_here)
    }

    /// Vacate `fd`, whose entry names `ofd`, under the table's lock: the
    /// file is read before the hold drops (a final drop clears it).
    fn retire_entry_filtered(
        &self,
        table: &Table<'a>,
        fd: Fd,
        ofd: u32,
        release_here: impl FnOnce(Description) -> bool,
    ) -> Result<Retired, Error> {
        let file = self.ofd_file(ofd);
        table.storage.vacate(fd.0 as usize);
        Ok(Retired {
            release: self.drop_hold_filtered(ofd, REF, release_here)?,
            file,
        })
    }

    /// The file description `ofd` names, when it was opened with one.
    fn ofd_file(&self, ofd: u32) -> Option<record_lock::FileIdentity> {
        self.backing
            .ofd_identity(ofd as usize)
            .and_then(record_lock::OfdIdentityRecord::identity)
    }

    fn publish(&self, index: usize, limit: usize, storage: Extent) -> TableId {
        let record = &self.core.tables[index];
        let generation = record.generation.load(Ordering::Relaxed) + 1;
        record.begin_write();
        record.limit.store(limit as u64, Ordering::Relaxed);
        record.retired.store(0, Ordering::Relaxed);
        record.extent_token.store(storage.token, Ordering::Relaxed);
        record
            .extent_capacity
            .store(storage.capacity, Ordering::Relaxed);
        record.generation.store(generation, Ordering::Relaxed);
        record.state.store(TABLE_LIVE, Ordering::Release);
        record.end_write();
        TableId {
            authority: self.core.identity.load(Ordering::Relaxed),
            index,
            generation,
        }
    }

    pub(crate) fn pop_table(&self) -> Result<usize, Error> {
        let tables = &self.core.tables;
        pop(&self.core.free_tables, |i| {
            tables.get(i).map(|t| t.next_free.load(Ordering::Relaxed))
        })
        .ok_or(Error::NoMemory)
    }

    pub(crate) fn push_table(&self, index: usize) {
        let record = &self.core.tables[index];
        // Exhausted table IDs fail closed: the slot is never reused.
        if record.generation.load(Ordering::Relaxed) < u64::MAX {
            push(&self.core.free_tables, index, &record.next_free);
        }
    }

    /// Create an empty table over `storage`, consumed (swapped for
    /// [`Extent::EMPTY`]) only on success.
    pub fn create_table(&self, limit: usize, storage: &mut Extent) -> Result<TableId, Error> {
        self.identity()?;
        if limit > MAX_DESCRIPTORS {
            return Err(Error::InvalidArgument);
        }
        let view = self.storage(*storage)?;
        let index = self.pop_table()?;
        let guard = match self.acquire(index) {
            Ok(guard) => guard,
            Err(e) => {
                self.push_table(index);
                return Err(e);
            }
        };
        view.clear();
        let id = self.publish(index, limit, core::mem::take(storage));
        drop(guard);
        Ok(id)
    }
    /// Changing the soft limit never closes existing descriptors above it.
    /// The venue validates RLIMIT_NOFILE against its hard limit and nr_open;
    /// neither soft nor hard limits are constrained by currently supplied backing.
    pub fn set_limit(&self, table: TableId, limit: usize) -> Result<(), Error> {
        if limit > MAX_DESCRIPTORS {
            return Err(Error::InvalidArgument);
        }
        let (guard, _) = self.lock(table)?;
        guard.record.limit.store(limit as u64, Ordering::Relaxed);
        Ok(())
    }
    /// Install a newly opened description. On error the caller still owns backing.
    pub fn open(
        &self,
        table: TableId,
        min: Fd,
        description: Description,
        cloexec: bool,
    ) -> Result<Fd, Error> {
        self.open_identified(table, min, description, None, cloexec)
    }

    /// [`Self::open`] of a file whose [`record_lock::FileIdentity`] the
    /// venue knows: the description is stamped before any descriptor names
    /// it, so every lock taken through it finds its file.
    pub fn open_identified(
        &self,
        table: TableId,
        min: Fd,
        description: Description,
        identity: Option<record_lock::FileIdentity>,
        cloexec: bool,
    ) -> Result<Fd, Error> {
        if min.0 < 0 {
            return Err(Error::InvalidArgument);
        }
        let (_guard, t) = self.lock(table)?;
        let fd = t.allocate(min.0 as usize)?;
        let covered = self.cover(fd)?;
        let ofd = self.alloc_ofd(description)?;
        if let (Some(identity), Some(record)) = (identity, self.backing.ofd_identity(ofd as usize))
        {
            record.stamp(identity);
        }
        t.storage.install(covered, Entry { ofd, cloexec });
        Ok(Fd(fd as i32))
    }

    /// The file `fd` names, when its description was opened with an
    /// identity. Lock-free like [`Self::get`].
    pub fn file_identity(
        &self,
        table: TableId,
        fd: Fd,
    ) -> Result<Option<record_lock::FileIdentity>, Error> {
        let mut attempt: u32 = 0;
        loop {
            let (record, seq, storage) = self.read_table(table)?;
            let entry = Self::slot(&storage, fd);
            let identity = entry.map(|entry| {
                self.backing
                    .ofd_identity(entry.ofd as usize)
                    .and_then(record_lock::OfdIdentityRecord::identity)
            });
            if Self::slot(&storage, fd) == entry && record.unchanged_since(seq) {
                return identity.ok_or(Error::BadFd);
            }
            attempt = attempt.saturating_add(1);
            if !self.wait_for_holder(attempt) {
                return Err(Error::Contended);
            }
        }
    }

    /// The file a pinned description names, when it was opened with an
    /// identity ([`Self::open_identified`]).
    pub fn pinned_identity(
        &self,
        pin: &OfdPin,
    ) -> Result<Option<record_lock::FileIdentity>, Error> {
        self.check_pin(pin)?;
        Ok(self
            .backing
            .ofd_identity(pin.key.index as usize)
            .and_then(record_lock::OfdIdentityRecord::identity))
    }
    /// Whether `fd` still names the pinned description. Lock-free like
    /// [`Self::get`]: a venue that just took a record lock through `fd`
    /// asks this under its lock table's exclusion, so a close that retired
    /// `fd` first is seen here and a later one releases the lock itself.
    pub fn names_pinned(&self, table: TableId, fd: Fd, pin: &OfdPin) -> Result<bool, Error> {
        self.check_pin(pin)?;
        let mut attempt: u32 = 0;
        loop {
            let (record, seq, storage) = self.read_table(table)?;
            let entry = Self::slot(&storage, fd);
            if Self::slot(&storage, fd) == entry && record.unchanged_since(seq) {
                // The pin keeps its description's index from reuse.
                return Ok(entry.is_some_and(|entry| entry.ofd == pin.key.index));
            }
            attempt = attempt.saturating_add(1);
            if !self.wait_for_holder(attempt) {
                return Err(Error::Contended);
            }
        }
    }

    /// O(1) read-only snapshot, taking no lock (see [`TableRecord`]); it
    /// retains nothing. `Contended` only while a writer keeps changing the
    /// table's extent or identity past the wait policy.
    pub fn get(&self, table: TableId, fd: Fd) -> Result<Description, Error> {
        let mut attempt: u32 = 0;
        loop {
            let (record, seq, storage) = self.read_table(table)?;
            let entry = Self::slot(&storage, fd);
            let snapshot = entry.map(|e| self.snapshot(e.ofd)).transpose();
            if Self::slot(&storage, fd) == entry && record.unchanged_since(seq) {
                return snapshot?.ok_or(Error::BadFd);
            }
            attempt = attempt.saturating_add(1);
            if !self.wait_for_holder(attempt) {
                return Err(Error::Contended);
            }
        }
    }

    /// O(1) read-only snapshot of the table's soft descriptor limit
    /// (`RLIMIT_NOFILE`), taking no lock. `Contended` as for [`Self::get`].
    pub fn limit(&self, table: TableId) -> Result<usize, Error> {
        self.read_table_in_states(table, &[TABLE_LIVE])
            .map(|(_, _, _, limit)| limit)
    }

    /// O(1) read-only snapshot of the host work retained for this numeric
    /// close. Kept separate from [`Description`] so the hot by-value backing
    /// snapshot does not grow with close-only metadata.
    pub fn close_effects(&self, table: TableId, fd: Fd) -> Result<CloseEffects, Error> {
        let mut attempt: u32 = 0;
        loop {
            let (record, seq, storage) = self.read_table(table)?;
            let entry = Self::slot(&storage, fd);
            let effects = entry
                .map(|entry| {
                    self.ofd(entry.ofd).map(|ofd| {
                        CloseEffects::from_bits(ofd.close_effects.load(Ordering::Acquire))
                    })
                })
                .transpose();
            if Self::slot(&storage, fd) == entry && record.unchanged_since(seq) {
                return effects?.ok_or(Error::BadFd);
            }
            attempt = attempt.saturating_add(1);
            if !self.wait_for_holder(attempt) {
                return Err(Error::Contended);
            }
        }
    }

    /// The lock-free view of `id`'s table: its record, the `seq` it was read
    /// at, and its slots. Every use validates with `unchanged_since(seq)`;
    /// a retired extent's bytes are never trusted past that check.
    fn read_table(&self, id: TableId) -> Result<(&'a TableRecord, u64, TableStorage<'a>), Error> {
        self.read_table_in_states(id, &[TABLE_LIVE])
            .map(|(record, seq, storage, _)| (record, seq, storage))
    }

    fn read_table_in_states(
        &self,
        id: TableId,
        states: &[u32],
    ) -> Result<(&'a TableRecord, u64, TableStorage<'a>, usize), Error> {
        if id.authority != self.identity()? {
            return Err(Error::StaleTable);
        }
        let record = self.core.tables.get(id.index).ok_or(Error::StaleTable)?;
        let mut attempt: u32 = 0;
        loop {
            let seq = record.seq.load(Ordering::Acquire);
            if seq & 1 == 0 {
                let live = states.contains(&record.state.load(Ordering::Relaxed))
                    && record.generation.load(Ordering::Relaxed) == id.generation;
                let extent = Self::record_extent(record);
                let limit = record.limit.load(Ordering::Relaxed) as usize;
                if record.unchanged_since(seq) {
                    if !live {
                        return Err(Error::StaleTable);
                    }
                    return Ok((record, seq, self.storage(extent)?, limit));
                }
            }
            attempt = attempt.saturating_add(1);
            if !self.wait_for_holder(attempt) {
                return Err(Error::Contended);
            }
        }
    }

    fn slot(storage: &TableStorage<'_>, fd: Fd) -> Option<Entry> {
        usize::try_from(fd.0).ok().and_then(|fd| storage.get(fd))
    }
    /// Descriptor references to `fd`'s description (pins are not counted).
    pub fn refcount(&self, table: TableId, fd: Fd) -> Result<usize, Error> {
        let (_guard, t) = self.lock(table)?;
        let holds = self.ofd(t.entry(fd)?.ofd)?.holds.load(Ordering::Acquire);
        Ok((holds >> 32) as usize)
    }
    pub fn set_offset(&self, table: TableId, fd: Fd, offset: Offset) -> Result<(), Error> {
        let (_guard, t) = self.lock(table)?;
        let ofd = self.ofd(t.entry(fd)?.ofd)?;
        ofd.offset.store(offset.0, Ordering::Release);
        Ok(())
    }
    pub fn getfd(&self, table: TableId, fd: Fd) -> Result<bool, Error> {
        let (_guard, t) = self.lock(table)?;
        Ok(t.entry(fd)?.cloexec)
    }
    pub fn setfd(&self, table: TableId, fd: Fd, cloexec: bool) -> Result<(), Error> {
        let (_guard, t) = self.lock(table)?;
        let mut entry = t.entry(fd)?;
        entry.cloexec = cloexec;
        t.storage.update(fd.0 as usize, entry);
        Ok(())
    }
    pub fn getfl(&self, table: TableId, fd: Fd) -> Result<(AccessMode, StatusFlags), Error> {
        let d = self.get(table, fd)?;
        Ok((d.access, d.flags))
    }
    /// Only Linux's five mutable status flags change. Venue authorizes append-only,
    /// NOATIME ownership, DIRECT support and asynchronous notification before commit.
    /// The flags word is shared by every table naming the description (fork,
    /// SCM_RIGHTS) and updated atomically.
    pub fn setfl(&self, table: TableId, fd: Fd, flags: StatusFlags) -> Result<(), Error> {
        let (_guard, t) = self.lock(table)?;
        let ofd = self.ofd(t.entry(fd)?.ofd)?;
        Self::set_ofd_flags(ofd, flags)
    }

    fn set_ofd_flags(ofd: &OfdRecord, flags: StatusFlags) -> Result<(), Error> {
        let requested = encode_mode(AccessMode::ReadOnly, flags) & MODE_MUTABLE;
        let mut current = ofd.mode.load(Ordering::Acquire);
        loop {
            if current & MODE_ACCESS == 3 {
                return Err(Error::BadFd);
            }
            let next = (current & !MODE_MUTABLE) | requested;
            match ofd
                .mode
                .compare_exchange_weak(current, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(()),
                Err(seen) => current = seen,
            }
        }
    }
    pub fn dup(&self, table: TableId, old: Fd) -> Result<Fd, Error> {
        let (_guard, t) = self.lock(table)?;
        self.duplicate_min(&t, old, 0, false)
    }
    /// F_DUPFD and F_DUPFD_CLOEXEC. A minimum outside the soft limit is EINVAL.
    pub fn dupfd(&self, table: TableId, old: Fd, min: Fd, cloexec: bool) -> Result<Fd, Error> {
        let (_guard, t) = self.lock(table)?;
        t.entry(old)?;
        if min.0 < 0 || min.0 as usize >= t.limit {
            return Err(Error::InvalidArgument);
        }
        self.duplicate_min(&t, old, min.0 as usize, cloexec)
    }
    fn duplicate_min(
        &self,
        t: &Table<'a>,
        old: Fd,
        min: usize,
        cloexec: bool,
    ) -> Result<Fd, Error> {
        let entry = t.entry(old)?;
        let fd = t.allocate(min)?;
        let covered = self.cover(fd)?;
        self.retain(entry.ofd, REF)?;
        t.storage.install(
            covered,
            Entry {
                ofd: entry.ofd,
                cloexec,
            },
        );
        Ok(Fd(fd as i32))
    }
    /// Atomically replace new; return the displaced OFD only on its last ref.
    /// Same-fd dup2 succeeds even after the soft limit was lowered below old.
    pub fn dup2(&self, table: TableId, old: Fd, new: Fd) -> Result<Option<Description>, Error> {
        let (_guard, t) = self.lock(table)?;
        t.entry(old)?;
        if old == new {
            return Ok(None);
        }
        self.duplicate_exact(&t, old, new, false)
    }
    /// The personality rejects all raw flags except O_CLOEXEC before calling.
    pub fn dup3(
        &self,
        table: TableId,
        old: Fd,
        new: Fd,
        cloexec: bool,
    ) -> Result<Option<Description>, Error> {
        if old == new {
            return Err(Error::InvalidArgument);
        }
        let (_guard, t) = self.lock(table)?;
        self.duplicate_exact(&t, old, new, cloexec)
    }
    fn duplicate_exact(
        &self,
        t: &Table<'a>,
        old: Fd,
        new: Fd,
        cloexec: bool,
    ) -> Result<Option<Description>, Error> {
        let entry = t.entry(old)?;
        self.replace_exact(t, entry.ofd, new, cloexec)
    }

    fn replace_exact(
        &self,
        t: &Table<'a>,
        ofd: u32,
        new: Fd,
        cloexec: bool,
    ) -> Result<Option<Description>, Error> {
        if new.0 < 0 || new.0 as usize >= t.limit {
            return Err(Error::BadFd);
        }
        if new.0 as usize >= t.storage.capacity() {
            return Err(Error::NeedsBacking {
                descriptors: new.0 as usize + 1,
            });
        }
        if t.storage.reserved(new.0 as usize) {
            return Err(Error::Busy);
        }
        let covered = self.cover(new.0 as usize)?;
        // Retain first, so replacing an alias cannot temporarily finalize it.
        self.retain(ofd, REF)?;
        let released = match self.close_locked(t, new) {
            Ok(d) => d,
            Err(Error::BadFd) => None,
            Err(e) => return Err(e),
        };
        t.storage.install(covered, Entry { ofd, cloexec });
        Ok(released)
    }
    /// Remove `fd`. Returns the description exactly when this removed its
    /// final hold: a pinned description is released by its last
    /// [`Authority::unpin`] instead.
    #[must_use = "the last-reference description owns backing resources to release"]
    pub fn close(&self, table: TableId, fd: Fd) -> Result<Option<Description>, Error> {
        let (_guard, t) = self.lock(table)?;
        self.close_locked(&t, fd)
    }

    fn replace_exact_filtered(
        &self,
        t: &Table<'a>,
        ofd: u32,
        new: Fd,
        cloexec: bool,
        release_here: impl FnOnce(Description) -> bool,
    ) -> Result<Retired, Error> {
        if new.0 < 0 || new.0 as usize >= t.limit {
            return Err(Error::BadFd);
        }
        if new.0 as usize >= t.storage.capacity() {
            return Err(Error::NeedsBacking {
                descriptors: new.0 as usize + 1,
            });
        }
        if t.storage.reserved(new.0 as usize) {
            return Err(Error::Busy);
        }
        let covered = self.cover(new.0 as usize)?;
        self.retain(ofd, REF)?;
        let released = match self.close_locked_filtered(t, new, release_here) {
            Ok(retired) => retired,
            Err(Error::BadFd) => Retired::NONE,
            Err(e) => return Err(e),
        };
        t.storage.install(covered, Entry { ofd, cloexec });
        Ok(released)
    }

    /// Ring-side `dup2` that defers physical release of host-backed OFDs to
    /// [`Authority::take_retired_ofd`].
    pub fn dup2_filtered(
        &self,
        table: TableId,
        old: Fd,
        new: Fd,
        release_here: impl FnOnce(Description) -> bool,
    ) -> Result<Retired, Error> {
        let (_guard, t) = self.lock(table)?;
        let entry = t.entry(old)?;
        if old == new {
            return Ok(Retired::NONE);
        }
        self.replace_exact_filtered(&t, entry.ofd, new, false, release_here)
    }

    /// Ring-side `dup3` that defers physical release of host-backed OFDs to
    /// [`Authority::take_retired_ofd`].
    pub fn dup3_filtered(
        &self,
        table: TableId,
        old: Fd,
        new: Fd,
        cloexec: bool,
        release_here: impl FnOnce(Description) -> bool,
    ) -> Result<Retired, Error> {
        if old == new {
            return Err(Error::InvalidArgument);
        }
        let (_guard, t) = self.lock(table)?;
        let entry = t.entry(old)?;
        self.replace_exact_filtered(&t, entry.ofd, new, cloexec, release_here)
    }

    /// Ring-side `close` that defers physical release of host-backed OFDs to
    /// [`Authority::take_retired_ofd`].
    pub fn close_filtered(
        &self,
        table: TableId,
        fd: Fd,
        release_here: impl FnOnce(Description) -> bool,
    ) -> Result<Retired, Error> {
        let (_guard, t) = self.lock(table)?;
        self.close_locked_filtered(&t, fd, release_here)
    }

    /// Pop and free one finalized OFD whose physical backing release was
    /// deferred to the host (`close_filtered` / `dup2_filtered` / `dup3_filtered`).
    pub fn take_retired_ofd(&self) -> Result<Option<Description>, Error> {
        let count = self.core.ofd_count.load(Ordering::Acquire) as usize;
        let Some(index) = pop(&self.core.retired_ofds, |i| {
            if i >= count {
                return None;
            }
            self.backing
                .ofd(i)
                .map(|ofd| ofd.next_free.load(Ordering::Relaxed))
        }) else {
            return Ok(None);
        };
        let index = index as u32;
        let released = self.snapshot(index)?;
        self.free_ofd(index)?;
        Ok(Some(released))
    }
    /// Inclusive range, bounded by storage even for last=u32::MAX.
    /// CLOSE_RANGE_UNSHARE is fork + venue publication + this operation; it
    /// cannot be implemented by mutating a CLONE_FILES table in place.
    /// `release` runs under the table's lock and must not reenter it.
    pub fn close_range(
        &self,
        table: TableId,
        first: u32,
        last: u32,
        cloexec: bool,
        mut release: impl FnMut(Description),
    ) -> Result<(), Error> {
        if first > last {
            return Err(Error::InvalidArgument);
        }
        let (_guard, t) = self.lock(table)?;
        for fd in first as usize..t.range_end(last) {
            let Some(mut entry) = t.storage.get(fd) else {
                continue;
            };
            if cloexec {
                entry.cloexec = true;
                t.storage.update(fd, entry);
            } else if let Some(d) = self.close_locked(&t, Fd(fd as i32))? {
                release(d);
            }
        }
        Ok(())
    }
    /// The lowest open descriptor in `[from, last]`, bounded by storage as
    /// [`Self::close_range`] is, or `None` when the range holds none. A ring
    /// `close_range` walks the open numbers with this and closes each through
    /// its one owned `close`, so the cost follows the table, never `last`.
    pub fn next_open(&self, table: TableId, from: u32, last: u32) -> Result<Option<Fd>, Error> {
        let (_guard, t) = self.lock(table)?;
        Ok((from as usize..t.range_end(last))
            .find(|&fd| t.storage.get(fd).is_some())
            .map(|fd| Fd(fd as i32)))
    }
    /// CLOSE_RANGE_UNSHARE: prepare a private successor without changing the
    /// old CLONE_FILES table. The venue must atomically publish the returned ID
    /// for the calling task and retire its old ownership under the same lock.
    /// Invalid ranges and exhausted table storage leave the source untouched.
    pub fn unshare_close_range(
        &self,
        table: TableId,
        first: u32,
        last: u32,
        cloexec: bool,
        release: impl FnMut(Description),
        storage: &mut Extent,
    ) -> Result<TableId, Error> {
        if first > last {
            return Err(Error::InvalidArgument);
        }
        let successor = self.fork(table, storage)?;
        self.close_range(successor, first, last, cloexec, release)?;
        Ok(successor)
    }
    /// Grow `table`'s backing to hold `descriptors`, funding it at most once
    /// per demand. The table's lock is held from the capacity check to the
    /// installation, so growers of one shared table take turns: a caller
    /// whose demand a peer already met returns `Ok` without calling `fund`
    /// (its `storage` stays empty), and no two growers ever hold a new
    /// extent for the same table at once. Otherwise `fund` fills `storage`
    /// with an extent of at least `descriptors` slots, which replaces the
    /// backing without changing table identity, entries or OFD refs;
    /// `storage` then receives the retired extent. On `Err` nothing is
    /// installed and `storage` holds whatever `fund` supplied, for the
    /// caller to reclaim. `fund` runs under the table's lock: it may take
    /// the venue's storage lock and must not reenter this authority.
    pub fn grow_table_to(
        &self,
        table: TableId,
        descriptors: usize,
        storage: &mut Extent,
        fund: impl FnOnce(&mut Extent) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if storage.capacity != 0 {
            return Err(Error::InvalidArgument);
        }
        let (guard, t) = self.lock_in_states(table, &[TABLE_LIVE])?;
        if t.storage.capacity() >= descriptors {
            return Ok(());
        }
        fund(storage)?;
        if storage.capacity < descriptors as u64 {
            return Err(Error::InvalidArgument);
        }
        self.install_backing(guard, t, storage)
    }

    /// Swap caller-provisioned backing into `table`; `storage` receives the
    /// retired extent. Failure changes neither input nor installed storage.
    /// Venues grow through [`Self::grow_table_to`], which also funds once.
    #[cfg(test)]
    pub(crate) fn grow_table(&self, table: TableId, storage: &mut Extent) -> Result<(), Error> {
        self.grow_table_in_states(table, storage, &[TABLE_LIVE])
    }

    fn grow_table_in_states(
        &self,
        table: TableId,
        storage: &mut Extent,
        states: &[u32],
    ) -> Result<(), Error> {
        let (guard, t) = self.lock_in_states(table, states)?;
        if storage.capacity < t.storage.capacity() as u64 {
            return Err(Error::InvalidArgument);
        }
        self.install_backing(guard, t, storage)
    }

    fn install_backing(
        &self,
        guard: Locked<'a>,
        t: Table<'a>,
        storage: &mut Extent,
    ) -> Result<(), Error> {
        let larger = self.storage(*storage)?;
        larger.clear();
        for (fd, slot) in t.storage.entries.iter().enumerate() {
            larger.entries[fd]
                .0
                .store(slot.0.load(Ordering::Relaxed), Ordering::Relaxed);
        }
        larger.rebuild();
        let retired = Self::record_extent(guard.record);
        guard.record.begin_write();
        guard
            .record
            .extent_token
            .store(storage.token, Ordering::Relaxed);
        guard
            .record
            .extent_capacity
            .store(storage.capacity, Ordering::Relaxed);
        guard.record.end_write();
        *storage = retired;
        Ok(())
    }
    /// Copy descriptor flags/limit, retaining each OFD once per copied fd.
    /// Caller supplies backing at least as large as the parent's current backing.
    /// No partial retain or consumed storage on a capacity failure.
    pub fn fork(&self, parent: TableId, storage: &mut Extent) -> Result<TableId, Error> {
        self.fork_published(parent, storage, |_| Ok(()))
    }

    /// Publish a fork's binding while the parent's namespace remains locked.
    /// Refusal restores storage and every retained reference before unlocking;
    /// rollback cannot be a final release while the parent still owns its slots.
    /// The publisher must not reenter this authority or publish on refusal.
    pub fn fork_published(
        &self,
        parent: TableId,
        storage: &mut Extent,
        publish: impl FnOnce(TableId) -> Result<(), Error>,
    ) -> Result<TableId, Error> {
        let (_parent_guard, p) = self.lock(parent)?;
        let capacity = p.storage.capacity();
        if (storage.capacity as usize) < capacity {
            return Err(Error::NeedsBacking {
                descriptors: capacity,
            });
        }
        let child = self.storage(*storage)?;
        let index = self.pop_table()?;
        // The child is unpublished: only stale-ID holders can contend.
        let guard = match self.acquire(index) {
            Ok(guard) => guard,
            Err(e) => {
                self.push_table(index);
                return Err(e);
            }
        };
        child.clear();
        for fd in 0..capacity {
            let Some(entry) = p.storage.get(fd) else {
                continue;
            };
            if let Err(e) = self.retain(entry.ofd, REF) {
                // Roll back every retain made so far; nothing was published.
                for undo in 0..fd {
                    if let Some(prior) = p.storage.get(undo) {
                        let _ = self.drop_hold(prior.ofd, REF);
                    }
                }
                drop(guard);
                self.push_table(index);
                return Err(e);
            }
            child.entries[fd]
                .0
                .store(encode_entry(Some(entry)), Ordering::Relaxed);
        }
        child.rebuild();
        let id = self.publish(index, p.limit, core::mem::take(storage));
        if let Err(error) = publish(id) {
            for fd in 0..capacity {
                if let Some(entry) = child.get(fd) {
                    self.drop_hold(entry.ofd, REF)?;
                }
            }
            *storage = Self::record_extent(guard.record);
            guard.record.begin_write();
            guard.record.extent_token.store(0, Ordering::Relaxed);
            guard.record.extent_capacity.store(0, Ordering::Relaxed);
            guard.record.state.store(TABLE_FREE, Ordering::Release);
            guard.record.end_write();
            drop(guard);
            self.push_table(index);
            return Err(error);
        }
        drop(guard);
        Ok(id)
    }

    /// Snapshot the backing requirement; fork revalidates it under its lock.
    pub fn backing_capacity(&self, table: TableId) -> Result<usize, Error> {
        let (_, _, storage) = self.read_table(table)?;
        Ok(storage.capacity())
    }
    /// Venue must unshare a CLONE_FILES table before exec; otherwise siblings
    /// would observe this sweep. Releases are delivered exactly once, under
    /// the table's lock.
    pub fn exec(&self, table: TableId, release: impl FnMut(Description)) -> Result<(), Error> {
        self.exec_filtered(table, true, release)
    }
    /// Ring exec cutover after the venue's consuming adoption. Physical
    /// obligations use the same retired-OFD owner as close/dup/exit.
    pub fn exec_deferred(&self, table: TableId) -> Result<(), Error> {
        self.exec_filtered(table, false, |_| {})
    }
    fn exec_filtered(
        &self,
        table: TableId,
        release_here: bool,
        mut release: impl FnMut(Description),
    ) -> Result<(), Error> {
        let (_guard, t) = self.lock(table)?;
        for fd in 0..t.storage.capacity() {
            if t.storage.get(fd).is_some_and(|entry| entry.cloexec)
                && let DeferredRelease::Now(description) = self
                    .close_locked_filtered(&t, Fd(fd as i32), |_| release_here)?
                    .release
            {
                release(description);
            }
        }
        Ok(())
    }
    /// Call after the last CLONE_FILES owner exits (owner count is venue-owned).
    /// Returns the table's backing extent for the venue to reclaim.
    pub fn destroy_table(
        &self,
        table: TableId,
        release: impl FnMut(Description),
    ) -> Result<Extent, Error> {
        self.destroy_table_in_states(table, release, &[TABLE_LIVE])
    }

    /// Revoke a namespace now, retaining deferred physical releases in its
    /// own storage. Selected descriptions close in this venue; the remaining
    /// slots and extent move to the authority's retirement queue. The queue
    /// needs no allocation: each table owns its link until physical completion.
    pub fn retire_table(
        &self,
        table: TableId,
        release_here: impl Fn(Description) -> bool,
        mut release: impl FnMut(Description),
    ) -> Result<(), Error> {
        let (guard, t) = self.lock(table)?;
        guard.record.begin_write();
        guard.record.state.store(TABLE_RETIRED, Ordering::Release);
        guard.record.end_write();
        drop(guard);
        // Revocation transfers exclusive slot/storage custody to this call:
        // ordinary mutators and lock-free lookups now reject the table. It is
        // not queued until this pass finishes, so a drainer cannot race it.
        // Release callbacks may take object locks or allocate, never under a
        // descriptor lock and without an O(capacity) temporary release vector.
        let result = (|| {
            for fd in 0..t.storage.capacity() {
                if let Some(entry) = t.storage.get(fd)
                    && release_here(self.snapshot(entry.ofd)?)
                    && let Some(description) = self.close_locked(&t, Fd(fd as i32))?
                {
                    release(description);
                }
            }
            Ok(())
        })();
        push(
            &self.core.retired_tables,
            table.index,
            &self.core.tables[table.index].retired,
        );
        result
    }

    /// Take owned custody of one revoked table. Dropping the receipt without
    /// finishing returns it to the queue, including on lock refusal.
    pub fn take_retired_table(&self) -> Option<RetiredTable<'_, 'a, B, W, T>> {
        let index = pop(&self.core.retired_tables, |i| {
            self.core
                .tables
                .get(i)
                .map(|table| table.retired.load(Ordering::Relaxed))
        })?;
        let record = &self.core.tables[index];
        Some(RetiredTable {
            authority: self,
            id: TableId {
                authority: self.core.identity.load(Ordering::Acquire),
                index,
                generation: record.generation.load(Ordering::Acquire),
            },
            capacity: record.extent_capacity.load(Ordering::Relaxed) as usize,
            finished: false,
        })
    }

    fn destroy_table_in_states(
        &self,
        table: TableId,
        mut release: impl FnMut(Description),
        states: &[u32],
    ) -> Result<Extent, Error> {
        let (guard, t) = self.lock_in_states(table, states)?;
        for fd in 0..t.storage.capacity() {
            if t.storage.get(fd).is_some()
                && let Some(d) = self.close_locked(&t, Fd(fd as i32))?
            {
                release(d);
            }
        }
        let extent = Self::record_extent(guard.record);
        guard.record.begin_write();
        guard.record.extent_token.store(0, Ordering::Relaxed);
        guard.record.extent_capacity.store(0, Ordering::Relaxed);
        guard.record.state.store(TABLE_FREE, Ordering::Release);
        guard.record.end_write();
        drop(guard);
        self.push_table(table.index);
        Ok(extent)
    }

    /// Resolve `fd` and retain its exact description for an in-flight
    /// operation, taking no lock: read the slot, the named record's
    /// generation, the slot again (so that incarnation was the fd's), then
    /// add the pin and confirm the generation did not move (so the pin holds
    /// that incarnation, not a reuse). The pin linearizes at the second slot
    /// read, like a Linux `fget` racing `close`. Closing or reusing `fd`
    /// afterwards does not affect the pin; the description's final release
    /// waits for [`Authority::unpin`]. A pin that landed on a reused record
    /// is handed to the caller as [`Error::PinRaced`].
    pub fn pin(&self, table: TableId, fd: Fd) -> Result<(OfdPin, Description), Error> {
        let mut attempt: u32 = 0;
        loop {
            let (record, seq, storage) = self.read_table(table)?;
            let settled = |entry: Option<Entry>| {
                Self::slot(&storage, fd) == entry && record.unchanged_since(seq)
            };
            let entry = Self::slot(&storage, fd);
            let generation = match entry.map(|e| self.ofd(e.ofd)).transpose() {
                Ok(ofd) => ofd.map(|ofd| ofd.generation.load(Ordering::Acquire)),
                Err(error) if settled(entry) => return Err(error),
                Err(_) => None,
            };
            if settled(entry) {
                let (Some(entry), Some(generation)) = (entry, generation) else {
                    return Err(Error::BadFd);
                };
                #[cfg(feature = "test-support")]
                test_hooks::run_before_pin_retain(table, fd);
                match self.retain_unless_final(entry.ofd, PIN) {
                    Ok(true) => {
                        let ofd = self.ofd(entry.ofd)?;
                        if ofd.generation.load(Ordering::Acquire) == generation {
                            let pin = OfdPin {
                                authority: self.core.identity.load(Ordering::Relaxed),
                                key: OfdKey {
                                    index: entry.ofd,
                                    generation,
                                },
                            };
                            return Ok((pin, self.snapshot(entry.ofd)?));
                        }
                        // Freed and reused between the slot read and the pin.
                        return Err(Error::PinRaced(RawOfdPin {
                            authority: self.core.identity.load(Ordering::Relaxed),
                            index: u64::from(entry.ofd),
                            generation: ofd.generation.load(Ordering::Acquire),
                        }));
                    }
                    // Finalized since the slot read: the slot has moved on.
                    Ok(false) => {}
                    // Pins of a live description saturated: a real refusal.
                    Err(error) => return Err(error),
                }
            }
            attempt = attempt.saturating_add(1);
            if !self.wait_for_holder(attempt) {
                return Err(Error::Contended);
            }
        }
    }

    fn check_pin(&self, pin: &OfdPin) -> Result<(), Error> {
        let ofd = self.ofd(pin.key.index).map_err(|_| Error::StalePin)?;
        if pin.authority != self.identity()?
            || ofd.generation.load(Ordering::Acquire) != pin.key.generation
            || ofd.holds.load(Ordering::Acquire) & FREE_INDEX == 0
        {
            return Err(Error::StalePin);
        }
        Ok(())
    }

    /// Current state of a pinned description (status flags may change while
    /// an operation is suspended, e.g. F_SETFL O_NONBLOCK from a sibling).
    pub fn pinned(&self, pin: &OfdPin) -> Result<Description, Error> {
        self.check_pin(pin)?;
        self.snapshot(pin.key.index)
    }

    /// Admit a description before installing a numeric descriptor. The pin
    /// owns its backing until installation or rollback; no scratch fd table
    /// or second description is needed for host admission and SCM_RIGHTS.
    pub fn create_pinned(&self, description: Description) -> Result<OfdPin, Error> {
        let authority = self.identity()?;
        let index = self.alloc_ofd(description)?;
        let ofd = self.ofd(index)?;
        // Newly allocated and unpublished: exchange the initial descriptor
        // hold for the caller's pin before exposing the OFD identity.
        ofd.holds.store(PIN, Ordering::Release);
        Ok(OfdPin {
            authority,
            key: OfdKey {
                index,
                generation: ofd.generation.load(Ordering::Acquire),
            },
        })
    }

    /// Install the SAME pinned description at an empty exact descriptor slot.
    /// Refuse occupied slots without replacement or mutation. The caller owns
    /// the target-table admission (including any external fd reservation).
    pub fn install_pin(
        &self,
        table: TableId,
        target: Fd,
        pin: &OfdPin,
        cloexec: bool,
    ) -> Result<(), Error> {
        self.check_pin(pin)?;
        let (_guard, t) = self.lock(table)?;
        if target.0 < 0 || target.0 as usize >= t.limit {
            return Err(Error::BadFd);
        }
        if target.0 as usize >= t.storage.capacity() {
            return Err(Error::NeedsBacking {
                descriptors: target.0 as usize + 1,
            });
        }
        if t.storage.reserved(target.0 as usize) {
            return Err(Error::Busy);
        }
        if t.storage.get(target.0 as usize).is_some() {
            return Err(Error::TooManyFiles);
        }
        let covered = self.cover(target.0 as usize)?;
        self.retain(pin.key.index, REF)?;
        t.storage.install(
            covered,
            Entry {
                ofd: pin.key.index,
                cloexec,
            },
        );
        Ok(())
    }

    /// Atomically install a pinned description, replacing any target slot.
    /// Uses the same replacement transaction as dup2/dup3; no intermediate
    /// absent slot is visible. A displaced description is returned only on
    /// its final hold and must be released outside the table lock.
    #[must_use = "the displaced last-hold description owns backing resources"]
    pub fn replace_pin(
        &self,
        table: TableId,
        target: Fd,
        pin: &OfdPin,
        cloexec: bool,
    ) -> Result<Option<Description>, Error> {
        self.check_pin(pin)?;
        let (_guard, t) = self.lock(table)?;
        self.replace_exact(&t, pin.key.index, target, cloexec)
    }

    /// F_SETFL-class mutation through an owned description, independent of
    /// numeric fd reuse. Uses the same immutable/mutable mask as `setfl`.
    pub fn set_pinned_flags(&self, pin: &OfdPin, flags: StatusFlags) -> Result<(), Error> {
        self.check_pin(pin)?;
        Self::set_ofd_flags(self.ofd(pin.key.index)?, flags)
    }

    /// FIONBIO mutates one flag on the pinned open description. A concurrent
    /// F_SETFL can update the whole word without losing unrelated flags.
    pub fn set_pinned_nonblock(&self, pin: &OfdPin, enable: bool) -> Result<(), Error> {
        self.check_pin(pin)?;
        let mode = &self.ofd(pin.key.index)?.mode;
        if mode.load(Ordering::Acquire) & MODE_ACCESS == 3 {
            return Err(Error::BadFd);
        }
        if enable {
            mode.fetch_or(MODE_NONBLOCK, Ordering::AcqRel);
        } else {
            mode.fetch_and(!MODE_NONBLOCK, Ordering::AcqRel);
        }
        Ok(())
    }

    /// Add host-owned close-time work to this exact open description. Effects
    /// are sticky for the incarnation: retaining an unnecessary host close is
    /// safe, while clearing one before every numeric alias closes would lose
    /// Linux's process-lock or observer semantics.
    pub fn require_pinned_close_effects(
        &self,
        pin: &OfdPin,
        effects: CloseEffects,
    ) -> Result<(), Error> {
        self.check_pin(pin)?;
        self.ofd(pin.key.index)?
            .close_effects
            .fetch_or(effects.bits(), Ordering::AcqRel);
        Ok(())
    }

    /// Release a pin. Returns the description exactly when this was its final
    /// hold (every descriptor was closed meanwhile); the caller then releases
    /// the backing, as after a final close. A stale pin changes nothing.
    #[must_use = "the last-hold description owns backing resources to release"]
    pub fn unpin(&self, pin: OfdPin) -> Result<Option<Description>, Error> {
        self.check_pin(&pin)?;
        self.drop_hold(pin.key.index, PIN)
    }

    /// Release an operation pin while deferring selected final physical
    /// releases to the host retirement queue.
    pub fn unpin_filtered(
        &self,
        pin: OfdPin,
        release_here: impl FnOnce(Description) -> bool,
    ) -> Result<DeferredRelease, Error> {
        self.check_pin(&pin)?;
        self.drop_hold_filtered(pin.key.index, PIN, release_here)
    }

    /// Whether a lock owner still exists: a table still published under its
    /// generation, or a description with a reference or pin left.
    fn lock_owner_exists(&self, owner: record_lock::LockOwner) -> bool {
        match owner {
            record_lock::LockOwner::Table { index, generation } => {
                self.core.tables.get(index as usize).is_some_and(|table| {
                    let state = table.state.load(Ordering::Acquire);
                    table.generation.load(Ordering::Acquire) == generation
                        && state != TABLE_FREE
                        && state != TABLE_RETIRED
                })
            }
            record_lock::LockOwner::Description(key) => self.ofd(key.index).is_ok_and(|ofd| {
                ofd.generation.load(Ordering::Acquire) == key.generation
                    && ofd.holds.load(Ordering::Acquire) != 0
            }),
        }
    }

    /// Descriptor references and pins of a pinned description.
    pub fn holds(&self, pin: &OfdPin) -> Result<(usize, usize), Error> {
        self.check_pin(pin)?;
        let holds = self.ofd(pin.key.index)?.holds.load(Ordering::Acquire);
        Ok(((holds >> 32) as usize, (holds & FREE_INDEX) as usize))
    }

    #[cfg(all(test, not(feature = "loom")))]
    fn probe_lowest(&self, table: TableId, min: usize) -> (Option<usize>, usize, usize) {
        let Ok((_guard, t)) = self.lock(table) else {
            return (None, usize::MAX, 0);
        };
        let (found, reads) = t.lowest(min);
        (found, reads, t.storage.levels)
    }
}

//! Address spaces EL1 may install on a vCPU itself (EL1 increment 2, step 2).
//!
//! The host publishes an address space here when an executor first loads one
//! of its threads on a zone vCPU: its key (the zone key, the host's exact MM
//! id), its translation roots (`TTBR0_EL1`/`TTBR1_EL1`, ASID included) and a
//! gate. EL1 switches a vCPU to another process's thread only through an
//! entry here, in the order every installer of an address space follows
//! ([`crate::occupancy`]): publish the slot's occupancy word, then read the
//! gate. So the entry carries the MM's fence into the shared region:
//!
//! - every page-table pause of the MM raises the gate before it scans the
//!   occupancy table and lowers it when it ends (on the host the pause is
//!   the MM's `PtQuiesce`, which raises the gate with its own fence);
//! - [`GATE_CLOSED`] is set while the entry is being published and from the
//!   moment the MM's ASID starts retiring, so EL1 never installs an address
//!   space whose translations are about to be invalidated for reuse.
//!
//! EL1 installs the space only when it reads the gate open after publishing
//! the slot; a pause or retirement that raised or closed it later scans the
//! slot and drains the vCPU (Dekker, every access `SeqCst`).
//!
//! A foreign-COW publication for the MM (its translations changed while it
//! was paused) is counted in the entry; the first EL1 switch into the space
//! after it runs one broadcast `TLBI ASIDE1IS` and records what it covered.
//! The host keeps its own count for the vCPUs it loads.
//!
//! Entries never move: a lookup probes from `key % ADDRESS_SPACES`, stops at
//! an empty entry and skips freed ones, and a key is never published again
//! after its entry is freed (the MM is gone), so a reader that re-checks the
//! key after the gate knows the gate was that MM's. All-zero bytes are an
//! empty table. Only the host publishes/frees entries, serialized by its own
//! lock; EL1 reads them, records COW coverage, and claims the exact entry's
//! single page-table editor word before mutating live descriptors.

pub mod notification;
use crate::ThreadCtx;
use notification::{NotificationSource, SpaceNotificationLease, SpaceReleaseVenue, SpaceWaitCause};

use core::num::{NonZeroU16, NonZeroU64};
use core::sync::atomic::{AtomicU64, Ordering};

#[cfg(feature = "test-support")]
static INJECT_EDITOR_BUSY: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

/// Hold the next shared editor acquisition until its waiter enrolls.
#[cfg(feature = "test-support")]
pub fn inject_editor_busy_once() -> bool {
    INJECT_EDITOR_BUSY
        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
}

#[cfg(feature = "test-support")]
fn injected_editor_busy() -> bool {
    match INJECT_EDITOR_BUSY.compare_exchange(1, 2, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) | Err(2) => true,
        Err(_) => false,
    }
}

/// Release the injected editor holder after the real wait record is published.
#[cfg(feature = "test-support")]
pub fn release_injected_editor_busy() -> bool {
    INJECT_EDITOR_BUSY
        .compare_exchange(2, 0, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
}

/// Entries in the table: the address spaces the host has published at once.
/// A full table leaves an MM unpublished, so its threads reach a vCPU
/// through their executors, as before this step.
pub const ADDRESS_SPACES: usize = 1024;

/// Gate bit: EL1 may not install the address space (being published, or
/// its ASID is retiring). The low bits count the raised page-table pauses.
pub const GATE_CLOSED: u64 = 1 << 63;
/// The initial publication may BIND while closed; clearing on first open is
/// permanent, including after a later close for retirement.
pub const GATE_INITIAL_BIND: u64 = 1 << 62;

/// A freed entry (skipped by lookups, reused by publications).
const FREED: u64 = u64::MAX;

/// Served VMA edits one space's journal holds before EL1 must hand the next
/// one to the host instead ([`JournalFull`]).
pub const VMA_JOURNAL_ENTRIES: usize = 16;

/// One served protection edit as EL1 recorded it: `[start, end)` now has
/// `prot` (`PROT_READ`=1, `PROT_WRITE`=2, `PROT_EXEC`=4).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VmaEdit {
    pub start: u64,
    pub end: u64,
    pub prot: u8,
}

/// The journal has no room: the caller leaves the edit to the host (with
/// work owed) instead of recording it. An edit is never dropped.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct JournalFull;

#[repr(C)]
struct JournalSlot {
    start: AtomicU64,
    /// `end | prot`: both bounds are page aligned, so `prot` (three bits)
    /// rides in the low bits of `end`.
    end_prot: AtomicU64,
}

/// Mutant switch.
#[cfg(target_os = "none")]
pub fn mutant() -> u32 { 0 }
/// Mutant switch.
#[cfg(not(target_os = "none"))]
pub fn mutant() -> u32 {
    unsafe extern "C" { fn getenv(name: *const u8) -> *const u8; }
    unsafe {
        let p = getenv(b"MUTANT\0".as_ptr());
        if p.is_null() { return 0; }
        let (mut n, mut i) = (0u32, 0);
        while *p.add(i) != 0 { n = n * 10 + u32::from(*p.add(i) - b'0'); i += 1; }
        n
    }
}
/// Encoding version for `SpaceEntry::active_editor`, folded into the image
/// ABI layout hash so a guest image and host that disagree refuse to boot.
pub const EDITOR_WORD_LAYOUT_VERSION: u64 = 2;
/// Bit offset of the running editor holder inside `SpaceEntry::active_editor`.
pub const EDITOR_HOLDER_SHIFT: u32 = 0;
/// Bit width of the running editor holder (`slot + 1`, plus passing tag bit
/// 15). Bit 14 is not the holder's: see [`FORK_TURNED_AWAY`].
pub const EDITOR_HOLDER_BITS: u32 = 16;
/// Bit offset of the forking record id inside `SpaceEntry::active_editor`.
pub const FORK_INTENT_RECORD_SHIFT: u32 = 16;
/// Bit width of the forking record id (`1..ZONE_RECORDS`).
pub const FORK_INTENT_RECORD_BITS: u32 = 12;
/// Bit offset of the forking record's incarnation serial inside
/// `SpaceEntry::active_editor`.
pub const FORK_INTENT_SERIAL_SHIFT: u32 = 28;
/// Bit width of the forking record's incarnation serial (low 36 bits).
pub const FORK_INTENT_SERIAL_BITS: u32 = 36;
/// Byte offset of `active_editor` inside [`SpaceEntry`], pinned as a literal
/// on both image ABIs.
pub const SPACE_ENTRY_ACTIVE_EDITOR_OFFSET: usize =
    core::mem::offset_of!(SpaceEntry, active_editor);

/// A fork met another thread's intent and is waiting behind it. Until a fork
/// next holds the editor, no copy may reserve it (#4374): otherwise readers
/// that never stop could hand the reservation to each other for ever.
///
/// A hint with no owner. It holds off nobody by itself, so a fork that dies
/// after setting it strands nobody, and an entry may retire with it set.
const FORK_TURNED_AWAY: u64 = 1 << 14;
const HOLDER_MASK: u64 = ((1u64 << EDITOR_HOLDER_BITS) - 1) & !FORK_TURNED_AWAY;
const INTENT_RECORD_MASK: u64 = (1u64 << FORK_INTENT_RECORD_BITS) - 1;
const INTENT_SERIAL_MASK: u64 = (1u64 << FORK_INTENT_SERIAL_BITS) - 1;

/// Layout hash for the packed editor word (`SpaceEntry::active_editor`),
/// folded into `EL1_ABI_LAYOUT_HASH`. Each field occupies a disjoint byte so
/// shifting any position, width, offset, or version changes the hash.
pub const EDITOR_WORD_LAYOUT_HASH: u64 = 0x4544_4954_574f_5244
    ^ ((FORK_INTENT_SERIAL_BITS as u64) << 56)
    ^ (EDITOR_WORD_LAYOUT_VERSION << 48)
    ^ ((SPACE_ENTRY_ACTIVE_EDITOR_OFFSET as u64) << 40)
    ^ ((EDITOR_HOLDER_SHIFT as u64) << 32)
    ^ ((EDITOR_HOLDER_BITS as u64) << 24)
    ^ ((FORK_INTENT_RECORD_SHIFT as u64) << 16)
    ^ ((FORK_INTENT_RECORD_BITS as u64) << 8)
    ^ (FORK_INTENT_SERIAL_SHIFT as u64);

/// The holder part of `SpaceEntry::active_editor`: the running page-table
/// editor (`slot + 1` in bits 0..14; bit 15 tags a passing editor so fork
/// refusals classify ordinary vs passing holders without growing the entry).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EditorHolder(NonZeroU16);

impl EditorHolder {
    const PASSING_BIT: u16 = 1 << 15;
    const OWNER_MASK: u16 = !(Self::PASSING_BIT | FORK_TURNED_AWAY as u16);

    /// Non-slot holder used by test-support editor holds. Stays inside the
    /// 14-bit non-passing owner range and never overlaps intent bits.
    #[cfg(any(test, feature = "test-support", feature = "host-test"))]
    pub const FIXTURE: Self = Self(NonZeroU16::new(Self::OWNER_MASK).unwrap());

    /// The exact editor holder for execution slot `slot` (`slot + 1`).
    pub const fn from_slot(slot: crate::SlotId) -> Self {
        match NonZeroU16::new(slot.raw() as u16 + 1) {
            Some(holder) => Self(holder),
            None => unreachable!(),
        }
    }

    /// The exact editor holder for worker index `worker` (`worker + 1`).
    pub const fn from_worker(worker: u32) -> Option<Self> {
        if worker >= Self::OWNER_MASK as u32 {
            return None;
        }
        match NonZeroU16::new((worker + 1) as u16) {
            Some(holder) => Some(Self(holder)),
            None => None,
        }
    }

    /// Convert a `slot + 1` owner integer into an ordinary [`EditorHolder`].
    /// Values outside the 14-bit ordinary owner range (`1..=0x3FFF`) are
    /// rejected so callers cannot truncate high words or forge a tag bit.
    pub const fn from_owner_u64(owner: NonZeroU64) -> Option<Self> {
        let raw = owner.get();
        if raw > Self::OWNER_MASK as u64 {
            return None;
        }
        match NonZeroU16::new(raw as u16) {
            Some(holder) => Some(Self(holder)),
            None => None,
        }
    }

    /// The raw 16-bit holder field (including the passing tag bit if set).
    pub const fn raw(self) -> u16 {
        self.0.get()
    }

    /// The 14-bit owner identity (`slot + 1`), stripped of the passing tag.
    pub const fn owner_raw(self) -> u16 {
        self.0.get() & Self::OWNER_MASK
    }

    /// Whether this holder was admitted through the Passing class.
    pub const fn is_passing(self) -> bool {
        self.0.get() & Self::PASSING_BIT != 0
    }

    pub(crate) const fn with_passing(self) -> Self {
        match NonZeroU16::new(self.0.get() | Self::PASSING_BIT) {
            Some(holder) => Self(holder),
            None => unreachable!(),
        }
    }

    pub(crate) const fn from_word_raw(raw: u16) -> Option<Self> {
        match NonZeroU16::new(raw) {
            Some(holder) => Some(Self(holder)),
            None => None,
        }
    }
}

/// Low 36 bits of the forking record's incarnation carried in
/// `SpaceEntry::active_editor`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IntentSerial(u64);

impl IntentSerial {
    pub const BITS: u32 = FORK_INTENT_SERIAL_BITS;
    pub const MASK: u64 = INTENT_SERIAL_MASK;

    pub(crate) const fn from_incarnation(incarnation: u64) -> Self {
        Self(incarnation & Self::MASK)
    }

    pub const fn matches_incarnation(self, incarnation: u64) -> bool {
        self.0 == (incarnation & Self::MASK)
    }

    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// The intent part of `SpaceEntry::active_editor`, naming the live zone
/// record of a thread whose fork, or whose copy into its own memory
/// ([`IntentClass`]), was refused the editor and has it next.
///
/// Sealed: cannot be constructed, cloned, or mutated outside `carrick-sched-core`.
/// Minted only from a live `RecordRef` by [`crate::ZoneTables::live_fork_intent`].
///
/// ```compile_fail,E0451
/// use carrick_sched_core::spaces::{ForkIntent, IntentSerial};
/// use carrick_sched_core::RecordId;
/// let _ = ForkIntent { record: RecordId::PLACEHOLDER, serial: unsafe { core::mem::zeroed::<IntentSerial>() } };
/// ```
///
/// ```compile_fail,E0277
/// fn require_clone<T: Clone>() {}
/// fn main() {
///     require_clone::<carrick_sched_core::spaces::ForkIntent>();
/// }
/// ```
///
/// ```compile_fail,E0277
/// fn require_copy<T: Copy>() {}
/// fn main() {
///     require_copy::<carrick_sched_core::spaces::ForkIntent>();
/// }
/// ```
///
/// ```compile_fail,E0616
/// fn cannot_mutate(intent: &mut carrick_sched_core::spaces::ForkIntent) {
///     intent.record = carrick_sched_core::RecordId::PLACEHOLDER;
/// }
/// ```
#[derive(Debug, Eq, PartialEq)]
pub struct ForkIntent {
    record: crate::RecordId,
    serial: IntentSerial,
}

impl ForkIntent {
    pub(crate) const fn new(record: crate::RecordId, serial: IntentSerial) -> Self {
        Self { record, serial }
    }

    pub(crate) const fn clone_internal(&self) -> Self {
        Self {
            record: self.record,
            serial: self.serial,
        }
    }

    pub const fn record(&self) -> crate::RecordId {
        self.record
    }

    pub const fn serial(&self) -> IntentSerial {
        self.serial
    }
}

/// Linear ownership of a fork intent currently published on one exact
/// `SpaceEntry::active_editor`.
///
/// Not `Clone` and not `Copy`: minted only by the marking probe
/// ([`AddressSpaces::try_begin_edit_intending`] or
/// [`SpaceEditor::mark_fork_intent`]) and consumed by one of three consumers:
/// 1. [`SpaceEditor::clear_fork_intent`] (publish under the fork's hold),
/// 2. [`AddressSpaces::give_up_fork_intent`] (before an unkept wait),
/// 3. [`AddressSpaces::abandon_fork_intent`] (abort, errno, signal frame, cancel, retire).
///
/// ```compile_fail,E0451
/// use carrick_sched_core::spaces::{ForkIntentClaim, SpaceIndex};
/// let _ = ForkIntentClaim {
///     index: SpaceIndex::from_index(0).unwrap(),
///     key: 1,
///     intent: loop {},
/// };
/// ```
///
/// ```compile_fail,E0277
/// fn require_clone<T: Clone>() {}
/// fn main() {
///     require_clone::<carrick_sched_core::spaces::ForkIntentClaim>();
/// }
/// ```
///
/// ```compile_fail,E0277
/// fn require_copy<T: Copy>() {}
/// fn main() {
///     require_copy::<carrick_sched_core::spaces::ForkIntentClaim>();
/// }
/// ```
///
/// ```compile_fail,E0616
/// fn cannot_mutate(claim: &mut carrick_sched_core::spaces::ForkIntentClaim) {
///     claim.key = 2;
/// }
/// ```
#[must_use = "a ForkIntentClaim must be cleared on publish, given up, or abandoned"]
#[derive(Debug, Eq, PartialEq)]
pub struct ForkIntentClaim {
    index: SpaceIndex,
    key: u64,
    intent: ForkIntent,
}

impl ForkIntentClaim {
    pub const fn index(&self) -> SpaceIndex {
        self.index
    }

    pub const fn key(&self) -> u64 {
        self.key
    }

    pub const fn record(&self) -> crate::RecordId {
        self.intent.record
    }

    pub const fn serial(&self) -> IntentSerial {
        self.intent.serial
    }
}

#[derive(Debug, Eq, PartialEq)]
enum ForkIntentSlotState {
    None,
    Unmarked(ForkIntent),
    Marked(ForkIntentClaim),
}

/// What a thread reserves the editor for. The two take turns (#4374): each
/// refused one is next, but a copy leaves the reservation to a fork that was
/// turned away since a fork last held the editor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IntentClass {
    /// A fork, from its census to its publication.
    Fork,
    /// One held window of a copy into the thread's own memory.
    Copy,
}

/// Per-fork intent carrier passed through census, prepare, and publish. A copy
/// carries one through the holds of one window.
/// Holds at most one live [`ForkIntent`] (unmarked) or [`ForkIntentClaim`]
/// (currently marked on a space entry). Not `Clone` and not `Copy`.
#[must_use = "any marked ForkIntentClaim in a ForkIntentSlot must be consumed or stored"]
#[derive(Debug, Eq, PartialEq)]
pub struct ForkIntentSlot(ForkIntentSlotState);

impl ForkIntentSlot {
    /// No fork intent (e.g. a non-fork caller or an unallocated test record).
    pub const fn none() -> Self {
        Self(ForkIntentSlotState::None)
    }

    /// Start an attempt with an optional live unmarked [`ForkIntent`].
    pub const fn from_intent(intent: Option<ForkIntent>) -> Self {
        match intent {
            Some(intent) => Self(ForkIntentSlotState::Unmarked(intent)),
            None => Self(ForkIntentSlotState::None),
        }
    }

    /// Adopt an already-marked [`ForkIntentClaim`] across a rerun.
    pub const fn from_claim(claim: ForkIntentClaim) -> Self {
        Self(ForkIntentSlotState::Marked(claim))
    }

    /// Adopt a retained claim if present, or mint an unmarked intent from the
    /// live zone record.
    pub fn from_zone<C: Copy + Send + Sync + zerocopy::FromZeros>(
        zone: &crate::ZoneTables<C>,
        record: crate::RecordRef,
        retained: Option<ForkIntentClaim>,
    ) -> Self {
        match retained {
            Some(claim) => Self::from_claim(claim),
            None => Self::from_intent(zone.live_fork_intent(record)),
        }
    }

    pub const fn is_marked(&self) -> bool {
        matches!(self.0, ForkIntentSlotState::Marked(_))
    }

    pub fn take_claim(&mut self) -> Option<ForkIntentClaim> {
        if !self.is_marked() {
            return None;
        }
        match core::mem::replace(&mut self.0, ForkIntentSlotState::None) {
            ForkIntentSlotState::Marked(claim) => Some(claim),
            _ => unreachable!(),
        }
    }

    pub fn into_claim(self) -> Option<ForkIntentClaim> {
        match self.0 {
            ForkIntentSlotState::Marked(claim) => Some(claim),
            ForkIntentSlotState::None | ForkIntentSlotState::Unmarked(_) => None,
        }
    }
}

/// The whole packed `active_editor` word. Private to `spaces.rs`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct EditorWord(u64);

impl EditorWord {
    const EMPTY: Self = Self(0);

    const fn raw(self) -> u64 {
        self.0
    }

    /// Nobody holds the editor or has reserved it.
    const fn is_free(self) -> bool {
        self.0 & !FORK_TURNED_AWAY == 0
    }

    const fn fork_turned_away(self) -> bool {
        self.0 & FORK_TURNED_AWAY != 0
    }

    const fn with_fork_turned_away(self) -> Self {
        Self(self.0 | FORK_TURNED_AWAY)
    }

    /// `holder` takes the editor for `class`. A fork that holds it was not
    /// turned away for good.
    fn taken_by(self, holder: EditorHolder, class: IntentClass) -> Self {
        let taken = self.with_holder(holder);
        match class {
            IntentClass::Fork if mutant() != 10 => Self(taken.0 & !FORK_TURNED_AWAY),
            IntentClass::Fork => taken,
            IntentClass::Copy => taken,
        }
    }

    const fn holder(self) -> Option<EditorHolder> {
        EditorHolder::from_word_raw((self.0 & HOLDER_MASK) as u16)
    }

    const fn intent(self) -> Option<ForkIntent> {
        let raw_record = ((self.0 >> FORK_INTENT_RECORD_SHIFT) & INTENT_RECORD_MASK) as u32;
        let Some(record) = crate::RecordId::from_raw(raw_record) else {
            return None;
        };
        let serial = IntentSerial((self.0 >> FORK_INTENT_SERIAL_SHIFT) & INTENT_SERIAL_MASK);
        Some(ForkIntent::new(record, serial))
    }

    const fn with_holder(self, holder: EditorHolder) -> Self {
        Self((self.0 & !HOLDER_MASK) | holder.raw() as u64)
    }

    const fn without_holder(self) -> Self {
        Self(self.0 & !HOLDER_MASK)
    }

    const fn with_intent(self, intent: &ForkIntent) -> Self {
        let intent_bits = ((intent.record.raw() as u64) << FORK_INTENT_RECORD_SHIFT)
            | ((intent.serial.raw() & INTENT_SERIAL_MASK) << FORK_INTENT_SERIAL_SHIFT);
        Self(self.without_intent().0 | intent_bits)
    }

    const fn without_intent(self) -> Self {
        Self(self.0 & (HOLDER_MASK | FORK_TURNED_AWAY))
    }

    #[cfg(any(test, feature = "test-support", feature = "host-test"))]
    const fn from_parts(holder: Option<EditorHolder>, intent: Option<&ForkIntent>) -> Self {
        let mut word = Self::EMPTY;
        if let Some(holder) = holder {
            word = word.with_holder(holder);
        }
        if let Some(intent) = intent {
            word = word.with_intent(intent);
        }
        word
    }
}

/// Why an editor admission met a busy editor word.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EditorRefusalKind {
    /// An ordinary guest editor (or unmarked fork) held the holder part.
    OrdinaryHolder,
    /// A passing editor (maintenance borrow, descriptor drain, or fork abort)
    /// held the holder part.
    PassingHolder,
    /// Another fork's intent reserved the word (holder part was zero).
    ForeignIntent,
}

/// Refusal from an intending fork's editor probe.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IntendingEditRefusal {
    /// The entry no longer names the MM, or its release source is gone.
    Stale,
    /// The entry names the MM but its gate is [`GATE_CLOSED`].
    Closed,
    /// The editor word was held or reserved by another fork's intent.
    Editor {
        kind: EditorRefusalKind,
        newly_marked: bool,
    },
    /// A counted page-table pause is raised on the open MM.
    Gate,
}

impl IntendingEditRefusal {
    pub fn wait_cause(self) -> Option<SpaceWaitCause> {
        match self {
            Self::Editor { .. } => Some(SpaceWaitCause::Editor),
            Self::Gate => Some(SpaceWaitCause::Gate),
            Self::Stale | Self::Closed => None,
        }
    }
}

/// Refusal from the exact admission observation, never inferred afterward.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EditAdmissionRefusal {
    /// The entry no longer names the MM, or its release source is gone.
    Stale,
    /// The entry names the MM but its gate is [`GATE_CLOSED`]: not yet
    /// opened, or retiring. Lowering counted pauses never admits it, so no
    /// gate release ends this refusal for an editor waiting on it.
    Closed,
    /// Another editor holds the MM: "not now", wait for its release.
    Editor,
    /// A counted page-table pause is raised on the open MM: "not now", wait
    /// for the gate's release.
    Gate,
}

impl EditAdmissionRefusal {
    /// The one reading of a refusal for a caller that would park: the
    /// release source a "not now" waits on, or `None` for a refusal no
    /// release ends (a stale or closed space).
    pub fn wait_cause(self) -> Option<SpaceWaitCause> {
        match self {
            Self::Editor => Some(SpaceWaitCause::Editor),
            Self::Gate => Some(SpaceWaitCause::Gate),
            Self::Stale | Self::Closed => None,
        }
    }
}

/// A bound fault selection left its reply while its MM counted none: the
/// fork gate's count no longer covers the replies (#3422), a broken
/// invariant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UncountedSelection;

/// One published address space.
#[repr(C, align(64))]
pub struct SpaceEntry {
    key: AtomicU64,
    ttbr0: AtomicU64,
    ttbr1: AtomicU64,
    /// [`GATE_CLOSED`] | raised pauses.
    gate: AtomicU64,
    /// Foreign-COW publications for the space (host, under a pause).
    cow_published: AtomicU64,
    /// Publications an EL1 broadcast invalidation covered.
    cow_covered: AtomicU64,
    /// The exact guest EL1 page-table editor, or zero. A host pause raises
    /// `gate` and waits for this word to clear before mutating the same tables.
    active_editor: AtomicU64,
    /// Monotonic bump cursor for anonymous private mmap allocations in the mmap arena.
    pub mmap_next: AtomicU64,
    /// Current program break for heap allocations.
    pub brk_current: AtomicU64,
    /// Edits EL1 has journaled for the space (single producer: the entry's
    /// page-table editor; its release store publishes the slot writes).
    journal_head: AtomicU64,
    /// Edits the host has applied. `head - tail` are pending.
    journal_tail: AtomicU64,
    journal: [JournalSlot; VMA_JOURNAL_ENTRIES],
    notifications: NotificationSource,
    /// Live fault selections of this MM, on a CPU lane or in a reply.
    /// The fork gate reads this under the editor that admits new selections
    /// and waits on the `Selection` release when the count is nonzero.
    bound_selections: AtomicU64,
}

// The notification custody and the bound-selection count use existing tail
// padding. Preserve every prior entry field offset and the original 384-byte
// stride (no zone table moves).
const _: () = assert!(core::mem::size_of::<SpaceEntry>() == 384);
const _: () = assert!(core::mem::align_of::<SpaceEntry>() == 64);
const _: () = assert!(core::mem::offset_of!(SpaceEntry, active_editor) == 48);
const _: () = assert!(core::mem::size_of::<AtomicU64>() == 8);
const _: () = assert!(core::mem::align_of::<AtomicU64>() == 8);
const _: () = assert!(EDITOR_HOLDER_SHIFT == 0 && EDITOR_HOLDER_BITS == 16);
const _: () = assert!(FORK_INTENT_RECORD_SHIFT == 16 && FORK_INTENT_RECORD_BITS == 12);
const _: () = assert!(FORK_INTENT_SERIAL_SHIFT == 28 && FORK_INTENT_SERIAL_BITS == 36);
const _: () = assert!(EDITOR_HOLDER_BITS + FORK_INTENT_RECORD_BITS + FORK_INTENT_SERIAL_BITS == 64);
const _: () = assert!(core::mem::offset_of!(SpaceEntry, journal) == 88);
const _: () = assert!(core::mem::offset_of!(SpaceEntry, notifications) == 344);
const _: () = assert!(core::mem::offset_of!(SpaceEntry, bound_selections) == 376);
pub const SPACE_NOTIFICATION_LAYOUT_HASH: u64 = 0x534e_4f54_4946_0002
    ^ (core::mem::offset_of!(SpaceEntry, notifications) as u64)
    ^ ((core::mem::size_of::<NotificationSource>() as u64) << 32)
    ^ ((core::mem::offset_of!(SpaceEntry, bound_selections) as u64) << 16)
    ^ EDITOR_WORD_LAYOUT_HASH;

/// The table, in the shared EL1 region inside the zone.
#[repr(C, align(64))]
pub struct AddressSpaces {
    /// `TTBR0_EL1`/`TTBR1_EL1` of the carrier's maintenance root (ASID 0, the
    /// kernel hole and the EL1 region only), which a vCPU runs while it has
    /// no address space installed. 0 until the host publishes it; EL1 never
    /// switches address spaces without it.
    idle_ttbr: AtomicU64,
    entries: [SpaceEntry; ADDRESS_SPACES],
}

/// The index of a published entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SpaceIndex(u16);

impl SpaceIndex {
    pub const fn index(self) -> usize {
        self.0 as usize
    }

    pub fn from_index(index: usize) -> Option<Self> {
        (index < ADDRESS_SPACES).then_some(Self(index as u16))
    }
}

/// What EL1 installs, from an entry whose gate it read open after publishing
/// its slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SpaceGrant {
    pub index: SpaceIndex,
    pub ttbr0: u64,
    pub ttbr1: u64,
    /// Foreign-COW publications not yet covered by an EL1 invalidation: the
    /// installer runs `TLBI ASIDE1IS` for the space's ASID and then
    /// [`AddressSpaces::cover_cow`] with this value.
    pub cow_owed: Option<u64>,
}

/// Exclusive rollback authority minted ONLY by [`AddressSpaces::try_bind_initial_root`]
/// when the caller wins the atomic `0 -> (ttbr0, ttbr1)` initial-root bind on a
/// `GATE_CLOSED | GATE_INITIAL_BIND` space entry (#4145 P0-6, #4170 P0-3).
///
/// Bound by borrow (`'a`) to the exact issuing [`AddressSpaces`] table,
/// non-`Copy`, and non-`Clone`: a losing binder never receives one, a winner
/// cannot unbind twice, and a token minted by table `A` cannot unbind table `B`
/// even when both tables share identical `(index, key, ttbr0, ttbr1)`.
///
/// Safe external code cannot forge an `InitialRootBinding`:
/// ```compile_fail,E0451
/// use carrick_sched_core::{AddressSpaces, InitialRootBinding, SpaceIndex};
/// fn forge<'a>(spaces: &'a AddressSpaces, index: SpaceIndex) -> InitialRootBinding<'a> {
///     InitialRootBinding {
///         spaces,
///         index,
///         key: 1,
///         ttbr0: 0x30_000,
///         ttbr1: 0x30_000,
///     }
/// }
/// ```
///
/// A binding is linear and cannot be unbound twice:
/// ```compile_fail,E0382
/// use carrick_sched_core::InitialRootBinding;
/// fn double_unbind(binding: InitialRootBinding<'_>) {
///     let _ = binding.unbind();
///     let _ = binding.unbind();
/// }
/// ```
///
/// A binding is bound to its issuing table and cannot be applied to another table:
/// ```compile_fail,E0599
/// use carrick_sched_core::{AddressSpaces, InitialRootBinding};
/// fn cross_table(other: &AddressSpaces, binding: InitialRootBinding<'_>) {
///     let _ = other.unbind_initial_root(binding);
/// }
/// ```
///
/// A binding cannot outlive its issuing [`AddressSpaces`]:
/// ```compile_fail,E0597
/// use carrick_sched_core::{AddressSpaces, InitialRootBinding};
/// fn escape() -> InitialRootBinding<'static> {
///     let spaces = AddressSpaces::new();
///     let index = spaces.publish_closed(70, 0, 0).unwrap();
///     spaces.mark_initial_bindable(index);
///     spaces.try_bind_initial_root(index, 70, 0x30_000, 0x30_000).unwrap()
/// }
/// ```
#[must_use = "commit or unbind an acquired initial root binding"]
pub struct InitialRootBinding<'a> {
    spaces: &'a AddressSpaces,
    index: SpaceIndex,
    key: u64,
    ttbr0: u64,
    ttbr1: u64,
}

impl core::fmt::Debug for InitialRootBinding<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("InitialRootBinding")
            .field("index", &self.index)
            .field("key", &self.key)
            .field("ttbr0", &self.ttbr0)
            .field("ttbr1", &self.ttbr1)
            .finish()
    }
}

impl InitialRootBinding<'_> {
    /// Finalize this initial-root bind so the bound roots remain installed for
    /// the ring's `open` transition.
    pub fn commit(self) {}

    /// Consume this binding on its exact issuing [`AddressSpaces`] while the
    /// publication is still `GATE_CLOSED | GATE_INITIAL_BIND`, restoring both
    /// roots to zero atomically.
    pub fn unbind(self) -> bool {
        let entry = self.spaces.entry(self.index);
        if entry.gate.load(Ordering::SeqCst) != (GATE_CLOSED | GATE_INITIAL_BIND)
            || entry.key.load(Ordering::SeqCst) != self.key
            || entry.ttbr1.load(Ordering::Acquire) != self.ttbr1
        {
            return false;
        }
        match entry
            .ttbr0
            .compare_exchange(self.ttbr0, 0, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => {
                let _ = entry.ttbr1.compare_exchange(
                    self.ttbr1,
                    0,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
                true
            }
            Err(_) => false,
        }
    }

    pub const fn ttbr0(&self) -> u64 {
        self.ttbr0
    }

    pub const fn ttbr1(&self) -> u64 {
        self.ttbr1
    }
}

/// Host-test seam at the end of an editor release (#3708): a witness runs a
/// peer lane at the exact instant an MM's editor word clears, so a window
/// between that release and a later step of the same operation is
/// observable deterministically. It only runs a closure on the releasing
/// thread; it mints no guard and changes no state.
#[cfg(any(test, all(feature = "host-test", not(target_os = "none"))))]
#[doc(hidden)]
pub mod editor_release_hook {
    std::thread_local! {
        #[allow(clippy::type_complexity)]
        static AFTER_RELEASE: core::cell::RefCell<Option<(u64, std::boxed::Box<dyn FnOnce()>)>> =
            const { core::cell::RefCell::new(None) };
    }
    /// Run `hook` once, on this thread, right after the editor of MM `key`
    /// is released.
    pub fn install_after_release(key: u64, hook: impl FnOnce() + 'static) {
        AFTER_RELEASE.with(|slot| *slot.borrow_mut() = Some((key, std::boxed::Box::new(hook))));
    }
    /// Drop an installed hook that never fired.
    pub fn clear() {
        AFTER_RELEASE.with(|slot| *slot.borrow_mut() = None);
    }
    pub(super) fn after_release(key: u64) {
        let hook = AFTER_RELEASE.with(|slot| {
            let mut slot = slot.borrow_mut();
            match slot.as_ref() {
                Some((armed, _)) if *armed == key => slot.take().map(|(_, hook)| hook),
                _ => None,
            }
        });
        if let Some(hook) = hook {
            hook();
        }
    }
}

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for JournalSlot {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self {
                start: _,
                end_prot: _,
            } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.start,
            base_offset + ::core::mem::offset_of!(Self, start) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.end_prot,
            base_offset + ::core::mem::offset_of!(Self, end_prot) as u64,
            sink,
        );
    }
}

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for SpaceEntry {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self {
                key: _,
                ttbr0: _,
                ttbr1: _,
                gate: _,
                cow_published: _,
                cow_covered: _,
                active_editor: _,
                mmap_next: _,
                brk_current: _,
                journal_head: _,
                journal_tail: _,
                journal: _,
                notifications: _,
                bound_selections: _,
            } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.key,
            base_offset + ::core::mem::offset_of!(Self, key) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.ttbr0,
            base_offset + ::core::mem::offset_of!(Self, ttbr0) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.ttbr1,
            base_offset + ::core::mem::offset_of!(Self, ttbr1) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.gate,
            base_offset + ::core::mem::offset_of!(Self, gate) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.cow_published,
            base_offset + ::core::mem::offset_of!(Self, cow_published) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.cow_covered,
            base_offset + ::core::mem::offset_of!(Self, cow_covered) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.active_editor,
            base_offset + ::core::mem::offset_of!(Self, active_editor) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.mmap_next,
            base_offset + ::core::mem::offset_of!(Self, mmap_next) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.brk_current,
            base_offset + ::core::mem::offset_of!(Self, brk_current) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.journal_head,
            base_offset + ::core::mem::offset_of!(Self, journal_head) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.journal_tail,
            base_offset + ::core::mem::offset_of!(Self, journal_tail) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.journal,
            base_offset + ::core::mem::offset_of!(Self, journal) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.notifications,
            base_offset + ::core::mem::offset_of!(Self, notifications) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.bound_selections,
            base_offset + ::core::mem::offset_of!(Self, bound_selections) as u64,
            sink,
        );
    }
}

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for AddressSpaces {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self {
                idle_ttbr: _,
                entries: _,
            } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.idle_ttbr,
            base_offset + ::core::mem::offset_of!(Self, idle_ttbr) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.entries,
            base_offset + ::core::mem::offset_of!(Self, entries) as u64,
            sink,
        );
    }
}

#[cfg(test)]
pub(super) mod editor_test_hook {
    std::thread_local! {
        static AFTER_CAS: std::cell::RefCell<Option<std::boxed::Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
        static BEFORE_RELEASE: std::cell::RefCell<Option<std::boxed::Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
    }
    pub fn install(hook: impl FnOnce() + 'static) {
        AFTER_CAS.with(|slot| *slot.borrow_mut() = Some(std::boxed::Box::new(hook)));
    }
    pub fn run() {
        let hook = AFTER_CAS.with(|slot| slot.borrow_mut().take());
        if let Some(hook) = hook {
            hook();
        }
    }
    pub fn install_before_release(hook: impl FnOnce() + 'static) {
        BEFORE_RELEASE.with(|slot| *slot.borrow_mut() = Some(std::boxed::Box::new(hook)));
    }
    pub fn before_release() {
        let hook = BEFORE_RELEASE.with(|slot| slot.borrow_mut().take());
        if let Some(hook) = hook {
            hook();
        }
    }
}

/// Exclusive guest EL1 mutation ownership for one published address space.
/// Dropping the guard acknowledges a host pause or retirement waiting after
/// it closed the entry's gate.
pub struct SpaceEditor<'a, C: Copy + Send + Sync + zerocopy::FromZeros = ThreadCtx> {
    entry: &'a SpaceEntry,
    owner: EditorHolder,
    clear_intent: Option<ForkIntent>,
    release: Option<(SpaceReleaseVenue<'a, C>, SpaceNotificationLease<'a, C>)>,
    venue: Option<SpaceReleaseVenue<'a, C>>,
    index: SpaceIndex,
    key: u64,
}

/// Exclusive initialization of a published, closed fork child. This guard
/// never opens the runnable gate; task publication is a separate operation.
pub struct ClosedChildEditor<'a, C: Copy + Send + Sync + zerocopy::FromZeros = ThreadCtx> {
    editor: SpaceEditor<'a, C>,
    grant: SpaceGrant,
}
impl<C: Copy + Send + Sync + zerocopy::FromZeros> ClosedChildEditor<'_, C> {
    pub fn grant(&self) -> SpaceGrant {
        self.grant
    }
    /// The exact closed child (the host MM id) this guard holds.
    pub fn key(&self) -> u64 {
        self.editor.key
    }
    /// The slot of that closed child in the table.
    pub fn index(&self) -> SpaceIndex {
        self.editor.index
    }
    /// The holder this guard wrote into the child's editor word. A root
    /// retiring under this guard's custody (#3708) expects exactly it.
    pub fn holder(&self) -> EditorHolder {
        self.editor.owner
    }
    pub fn set_mmap_next(&self, value: u64) {
        self.editor.set_mmap_next(value);
    }
    pub fn set_brk_current(&self, value: u64) {
        self.editor.set_brk_current(value);
    }
}

/// Proof that the host has excluded the guest EL1 editor of address space
/// `key`: its gate was raised or closed and no admitted editor remained, or
/// no published entry names `key` (EL1 edits only published spaces, and a
/// freed key is never published again). Only [`AddressSpaces`] mints it, and
/// it borrows the table, so host code that must run without a concurrent
/// EL1 editor of `key` can demand one instead of trusting a comment. It is
/// valid until the matching [`AddressSpaces::lower`]; it is neither `Clone`
/// nor `Copy`, and holders use it within the exclusion that produced it.
#[derive(Debug)]
pub struct ExcludedEditor<'a> {
    key: u64,
    _spaces: core::marker::PhantomData<&'a AddressSpaces>,
}

impl ExcludedEditor<'_> {
    /// The exact address space (the host MM id) whose editor is excluded.
    pub fn key(&self) -> u64 {
        self.key
    }
}

impl<'a, C: Copy + Send + Sync + zerocopy::FromZeros> SpaceEditor<'a, C> {
    /// The admitted editor retains this exact translation identity even if
    /// a host pause raises the gate while waiting for this guard to leave.
    pub fn grant(&self) -> SpaceGrant {
        let published = self.entry.cow_published.load(Ordering::Acquire);
        let covered = self.entry.cow_covered.load(Ordering::Acquire);
        SpaceGrant {
            index: self.index,
            ttbr0: self.entry.ttbr0.load(Ordering::Acquire),
            ttbr1: self.entry.ttbr1.load(Ordering::Acquire),
            cow_owed: (published != covered).then_some(published),
        }
    }

    /// The exact address space (the host MM id) this editor was admitted
    /// for, so a lock taken under it derives its MM from the guard.
    pub fn key(&self) -> u64 {
        self.key
    }

    /// The slot of that address space in the table.
    pub fn index(&self) -> SpaceIndex {
        self.index
    }

    /// Count a selection before exposing it on the lane. The editor keeps
    /// fork publication out until a failed publication has rolled back.
    #[must_use]
    pub fn publish_selection(&self, publish: impl FnOnce() -> bool) -> bool {
        self.entry.bound_selections.fetch_add(1, Ordering::SeqCst);
        if publish() {
            return true;
        }
        self.entry.bound_selections.fetch_sub(1, Ordering::SeqCst);
        false
    }

    pub fn mmap_next(&self) -> u64 {
        self.entry.mmap_next.load(Ordering::Acquire)
    }

    pub fn set_mmap_next(&self, val: u64) {
        self.entry.mmap_next.store(val, Ordering::Release);
    }

    pub fn brk_current(&self) -> u64 {
        self.entry.brk_current.load(Ordering::Acquire)
    }

    pub fn set_brk_current(&self, val: u64) {
        self.entry.brk_current.store(val, Ordering::Release);
    }

    /// Whether [`Self::journal_protect`] will succeed. The editor is the only
    /// producer and the host only frees room, so `true` stays true until this
    /// editor records: decide before editing the tables.
    pub fn journal_has_room(&self) -> bool {
        let head = self.entry.journal_head.load(Ordering::Relaxed);
        let tail = self.entry.journal_tail.load(Ordering::Acquire);
        head.wrapping_sub(tail) < VMA_JOURNAL_ENTRIES as u64
    }

    /// Record that `[start, end)` now has `prot`, for the host to apply in
    /// order before it next reads the space's VMA rows.
    pub fn journal_protect(&self, start: u64, end: u64, prot: u8) -> Result<(), JournalFull> {
        if !self.journal_has_room() {
            return Err(JournalFull);
        }
        let head = self.entry.journal_head.load(Ordering::Relaxed);
        let slot = &self.entry.journal[(head % VMA_JOURNAL_ENTRIES as u64) as usize];
        slot.start.store(start, Ordering::Relaxed);
        slot.end_prot
            .store(end | u64::from(prot & 7), Ordering::Relaxed);
        self.entry
            .journal_head
            .store(head.wrapping_add(1), Ordering::Release);
        Ok(())
    }
}

impl<C: Copy + Send + Sync + zerocopy::FromZeros> SpaceEditor<'_, C> {
    /// Mark this fork's intent on the space entry while holding the editor
    /// (for example when the parent changed across a crossing gap). Does not
    /// overwrite another thread's intent: the fork is then turned away until
    /// that turn ends. Returns `true` iff a new mark was placed.
    pub fn mark_fork_intent(&self, slot: &mut ForkIntentSlot) -> bool {
        if !matches!(slot.0, ForkIntentSlotState::Unmarked(_)) {
            return false;
        }
        if self.entry.key.load(Ordering::SeqCst) != self.key
            || self.entry.gate.load(Ordering::SeqCst) & GATE_CLOSED != 0
        {
            return false;
        }
        let intent_ref = match &slot.0 {
            ForkIntentSlotState::Unmarked(intent) => intent,
            _ => unreachable!(),
        };
        let mut current = EditorWord(self.entry.active_editor.load(Ordering::SeqCst));
        loop {
            assert_eq!(
                current.holder(),
                Some(self.owner),
                "held editor word lost its holder"
            );
            let reserved = current.intent().is_some();
            let next = if reserved {
                current.with_fork_turned_away()
            } else {
                current.with_intent(intent_ref)
            };
            match self.entry.active_editor.compare_exchange(
                current.raw(),
                next.raw(),
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) if reserved => return false,
                Ok(_) => break,
                Err(actual) => current = EditorWord(actual),
            }
        }
        let intent = match core::mem::replace(&mut slot.0, ForkIntentSlotState::None) {
            ForkIntentSlotState::Unmarked(intent) => intent,
            _ => unreachable!(),
        };
        slot.0 = ForkIntentSlotState::Marked(ForkIntentClaim {
            index: self.index,
            key: self.key,
            intent,
        });
        true
    }

    /// Consume `claim` under this publish hold so dropping the guard clears
    /// both the holder and the fork intent atomically and publishes `Editor`
    /// once for both (consumer #1 of [`ForkIntentClaim`]).
    pub fn clear_fork_intent(&mut self, claim: ForkIntentClaim) {
        assert_eq!(
            claim.index, self.index,
            "fork intent claim space index mismatch"
        );
        assert_eq!(claim.key, self.key, "fork intent claim MM key mismatch");
        assert!(
            self.clear_intent.is_none(),
            "fork intent already scheduled for clear on this editor"
        );
        self.clear_intent = Some(claim.intent);
    }

    /// A copy's hold found something it needs first: its turn goes on. The
    /// claim goes back to `slot`, so this guard's release leaves the word
    /// reserved for the next hold.
    pub fn keep_copy_turn(&mut self, slot: &mut ForkIntentSlot) {
        if mutant() != 6 && let Some(intent) = self.clear_intent.take() {
            *slot = ForkIntentSlot::from_claim(ForkIntentClaim {
                index: self.index,
                key: self.key,
                intent,
            });
        }
    }

    fn release_editor(&mut self) {
        #[cfg(test)]
        editor_test_hook::before_release();
        let expected_holder = self.owner;
        let clear_intent = self.clear_intent.take();
        let mut current = EditorWord(self.entry.active_editor.load(Ordering::SeqCst));
        loop {
            assert_eq!(
                current.holder(),
                Some(expected_holder),
                "held editor word lost its holder"
            );
            let next = match clear_intent.as_ref() {
                Some(intent) => {
                    assert_eq!(
                        current.intent().as_ref(),
                        Some(intent),
                        "fork publish clear met mismatched intent"
                    );
                    current.without_holder().without_intent()
                }
                None => current.without_holder(),
            };
            match self.entry.active_editor.compare_exchange(
                current.raw(),
                next.raw(),
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => break,
                Err(actual) => current = EditorWord(actual),
            }
        }
        #[cfg(any(test, all(feature = "host-test", not(target_os = "none"))))]
        editor_release_hook::after_release(self.key);
    }
}
impl<C: Copy + Send + Sync + zerocopy::FromZeros> Drop for SpaceEditor<'_, C> {
    fn drop(&mut self) {
        let needs_late_release = self.release.is_none() && self.entry.notifications.attached();
        let late_release = needs_late_release
            .then(|| {
                self.venue.and_then(|venue| {
                    venue
                        .zone
                        .editor_notification(self.index, self.key)
                        .map(|lease| (venue, lease))
                })
            })
            .flatten();
        assert!(
            !needs_late_release || late_release.is_some(),
            "held admitted editor requires exact source release"
        );
        if let Some((venue, lease)) = self.release.take().or(late_release) {
            let completion = |effects: crate::object_wait::OwnedObjectWakeEffects<'_, C>| {
                venue.deliver.invoke(venue.zone, venue.waker, effects)
            };
            let ticket = lease.reserve(SpaceWaitCause::Editor);
            self.release_editor();
            // A contender may observe and refuse right up to the unlock.
            // Advance afterward so that observation cannot outlive the
            // last release and become a park with no producer.
            ticket.publish(venue.waker, &completion);
        } else {
            self.release_editor();
        }
    }
}

impl Default for AddressSpaces {
    fn default() -> Self {
        Self::new()
    }
}

impl AddressSpaces {
    pub const fn new() -> Self {
        Self {
            idle_ttbr: AtomicU64::new(0),
            entries: [const {
                SpaceEntry {
                    key: AtomicU64::new(0),
                    ttbr0: AtomicU64::new(0),
                    ttbr1: AtomicU64::new(0),
                    gate: AtomicU64::new(0),
                    cow_published: AtomicU64::new(0),
                    cow_covered: AtomicU64::new(0),
                    active_editor: AtomicU64::new(0),
                    mmap_next: AtomicU64::new(0),
                    brk_current: AtomicU64::new(0),
                    journal_head: AtomicU64::new(0),
                    journal_tail: AtomicU64::new(0),
                    notifications: NotificationSource::new(),
                    bound_selections: AtomicU64::new(0),
                    journal: [const {
                        JournalSlot {
                            start: AtomicU64::new(0),
                            end_prot: AtomicU64::new(0),
                        }
                    }; VMA_JOURNAL_ENTRIES],
                }
            }; ADDRESS_SPACES],
        }
    }

    fn entry(&self, index: SpaceIndex) -> &SpaceEntry {
        &self.entries[index.index()]
    }

    /// Make `holder` the editor of a word nobody holds or has reserved.
    /// `Err`: the word that refused.
    fn take_free_editor(entry: &SpaceEntry, holder: EditorHolder) -> Result<(), EditorWord> {
        let mut current = EditorWord::EMPTY;
        loop {
            match entry.active_editor.compare_exchange(
                current.raw(),
                current.with_holder(holder).raw(),
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return Ok(()),
                Err(actual) => current = EditorWord(actual),
            }
            if !current.is_free() {
                return Err(current);
            }
        }
    }

    /// The maintenance root a vCPU runs with no address space (0: unknown).
    pub fn idle_ttbr(&self) -> u64 {
        self.idle_ttbr.load(Ordering::Acquire)
    }

    /// Host: publish the carrier's maintenance root.
    pub fn set_idle_ttbr(&self, ttbr: u64) {
        self.idle_ttbr.store(ttbr, Ordering::Release);
    }

    /// The entry of `key`, if published (a hint for placement; EL1 decides
    /// by [`Self::grant`]).
    pub fn find(&self, key: u64) -> Option<SpaceIndex> {
        if key == 0 || key == FREED {
            return None;
        }
        let start = (key % ADDRESS_SPACES as u64) as usize;
        for probe in 0..ADDRESS_SPACES {
            let index = (start + probe) % ADDRESS_SPACES;
            match self.entries[index].key.load(Ordering::SeqCst) {
                0 => return None,
                found if found == key => return SpaceIndex::from_index(index),
                _ => {}
            }
        }
        None
    }

    /// Whether EL1 may install `key` now (a hint: published and the gate
    /// open).
    pub fn is_open(&self, key: u64) -> bool {
        self.find(key)
            .is_some_and(|index| self.entry(index).gate.load(Ordering::Acquire) == 0)
    }

    /// Host, serialized: a closed entry for `key` with its roots, or `None`
    /// when the table is full. The caller has checked `key` is not published.
    pub fn publish_closed(&self, key: u64, ttbr0: u64, ttbr1: u64) -> Option<SpaceIndex> {
        self.publish_closed_with_layout(key, ttbr0, ttbr1, 0, 0)
    }

    /// Host, serialized: a closed entry for `key` with its roots and layout hints.
    pub fn publish_closed_with_layout(
        &self,
        key: u64,
        ttbr0: u64,
        ttbr1: u64,
        brk_current: u64,
        mmap_next: u64,
    ) -> Option<SpaceIndex> {
        if key == 0 || key == FREED {
            return None;
        }
        let start = (key % ADDRESS_SPACES as u64) as usize;
        for probe in 0..ADDRESS_SPACES {
            let index = (start + probe) % ADDRESS_SPACES;
            let entry = &self.entries[index];
            let current = entry.key.load(Ordering::SeqCst);
            if (current != 0 && current != FREED) || !entry.notifications.reusable() {
                continue;
            }
            entry.notifications.prepare_entry();
            entry.gate.store(GATE_CLOSED, Ordering::SeqCst);
            entry.ttbr0.store(ttbr0, Ordering::Relaxed);
            entry.ttbr1.store(ttbr1, Ordering::Relaxed);
            entry.cow_published.store(0, Ordering::Relaxed);
            entry.cow_covered.store(0, Ordering::Relaxed);
            entry.active_editor.store(0, Ordering::Relaxed);
            entry.mmap_next.store(mmap_next, Ordering::Relaxed);
            entry.brk_current.store(brk_current, Ordering::Relaxed);
            entry.journal_head.store(0, Ordering::Relaxed);
            entry.journal_tail.store(0, Ordering::Relaxed);
            entry.bound_selections.store(0, Ordering::Relaxed);
            // The key last: a reader that finds it sees the rest.
            entry.key.store(key, Ordering::SeqCst);
            return SpaceIndex::from_index(index);
        }
        None
    }

    /// Host: let EL1 install the entry (pauses raised meanwhile stay
    /// counted).
    pub fn open(&self, index: SpaceIndex) {
        assert!(
            !self.entry(index).notifications.attached(),
            "admitted gate requires a release venue"
        );
        self.entry(index)
            .gate
            .fetch_and(!(GATE_CLOSED | GATE_INITIAL_BIND), Ordering::SeqCst);
    }

    /// Host observation of an exact still-closed publication. This grants no
    /// install permission; it only authenticates the roots a consuming owner
    /// is about to bind before opening the entry.
    pub fn closed_grant(&self, index: SpaceIndex, key: u64) -> Option<SpaceGrant> {
        let entry = self.entry(index);
        let gate = entry.gate.load(Ordering::SeqCst);
        let ttbr0 = entry.ttbr0.load(Ordering::Acquire);
        let ttbr1 = entry.ttbr1.load(Ordering::Acquire);
        if gate & GATE_CLOSED == 0 || entry.key.load(Ordering::SeqCst) != key || ttbr0 == 0 {
            return None;
        }
        Some(SpaceGrant {
            index,
            ttbr0,
            ttbr1,
            cow_owed: None,
        })
    }

    /// Mark one never-opened initial publication as eligible for the exact
    /// host BIND service. Fork children use a different closed constructor
    /// and never receive this bit.
    pub fn mark_initial_bindable(&self, index: SpaceIndex) -> bool {
        let entry = self.entry(index);
        let mut observed = entry.gate.load(Ordering::SeqCst);
        loop {
            if observed & GATE_CLOSED == 0 || observed & GATE_INITIAL_BIND != 0 {
                return false;
            }
            // A publication may own a counted page-table pause while the
            // initial closed root is marked. Preserve those low bits; only
            // the first open, after the pause lowers, revokes BIND forever.
            match entry.gate.compare_exchange(
                observed,
                observed | GATE_INITIAL_BIND,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return true,
                Err(actual) => observed = actual,
            }
        }
    }

    /// Host: no EL1 install of the entry from now on. The caller then scans
    /// the occupancy table for vCPUs that installed it before.
    pub fn close(&self, index: SpaceIndex) {
        self.entry(index)
            .gate
            .fetch_or(GATE_CLOSED, Ordering::SeqCst);
    }

    /// Host: permanently close the entry and wait for its admitted guest
    /// editor before retiring the roots or reusing the entry. Reads the holder
    /// part only: the host never spins on a fork intent.
    pub fn close_and_wait_for_editor(
        &self,
        index: SpaceIndex,
        mut wait: impl FnMut(),
    ) -> ExcludedEditor<'_> {
        self.close(index);
        while EditorWord(self.entry(index).active_editor.load(Ordering::SeqCst))
            .holder()
            .is_some()
        {
            wait();
        }
        self.excluded(index)
    }

    /// Host: a page-table pause of the space began; EL1 may not install it
    /// until [`Self::lower`]. Before the pause scans the occupancy table.
    pub fn raise(&self, index: SpaceIndex) {
        self.entry(index).gate.fetch_add(1, Ordering::SeqCst);
    }

    /// Host: raise the page-table gate and wait until an already admitted
    /// guest editor acknowledges completion. SeqCst ordering makes the race
    /// exhaustive: the host sees the editor, or the guest sees the gate.
    /// Reads the holder part only: the host never spins on a fork intent.
    pub fn raise_and_wait_for_editor(
        &self,
        index: SpaceIndex,
        mut wait: impl FnMut(),
    ) -> ExcludedEditor<'_> {
        self.raise(index);
        while EditorWord(self.entry(index).active_editor.load(Ordering::SeqCst))
            .holder()
            .is_some()
        {
            wait();
        }
        self.excluded(index)
    }

    /// Host: after [`Self::raise`], the exclusion proof iff no admitted
    /// guest editor remains. `None` while one holds the space: the caller
    /// lowers the gate it raised instead of waiting the holder out. SeqCst
    /// as in [`Self::raise_and_wait_for_editor`]: an editor admitted before
    /// the raise is seen here, and a later one sees the gate. Reads the holder
    /// part only.
    pub fn excluded_without_editor(&self, index: SpaceIndex) -> Option<ExcludedEditor<'_>> {
        EditorWord(self.entry(index).active_editor.load(Ordering::SeqCst))
            .holder()
            .is_none()
            .then(|| self.excluded(index))
    }

    fn excluded(&self, index: SpaceIndex) -> ExcludedEditor<'_> {
        ExcludedEditor {
            key: self.entry(index).key.load(Ordering::SeqCst),
            _spaces: core::marker::PhantomData,
        }
    }

    /// Host: proof that no EL1 editor of `key` can exist because no
    /// published entry names it. `None` while one does: raise its gate.
    pub fn unpublished(&self, key: u64) -> Option<ExcludedEditor<'_>> {
        (key != 0 && self.find(key).is_none()).then_some(ExcludedEditor {
            key,
            _spaces: core::marker::PhantomData,
        })
    }

    /// Host: the pause [`Self::raise`] counted ended.
    pub fn lower(&self, index: SpaceIndex) {
        assert!(
            !self.entry(index).notifications.attached(),
            "admitted gate requires a release venue"
        );
        self.entry(index).gate.fetch_sub(1, Ordering::SeqCst);
    }

    /// The gate word: [`GATE_CLOSED`] and raised pauses.
    pub fn gate(&self, index: SpaceIndex) -> u64 {
        self.entry(index).gate.load(Ordering::SeqCst)
    }

    /// The key of the entry (tests and diagnostics).
    pub fn key(&self, index: SpaceIndex) -> u64 {
        self.entry(index).key.load(Ordering::SeqCst)
    }

    /// Host: free a closed entry whose space runs nowhere.
    pub fn free(&self, index: SpaceIndex) {
        let entry = self.entry(index);
        debug_assert!(self.is_editor_word_clear(index));
        assert!(
            entry.notifications.empty(),
            "retire MM notification source before entry"
        );
        entry.notifications.claim_entry_retirement(self, index);
        entry.notifications.finish_entry_retirement();
    }
    fn clear_retired_entry(&self, index: SpaceIndex) {
        let entry = self.entry(index);
        entry.ttbr0.store(0, Ordering::Relaxed);
        entry.ttbr1.store(0, Ordering::Relaxed);
        entry.mmap_next.store(0, Ordering::Relaxed);
        entry.brk_current.store(0, Ordering::Relaxed);
        entry.key.store(FREED, Ordering::SeqCst);
    }

    pub fn mmap_next(&self, index: SpaceIndex) -> u64 {
        self.entry(index).mmap_next.load(Ordering::Acquire)
    }

    pub fn set_mmap_next(&self, index: SpaceIndex, val: u64) {
        self.entry(index).mmap_next.store(val, Ordering::Release);
    }

    pub fn brk_current(&self, index: SpaceIndex) -> u64 {
        self.entry(index).brk_current.load(Ordering::Acquire)
    }

    pub fn set_brk_current(&self, index: SpaceIndex, val: u64) {
        self.entry(index).brk_current.store(val, Ordering::Release);
    }

    /// Host, under a pause of the space: its translations changed under a
    /// foreign COW; the next EL1 install invalidates its ASID first.
    pub fn note_cow(&self, index: SpaceIndex) {
        self.entry(index)
            .cow_published
            .fetch_add(1, Ordering::SeqCst);
    }

    /// EL1, after publishing its slot's occupancy word for `key`: the roots
    /// to install if the gate is open (read `SeqCst`, after the slot), and
    /// the entry still names `key`.
    pub fn grant(&self, index: SpaceIndex, key: u64) -> Option<SpaceGrant> {
        if self.entry(index).gate.load(Ordering::SeqCst) != 0 {
            return None;
        }
        self.installed_grant(index, key)
    }

    /// Host: the roots of `key` as a lane that already installed it runs
    /// them. A counted page-table pause ([`Self::raise`]) holds new installs
    /// and EL1 editors, not the identity of a lane already running the
    /// space, so it is not refused here; a closed (retiring) entry, or one no
    /// longer naming `key`, is.
    pub fn installed_grant(&self, index: SpaceIndex, key: u64) -> Option<SpaceGrant> {
        let entry = self.entry(index);
        if entry.gate.load(Ordering::SeqCst) & GATE_CLOSED != 0 {
            return None;
        }
        let ttbr0 = entry.ttbr0.load(Ordering::Acquire);
        let ttbr1 = entry.ttbr1.load(Ordering::Acquire);
        // The key after the gate: the gate read was this space's (entries
        // never move and a key is never republished once freed).
        if entry.key.load(Ordering::SeqCst) != key || ttbr0 == 0 {
            return None;
        }
        let published = entry.cow_published.load(Ordering::Acquire);
        let covered = entry.cow_covered.load(Ordering::Acquire);
        Some(SpaceGrant {
            index,
            ttbr0,
            ttbr1,
            cow_owed: (published != covered).then_some(published),
        })
    }

    /// The exact identity of a root that is still CLOSED. Only its
    /// publication owner may mint a typed closed-bind capability from this;
    /// neither installation nor an editor follows from the observation.
    /// Guest transfers continue to use [`Self::grant`] and its open gate.
    pub fn closed_root_identity(&self, index: SpaceIndex, key: u64) -> Option<u64> {
        let entry = self.entry(index);
        if entry.gate.load(Ordering::SeqCst) != (GATE_CLOSED | GATE_INITIAL_BIND) {
            return None;
        }
        let ttbr0 = entry.ttbr0.load(Ordering::Acquire);
        (ttbr0 != 0 && entry.key.load(Ordering::SeqCst) == key).then_some(ttbr0)
    }

    /// Host: pure read-only check that [`Self::try_bind_initial_root`] can bind
    /// `(ttbr0, ttbr1)` to this never-opened `GATE_CLOSED | GATE_INITIAL_BIND`
    /// publication, without mutating the entry.
    pub fn can_bind_initial_root(
        &self,
        index: SpaceIndex,
        key: u64,
        ttbr0: u64,
        ttbr1: u64,
    ) -> bool {
        if ttbr0 == 0 || ttbr1 == 0 {
            return false;
        }
        let entry = self.entry(index);
        entry.gate.load(Ordering::SeqCst) == (GATE_CLOSED | GATE_INITIAL_BIND)
            && entry.key.load(Ordering::SeqCst) == key
            && entry.ttbr0.load(Ordering::Acquire) == 0
            && entry.ttbr1.load(Ordering::Acquire) == 0
    }

    /// Host: atomically bind `(ttbr0, ttbr1)` to one exact never-opened
    /// `GATE_CLOSED | GATE_INITIAL_BIND` publication, returning the exclusive
    /// [`InitialRootBinding`] rollback token ONLY to the winning binder.
    ///
    /// Claims `ttbr1` via `compare_exchange(0, ttbr1)` BEFORE writing `ttbr0`
    /// so a racing loser never clobbers a winner's `ttbr1` or `ttbr0` (#4145 P0-6).
    pub fn try_bind_initial_root(
        &self,
        index: SpaceIndex,
        key: u64,
        ttbr0: u64,
        ttbr1: u64,
    ) -> Option<InitialRootBinding<'_>> {
        if !self.can_bind_initial_root(index, key, ttbr0, ttbr1) {
            return None;
        }
        let entry = self.entry(index);
        if entry
            .ttbr1
            .compare_exchange(0, ttbr1, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return None;
        }
        if entry.gate.load(Ordering::SeqCst) != (GATE_CLOSED | GATE_INITIAL_BIND)
            || entry.key.load(Ordering::SeqCst) != key
        {
            let _ = entry
                .ttbr1
                .compare_exchange(ttbr1, 0, Ordering::AcqRel, Ordering::Acquire);
            return None;
        }
        match entry
            .ttbr0
            .compare_exchange(0, ttbr0, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => Some(InitialRootBinding {
                spaces: self,
                index,
                key,
                ttbr0,
                ttbr1,
            }),
            Err(_) => {
                let _ = entry
                    .ttbr1
                    .compare_exchange(ttbr1, 0, Ordering::AcqRel, Ordering::Acquire);
                None
            }
        }
    }

    /// Host: bind the physical root to one exact never-opened publication.
    /// The ring owns publication and the host may only fill the initially-zero
    /// roots once while the initial-bind gate is still held.
    pub fn bind_initial_root(&self, index: SpaceIndex, key: u64, ttbr0: u64, ttbr1: u64) -> bool {
        self.try_bind_initial_root(index, key, ttbr0, ttbr1)
            .map(InitialRootBinding::commit)
            .is_some()
    }

    /// EL1: a broadcast invalidation of the space's ASID covered the
    /// publications counted up to `published`.
    pub fn cover_cow(&self, index: SpaceIndex, published: u64) {
        self.entry(index)
            .cow_covered
            .fetch_max(published, Ordering::AcqRel);
    }

    /// Guest EL1: try to become the only page-table editor for the exact MM
    /// (Ordinary class: admits only from a wholly zero word, deferring to any
    /// set fork intent).
    pub fn try_begin_edit(
        &self,
        index: SpaceIndex,
        key: u64,
        owner: EditorHolder,
    ) -> Option<SpaceEditor<'_>> {
        self.try_begin_edit_with_venue::<ThreadCtx>(index, key, owner, None)
    }
    pub fn try_begin_edit_with_venue<'a, C: Copy + Send + Sync + zerocopy::FromZeros>(
        &'a self,
        index: SpaceIndex,
        key: u64,
        owner: EditorHolder,
        venue: Option<SpaceReleaseVenue<'a, C>>,
    ) -> Option<SpaceEditor<'a, C>> {
        self.try_begin_edit_cause(index, key, owner, venue).ok()
    }
    pub fn try_begin_edit_cause<'a, C: Copy + Send + Sync + zerocopy::FromZeros>(
        &'a self,
        index: SpaceIndex,
        key: u64,
        owner: EditorHolder,
        venue: Option<SpaceReleaseVenue<'a, C>>,
    ) -> Result<SpaceEditor<'a, C>, EditAdmissionRefusal> {
        #[cfg(feature = "test-support")]
        if injected_editor_busy() {
            return Err(EditAdmissionRefusal::Editor);
        }
        self.try_begin_edit_mode(index, key, owner, venue, false, false)
    }

    /// Passing class: take the holder part only, preserving any fork intent.
    /// Used exclusively by paths a spin or must-not-fail rollback depends on
    /// (descriptor drain, fork abort).
    pub fn try_begin_passing_edit<'a, C: Copy + Send + Sync + zerocopy::FromZeros>(
        &'a self,
        index: SpaceIndex,
        key: u64,
        owner: EditorHolder,
        venue: Option<SpaceReleaseVenue<'a, C>>,
    ) -> Result<SpaceEditor<'a, C>, EditAdmissionRefusal> {
        self.try_begin_edit_mode(index, key, owner, venue, false, true)
    }

    /// Borrow the paused MM's editor for its owner's pending maintenance
    /// (Passing class: the host waits for this borrow under its pause, so it
    /// takes the holder part only and preserves any fork intent).
    pub fn try_begin_maintenance_edit<'a, C: Copy + Send + Sync + zerocopy::FromZeros>(
        &'a self,
        index: SpaceIndex,
        key: u64,
        owner: EditorHolder,
        venue: Option<SpaceReleaseVenue<'a, C>>,
    ) -> Result<SpaceEditor<'a, C>, EditAdmissionRefusal> {
        self.try_begin_edit_mode(index, key, owner, venue, true, true)
    }

    /// Intending class: a forking thread's single logical editor probe.
    /// - Under its own intent: takes the holder part when free, keeping intent.
    /// - Unmarked against a free word: takes the holder part without marking.
    /// - Unmarked against a held word (open, matching key): atomically marks
    ///   its intent on the word, transitioning `slot` to `Marked`, and refuses
    ///   as `Editor { newly_marked: true }`.
    /// - Against another fork's intent: validates liveness (fatal on stale)
    ///   and defers as `Editor { kind: ForeignIntent, newly_marked: false }`.
    pub fn try_begin_edit_intending<'a, C: Copy + Send + Sync + zerocopy::FromZeros>(
        &'a self,
        index: SpaceIndex,
        key: u64,
        owner: EditorHolder,
        venue: Option<SpaceReleaseVenue<'a, C>>,
        slot: &mut ForkIntentSlot,
    ) -> Result<SpaceEditor<'a, C>, IntendingEditRefusal> {
        self.try_begin_edit_reserving(index, key, owner, venue, slot, IntentClass::Fork)
    }

    /// Intending class, for a copy into the calling thread's own memory
    /// (#4374). As [`Self::try_begin_edit_intending`], with two differences:
    /// - it places no mark while a fork that was turned away has not held the
    ///   editor since, so readers cannot keep a fork out between them;
    /// - the hold ends the turn. The guard clears the intent when it drops,
    ///   unless [`SpaceEditor::keep_copy_turn`] takes it back.
    pub fn try_begin_edit_for_copy<'a, C: Copy + Send + Sync + zerocopy::FromZeros>(
        &'a self,
        index: SpaceIndex,
        key: u64,
        owner: EditorHolder,
        venue: Option<SpaceReleaseVenue<'a, C>>,
        slot: &mut ForkIntentSlot,
    ) -> Result<SpaceEditor<'a, C>, IntendingEditRefusal> {
        self.try_begin_edit_reserving(index, key, owner, venue, slot, IntentClass::Copy)
    }

    /// The one intending probe, for either [`IntentClass`].
    pub fn try_begin_edit_reserving<'a, C: Copy + Send + Sync + zerocopy::FromZeros>(
        &'a self,
        index: SpaceIndex,
        key: u64,
        owner: EditorHolder,
        venue: Option<SpaceReleaseVenue<'a, C>>,
        slot: &mut ForkIntentSlot,
        class: IntentClass,
    ) -> Result<SpaceEditor<'a, C>, IntendingEditRefusal> {
        #[cfg(feature = "test-support")]
        if injected_editor_busy() {
            return Err(IntendingEditRefusal::Editor {
                kind: EditorRefusalKind::OrdinaryHolder,
                newly_marked: false,
            });
        }
        let entry = self.entry(index);
        assert!(
            !entry.notifications.attached() || venue.is_some(),
            "admitted editor requires release venue"
        );
        if venue.is_some_and(|v| !core::ptr::eq(&v.zone.spaces, self)) {
            return Err(IntendingEditRefusal::Stale);
        }
        let release = if entry.notifications.attached() {
            let venue = venue.ok_or(IntendingEditRefusal::Stale)?;
            Some((
                venue,
                venue
                    .zone
                    .editor_notification(index, key)
                    .ok_or(IntendingEditRefusal::Stale)?,
            ))
        } else {
            None
        };
        let mut current = EditorWord(entry.active_editor.load(Ordering::SeqCst));
        match &slot.0 {
            ForkIntentSlotState::Marked(claim) if claim.index == index && claim.key == key => {
                loop {
                    if current.intent().as_ref() != Some(&claim.intent) {
                        if entry.key.load(Ordering::SeqCst) != key {
                            return Err(IntendingEditRefusal::Stale);
                        }
                        return Err(IntendingEditRefusal::Closed);
                    }
                    if let Some(holder) = current.holder() {
                        return Err(IntendingEditRefusal::Editor {
                            kind: if holder.is_passing() {
                                EditorRefusalKind::PassingHolder
                            } else {
                                EditorRefusalKind::OrdinaryHolder
                            },
                            newly_marked: false,
                        });
                    }
                    let next = current.taken_by(owner, class);
                    match entry.active_editor.compare_exchange(
                        current.raw(),
                        next.raw(),
                        Ordering::SeqCst,
                        Ordering::SeqCst,
                    ) {
                        Ok(_) => break,
                        Err(actual) => current = EditorWord(actual),
                    }
                }
            }
            ForkIntentSlotState::Unmarked(_) => {
                let mut newly_marked = false;
                let mut refused_kind = None;
                let intent_ref = match &slot.0 {
                    ForkIntentSlotState::Unmarked(intent) => intent,
                    _ => unreachable!(),
                };
                loop {
                    if let Some(existing) = current.intent() {
                        if let Some(venue) = venue {
                            check_intent_live(entry, index, key, &existing, venue.zone);
                        }
                        if class == IntentClass::Fork
                            && mutant() != 2
                            && !current.fork_turned_away()
                            && let Err(actual) = entry.active_editor.compare_exchange(
                                current.raw(),
                                current.with_fork_turned_away().raw(),
                                Ordering::SeqCst,
                                Ordering::SeqCst,
                            )
                        {
                            current = EditorWord(actual);
                            continue;
                        }
                        refused_kind = Some(match current.holder() {
                            Some(holder) if holder.is_passing() => EditorRefusalKind::PassingHolder,
                            Some(_) => EditorRefusalKind::OrdinaryHolder,
                            None => EditorRefusalKind::ForeignIntent,
                        });
                        break;
                    }
                    let Some(holder) = current.holder() else {
                        let next = current.taken_by(owner, class);
                        match entry.active_editor.compare_exchange(
                            current.raw(),
                            next.raw(),
                            Ordering::SeqCst,
                            Ordering::SeqCst,
                        ) {
                            Ok(_) => break,
                            Err(actual) => {
                                current = EditorWord(actual);
                                continue;
                            }
                        }
                    };
                    if entry.key.load(Ordering::SeqCst) != key {
                        return Err(IntendingEditRefusal::Stale);
                    }
                    if entry.gate.load(Ordering::SeqCst) & GATE_CLOSED != 0 {
                        return Err(IntendingEditRefusal::Closed);
                    }
                    let kind = if holder.is_passing() {
                        EditorRefusalKind::PassingHolder
                    } else {
                        EditorRefusalKind::OrdinaryHolder
                    };
                    if class == IntentClass::Copy && (current.fork_turned_away() || mutant() == 1) {
                        refused_kind = Some(kind);
                        break;
                    }
                    let next = current.with_intent(intent_ref);
                    match entry.active_editor.compare_exchange(
                        current.raw(),
                        next.raw(),
                        Ordering::SeqCst,
                        Ordering::SeqCst,
                    ) {
                        Ok(_) => {
                            let stale = entry.key.load(Ordering::SeqCst) != key;
                            let closed = entry.gate.load(Ordering::SeqCst) & GATE_CLOSED != 0;
                            if stale || closed {
                                Self::clear_exact_intent_bits(entry, intent_ref, release.as_ref());
                                return Err(if stale {
                                    IntendingEditRefusal::Stale
                                } else {
                                    IntendingEditRefusal::Closed
                                });
                            }
                            newly_marked = true;
                            refused_kind = Some(kind);
                            break;
                        }
                        Err(actual) => current = EditorWord(actual),
                    }
                }
                if let Some(kind) = refused_kind {
                    if newly_marked {
                        let intent =
                            match core::mem::replace(&mut slot.0, ForkIntentSlotState::None) {
                                ForkIntentSlotState::Unmarked(intent) => intent,
                                _ => unreachable!(),
                            };
                        slot.0 =
                            ForkIntentSlotState::Marked(ForkIntentClaim { index, key, intent });
                    }
                    return Err(IntendingEditRefusal::Editor { kind, newly_marked });
                }
            }
            ForkIntentSlotState::None | ForkIntentSlotState::Marked(_) => {
                // No live intent for this space: behave like Ordinary.
                if let Err(word) = Self::take_free_editor(entry, owner) {
                    if let Some(existing) = word.intent()
                        && let Some(venue) = venue
                    {
                        check_intent_live(entry, index, key, &existing, venue.zone);
                    }
                    let kind = match word.holder() {
                        Some(holder) if holder.is_passing() => EditorRefusalKind::PassingHolder,
                        Some(_) => EditorRefusalKind::OrdinaryHolder,
                        None => EditorRefusalKind::ForeignIntent,
                    };
                    return Err(IntendingEditRefusal::Editor {
                        kind,
                        newly_marked: false,
                    });
                }
            }
        }
        let mut editor = SpaceEditor {
            entry,
            owner,
            clear_intent: None,
            release,
            venue,
            index,
            key,
        };
        #[cfg(test)]
        editor_test_hook::run();
        if entry.key.load(Ordering::SeqCst) != key {
            return Err(IntendingEditRefusal::Stale);
        }
        let gate = entry.gate.load(Ordering::SeqCst);
        if gate & GATE_CLOSED != 0 {
            return Err(IntendingEditRefusal::Closed);
        }
        if gate != 0 {
            return Err(IntendingEditRefusal::Gate);
        }
        if class == IntentClass::Copy
            && mutant() != 3
            && let Some(claim) = slot.take_claim()
        {
            editor.clear_fork_intent(claim);
        }
        Ok(editor)
    }

    /// Give up a fork intent before waiting on a cause whose release may need
    /// an ordinary editor of this MM (consumer #2 of [`ForkIntentClaim`]).
    /// Clears the intent bits (preserving any concurrent Passing holder) and
    /// publishes `Editor` so deferred editors wake.
    pub fn give_up_fork_intent<C: Copy + Send + Sync + zerocopy::FromZeros>(
        &self,
        claim: ForkIntentClaim,
        venue: Option<SpaceReleaseVenue<'_, C>>,
    ) {
        self.clear_unheld_fork_intent(claim, venue);
    }

    /// Abandon a fork intent on abort, errno answer, signal frame setup,
    /// cancellation, or thread retirement (consumer #3 of [`ForkIntentClaim`]).
    /// Clears the intent bits (preserving any concurrent Passing holder) and
    /// publishes `Editor` so deferred editors wake.
    pub fn abandon_fork_intent<C: Copy + Send + Sync + zerocopy::FromZeros>(
        &self,
        claim: ForkIntentClaim,
        venue: Option<SpaceReleaseVenue<'_, C>>,
    ) {
        self.clear_unheld_fork_intent(claim, venue);
    }

    fn clear_unheld_fork_intent<C: Copy + Send + Sync + zerocopy::FromZeros>(
        &self,
        claim: ForkIntentClaim,
        venue: Option<SpaceReleaseVenue<'_, C>>,
    ) {
        let entry = self.entry(claim.index);
        if entry.key.load(Ordering::SeqCst) != claim.key {
            return;
        }
        let release = if entry.notifications.attached() {
            venue.and_then(|venue| {
                if !core::ptr::eq(&venue.zone.spaces, self) {
                    return None;
                }
                venue
                    .zone
                    .editor_notification(claim.index, claim.key)
                    .map(|lease| (venue, lease))
            })
        } else {
            None
        };
        Self::clear_exact_intent_bits(entry, &claim.intent, release.as_ref());
    }

    fn clear_exact_intent_bits<C: Copy + Send + Sync + zerocopy::FromZeros>(
        entry: &SpaceEntry,
        intent: &ForkIntent,
        release: Option<&(SpaceReleaseVenue<'_, C>, SpaceNotificationLease<'_, C>)>,
    ) {
        let clear = || {
            let mut current = EditorWord(entry.active_editor.load(Ordering::SeqCst));
            loop {
                if current.intent().as_ref() != Some(intent) {
                    return false;
                }
                let next = current.without_intent();
                match entry.active_editor.compare_exchange(
                    current.raw(),
                    next.raw(),
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                ) {
                    Ok(_) => return true,
                    Err(actual) => current = EditorWord(actual),
                }
            }
        };
        if let Some((venue, lease)) = release {
            let completion = |effects: crate::object_wait::OwnedObjectWakeEffects<'_, C>| {
                venue.deliver.invoke(venue.zone, venue.waker, effects)
            };
            let ticket = lease.reserve(SpaceWaitCause::Editor);
            let _ = clear();
            ticket.publish(venue.waker, &completion);
        } else {
            let _ = clear();
        }
    }

    /// What authenticates a kept occupancy word for `key` (#1100):
    /// [`Self::grant`] by key when an entry names it, so a raised or closed
    /// gate (or an entry re-keyed under the read) is
    /// [`crate::KeptAuthority::Refused`] and the switch-in goes back through
    /// the installer protocol.
    pub fn kept_authority(&self, key: u64) -> crate::KeptAuthority {
        let Some(index) = self.find(key) else {
            return crate::KeptAuthority::Unpublished;
        };
        match self.grant(index, key) {
            Some(grant) => crate::KeptAuthority::Open(crate::KeptGrant {
                root: grant.ttbr0,
                invalidation_owed: grant.cow_owed.is_some(),
            }),
            None => crate::KeptAuthority::Refused,
        }
    }

    /// Identity observation only, never admission to run guest user code.
    pub fn paused_root_identity(&self, index: SpaceIndex, key: u64) -> Option<u64> {
        let entry = self.entry(index);
        let gate = entry.gate.load(Ordering::SeqCst);
        let root = entry.ttbr0.load(Ordering::Acquire);
        (gate != 0
            && gate & (GATE_CLOSED | GATE_INITIAL_BIND) == 0
            && key != 0
            && entry.key.load(Ordering::SeqCst) == key
            && root != 0)
            .then_some(root)
    }

    fn try_begin_edit_mode<'a, C: Copy + Send + Sync + zerocopy::FromZeros>(
        &'a self,
        index: SpaceIndex,
        key: u64,
        owner: EditorHolder,
        venue: Option<SpaceReleaseVenue<'a, C>>,
        maintenance: bool,
        passing: bool,
    ) -> Result<SpaceEditor<'a, C>, EditAdmissionRefusal> {
        let entry = self.entry(index);
        assert!(
            !entry.notifications.attached() || venue.is_some(),
            "admitted editor requires release venue"
        );
        if venue.is_some_and(|v| !core::ptr::eq(&v.zone.spaces, self)) {
            return Err(EditAdmissionRefusal::Stale);
        }
        // Take live source custody before publishing an editor other probes
        // can observe. A closing admitted source refuses before the CAS.
        let release = if entry.notifications.attached() {
            let venue = venue.ok_or(EditAdmissionRefusal::Stale)?;
            Some((
                venue,
                venue
                    .zone
                    .editor_notification(index, key)
                    .ok_or(EditAdmissionRefusal::Stale)?,
            ))
        } else {
            None
        };
        let stored_owner = if passing { owner.with_passing() } else { owner };
        if passing {
            let mut current = EditorWord(entry.active_editor.load(Ordering::SeqCst));
            loop {
                if current.holder().is_some() {
                    return Err(EditAdmissionRefusal::Editor);
                }
                let next = current.with_holder(stored_owner);
                match entry.active_editor.compare_exchange(
                    current.raw(),
                    next.raw(),
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                ) {
                    Ok(_) => break,
                    Err(actual) => current = EditorWord(actual),
                }
            }
        } else if let Err(word) = Self::take_free_editor(entry, stored_owner) {
            if let Some(intent) = word.intent()
                && let Some(venue) = venue
            {
                check_intent_live(entry, index, key, &intent, venue.zone);
                check_own_record_ordinary_probe(entry, index, key, &intent, venue);
            }
            return Err(EditAdmissionRefusal::Editor);
        }
        let editor = SpaceEditor {
            entry,
            owner: stored_owner,
            clear_intent: None,
            release,
            venue,
            index,
            key,
        };
        #[cfg(test)]
        editor_test_hook::run();
        if entry.key.load(Ordering::SeqCst) != key {
            return Err(EditAdmissionRefusal::Stale);
        }
        // One gate read classifies: closure is not a counted pause, even
        // with pauses still counted under it (RAII publishes rollback).
        let gate = entry.gate.load(Ordering::SeqCst);
        if gate & GATE_CLOSED != 0 {
            return Err(EditAdmissionRefusal::Closed);
        }
        let admitted = if maintenance {
            self.paused_root_identity(index, key).is_some()
        } else {
            gate == 0
        };
        if !admitted {
            return Err(EditAdmissionRefusal::Gate);
        }
        Ok(editor)
    }

    /// Claim a never-runnable child while its publication gate remains closed.
    /// The exact key and gate are rechecked after acquiring its editor word.
    pub fn try_begin_closed_child_edit(
        &self,
        index: SpaceIndex,
        key: u64,
        owner: EditorHolder,
    ) -> Option<ClosedChildEditor<'_>> {
        self.try_begin_closed_child_edit_with_venue::<ThreadCtx>(index, key, owner, None)
    }
    pub fn try_begin_closed_child_edit_with_venue<
        'a,
        C: Copy + Send + Sync + zerocopy::FromZeros,
    >(
        &'a self,
        index: SpaceIndex,
        key: u64,
        owner: EditorHolder,
        venue: Option<SpaceReleaseVenue<'a, C>>,
    ) -> Option<ClosedChildEditor<'a, C>> {
        self.try_begin_closed_child_edit_cause_with_venue(index, key, owner, venue)
            .ok()
    }

    /// [`Self::try_begin_closed_child_edit_with_venue`], naming its refusal
    /// from the exact admission observation (#3708). Only the editor word
    /// held by another holder is contention ([`EditAdmissionRefusal::Editor`],
    /// ended by that holder's `Editor` release on this child's own source);
    /// every other refusal (a foreign venue, a missing release source, a
    /// reused key, an opened gate or an unrooted space) is
    /// [`EditAdmissionRefusal::Stale`], which no release ends.
    pub fn try_begin_closed_child_edit_cause_with_venue<
        'a,
        C: Copy + Send + Sync + zerocopy::FromZeros,
    >(
        &'a self,
        index: SpaceIndex,
        key: u64,
        owner: EditorHolder,
        venue: Option<SpaceReleaseVenue<'a, C>>,
    ) -> Result<ClosedChildEditor<'a, C>, EditAdmissionRefusal> {
        let entry = self.entry(index);
        assert!(
            !entry.notifications.attached() || venue.is_some(),
            "admitted closed child requires release venue"
        );
        if venue.is_some_and(|v| !core::ptr::eq(&v.zone.spaces, self)) {
            return Err(EditAdmissionRefusal::Stale);
        }
        let release = if entry.notifications.attached() {
            let venue = venue.ok_or(EditAdmissionRefusal::Stale)?;
            Some((
                venue,
                venue
                    .zone
                    .editor_notification(index, key)
                    .ok_or(EditAdmissionRefusal::Stale)?,
            ))
        } else {
            None
        };
        Self::take_free_editor(entry, owner).map_err(|_| EditAdmissionRefusal::Editor)?;
        let editor = SpaceEditor {
            entry,
            owner,
            clear_intent: None,
            release,
            venue,
            index,
            key,
        };
        if key == 0
            || entry.key.load(Ordering::SeqCst) != key
            || entry.gate.load(Ordering::SeqCst) != GATE_CLOSED
        {
            return Err(EditAdmissionRefusal::Stale);
        }
        let ttbr0 = entry.ttbr0.load(Ordering::Acquire);
        let ttbr1 = entry.ttbr1.load(Ordering::Acquire);
        // Match ordinary grant authentication: a single-root address space
        // has no secondary root, but retains its admitted primary root.
        if ttbr0 == 0 {
            return Err(EditAdmissionRefusal::Stale);
        }
        Ok(ClosedChildEditor {
            editor,
            grant: SpaceGrant {
                index,
                ttbr0,
                ttbr1,
                cow_owed: None,
            },
        })
    }

    /// Guest EL1: [`Self::try_begin_edit`], waiting up to `spins` attempts
    /// while only another EL1 editor (a bounded critical section on another
    /// vCPU) holds the space. A raised or closed gate (the host), or a set
    /// fork intent (which is not a bounded critical section), refuses at once.
    pub fn try_begin_edit_bounded(
        &self,
        index: SpaceIndex,
        key: u64,
        owner: EditorHolder,
        spins: u32,
    ) -> Option<SpaceEditor<'_>> {
        let entry = self.entry(index);
        for _ in 0..spins.max(1) {
            if let Some(editor) = self.try_begin_edit(index, key, owner) {
                return Some(editor);
            }
            if entry.gate.load(Ordering::SeqCst) != 0
                || entry.key.load(Ordering::SeqCst) != key
                || self.has_fork_intent(index)
            {
                return None;
            }
            core::hint::spin_loop();
        }
        None
    }

    /// Host: apply the pending journaled edits of `key`'s space, oldest
    /// first, through `apply`. Each edit is released only after `apply`
    /// returned, so a slot is never reused while it is being read. The caller
    /// serializes drains of one space (the MM's `MemState` lock). Returns the
    /// number applied; 0 when `key` is not published.
    pub fn drain_vma_journal(&self, key: u64, mut apply: impl FnMut(VmaEdit)) -> usize {
        let Some(index) = self.find(key) else {
            return 0;
        };
        let entry = self.entry(index);
        let mut tail = entry.journal_tail.load(Ordering::Relaxed);
        let mut applied = 0;
        loop {
            let head = entry.journal_head.load(Ordering::Acquire);
            if tail == head {
                return applied;
            }
            let slot = &entry.journal[(tail % VMA_JOURNAL_ENTRIES as u64) as usize];
            let end_prot = slot.end_prot.load(Ordering::Relaxed);
            apply(VmaEdit {
                start: slot.start.load(Ordering::Relaxed),
                end: end_prot & !7,
                prot: (end_prot & 7) as u8,
            });
            tail = tail.wrapping_add(1);
            entry.journal_tail.store(tail, Ordering::Release);
            applied += 1;
        }
    }

    /// Journaled edits of `key`'s space the host has not applied
    /// (tests and diagnostics).
    pub fn pending_vma_edits(&self, key: u64) -> u64 {
        self.find(key).map_or(0, |index| {
            let entry = self.entry(index);
            entry
                .journal_head
                .load(Ordering::Acquire)
                .wrapping_sub(entry.journal_tail.load(Ordering::Acquire))
        })
    }

    /// Exact active guest editor holder (holder part only: host waits,
    /// exclusion checks, and `holder_fence_raised` never see the fork intent).
    pub fn active_editor(&self, index: SpaceIndex) -> Option<EditorHolder> {
        EditorWord(self.entry(index).active_editor.load(Ordering::SeqCst)).holder()
    }

    /// Whether a fork intent is currently set on `index` (diagnostics, bounded
    /// spin exit, and tests).
    pub fn has_fork_intent(&self, index: SpaceIndex) -> bool {
        EditorWord(self.entry(index).active_editor.load(Ordering::SeqCst))
            .intent()
            .is_some()
    }

    /// Read-only `(RecordId, IntentSerial)` of any fork intent currently set on
    /// `index` (diagnostics and tests; never mints a [`ForkIntent`] capability).
    pub fn fork_intent_owner(&self, index: SpaceIndex) -> Option<(crate::RecordId, IntentSerial)> {
        EditorWord(self.entry(index).active_editor.load(Ordering::SeqCst))
            .intent()
            .map(|intent| (intent.record, intent.serial))
    }

    /// True iff both the holder part and the fork intent part are zero
    /// (required before MM retirement).
    pub fn is_editor_word_clear(&self, index: SpaceIndex) -> bool {
        EditorWord(self.entry(index).active_editor.load(Ordering::SeqCst)).is_free()
    }

    /// Whether a fork was turned away by another thread's turn and none has
    /// held the editor since (tests).
    #[cfg(any(test, feature = "host-test"))]
    pub fn is_fork_turned_away(&self, index: SpaceIndex) -> bool {
        EditorWord(self.entry(index).active_editor.load(Ordering::SeqCst)).fork_turned_away()
    }

    /// Test-only seam: plant a fork intent for `(record, incarnation)` on an
    /// idle space entry to witness the stale-marker fatal invariant. Never
    /// mints a [`ForkIntent`] or [`ForkIntentClaim`].
    #[cfg(any(test, feature = "test-support", feature = "host-test"))]
    pub fn plant_fork_intent_for_test(
        &self,
        index: SpaceIndex,
        key: u64,
        record: crate::RecordId,
        incarnation: u64,
    ) -> bool {
        let entry = self.entry(index);
        if entry.key.load(Ordering::SeqCst) != key {
            return false;
        }
        let intent = ForkIntent::new(record, IntentSerial::from_incarnation(incarnation));
        let word = EditorWord::from_parts(None, Some(&intent));
        entry
            .active_editor
            .compare_exchange(0, word.raw(), Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    }

    /// Test-only counterpart to [`Self::plant_fork_intent_for_test`]: clears
    /// a planted intent on an idle space entry before fixture teardown.
    #[cfg(any(test, feature = "test-support", feature = "host-test"))]
    pub fn clear_fork_intent_for_test(&self, index: SpaceIndex) {
        let entry = self.entry(index);
        let mut word = EditorWord(entry.active_editor.load(Ordering::SeqCst));
        loop {
            let next = word.without_intent();
            match entry.active_editor.compare_exchange_weak(
                word.raw(),
                next.raw(),
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return,
                Err(actual) => word = EditorWord(actual),
            }
        }
    }

    /// The MM's live fault selections on lanes and in replies.
    /// The fork gate reads this count under the MM editor.
    pub fn bound_selections(&self, index: SpaceIndex) -> u64 {
        self.entry(index).bound_selections.load(Ordering::SeqCst)
    }

    /// Count one selection of `mm` for fixtures that seed a live selection.
    /// Production publishers use `SpaceEditor::publish_selection`.
    #[must_use]
    pub fn bind_selection(&self, mm: u64) -> bool {
        let Some(index) = self.find(mm) else {
            return false;
        };
        self.entry(index)
            .bound_selections
            .fetch_add(1, Ordering::SeqCst);
        true
    }

    /// Uncount one selection of `mm` that left its lane or reply. An MM
    /// no longer published has no fork to release.
    pub fn unbind_selection(&self, mm: u64) -> Result<(), UncountedSelection> {
        let Some(index) = self.find(mm) else {
            return Ok(());
        };
        self.entry(index)
            .bound_selections
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |count| {
                count.checked_sub(1)
            })
            .map(drop)
            .map_err(|_| UncountedSelection)
    }

    /// Host fixtures only: take `index`'s editor word as `owner` with no
    /// guard, as an active ring editor holds it, so contention is real.
    /// The holder must give it back with [`Self::fixture_release_editor`]
    /// and then publish the space's exact `Editor` release itself.
    #[cfg(any(test, feature = "host-test"))]
    pub fn fixture_claim_editor(&self, index: SpaceIndex, key: u64, owner: EditorHolder) -> bool {
        let entry = self.entry(index);
        entry.key.load(Ordering::SeqCst) == key && Self::take_free_editor(entry, owner).is_ok()
    }

    /// Give back an editor word [`Self::fixture_claim_editor`] took,
    /// preserving any fork intent placed while it was held.
    #[cfg(any(test, feature = "host-test"))]
    pub fn fixture_release_editor(&self, index: SpaceIndex, owner: EditorHolder) -> bool {
        let entry = self.entry(index);
        let mut current = EditorWord(entry.active_editor.load(Ordering::SeqCst));
        loop {
            if current.holder() != Some(owner) {
                return false;
            }
            let next = current.without_holder();
            match entry.active_editor.compare_exchange(
                current.raw(),
                next.raw(),
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return true,
                Err(actual) => current = EditorWord(actual),
            }
        }
    }
}

/// Director ruling 3 (#3633): a fork intent whose record is dead or free is a
/// broken invariant (a clear was missed), never repaired or waited out.
/// Re-reads the editor word and space key with `SeqCst` after seeing the
/// mismatch so a legitimate clear-then-retire race never false-positives.
#[inline]
fn check_intent_live<C: Copy + Send + Sync + zerocopy::FromZeros>(
    entry: &SpaceEntry,
    index: SpaceIndex,
    key: u64,
    intent: &ForkIntent,
    zone: &crate::ZoneTables<C>,
) {
    let rec = zone.record(intent.record);
    let live_incarnation = rec.incarnation();
    let live_free = rec.claim() == crate::Claim::Free;
    if intent.serial.matches_incarnation(live_incarnation) && !live_free {
        return;
    }
    let rechecked = EditorWord(entry.active_editor.load(Ordering::SeqCst));
    if rechecked.intent().as_ref() == Some(intent) && entry.key.load(Ordering::SeqCst) == key {
        fatal_stale_fork_intent(
            index,
            key,
            intent.clone_internal(),
            live_incarnation,
            live_free,
        );
    }
}

/// Enforce the own-record rule (#3633 section 3.3): a record must clear its
/// own fork intent before making any Ordinary editor probe, or it would defer
/// to itself and deadlock.
#[inline]
fn check_own_record_ordinary_probe<C: Copy + Send + Sync + zerocopy::FromZeros>(
    entry: &SpaceEntry,
    index: SpaceIndex,
    key: u64,
    intent: &ForkIntent,
    venue: SpaceReleaseVenue<'_, C>,
) {
    let crate::Waker::El1 { slot } = venue.waker else {
        return;
    };
    let lane = venue.zone.slot(slot);
    let running = lane.current().or_else(|| lane.host_record());
    if running != Some(intent.record) {
        return;
    }
    let rec = venue.zone.record(intent.record);
    if !intent.serial.matches_incarnation(rec.incarnation()) {
        return;
    }
    let rechecked = EditorWord(entry.active_editor.load(Ordering::SeqCst));
    if rechecked.intent().as_ref() == Some(intent) && entry.key.load(Ordering::SeqCst) == key {
        fatal_own_record_ordinary_probe(index, key, intent.clone_internal(), slot);
    }
}

#[cold]
#[inline(never)]
#[allow(clippy::panic)]
fn fatal_stale_fork_intent(
    index: SpaceIndex,
    key: u64,
    intent: ForkIntent,
    live_incarnation: u64,
    live_free: bool,
) -> ! {
    let _ = (index, key, intent, live_incarnation, live_free);
    // A broken invariant in every build (#3633 ruling 3). Literal message,
    // following `object_wait.rs`'s convention: no `Debug` formatting in the
    // EL1/CPL0 images, and `carrick-sched-core` has no `carrick-fatal`
    // dependency so the `target_os = "none"` image closure stays clean.
    panic!("spaces::stale_fork_intent")
}

#[cold]
#[inline(never)]
#[allow(clippy::panic)]
fn fatal_own_record_ordinary_probe(
    index: SpaceIndex,
    key: u64,
    intent: ForkIntent,
    slot: crate::SlotId,
) -> ! {
    let _ = (index, key, intent, slot);
    // A broken invariant in every build (#3633). Literal message, following
    // `object_wait.rs`'s convention so `carrick-sched-core` stays free of
    // host-only `carrick-fatal`.
    panic!("spaces::own_record_ordinary_probe")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_published_initial_root_binds_exactly_once() {
        let spaces = AddressSpaces::new();
        let index = spaces.publish_closed(70, 0, 0).unwrap();
        assert!(spaces.mark_initial_bindable(index));
        let winner = spaces
            .try_bind_initial_root(index, 70, 0x30_000, 0x30_000)
            .expect("first bind wins");
        assert_eq!(spaces.closed_root_identity(index, 70), Some(0x30_000));
        // Losing bind (both same-root and different-root) returns None and
        // leaves both ttbr0 and ttbr1 byte-identical.
        assert!(
            spaces
                .try_bind_initial_root(index, 70, 0x30_000, 0x30_000)
                .is_none()
        );
        assert!(
            spaces
                .try_bind_initial_root(index, 70, 0x40_000, 0x50_000)
                .is_none()
        );
        assert!(
            spaces
                .try_bind_initial_root(index, 71, 0x40_000, 0x40_000)
                .is_none()
        );
        let grant = spaces.closed_grant(index, 70).expect("winner stays bound");
        assert_eq!((grant.ttbr0, grant.ttbr1), (0x30_000, 0x30_000));
        // Only the winner's exclusive InitialRootBinding can unbind it.
        assert!(winner.unbind());
        assert!(spaces.closed_grant(index, 70).is_none());
        assert!(spaces.can_bind_initial_root(index, 70, 0x40_000, 0x40_000));
    }

    #[test]
    fn initial_root_binding_unbinds_only_its_issuing_table() {
        let table_a = AddressSpaces::new();
        let table_b = AddressSpaces::new();
        let idx_a = table_a.publish_closed(70, 0, 0).unwrap();
        let idx_b = table_b.publish_closed(70, 0, 0).unwrap();
        assert_eq!(idx_a, idx_b);
        assert!(table_a.mark_initial_bindable(idx_a));
        assert!(table_b.mark_initial_bindable(idx_b));
        let token_a = table_a
            .try_bind_initial_root(idx_a, 70, 0x30_000, 0x30_000)
            .unwrap();
        let token_b = table_b
            .try_bind_initial_root(idx_b, 70, 0x30_000, 0x30_000)
            .unwrap();
        token_b.commit();
        assert!(token_a.unbind());
        assert!(
            table_a.closed_grant(idx_a, 70).is_none(),
            "table A must be cleared by table A's binding"
        );
        let grant_b = table_b
            .closed_grant(idx_b, 70)
            .expect("table B must remain byte-identical after table A's binding unbinds");
        assert_eq!((grant_b.ttbr0, grant_b.ttbr1), (0x30_000, 0x30_000));
    }

    #[test]
    fn initial_closed_bind_is_exact_and_expires_at_first_open() {
        let spaces = AddressSpaces::new();
        let first = spaces.publish_closed(71, 0x40_000, 0x40_000).unwrap();
        let second = spaces.publish_closed(72, 0x50_000, 0x50_000).unwrap();
        assert!(spaces.grant(first, 71).is_none());
        assert!(spaces.closed_root_identity(first, 71).is_none());
        assert!(spaces.mark_initial_bindable(first));
        assert_eq!(spaces.closed_root_identity(first, 71), Some(0x40_000));
        assert!(spaces.closed_root_identity(first, 72).is_none());
        assert!(spaces.closed_root_identity(second, 72).is_none());
        assert!(
            spaces.grant(first, 71).is_none(),
            "closed BIND cannot install"
        );
        spaces.open(first);
        assert!(spaces.closed_root_identity(first, 71).is_none());
        assert_eq!(spaces.grant(first, 71).unwrap().ttbr0, 0x40_000);
        spaces.close(first);
        assert!(
            spaces.closed_root_identity(first, 71).is_none(),
            "a later close cannot resurrect the initial BIND"
        );
    }

    #[test]
    fn initial_bind_mark_preserves_the_publication_pause() {
        let spaces = AddressSpaces::new();
        let index = spaces.publish_closed(73, 0x60_000, 0x60_000).unwrap();
        // Production binds the MM's fence while the publication mutation
        // owns a page-table pause. The gate is CLOSED plus that counted pause.
        spaces.raise(index);
        assert!(spaces.mark_initial_bindable(index));
        assert!(spaces.grant(index, 73).is_none());
        assert!(spaces.closed_root_identity(index, 73).is_none());
        spaces.lower(index);
        assert_eq!(spaces.closed_root_identity(index, 73), Some(0x60_000));
        spaces.open(index);
        assert_eq!(spaces.grant(index, 73).unwrap().ttbr0, 0x60_000);
        assert!(spaces.closed_root_identity(index, 73).is_none());
    }
    use core::num::NonZeroU64;
    use std::sync::{Arc, mpsc};
    use std::vec::Vec;

    fn holder(n: u64) -> EditorHolder {
        EditorHolder::from_owner_u64(NonZeroU64::new(n).unwrap()).unwrap()
    }

    #[test]
    fn unpublished_fork_child_editor_keeps_the_root_closed() {
        let spaces = AddressSpaces::new();
        let child = spaces.publish_closed(71, 0x40000, 0x40000).unwrap();
        let owner = holder(4);
        let editor = spaces
            .try_begin_closed_child_edit(child, 71, owner)
            .unwrap();
        assert_eq!(editor.grant().ttbr0, 0x40000);
        assert!(spaces.grant(child, 71).is_none());
        assert!(
            spaces
                .try_begin_closed_child_edit(child, 71, owner)
                .is_none()
        );
        drop(editor);
        spaces.open(child);
        assert!(
            spaces
                .try_begin_closed_child_edit(child, 71, owner)
                .is_none()
        );
        assert!(spaces.grant(child, 71).is_some());
    }

    #[test]
    fn a_bounded_edit_waits_for_a_guest_editor_but_never_for_the_host() {
        let spaces = Arc::new(AddressSpaces::new());
        let index = spaces.publish_closed(7, 0x1_0000, 0x1_0000).unwrap();
        spaces.open(index);
        let nz = holder;
        // Another EL1 editor holds it for a bounded section, then leaves.
        let held = spaces.try_begin_edit(index, 7, nz(1)).unwrap();
        assert!(spaces.try_begin_edit_bounded(index, 7, nz(2), 16).is_none());
        let (tx, rx) = mpsc::channel();
        let waiter = {
            let spaces = Arc::clone(&spaces);
            std::thread::spawn(move || {
                tx.send(()).unwrap();
                spaces
                    .try_begin_edit_bounded(index, 7, nz(2), u32::MAX)
                    .is_some()
            })
        };
        rx.recv().unwrap();
        drop(held);
        assert!(waiter.join().unwrap(), "the waiter gets the editor");
        // A raised gate refuses at once, however many spins are allowed.
        spaces.raise(index);
        assert!(
            spaces
                .try_begin_edit_bounded(index, 7, nz(3), u32::MAX)
                .is_none()
        );
    }

    #[test]
    fn the_journal_applies_in_order_and_backpressures_when_full() {
        let spaces = AddressSpaces::new();
        let index = spaces.publish_closed(9, 0x1_0000, 0x1_0000).unwrap();
        spaces.open(index);
        let editor = spaces.try_begin_edit(index, 9, holder(1)).unwrap();
        for n in 0..VMA_JOURNAL_ENTRIES as u64 {
            assert!(editor.journal_has_room());
            editor
                .journal_protect(n * 0x1000, n * 0x1000 + 0x1000, (n % 8) as u8)
                .unwrap();
        }
        assert!(!editor.journal_has_room());
        assert_eq!(editor.journal_protect(0, 0x1000, 1), Err(JournalFull));
        assert_eq!(spaces.pending_vma_edits(9), VMA_JOURNAL_ENTRIES as u64);
        let mut seen = Vec::new();
        let applied = spaces.drain_vma_journal(9, |edit| seen.push(edit));
        assert_eq!(applied, VMA_JOURNAL_ENTRIES);
        assert!(
            seen.iter()
                .enumerate()
                .all(|(n, e)| e.start == n as u64 * 0x1000 && u64::from(e.prot) == n as u64 % 8),
            "oldest first, nothing lost or reordered"
        );
        assert_eq!(spaces.pending_vma_edits(9), 0);
        // Room again, and the ring wraps.
        editor.journal_protect(0x9000, 0xa000, 3).unwrap();
        let mut again = Vec::new();
        assert_eq!(spaces.drain_vma_journal(9, |e| again.push(e)), 1);
        assert_eq!(
            again[0],
            VmaEdit {
                start: 0x9000,
                end: 0xa000,
                prot: 3
            }
        );
        // An unpublished key drains nothing.
        assert_eq!(spaces.drain_vma_journal(77, |_| panic!()), 0);
    }

    #[test]
    fn closed_child_accepts_the_same_single_root_as_live_grant() {
        let spaces = AddressSpaces::new();
        let child = spaces.publish_closed(77, 0x1000, 0).unwrap();
        let editor = spaces
            .try_begin_closed_child_edit(child, 77, holder(1))
            .expect("an admitted primary root does not require a secondary root");
        assert_eq!((editor.grant().ttbr0, editor.grant().ttbr1), (0x1000, 0));
        drop(editor);
        assert_eq!(spaces.active_editor(child), None);
        spaces.open(child);
        assert_eq!(spaces.grant(child, 77).unwrap().ttbr0, 0x1000);
        assert!(
            spaces
                .try_begin_closed_child_edit(child, 77, holder(1))
                .is_none()
        );
        spaces.close(child);
        assert!(
            spaces
                .try_begin_closed_child_edit(child, 78, holder(1))
                .is_none()
        );
        let absent = spaces.publish_closed(79, 0, 0x2000).unwrap();
        assert!(
            spaces
                .try_begin_closed_child_edit(absent, 79, holder(1))
                .is_none()
        );
    }

    #[test]
    fn exclusion_proofs_name_exactly_the_excluded_space() {
        let spaces = AddressSpaces::new();
        let index = spaces.publish_closed(7, 0x1_0000, 0x1_0000).unwrap();
        spaces.open(index);
        assert!(
            spaces.unpublished(7).is_none(),
            "a published space needs its gate raised"
        );
        assert_eq!(spaces.unpublished(8).map(|proof| proof.key()), Some(8));
        assert!(spaces.unpublished(0).is_none());
        let proof = spaces.raise_and_wait_for_editor(index, || unreachable!());
        assert_eq!(proof.key(), 7);
        assert!(
            spaces.try_begin_edit(index, 7, holder(1)).is_none(),
            "no EL1 editor while the proof's gate is raised"
        );
        spaces.lower(index);
        assert_eq!(
            spaces
                .close_and_wait_for_editor(index, || unreachable!())
                .key(),
            7
        );
    }

    #[test]
    fn a_published_space_is_granted_only_while_its_gate_is_open() {
        let spaces = AddressSpaces::new();
        let index = spaces.publish_closed(7, 0x1_0000, 0x1_0000).unwrap();
        assert_eq!(spaces.find(7), Some(index));
        assert!(spaces.grant(index, 7).is_none(), "closed while publishing");
        spaces.open(index);
        let grant = spaces.grant(index, 7).unwrap();
        assert_eq!(
            (grant.ttbr0, grant.ttbr1, grant.cow_owed),
            (0x1_0000, 0x1_0000, None)
        );
        spaces.raise(index);
        assert!(spaces.grant(index, 7).is_none(), "a pause holds the gate");
        spaces.raise(index);
        spaces.lower(index);
        assert!(spaces.grant(index, 7).is_none(), "one pause still raised");
        spaces.lower(index);
        assert!(spaces.grant(index, 7).is_some());
        spaces.close(index);
        assert!(spaces.grant(index, 7).is_none(), "retiring");
        assert!(spaces.grant(index, 8).is_none(), "another key");
    }

    #[test]
    fn an_installed_lane_keeps_its_grant_through_a_pause_but_not_closure() {
        let spaces = AddressSpaces::new();
        let index = spaces.publish_closed(7, 0x1_0000, 0x1_0000).unwrap();
        assert!(spaces.installed_grant(index, 7).is_none(), "never opened");
        spaces.open(index);
        spaces.raise(index);
        assert!(spaces.grant(index, 7).is_none(), "a pause holds installs");
        assert_eq!(spaces.installed_grant(index, 7).unwrap().ttbr0, 0x1_0000);
        assert!(spaces.installed_grant(index, 8).is_none(), "another key");
        spaces.lower(index);
        spaces.close(index);
        assert!(spaces.installed_grant(index, 7).is_none(), "retiring");
    }

    #[test]
    fn colliding_keys_probe_and_freed_entries_are_skipped_then_reused() {
        let spaces = AddressSpaces::new();
        let n = ADDRESS_SPACES as u64;
        let a = spaces.publish_closed(5, 1, 1).unwrap();
        let b = spaces.publish_closed(5 + n, 2, 2).unwrap();
        let c = spaces.publish_closed(5 + 2 * n, 3, 3).unwrap();
        assert_ne!(a, b);
        spaces.close(a);
        spaces.free(a);
        assert_eq!(spaces.find(5), None);
        assert_eq!(
            spaces.find(5 + n),
            Some(b),
            "a freed entry does not end a probe"
        );
        assert_eq!(spaces.find(5 + 2 * n), Some(c));
        let d = spaces.publish_closed(5 + 3 * n, 4, 4).unwrap();
        assert_eq!(d, a, "a freed entry is reused");
        assert_eq!(spaces.find(5 + 3 * n), Some(d));
    }

    #[test]
    fn a_cow_publication_is_owed_until_an_install_covers_it() {
        let spaces = AddressSpaces::new();
        let index = spaces.publish_closed(3, 9, 9).unwrap();
        spaces.open(index);
        spaces.note_cow(index);
        spaces.note_cow(index);
        let grant = spaces.grant(index, 3).unwrap();
        assert_eq!(grant.cow_owed, Some(2));
        spaces.note_cow(index);
        spaces.cover_cow(index, 2);
        assert_eq!(spaces.grant(index, 3).unwrap().cow_owed, Some(3));
        spaces.cover_cow(index, 3);
        assert_eq!(spaces.grant(index, 3).unwrap().cow_owed, None);
    }

    #[test]
    fn one_exact_guest_editor_owns_a_space_at_a_time() {
        let spaces = AddressSpaces::new();
        let index = spaces.publish_closed(7, 0x1_0000, 0x1_0000).unwrap();
        spaces.open(index);

        let owner = holder(11);
        let editor = spaces
            .try_begin_edit(index, 7, owner)
            .expect("open exact space admits its first editor");
        assert_eq!(spaces.active_editor(index), Some(owner));
        assert!(
            spaces.try_begin_edit(index, 7, holder(12)).is_none(),
            "a second editor cannot mutate the same live tables"
        );
        assert!(
            spaces.try_begin_edit(index, 8, owner).is_none(),
            "the editor claim is bound to the exact MM key"
        );

        drop(editor);
        assert_eq!(spaces.active_editor(index), None);
        assert!(spaces.try_begin_edit(index, 7, owner).is_some());
    }

    #[test]
    fn a_host_pause_closes_the_gate_before_waiting_for_the_guest_editor() {
        let spaces = Arc::new(AddressSpaces::new());
        let index = spaces.publish_closed(9, 0x2_0000, 0x2_0000).unwrap();
        spaces.open(index);
        let editor = spaces
            .try_begin_edit(index, 9, holder(21))
            .expect("guest editor enters before the pause");

        let (waiting_tx, waiting_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let host_spaces = Arc::clone(&spaces);
        let host = std::thread::spawn(move || {
            let mut reported = false;
            host_spaces.raise_and_wait_for_editor(index, || {
                if !reported {
                    waiting_tx.send(()).unwrap();
                    reported = true;
                }
                std::thread::yield_now();
            });
            done_tx.send(()).unwrap();
        });

        waiting_rx.recv().unwrap();
        assert_ne!(spaces.gate(index), 0, "the gate closes before the wait");
        assert!(
            spaces.try_begin_edit(index, 9, holder(22)).is_none(),
            "no editor may enter behind the raised host pause"
        );
        assert!(
            done_rx.try_recv().is_err(),
            "host still waits for the owner"
        );

        drop(editor);
        done_rx.recv().unwrap();
        host.join().unwrap();
        assert_eq!(spaces.active_editor(index), None);
        spaces.lower(index);
        assert!(
            spaces.try_begin_edit(index, 9, holder(23)).is_some(),
            "ending the pause admits the next exact editor"
        );
    }

    #[test]
    fn a_closed_space_refuses_an_editor_without_leaking_the_claim() {
        let spaces = AddressSpaces::new();
        let index = spaces.publish_closed(13, 0x3_0000, 0x3_0000).unwrap();
        let owner = holder(31);

        assert!(spaces.try_begin_edit(index, 13, owner).is_none());
        assert_eq!(spaces.active_editor(index), None);
        spaces.open(index);
        spaces.close(index);
        assert!(spaces.try_begin_edit(index, 13, owner).is_none());
        assert_eq!(spaces.active_editor(index), None);
    }
    #[test]
    fn editor_release_publishes_the_waiters_exact_completion() {
        use crate::object_wait::ObjectWaitKey;
        use crate::{BoundedSpin, ZoneTables};
        let zone = unsafe {
            let ptr = std::alloc::alloc_zeroed(std::alloc::Layout::new::<ZoneTables>());
            assert!(!ptr.is_null());
            std::boxed::Box::from_raw(ptr.cast::<ZoneTables>())
        };
        let index = zone.spaces.publish_closed(13, 0x30000, 0x30000).unwrap();
        zone.spaces.open(index);
        let key =
            ObjectWaitKey::address_space_cause(index.index(), 1, SpaceWaitCause::Editor).unwrap();
        let identity = notification::SpaceNotificationIdentity {
            mm: NonZeroU64::new(13).unwrap(),
            incarnation: NonZeroU64::new(1).unwrap(),
        };
        fn deliver(
            _: &ZoneTables,
            _: crate::Waker,
            owned: crate::object_wait::OwnedObjectWakeEffects<'_>,
        ) {
            let _ = owned.deliver_handbacks(&mut |_| {});
        }
        let venue = SpaceReleaseVenue {
            zone: &zone,
            waker: crate::Waker::Host,
            deliver: crate::spaces::notification::SpaceWakeDelivery::Function(deliver),
        };
        let completion = |owned: crate::object_wait::OwnedObjectWakeEffects<'_>| {
            let _ = owned.deliver_handbacks(&mut |_| {});
        };
        zone.admit_space_notifications(index, identity, &BoundedSpin(0), &completion)
            .unwrap();
        let editor = zone
            .spaces
            .try_begin_edit_with_venue(index, 13, holder(1), Some(venue))
            .unwrap();
        let before = zone.object_queue_census(key.index()).unwrap().epoch;
        assert!(
            zone.spaces
                .try_begin_edit_with_venue(index, 13, holder(2), Some(venue))
                .is_none()
        );
        drop(editor);
        assert!(
            zone.object_queue_census(key.index()).unwrap().epoch > before,
            "actual editor release must publish the failed probe's producer edge"
        );
        zone.spaces.close(index);
        zone.close_space_notifications(index, identity, venue)
            .unwrap();
    }

    fn zeroed_zone() -> std::boxed::Box<crate::ZoneTables> {
        // SAFETY: `ZoneTables` is valid when all-zeroed (atomic words and `MaybeUninit`s).
        unsafe {
            let ptr = std::alloc::alloc_zeroed(std::alloc::Layout::new::<crate::ZoneTables>());
            assert!(!ptr.is_null());
            std::boxed::Box::from_raw(ptr.cast::<crate::ZoneTables>())
        }
    }

    fn test_identity(tid: u64, mm: u64) -> crate::ThreadIdentity {
        crate::ThreadIdentity {
            tid,
            serial: tid,
            mm,
            file_table: 1,
            generation: 1,
            affinity: 0,
            affinity_source: crate::AffinitySource::from_retained_raw(0, 0),
            lifecycle_page: 0,
            control_slot: 0,
        }
    }

    fn alloc_running_record(
        zone: &crate::ZoneTables,
        tid: u64,
        mm: u64,
        slot: crate::SlotId,
    ) -> crate::RecordId {
        let id = zone.alloc_record(test_identity(tid, mm)).unwrap();
        zone.record(id).claim.store(
            crate::Claim::OnCpu { slot, seq: 1 }.encode(),
            Ordering::Release,
        );
        id
    }

    /// Witness 10 (#3633): literal layout pins and asymmetric high-bit
    /// round-trips for the packed `SpaceEntry::active_editor` word, plus
    /// layout-hash sensitivity to version and field bit constants.
    #[test]
    fn editor_word_layout_literal_pins_and_asymmetric_high_bit_round_trips() {
        assert_eq!(EDITOR_WORD_LAYOUT_VERSION, 2);
        assert_eq!(FORK_TURNED_AWAY, 1 << 14);
        assert_eq!(HOLDER_MASK, 0xBFFF);
        assert_eq!(EDITOR_HOLDER_SHIFT, 0);
        assert_eq!(EDITOR_HOLDER_BITS, 16);
        assert_eq!(FORK_INTENT_RECORD_SHIFT, 16);
        assert_eq!(FORK_INTENT_RECORD_BITS, 12);
        assert_eq!(FORK_INTENT_SERIAL_SHIFT, 28);
        assert_eq!(FORK_INTENT_SERIAL_BITS, 36);
        assert_eq!(
            EDITOR_HOLDER_BITS + FORK_INTENT_RECORD_BITS + FORK_INTENT_SERIAL_BITS,
            64
        );
        assert_eq!(SPACE_ENTRY_ACTIVE_EDITOR_OFFSET, 48);
        assert_eq!(core::mem::offset_of!(SpaceEntry, active_editor), 48);
        assert_eq!(core::mem::size_of::<SpaceEntry>(), 384);

        // Asymmetric high-bit round-trips across all three packed fields.
        let holders = [
            None,
            Some(EditorHolder::from_slot(crate::SlotId::new(0))),
            Some(EditorHolder::from_slot(crate::SlotId::new(255))),
            Some(EditorHolder::FIXTURE),
            Some(EditorHolder::from_slot(crate::SlotId::new(255)).with_passing()),
            Some(EditorHolder::FIXTURE.with_passing()),
        ];
        let records = [
            crate::RecordId::from_raw(1).unwrap(),
            crate::RecordId::from_raw(0x801).unwrap(),
            crate::RecordId::from_raw(0x0FFF).unwrap(),
        ];
        let serials = [
            IntentSerial::from_incarnation(0),
            IntentSerial::from_incarnation(1),
            IntentSerial::from_incarnation(0x0008_0000_0001),
            IntentSerial::from_incarnation(0x000F_FFFF_FFFF),
        ];

        for holder in holders {
            let word = EditorWord::from_parts(holder, None);
            assert_eq!(word.holder(), holder);
            assert_eq!(word.intent(), None);
            for record in records {
                for serial in serials {
                    let intent = ForkIntent { record, serial };
                    let packed = EditorWord::from_parts(holder, Some(&intent));
                    assert_eq!(packed.holder(), holder);
                    assert_eq!(
                        packed.intent().map(|i| (i.record, i.serial)),
                        Some((record, serial))
                    );
                    assert_eq!(
                        packed.holder().is_some_and(EditorHolder::is_passing),
                        holder.is_some_and(EditorHolder::is_passing)
                    );
                    assert_eq!(packed.without_holder().holder(), None);
                    assert_eq!(
                        packed
                            .without_holder()
                            .intent()
                            .map(|i| (i.record, i.serial)),
                        Some((record, serial))
                    );
                    assert_eq!(packed.without_intent().holder(), holder);
                    assert_eq!(packed.without_intent().intent(), None);
                    // The hint is neither field's, and either may change
                    // under it.
                    let hinted = packed.with_fork_turned_away();
                    assert!(hinted.fork_turned_away() && !packed.fork_turned_away());
                    assert_eq!(hinted.holder(), holder);
                    assert_eq!(
                        hinted.intent().map(|i| (i.record, i.serial)),
                        Some((record, serial))
                    );
                    let bare = hinted.without_holder().without_intent();
                    assert!(bare.is_free() && bare.fork_turned_away());
                    // Verify literal bit positions directly on the raw u64.
                    let raw = packed.raw();
                    assert_eq!(raw & 0xFFFF, u64::from(holder.map_or(0, EditorHolder::raw)));
                    assert_eq!((raw >> 16) & 0x0FFF, u64::from(record.raw()));
                    assert_eq!(raw >> 28, serial.raw());
                }
            }
        }

        // Hash changes when version, offset, or any field bit constant shifts.
        let baseline = EDITOR_WORD_LAYOUT_HASH;
        let recompute =
            |v: u64, off: u64, hs: u32, hb: u32, rs: u32, rb: u32, ss: u32, sb: u32| -> u64 {
                0x4544_4954_574f_5244
                    ^ ((sb as u64) << 56)
                    ^ (v << 48)
                    ^ (off << 40)
                    ^ ((hs as u64) << 32)
                    ^ ((hb as u64) << 24)
                    ^ ((rs as u64) << 16)
                    ^ ((rb as u64) << 8)
                    ^ (ss as u64)
            };
        assert_eq!(baseline, recompute(2, 48, 0, 16, 16, 12, 28, 36));
        assert_ne!(baseline, recompute(1, 48, 0, 16, 16, 12, 28, 36));
        assert_ne!(baseline, recompute(2, 56, 0, 16, 16, 12, 28, 36));
        assert_ne!(baseline, recompute(2, 48, 0, 15, 15, 13, 28, 36));
        assert_ne!(baseline, recompute(2, 48, 0, 16, 16, 11, 27, 37));
    }

    /// Witness 4 (#3633): host pause, host exclusion, and host close never wait
    /// on a set fork-intent marker; only a live running holder causes the host
    /// to wait, and dropping that holder unblocks the host immediately while
    /// preserving the intent marker.
    #[test]
    fn host_exclusion_and_close_never_wait_on_fork_intent_marker() {
        let zone = zeroed_zone();
        let index = zone.spaces.publish_closed(19, 0x4_0000, 0x4_0000).unwrap();
        zone.spaces.open(index);
        let forker_id = alloc_running_record(&zone, 101, 19, crate::SlotId::new(1));
        let forker_ref = zone.record_ref(forker_id);
        let mut slot = ForkIntentSlot::from_intent(zone.live_fork_intent(forker_ref));
        assert!(!slot.is_marked());

        fn deliver(
            _: &crate::ZoneTables,
            _: crate::Waker,
            owned: crate::object_wait::OwnedObjectWakeEffects<'_>,
        ) {
            let _ = owned.deliver_handbacks(&mut |_| {});
        }
        let venue = SpaceReleaseVenue {
            zone: &zone,
            waker: crate::Waker::Host,
            deliver: notification::SpaceWakeDelivery::Function(deliver),
        };

        // Hold an ordinary editor, let forker mark intent and refuse, then
        // release the ordinary editor so only the intent marker remains.
        let ordinary = zone
            .spaces
            .try_begin_edit_cause(index, 19, holder(1), Some(venue))
            .expect("ordinary editor admitted");
        let Err(IntendingEditRefusal::Editor {
            kind: EditorRefusalKind::OrdinaryHolder,
            newly_marked: true,
        }) = zone
            .spaces
            .try_begin_edit_intending(index, 19, holder(2), Some(venue), &mut slot)
        else {
            panic!("intending fork must mark intent while ordinary editor holds");
        };
        assert!(slot.is_marked());
        let claim = slot.into_claim().expect("marked claim");
        assert!(zone.spaces.has_fork_intent(index));
        assert_eq!(zone.spaces.active_editor(index), Some(holder(1)));
        drop(ordinary);

        // No running holder remains, only the intent marker.
        assert_eq!(zone.spaces.active_editor(index), None);
        assert!(zone.spaces.has_fork_intent(index));
        assert!(!zone.spaces.is_editor_word_clear(index));

        // Host operations must succeed immediately with zero spins.
        let _excluded = zone
            .spaces
            .raise_and_wait_for_editor(index, || panic!("host must never spin on fork intent"));
        assert!(zone.spaces.has_fork_intent(index));
        assert!(zone.spaces.excluded_without_editor(index).is_some());
        zone.spaces.lower(index);

        let _closed = zone
            .spaces
            .close_and_wait_for_editor(index, || panic!("host close must never spin on intent"));
        assert!(zone.spaces.has_fork_intent(index));

        // Abandoning the intent clears the whole word to zero.
        zone.spaces.abandon_fork_intent(claim, Some(venue));
        assert!(zone.spaces.is_editor_word_clear(index));
        zone.free_record(forker_id);
    }

    /// Witness 9 (#3633, retirement half): `close_space_notifications` refuses
    /// to retire a space whose `active_editor` word still carries a fork-intent
    /// marker even when holder == 0, and succeeds once the marker is cleared.
    #[test]
    fn close_space_notifications_refuses_occupied_fork_intent_word() {
        use crate::{BoundedSpin, object_wait::ObjectWaitKey};
        let zone = zeroed_zone();
        let index = zone.spaces.publish_closed(23, 0x5_0000, 0x5_0000).unwrap();
        zone.spaces.open(index);
        let identity = notification::SpaceNotificationIdentity {
            mm: NonZeroU64::new(23).unwrap(),
            incarnation: NonZeroU64::new(1).unwrap(),
        };
        fn deliver(
            _: &crate::ZoneTables,
            _: crate::Waker,
            owned: crate::object_wait::OwnedObjectWakeEffects<'_>,
        ) {
            let _ = owned.deliver_handbacks(&mut |_| {});
        }
        let venue = SpaceReleaseVenue {
            zone: &zone,
            waker: crate::Waker::Host,
            deliver: notification::SpaceWakeDelivery::Function(deliver),
        };
        let completion = |owned: crate::object_wait::OwnedObjectWakeEffects<'_>| {
            let _ = owned.deliver_handbacks(&mut |_| {});
        };
        zone.admit_space_notifications(index, identity, &BoundedSpin(0), &completion)
            .unwrap();

        let forker_id = alloc_running_record(&zone, 201, 23, crate::SlotId::new(1));
        let forker_ref = zone.record_ref(forker_id);
        let mut slot = ForkIntentSlot::from_intent(zone.live_fork_intent(forker_ref));

        let ordinary = zone
            .spaces
            .try_begin_edit_cause(index, 23, holder(1), Some(venue))
            .unwrap();
        let Err(IntendingEditRefusal::Editor {
            newly_marked: true, ..
        }) = zone
            .spaces
            .try_begin_edit_intending(index, 23, holder(2), Some(venue), &mut slot)
        else {
            panic!("expected intent mark");
        };
        let claim = slot.into_claim().expect("marked claim");
        drop(ordinary);

        // Close space while marker is still present: retirement must refuse.
        zone.spaces.close(index);
        assert!(
            matches!(
                zone.close_space_notifications(index, identity, venue),
                Err(crate::object_wait::ObjectWaitError::Occupied)
            ),
            "space retirement must require the whole active_editor word to be zero"
        );

        // Clearing the unheld intent must publish an Editor edge and allow retirement.
        let key =
            ObjectWaitKey::address_space_cause(index.index(), 1, SpaceWaitCause::Editor).unwrap();
        let epoch_before = zone.object_queue_census(key.index()).unwrap().epoch;
        zone.spaces.abandon_fork_intent(claim, Some(venue));
        assert!(zone.spaces.is_editor_word_clear(index));
        assert!(
            zone.object_queue_census(key.index()).unwrap().epoch > epoch_before,
            "clearing an unheld fork intent must publish an Editor producer edge"
        );
        zone.close_space_notifications(index, identity, venue)
            .unwrap();
        zone.free_record(forker_id);
    }

    /// Threads of one MM that ask for its editor in turn (#4374).
    struct Contenders {
        zone: std::boxed::Box<crate::ZoneTables>,
        index: SpaceIndex,
    }
    /// One of them, with the turn it may hold.
    struct Contender {
        worker: u32,
        record: crate::RecordRef,
        slot: ForkIntentSlot,
    }
    impl Contenders {
        const MM: u64 = 37;
        fn new() -> Self {
            let zone = zeroed_zone();
            let index = zone
                .spaces
                .publish_closed(Self::MM, 0x7_0000, 0x7_0000)
                .unwrap();
            zone.spaces.open(index);
            Self { zone, index }
        }
        fn thread(&self, worker: u32) -> Contender {
            let record = alloc_running_record(
                &self.zone,
                400 + u64::from(worker),
                Self::MM,
                crate::SlotId::new(worker as u8),
            );
            let record = self.zone.record_ref(record);
            Contender {
                worker,
                record,
                slot: ForkIntentSlot::from_intent(self.zone.live_fork_intent(record)),
            }
        }
        fn venue(&self) -> Option<SpaceReleaseVenue<'_>> {
            fn deliver(
                _: &crate::ZoneTables,
                _: crate::Waker,
                owned: crate::object_wait::OwnedObjectWakeEffects<'_>,
            ) {
                let _ = owned.deliver_handbacks(&mut |_| {});
            }
            Some(SpaceReleaseVenue {
                zone: &self.zone,
                waker: crate::Waker::Host,
                deliver: notification::SpaceWakeDelivery::Function(deliver),
            })
        }
        fn copy(&self, by: &mut Contender) -> Result<SpaceEditor<'_>, IntendingEditRefusal> {
            let holder = EditorHolder::from_worker(by.worker).unwrap();
            self.zone.spaces.try_begin_edit_for_copy(
                self.index,
                Self::MM,
                holder,
                self.venue(),
                &mut by.slot,
            )
        }
        fn fork(&self, by: &mut Contender) -> Result<SpaceEditor<'_>, IntendingEditRefusal> {
            let holder = EditorHolder::from_worker(by.worker).unwrap();
            self.zone.spaces.try_begin_edit_intending(
                self.index,
                Self::MM,
                holder,
                self.venue(),
                &mut by.slot,
            )
        }
        /// The fork publishes, and spends the intent it may have placed.
        fn publish(&self, mut held: SpaceEditor<'_>, by: &mut Contender) {
            if let Some(claim) = by.slot.take_claim() {
                held.clear_fork_intent(claim);
            }
        }
        /// The next call of a thread whose last one spent its turn.
        fn next_call(&self, by: &mut Contender) {
            if by.slot == ForkIntentSlot::none() {
                by.slot = ForkIntentSlot::from_intent(self.zone.live_fork_intent(by.record));
            }
        }
    }
    const NEWLY_MARKED: IntendingEditRefusal = IntendingEditRefusal::Editor {
        kind: EditorRefusalKind::OrdinaryHolder,
        newly_marked: true,
    };

    /// A copy the editor refused has it next, even if the thread that held it
    /// forks again at once; and it has it for one hold (#4374).
    #[test]
    fn a_refused_copy_is_next_ahead_of_a_fork_that_asks_again() {
        let mm = Contenders::new();
        let (mut reader, mut forker) = (mm.thread(0), mm.thread(1));
        for _ in 0..3 {
            let fork = mm.fork(&mut forker).expect("the fork holds the editor");
            assert_eq!(mm.copy(&mut reader).err(), Some(NEWLY_MARKED));
            mm.publish(fork, &mut forker);
            assert_eq!(
                mm.fork(&mut forker).err(),
                Some(IntendingEditRefusal::Editor {
                    kind: EditorRefusalKind::ForeignIntent,
                    newly_marked: false,
                }),
                "the next fork waits for the copy it held off"
            );
            let hold = mm.copy(&mut reader).expect("the refused copy is next");
            drop(hold);
            assert!(!mm.zone.spaces.has_fork_intent(mm.index), "one hold");
            mm.next_call(&mut reader);
        }
        drop(mm.fork(&mut forker).expect("then the fork's turn"));
        assert!(!mm.zone.spaces.is_fork_turned_away(mm.index));
    }

    /// Three readers that never stop, each asking ahead of the fork after
    /// every release: the fork still waits for no more than one reserved copy
    /// and one further hold. Were readers free to reserve the editor again,
    /// they would hand it to each other for ever (#4374).
    #[test]
    fn a_fork_beside_readers_that_never_stop_waits_for_one_turn_and_one_hold() {
        let mm = Contenders::new();
        let mut forker = mm.thread(3);
        let mut readers = [mm.thread(0), mm.thread(1), mm.thread(2)];
        let mut held = Some(mm.copy(&mut readers[0]).unwrap());
        assert_eq!(mm.copy(&mut readers[1]).err(), Some(NEWLY_MARKED));
        let mut passed = 0;
        for turn in 0.. {
            if let Ok(fork) = mm.fork(&mut forker) {
                assert!(held.is_none());
                mm.publish(fork, &mut forker);
                break;
            }
            assert!(turn < 16, "{passed} copies went ahead of a waiting fork");
            // The hold ends, and every reader asks before the fork does.
            drop(held.take());
            for step in 0..readers.len() {
                let reader = &mut readers[(turn + 1 + step) % 3];
                mm.next_call(reader);
                if let Ok(hold) = mm.copy(reader) {
                    assert!(held.is_none(), "one editor at a time");
                    held = Some(hold);
                    passed += 1;
                }
            }
        }
        assert_eq!(passed, 2, "one reserved copy, and one more hold");
        assert!(!mm.zone.spaces.is_fork_turned_away(mm.index));
        // The fork had its hold, so a refused copy is next again.
        mm.next_call(&mut forker);
        let fork = mm.fork(&mut forker).unwrap();
        mm.next_call(&mut readers[2]);
        assert_eq!(mm.copy(&mut readers[2]).err(), Some(NEWLY_MARKED));
        drop(fork);
        drop(mm.copy(&mut readers[2]).unwrap());
    }

    /// The hold that finds its page needs a supply first keeps the turn for
    /// the hold after it, and a fork that comes in between waits.
    #[test]
    fn a_copy_keeps_its_turn_for_the_supply_its_hold_needs() {
        let mm = Contenders::new();
        let (mut reader, mut forker) = (mm.thread(0), mm.thread(1));
        let fork = mm.fork(&mut forker).unwrap();
        assert_eq!(mm.copy(&mut reader).err(), Some(NEWLY_MARKED));
        drop(fork);
        let mut hold = mm.copy(&mut reader).unwrap();
        hold.keep_copy_turn(&mut reader.slot);
        drop(hold);
        assert!(reader.slot.is_marked());
        assert!(mm.fork(&mut forker).is_err(), "the supply is the copy's");
        assert!(mm.zone.spaces.is_fork_turned_away(mm.index));
        drop(mm.copy(&mut reader).expect("the hold after the supply"));
        drop(mm.fork(&mut forker).expect("then the fork's turn"));
    }

    /// The hint that a fork was turned away holds off nobody: if that fork
    /// dies, editors, copies and the MM's retirement go on as without it.
    #[test]
    fn a_turned_away_fork_that_dies_leaves_nobody_waiting() {
        let mm = Contenders::new();
        let (mut reader, mut forker) = (mm.thread(0), mm.thread(1));
        let fork = mm.fork(&mut forker).unwrap();
        assert_eq!(mm.copy(&mut reader).err(), Some(NEWLY_MARKED));
        drop(fork);
        assert!(mm.fork(&mut forker).is_err());
        assert!(mm.zone.spaces.is_fork_turned_away(mm.index));
        mm.zone.free_record(forker.record.id);
        drop(mm.copy(&mut reader).unwrap());
        assert!(mm.zone.spaces.is_fork_turned_away(mm.index));
        assert!(mm.zone.spaces.is_editor_word_clear(mm.index));
        for _ in 0..2 {
            let editor = mm
                .zone
                .spaces
                .try_begin_edit_cause(mm.index, Contenders::MM, holder(9), mm.venue())
                .expect("an ordinary editor is admitted");
            mm.next_call(&mut reader);
            let refused = mm.copy(&mut reader).err();
            assert_eq!(
                refused,
                Some(IntendingEditRefusal::Editor {
                    kind: EditorRefusalKind::OrdinaryHolder,
                    newly_marked: false,
                }),
                "a copy leaves the reservation to the fork it turned away"
            );
            drop(editor);
            drop(mm.copy(&mut reader).unwrap());
        }
    }

    impl Contenders {
        /// Run every order in which `threads` can take their next `steps`,
        /// on the real editor word. A thread that holds the editor lets it
        /// go, and one that does not asks for it; a refused one asks again
        /// only once the editor was released, as its park does. With
        /// `supplied`, every copy's first hold finds it needs a frame.
        ///
        /// Returns the most refusals one fork, and one copy, met in a row.
        fn worst_waits(&self, threads: &[IntentClass], steps: u32, supplied: bool) -> [u32; 2] {
            let mut worst = [0; 2];
            let mut threads: std::vec::Vec<_> = threads
                .iter()
                .enumerate()
                .map(|(worker, class)| (*class, self.thread(worker as u32)))
                .collect();
            for schedule in 0..threads.len().pow(steps) {
                let mut rest = schedule;
                let mut held: Option<(usize, SpaceEditor<'_>)> = None;
                // For each thread: its refusals so far, and the release it
                // still waits for.
                let mut waits = std::vec![(0, None); threads.len()];
                let mut asked = std::vec![false; threads.len()];
                let mut releases = 0;
                for _ in 0..steps {
                    let next = rest % threads.len();
                    rest /= threads.len();
                    let (class, by) = &mut threads[next];
                    if let Some((_, mut guard)) = held.take_if(|(holder, _)| *holder == next) {
                        match class {
                            IntentClass::Fork => self.publish(guard, by),
                            IntentClass::Copy => {
                                if supplied && !core::mem::replace(&mut asked[next], true) {
                                    guard.keep_copy_turn(&mut by.slot);
                                }
                                drop(guard);
                            }
                        }
                        releases += 1;
                        continue;
                    }
                    if waits[next].1 == Some(releases) {
                        // Parked: another schedule covers what follows.
                        break;
                    }
                    self.next_call(by);
                    let answer = match class {
                        IntentClass::Fork => self.fork(by),
                        IntentClass::Copy => self.copy(by),
                    };
                    if let Ok(guard) = answer {
                        assert!(held.is_none(), "one editor at a time");
                        held = Some((next, guard));
                        waits[next] = (0, None);
                    } else {
                        waits[next] = (waits[next].0 + 1, Some(releases));
                        let worst = &mut worst[*class as usize];
                        *worst = waits[next].0.max(*worst);
                    }
                    assert!(
                        held.is_some() || waits.iter().any(|wait| wait.1 != Some(releases)),
                        "schedule {schedule}: everyone waits and nobody holds the editor"
                    );
                }
                drop(held);
                for (_, by) in &mut threads {
                    if let Some(claim) = by.slot.take_claim() {
                        self.zone.spaces.abandon_fork_intent(claim, self.venue());
                    }
                    self.next_call(by);
                }
                // A fork's hold clears the hint for the next schedule.
                drop(self.fork(&mut threads[0].1).expect("nobody is left"));
            }
            worst
        }
    }

    /// The bounds #4374 needs, over every schedule. A copy beside a thread
    /// that never stops forking finds the editor taken twice at most: by a
    /// fork named before it, then by the next, which it follows. A fork finds
    /// it taken three times at most however many copies never stop, and once
    /// more for a frame the copy named before it needs.
    #[test]
    fn no_schedule_starves_a_copy_or_a_fork() {
        use IntentClass::{Copy, Fork};
        let mm = Contenders::new();
        // Refusals in a row: [a fork's, a copy's].
        assert_eq!(mm.worst_waits(&[Fork, Copy], 14, false), [2, 2]);
        assert_eq!(mm.worst_waits(&[Fork, Copy], 14, true), [3, 2]);
        assert_eq!(mm.worst_waits(&[Fork, Copy, Copy], 11, false)[0], 3);
        assert_eq!(mm.worst_waits(&[Fork, Copy, Copy], 12, true)[0], 4);
        assert_eq!(mm.worst_waits(&[Fork, Copy, Copy, Copy], 9, false)[0], 3);
    }

    fn run_fatal_child(case: &str, expected_site: &str) {
        let exe = std::env::current_exe().expect("test binary path");
        let mut child = std::process::Command::new(exe)
            .arg("--exact")
            .arg("spaces::tests::fork_intent_fatal_child_entry")
            .arg("--nocapture")
            .env("CARRICK_FORK_INTENT_FATAL_CASE", case)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn fatal witness child");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            if let Some(status) = child.try_wait().expect("poll child") {
                let output = child.wait_with_output().expect("collect child output");
                let stderr = std::string::String::from_utf8_lossy(&output.stderr);
                assert!(
                    !status.success(),
                    "case {case} must terminate fatally, got {status:?}; stderr:\n{stderr}"
                );
                assert!(
                    stderr.contains(expected_site),
                    "case {case} must report `{expected_site}` via named fatal panic; stderr:\n{stderr}"
                );
                return;
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("fatal witness child `{case}` exceeded 10s watchdog");
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    #[test]
    fn fork_intent_fatal_child_entry() {
        let Ok(case) = std::env::var("CARRICK_FORK_INTENT_FATAL_CASE") else {
            return;
        };
        let zone = zeroed_zone();
        let index = zone.spaces.publish_closed(29, 0x6_0000, 0x6_0000).unwrap();
        zone.spaces.open(index);

        fn deliver(
            _: &crate::ZoneTables,
            _: crate::Waker,
            owned: crate::object_wait::OwnedObjectWakeEffects<'_>,
        ) {
            let _ = owned.deliver_handbacks(&mut |_| {});
        }
        let host_venue = SpaceReleaseVenue {
            zone: &zone,
            waker: crate::Waker::Host,
            deliver: notification::SpaceWakeDelivery::Function(deliver),
        };

        match case.as_str() {
            "dead_incarnation" => {
                let id = zone.alloc_record(test_identity(301, 29)).unwrap();
                let stale_incarnation = zone.record(id).incarnation();
                zone.free_record(id);
                // Reallocate the same record id so it is live at a newer incarnation.
                let id2 = zone.alloc_record(test_identity(302, 29)).unwrap();
                assert_eq!(id2, id);
                assert_ne!(zone.record(id2).incarnation(), stale_incarnation);
                assert!(
                    zone.spaces
                        .plant_fork_intent_for_test(index, 29, id, stale_incarnation)
                );
                let _ = zone
                    .spaces
                    .try_begin_edit_cause(index, 29, holder(1), Some(host_venue));
            }
            "free_record" => {
                let id = zone.alloc_record(test_identity(303, 29)).unwrap();
                let inc = zone.record(id).incarnation();
                zone.free_record(id);
                assert!(zone.spaces.plant_fork_intent_for_test(index, 29, id, inc));
                let _ = zone
                    .spaces
                    .try_begin_edit_cause(index, 29, holder(1), Some(host_venue));
            }
            "own_record" => {
                let slot_id = crate::SlotId::new(0);
                let id = alloc_running_record(&zone, 304, 29, slot_id);
                let inc = zone.record(id).incarnation();
                zone.slot(slot_id)
                    .current
                    .store(id.raw(), Ordering::Release);
                assert!(zone.spaces.plant_fork_intent_for_test(index, 29, id, inc));
                let slot_venue = SpaceReleaseVenue {
                    zone: &zone,
                    waker: crate::Waker::El1 { slot: slot_id },
                    deliver: notification::SpaceWakeDelivery::Function(deliver),
                };
                let _ = zone
                    .spaces
                    .try_begin_edit_cause(index, 29, holder(1), Some(slot_venue));
            }
            other => panic!("unknown fatal case: {other}"),
        }
        panic!("fatal case {case} returned instead of aborting");
    }

    /// Witness 9 (#3633, amended): a live ordinary editor meeting a planted
    /// stale fork-intent marker for a dead incarnation hits the named fatal
    /// invariant (`spaces::stale_fork_intent`), never silently reclaims it.
    #[test]
    fn stale_fork_intent_dead_incarnation_is_fatal() {
        run_fatal_child("dead_incarnation", "spaces::stale_fork_intent");
    }

    /// Witness 9 (#3633, amended): a live ordinary editor meeting a planted
    /// stale fork-intent marker for a `Claim::Free` record hits
    /// `spaces::stale_fork_intent`.
    #[test]
    fn stale_fork_intent_free_record_is_fatal() {
        run_fatal_child("free_record", "spaces::stale_fork_intent");
    }

    /// Invariant: the record whose fork-intent marker is currently set must
    /// never enter as an ordinary editor on that MM without first clearing its
    /// marker.
    #[test]
    fn own_record_ordinary_probe_is_fatal() {
        run_fatal_child("own_record", "spaces::own_record_ordinary_probe");
    }
}

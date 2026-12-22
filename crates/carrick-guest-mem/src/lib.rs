//! Foundational guest-memory hub types shared across carrick.
//!
//! THEORY OF OPERATION
//!
//! Every carrick syscall handler reads its arguments from, and writes its
//! results back into, *guest* memory — the Linux process's address space — and
//! it does so through one narrow trait, [`GuestMemory`]. This crate
//! owns that trait, the syscall-argument register frame ([`Aarch64SyscallFrame`])
//! the trap engine hands the dispatcher, and the [`MemoryError`] those accesses
//! fail with. Nothing else. It is the seam between "how the bytes are stored"
//! and "what the syscall does with them".
//!
//! The single most important design fact here is that [`GuestMemory`] is
//! polymorphic over TWO backends that look nothing alike:
//!
//!  - the real backend-backed address space, where guest memory is host-backed
//!    memory published to the active VMM, protections live in backend page-table
//!    or memory-slot state, and a bad guest pointer must surface as a real
//!    fault; and
//!  - an in-memory `LinearMemory` used by unit tests, which is a flat byte
//!    buffer modelling NO protections, NO page tables, and NO host mapping.
//!
//! Keeping both behind one trait is what lets the ~hundreds of syscall handlers
//! be exercised by fast, hermetic unit tests (no hypervisor, no guest binary)
//! while running unmodified against the live VM. The trait is therefore written
//! so the *default* method bodies are the correct behaviour for the modelless
//! test backend, and the HVF backend OVERRIDES the methods that need real
//! page-table or host-mapping machinery. A handler that only ever calls
//! `read_bytes`/`write_bytes` is automatically testable; a handler that needs
//! protection or unmap semantics gets a faithful default (usually a no-op that
//! the test backend can't observe) and the real thing under HVF.
//!
//! INVARIANTS THE TRAIT ENCODES (read the per-method docs for the full story):
//!
//!  - `read_bytes`/`write_bytes` are the PERMISSION-CHECKED path: they honour
//!    the guest-visible protection so that a guest handing a syscall a
//!    `PROT_NONE` buffer gets EFAULT, exactly as Linux would. `zero_backing` is
//!    the deliberate BYPASS — it scrubs the physical backing of a region the
//!    guest can't currently write (a `munmap`'d or `PROT_NONE` page) so stale
//!    bytes from a prior mapping never resurface after a later `mprotect`.
//!  - `set_no_access` vs `protect_range`/`unmap_range` is a two-level model: the
//!    former makes only the HOST-SIDE syscall-read path fault (cheap, no page
//!    tables); the latter edits the real stage-1 descriptors so the GUEST faults
//!    mid-EL0-execution. The test backend, having no tables, implements only the
//!    former and no-ops the latter.
//!  - `shared_futex_location` is the hook that turns a guest `MAP_SHARED` futex
//!    into a cross-PROCESS rendezvous: it yields a stable host VA only for the
//!    shared aperture (the same physical page in every forked carrick process),
//!    which `crate::ulock` keys an `os_sync_wait_on_address` SHARED wait on.
//!    Private/anon memory returns `None` and stays in the in-process parking-lot
//!    table. This is the one trait method whose return value crosses the
//!    process boundary.
//!
//! WHY THIS IS ITS OWN LEAF CRATE
//!
//! These three types caused the `memory ↔ dispatch` dependency cycle that forced
//! `carrick-runtime` to stay one monolithic ~41k-line crate: `GuestMemory` and
//! `MemoryError` were defined in `dispatch/mod.rs`, yet `memory.rs` depended on
//! them, while `dispatch` depends back on `memory`. Lifting the hub types here
//! cuts the cycle (docs/archive/build-decomposition-design.md §3.A-A2) so `memory` and
//! `dispatch` can later become independent crates and editing a syscall handler
//! no longer recompiles the address-space code (and vice versa). The crate is
//! kept deliberately tiny and dependency-light — only primitives,
//! `serde::Serialize`, and `thiserror::Error` — precisely so it sits at the
//! bottom of the build graph and almost never has to be rebuilt.

/// Policy written into the ARM EL1 aperture before guest execution.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ArmRingFirst {
    /// Refuse calls outside the explicit ARM host crossing set.
    #[default]
    Strict,
    /// Restore pre-flip forwarding for this run.
    OptOut,
}

impl ArmRingFirst {
    /// Resolve the exact opt-out spelling from a frontend environment snapshot.
    pub fn from_setting(value: Option<&str>) -> Self {
        if value == Some("0") {
            Self::OptOut
        } else {
            Self::Strict
        }
    }

    pub const fn is_strict(self) -> bool {
        matches!(self, Self::Strict)
    }
}

mod prepared;
pub use carrick_el1_abi::PortalOwnerWait;
pub use prepared::{
    GuestWriteRange, LegacyProtectionRead, MemoryPrepareError, MemoryReadSuspension,
    MemoryReadWait, MemorySupplyRequest, OwnedMemoryWait, OwnedReadContinuation,
    OwnerMemorySelection, OwnerMemorySelectionError, PhysicalMemoryWait, PreparedGuestWrite,
    PreparedStreamRanges, PreparedWriteLimit, PrivateFileVenue, UserMemoryAdmissionError,
    UserMemoryAdmissionGuard, UserMemoryAuthority, UserMemoryVenue,
};

mod deferred_anonymous;
pub use deferred_anonymous::{
    DeferredAnonymousError, DeferredAnonymousSnapshot, DeferredAnonymousState,
    DeferredAnonymousTransition, DeferredPrivateFileSnapshot, DeferredPrivateFileTransition,
};

mod untouched;
pub use untouched::{HostStores, UntouchedClaim};

pub const HOST_PAGE_GRANULE: u64 = 0x4000; // 16 KiB: the host page granule every lane shares today.

/// Neutral guest-memory region lookup + the combined PROT_NONE/region access
/// gate ([`region::find_region_for_gpa`], [`region::safe_guest_access`]) — the
/// recurrence guard that keeps a backend from wiring up the region lookup while
/// forgetting the PROT_NONE gate (or vice versa). See the module docs.
pub mod region;

/// Legacy-venue PROT_NONE bookkeeping. Admitted EL1 roots have no mirror;
/// their checked and raw access implementations consult the owner directly.
pub mod protections;

/// The Linux AArch64 syscall argument registers carrick reads at an `svc` trap
/// (`x0`–`x5` args, `x8` syscall number).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, ::serde::Serialize)]
pub struct Aarch64SyscallFrame {
    pub x0: u64,
    pub x1: u64,
    pub x2: u64,
    pub x3: u64,
    pub x4: u64,
    pub x5: u64,
    pub x8: u64,
}

/// The Linux x86_64 syscall argument registers carrick reads at a SYSCALL trap.
/// Per syscall(2) (man7.org), "Architecture calling conventions": number in
/// rax; args rdi, rsi, rdx, r10, r8, r9; return in rax; rcx/r11 are the
/// hardware SYSCALL clobbers (return RIP/RFLAGS) and never carry arguments.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, ::serde::Serialize)]
pub struct X8664SyscallFrame {
    pub rax: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
    pub r10: u64,
    pub r8: u64,
    pub r9: u64,
}

/// Coherence authority carried with a private file mapping.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PrivateFileSource {
    /// The inode may change; clean pages must observe its live page cache.
    #[default]
    Mutable,
    /// The filesystem owns a published immutable lower inode. A host private
    /// view is safe because that inode cannot change; writes copy up elsewhere.
    ImmutableLower,
}

// ─── Address-domain newtypes (the mapping/translation seam) ─────────────────
//
// The three address domains a mapping call juggles — guest VIRTUAL, guest
// PHYSICAL, host VIRTUAL — were all bare `u64`s sitting ADJACENT in the same
// signatures (`map_aliased(va, gpa, len)`, `map_host_alias(va, ipa, len)`), so
// transposing two of them compiles clean and, because both sides are
// page-aligned, sails past every alignment guard. These wrappers make that
// swap a type error at the seam; page-table internals unwrap with `raw()`.

/// A GUEST VIRTUAL address (what guest code dereferences; stage-1 translated).
///
/// Distinct from [`Gpa`] and [`HostVa`] because the three were adjacent bare
/// `u64`s in mapping signatures like `map_aliased(va, gpa, len)` — a va↔gpa
/// transposition is page-aligned on both sides, so alignment guards cannot
/// catch it; only the type can.
pub use carrick_guest_arch::{GuestVa, UserWordFrame, UserWordFrameSource};

/// A contiguous range of guest virtual addresses `[start, start + len)`.
#[derive(
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Debug,
    ::serde::Serialize,
    ::serde::Deserialize,
)]
pub struct GuestVaRange {
    start: GuestVa,
    len: usize,
}

impl GuestVaRange {
    #[inline]
    pub fn new(start: GuestVa, end: GuestVa) -> Option<Self> {
        (start.raw() < end.raw()).then_some(Self {
            start,
            len: end.raw().saturating_sub(start.raw()) as usize,
        })
    }

    #[inline]
    pub const fn from_len(start: GuestVa, len: usize) -> Self {
        Self { start, len }
    }

    #[inline]
    pub const fn from_raw(start: u64, len: usize) -> Self {
        Self {
            start: GuestVa::new(start),
            len,
        }
    }

    #[inline]
    pub const fn start(self) -> GuestVa {
        self.start
    }

    #[inline]
    pub const fn start_raw(self) -> u64 {
        self.start.raw()
    }

    #[inline]
    pub const fn len(self) -> usize {
        self.len
    }

    #[inline]
    pub const fn is_empty(self) -> bool {
        self.len == 0
    }

    #[inline]
    pub fn from_bounds(start: GuestVa, end: GuestVa) -> Option<Self> {
        Self::new(start, end)
    }

    #[inline]
    pub const fn end(self) -> GuestVa {
        self.end_va()
    }

    #[inline]
    pub const fn end_raw(self) -> u64 {
        self.start.raw().saturating_add(self.len as u64)
    }

    #[inline]
    pub const fn end_va(self) -> GuestVa {
        GuestVa::new(self.end_raw())
    }

    #[inline]
    pub fn overlap_bytes(self, start: u64, end: u64) -> u64 {
        let lo = self.start.raw().max(start);
        let hi = self.end_raw().min(end);
        hi.saturating_sub(lo)
    }

    #[inline]
    pub const fn contains_va(self, va: GuestVa) -> bool {
        va.raw() >= self.start.raw() && va.raw() < self.end_raw()
    }

    #[inline]
    pub const fn contains_raw(self, va: u64) -> bool {
        va >= self.start.raw() && va < self.end_raw()
    }

    #[inline]
    pub const fn overlaps(self, other: Self) -> bool {
        !self.is_empty()
            && !other.is_empty()
            && self.start_raw() < other.end_raw()
            && other.start_raw() < self.end_raw()
    }
}

pub use carrick_guest_arch::{Gpa, HostVa};

/// Resolved native page profile for a run — how Linux page semantics map
/// onto the host's page size on the native execution backend.
///
/// Relocated from `carrick-spec` (which re-exports it, so spec-side paths
/// are unchanged): the neutral page-geometry vocabulary embeds this leaf type,
/// and it must stay off carrick-spec's heavyweight (oci-client/rustls)
/// dependency graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ::serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativePageProfile {
    Native16k,
    Linux4kOn16k,
}

/// The page-size triple a resolved native run executes under. See
/// [`NativePageProfile`] for why this lives here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ::serde::Serialize, serde::Deserialize)]
pub struct NativePageGeometry {
    pub host_page_size: u64,
    pub linux_page_size: u64,
    pub profile: NativePageProfile,
}

/// Stable identity of a host file backing a guest shared futex mapping.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, ::serde::Serialize)]
pub struct SharedFutexFileIdentity {
    pub device: u64,
    pub inode: u64,
}

/// Equality for carrier futex queues. Hashing may choose a shard but must
/// never replace this full identity: different file words can share a 64-bit
/// hash, while aliases of one file word must rendezvous on one queue.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, ::serde::Serialize)]
pub enum SharedFutexKey {
    Direct(usize),
    File {
        identity: SharedFutexFileIdentity,
        offset: u64,
    },
}

/// Fork-coherent host location for a guest `MAP_SHARED` futex word.
///
/// [`SharedFutexLocation::Direct`] names a word by its live host address;
/// [`SharedFutexLocation::File`] names a file-backed word by the full file
/// identity and offset, even when two mappings use different host addresses.
/// [`SharedFutexLocation::Mirror`] uses a fork-shared mirror word and supplies
/// the waiter-counter address required by some native host primitives.
#[derive(Clone, Copy, PartialEq, Eq, Debug, ::serde::Serialize)]
pub enum SharedFutexLocation {
    Direct {
        word: HostVa,
        waiter_key: usize,
    },
    Mirror {
        word: HostVa,
        waiter_count: HostVa,
        waiter_key: usize,
    },
    File {
        word: HostVa,
        identity: SharedFutexFileIdentity,
        offset: u64,
        /// Legacy cross-process waiter-table hint. Carrier queue equality
        /// uses `identity` and `offset`, never this lossy hash.
        waiter_key: usize,
    },
}

impl SharedFutexLocation {
    #[inline]
    pub const fn wait_addr(self) -> HostVa {
        match self {
            SharedFutexLocation::Direct { word, .. }
            | SharedFutexLocation::File { word, .. }
            | SharedFutexLocation::Mirror {
                word,
                waiter_count: _,
                waiter_key: _,
            } => word,
        }
    }

    #[inline]
    pub const fn waiter_key(self) -> usize {
        match self {
            SharedFutexLocation::Direct { waiter_key, .. }
            | SharedFutexLocation::File { waiter_key, .. }
            | SharedFutexLocation::Mirror { waiter_key, .. } => waiter_key,
        }
    }

    #[inline]
    pub const fn key(self) -> SharedFutexKey {
        match self {
            SharedFutexLocation::Direct { word, .. } | SharedFutexLocation::Mirror { word, .. } => {
                SharedFutexKey::Direct(word.raw())
            }
            SharedFutexLocation::File {
                identity, offset, ..
            } => SharedFutexKey::File { identity, offset },
        }
    }

    #[inline]
    pub const fn waiter_count_addr(self) -> Option<HostVa> {
        match self {
            SharedFutexLocation::Direct { .. } | SharedFutexLocation::File { .. } => None,
            SharedFutexLocation::Mirror {
                word: _,
                waiter_count,
                waiter_key: _,
            } => Some(waiter_count),
        }
    }

    #[inline]
    pub const fn is_mirror(self) -> bool {
        matches!(self, SharedFutexLocation::Mirror { .. })
    }
}

/// One page of zeros, streamed by the chunked guest-zeroing helpers. Zeroing a
/// guest range must never allocate a `len`-sized temporary — a guest can ask
/// `select`/`munmap`/`mremap` to clear a large range — so the helpers write
/// slices of this single static block instead of `vec![0u8; len]`.
const ZERO_CHUNK: [u8; 4096] = [0u8; 4096];

/// Zero `[address, address+len)` by streaming `ZERO_CHUNK` through `write`,
/// never allocating a `len`-sized buffer. `write` is the caller's backing
/// writer: the permission-CHECKED [`GuestMemory::write_bytes`] for a guest-owned
/// buffer, or an unchecked raw / `write_gpa` writer for a backing scrub. Stops
/// and returns the error on the first chunk `write` rejects, so a single
/// faulting chunk behaves like the one `write_bytes` it replaces (guest ranges
/// never reach the top of the address space, so the chunk-stride add cannot wrap
/// in practice; `saturating_add` keeps it panic-free under release overflow checks).
pub fn zero_range_chunked<F>(address: u64, len: usize, mut write: F) -> Result<(), MemoryError>
where
    F: FnMut(u64, &[u8]) -> Result<(), MemoryError>,
{
    let mut off = 0usize;
    while off < len {
        let chunk = (len - off).min(ZERO_CHUNK.len());
        write(address.saturating_add(off as u64), &ZERO_CHUNK[..chunk])?;
        off += chunk;
    }
    Ok(())
}

/// Read the longest contiguous readable prefix of `[address, address + length)`.
///
/// Tries one whole-range [`GuestMemory::read_bytes`] call first so owner-mode
/// continuations always span the full requested byte range and un-faulted
/// reads avoid per-page transfers. Falls back to reading one 4 KiB page at a
/// time only on [`MemoryError::OutOfBounds`].
///
/// During the paged fallback, an error on the first byte is returned verbatim
/// except that a [`MemoryError::ReadSuspended`] covering less than `length`
/// re-issues the whole-range read so no partial-range continuation escapes.
/// After at least one byte has been copied, [`MemoryError::OutOfBounds`] or
/// [`MemoryError::ReadSuspended`] ends the transfer and returns the readable
/// prefix; other non-OOB errors propagate.
pub fn read_bytes_prefix_paged(
    memory: &(impl GuestMemory + ?Sized),
    address: u64,
    length: usize,
) -> Result<Vec<u8>, MemoryError> {
    const PAGE: u64 = 4096;
    if length == 0 {
        return Ok(Vec::new());
    }
    // Try one whole-range read first so owner-mode continuations always span
    // the full requested byte range and the un-faulted path avoids per-page
    // transfer setup. Fall back to paging only on OutOfBounds.
    match memory.read_bytes(address, length) {
        Ok(bytes) => return Ok(bytes),
        Err(MemoryError::OutOfBounds { .. }) => {}
        Err(error) => return Err(error),
    }
    let mut bytes = Vec::new();
    while bytes.len() < length {
        let Some(va) = address.checked_add(bytes.len() as u64) else {
            break;
        };
        let count = ((PAGE - (va & (PAGE - 1))) as usize).min(length - bytes.len());
        let start = bytes.len();
        bytes
            .try_reserve(count)
            .map_err(|_| MemoryError::MetadataAllocation)?;
        bytes.resize(start + count, 0);
        match memory.read_into(va, &mut bytes[start..start + count]) {
            Ok(()) => {}
            Err(error) => {
                bytes.truncate(start);
                if matches!(error, MemoryError::ReadSuspended(_)) {
                    // Never drop an already-copied prefix or emit a
                    // continuation that covers less than the full range.
                    if !bytes.is_empty() {
                        return Ok(bytes);
                    }
                    if count == length {
                        return Err(error);
                    }
                    return memory.read_bytes(address, length);
                }
                if bytes.is_empty() {
                    return Err(error);
                }
                if matches!(error, MemoryError::OutOfBounds { .. }) {
                    break;
                }
                return Err(error);
            }
        }
    }
    Ok(bytes)
}

/// Backing-sharing classification for a newly published guest VMA.
///
/// This is deliberately typed rather than a boolean: confusing guest-visible
/// permissions with backing sharing can make a translation backend persist code
/// whose bytes remain mutable through another view or process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MappingSharing {
    Private,
    Shared,
}

/// Transactional failure from [`GuestMemory::repoint_private`].
///
/// A clean failure proves the guest-visible translation was not published, so
/// the dispatcher may release the fresh overlay candidate and retain the old
/// mapping. An indeterminate failure happened after publication began (for
/// example, after writing live page tables but before a TLB flush completed);
/// returning to the guest or recycling either backing would risk use-after-free
/// through an unknown live translation, so the process must fail stopped.
#[derive(Debug, Clone, PartialEq, Eq, ::thiserror::Error)]
pub enum RepointPrivateError {
    #[error("private repoint failed before publication: {0}")]
    Clean(#[source] MemoryError),
    #[error("private repoint may have been published: {0}")]
    Indeterminate(#[source] MemoryError),
}

impl RepointPrivateError {
    pub fn clean(error: MemoryError) -> Self {
        Self::Clean(error)
    }

    pub fn indeterminate(error: MemoryError) -> Self {
        Self::Indeterminate(error)
    }
}

/// Failure while retiring translations and backing before a replacement.
/// Only `Clean` proves that the predecessor is still intact. Once any part
/// has committed, an error must not return control to the guest with the old
/// semantic mapping still published.
#[derive(Debug, Clone, PartialEq, Eq, ::thiserror::Error)]
pub enum MappingRetirementError {
    #[error("mapping retirement refused without changing the predecessor: {0}")]
    Clean(#[source] MemoryError),
    #[error("mapping retirement may have changed the predecessor: {0}")]
    Indeterminate(#[source] MemoryError),
}

impl MappingRetirementError {
    pub fn into_memory_error(self) -> MemoryError {
        match self {
            Self::Clean(error) | Self::Indeterminate(error) => error,
        }
    }
}

/// The guest physical/virtual memory a syscall handler reads and writes. The
/// backend may be the real HVF-backed address space or the in-memory
/// `LinearMemory` used by unit tests.
pub trait GuestMemory {
    fn user_memory_venue(&self) -> UserMemoryVenue {
        UserMemoryVenue::Legacy
    }
    /// Prepare bounded output ranges before consuming a ready source. The
    /// caller chooses its stream chunk or whole-record bound before calling.
    /// Admitted owner implementations never fall back after refusal.
    fn prepare_write(
        &mut self,
        _ranges: &[GuestWriteRange],
    ) -> Result<Box<dyn PreparedGuestWrite + '_>, MemoryPrepareError> {
        Err(MemoryPrepareError::Fault(MemoryError::Unsupported))
    }

    /// Atomically load one aligned 32-bit user word with acquire ordering.
    /// Backends must retain the exact physical owner through the instruction.
    fn atomic_load_user_u32(&self, address: u64) -> Result<u32, MemoryError> {
        let _ = address;
        Err(MemoryError::Unsupported)
    }

    /// The same load, with the logical frame identity when the admitted
    /// copy supplies it. Diagnostic callers must tolerate absent provenance.
    fn atomic_load_user_u32_with_frame(
        &self,
        address: u64,
    ) -> Result<(u32, Option<carrick_guest_arch::UserWordFrame>), MemoryError> {
        self.atomic_load_user_u32(address).map(|word| (word, None))
    }

    /// Compare-exchange one aligned 32-bit user word. Success is acquire/release;
    /// mismatch is acquire and returns the observed word.
    fn atomic_compare_exchange_user_u32(
        &mut self,
        address: u64,
        expected: u32,
        desired: u32,
    ) -> Result<u32, MemoryError> {
        let _ = (address, expected, desired);
        Err(MemoryError::Unsupported)
    }

    /// Supply an exact owner-issued physical dependency. A completed supply
    /// only makes a retry eligible; the owner revalidates its live root and
    /// permissions when the caller prepares again.
    fn supply_memory(&self, _request: MemorySupplyRequest) -> Result<bool, MemoryError> {
        Err(MemoryError::Unsupported)
    }

    /// Borrow the legacy venue's inaccessible/unmapped sets. Admitted roots
    /// return `None` and authorize through their EL1 access implementation;
    /// modelless test memories also return `None`. Absence of this mirror is
    /// never authority to access an admitted root's host backing.
    fn protections(&self) -> Option<LegacyProtectionRead<'_>> {
        None
    }

    /// Whether [`Self::protections`] is a fail-closed map of the complete guest
    /// userspace range. Such backends can validate VMA existence without
    /// touching host backing that may currently be PROT_NONE.
    fn has_complete_mapping_metadata(&self) -> bool {
        false
    }

    /// Continue a backend-owned copyin without rereading its completed prefix.
    fn resume_read(&self, _continuation: OwnedReadContinuation) -> Result<Vec<u8>, MemoryError> {
        Err(MemoryError::Unsupported)
    }

    /// Read one named Carrick control window. Owner backends independently
    /// validate this capability through EL1; it cannot authorize user writes.
    fn read_carrick_internal(
        &self,
        range: carrick_el1_abi::CarrickInternalReadRange,
    ) -> Result<Vec<u8>, MemoryError> {
        self.read_bytes_raw(range.address(), range.len() as usize)
    }

    /// Publish a named per-MM kernel identity window, never a user buffer.
    /// Admitted owners must implement exact live owner authorization; absence
    /// of an implementation cannot fall back to legacy host backing.
    fn write_carrick_identity(
        &mut self,
        range: carrick_el1_abi::CarrickIdentityWriteRange,
        bytes: &[u8],
    ) -> Result<(), MemoryError> {
        if range.len() != bytes.len() as u64 || self.user_memory_venue() == UserMemoryVenue::Owner {
            return Err(MemoryError::Unsupported);
        }
        self.write_bytes_unchecked(range.address(), bytes)
    }

    /// Check the legacy inaccessible-range gate, then delegate to the concrete
    /// access venue. Owner implementations authorize even raw reads through
    /// EL1, so an absent legacy mirror cannot bypass owner permissions.
    fn read_bytes(&self, address: u64, length: usize) -> Result<Vec<u8>, MemoryError> {
        if length > 0
            && self
                .protections()
                .is_some_and(|p| p.range_no_access(address, length))
        {
            return Err(MemoryError::OutOfBounds { address, length });
        }
        self.read_bytes_raw(address, length)
    }

    /// Copy the readable prefix for an I/O operation that Linux may complete
    /// short after a later user-page fault. The default retains exact-copy
    /// behavior; a stage-1 owner can stop at the first inaccessible page.
    /// Callers must use the returned byte count as the transfer length.
    fn read_bytes_prefix(&self, address: u64, length: usize) -> Result<Vec<u8>, MemoryError> {
        self.read_bytes(address, length)
    }

    /// PERMISSION-CHECKED guest write. DEFAULT: PROT_NONE gate then
    /// [`write_bytes_raw`](Self::write_bytes_raw). Backends/engines that model
    /// guest read-only syscall buffers add the no-write gate in their concrete
    /// write path so carrick-internal unchecked writes can bypass it.
    fn write_bytes(&mut self, address: u64, bytes: &[u8]) -> Result<(), MemoryError> {
        // The SHARED default gates a write on the PROT_NONE set only. The READ-ONLY
        // write gate (`range_no_write`, the analog of HVF's
        // `validate_guest_write_range`) is backend-specific — HVF enforces it inside
        // its own `write_bytes_raw`, and the x86 engine OVERRIDES this method to add
        // the `no_write` check — so it deliberately does NOT live here (carrick's own
        // content loads use the unchecked path to bypass it).
        if !bytes.is_empty()
            && self
                .protections()
                .is_some_and(|p| p.range_no_access(address, bytes.len()))
        {
            return Err(MemoryError::OutOfBounds {
                address,
                length: bytes.len(),
            });
        }
        self.write_bytes_raw(address, bytes)
    }

    /// Backing-only read: copy `length` bytes at `address` from the physical
    /// backing, WITHOUT the PROT_NONE gate (the default `read_bytes` already ran
    /// it). Real backends implement the host-pointer copy here; the test models
    /// copy out of their flat buffer. May still fault OUT-OF-BOUNDS / NULL-guard /
    /// reserved-page semantics — those are backing facts, not PROT_NONE.
    fn read_bytes_raw(&self, address: u64, length: usize) -> Result<Vec<u8>, MemoryError>;

    /// Backing-only write, no PROT_NONE gate. HVF additionally enforces the
    /// guest-visible WRITE permission here (a read-only mapping → EFAULT).
    fn write_bytes_raw(&mut self, address: u64, bytes: &[u8]) -> Result<(), MemoryError>;

    /// Read exactly `dst.len()` bytes at `address` into `dst`. DEFAULT: run the
    /// PROT_NONE gate once, then delegate to [`read_into_raw`](Self::read_into_raw).
    /// Do not override — override `read_into_raw` for a no-alloc fast path.
    fn read_into(&self, address: u64, dst: &mut [u8]) -> Result<(), MemoryError> {
        if !dst.is_empty()
            && self
                .protections()
                .is_some_and(|p| p.range_no_access(address, dst.len()))
        {
            return Err(MemoryError::OutOfBounds {
                address,
                length: dst.len(),
            });
        }
        self.read_into_raw(address, dst)
    }

    /// Backing-only fixed-size read into `dst`, no PROT_NONE gate (the default
    /// `read_into` ran it). Default: `read_bytes_raw` + copy (the in-memory test
    /// backend has nothing to gain). The HVF backend overrides this to
    /// `volatile`-copy straight into `dst`, removing the per-call `Vec` on the
    /// hot fixed-size-read path (`read_u32`/`read_u64`/struct-header reads).
    fn read_into_raw(&self, address: u64, dst: &mut [u8]) -> Result<(), MemoryError> {
        let bytes = self.read_bytes_raw(address, dst.len())?;
        dst.copy_from_slice(&bytes);
        Ok(())
    }

    /// Read a typed `FromBytes` struct from guest memory at `address`.
    #[forbid(unsafe_code)]
    fn read_struct<T: zerocopy::FromBytes>(&self, address: u64) -> Result<T, MemoryError>
    where
        Self: Sized,
    {
        const STACK_BUF: usize = 256;
        let len = core::mem::size_of::<T>();
        if len <= STACK_BUF {
            let mut buf = [0u8; STACK_BUF];
            self.read_into(address, &mut buf[..len])?;
            zerocopy::FromBytes::read_from_bytes(&buf[..len]).map_err(|_| {
                MemoryError::OutOfBounds {
                    address,
                    length: len,
                }
            })
        } else {
            let mut buf = vec![0u8; len];
            self.read_into(address, &mut buf)?;
            zerocopy::FromBytes::read_from_bytes(&buf).map_err(|_| MemoryError::OutOfBounds {
                address,
                length: len,
            })
        }
    }

    /// Read a typed `FromBytes` struct from guest memory at `va`.
    #[inline]
    #[forbid(unsafe_code)]
    fn read_struct_va<T: zerocopy::FromBytes>(&self, va: GuestVa) -> Result<T, MemoryError>
    where
        Self: Sized,
    {
        self.read_struct(va.raw())
    }

    /// Write a typed `IntoBytes + Immutable` struct to guest memory at `address`.
    fn write_struct<T: zerocopy::IntoBytes + zerocopy::Immutable>(
        &mut self,
        address: u64,
        value: &T,
    ) -> Result<(), MemoryError>
    where
        Self: Sized,
    {
        self.write_bytes(address, value.as_bytes())
    }

    /// Write a typed `IntoBytes + Immutable` struct to guest memory at `va`.
    #[inline]
    fn write_struct_va<T: zerocopy::IntoBytes + zerocopy::Immutable>(
        &mut self,
        va: GuestVa,
        value: &T,
    ) -> Result<(), MemoryError>
    where
        Self: Sized,
    {
        self.write_struct(va.raw(), value)
    }

    /// PERMISSION-CHECKED read from guest virtual address `va`.
    #[inline]
    fn read_va(&self, va: GuestVa, length: usize) -> Result<Vec<u8>, MemoryError> {
        self.read_bytes(va.raw(), length)
    }

    /// PERMISSION-CHECKED write to guest virtual address `va`.
    #[inline]
    fn write_va(&mut self, va: GuestVa, bytes: &[u8]) -> Result<(), MemoryError> {
        self.write_bytes(va.raw(), bytes)
    }

    /// Write `bytes` at `address` WITHOUT enforcing the guest-visible write
    /// permission (`guest_writable`). For carrick-INTERNAL frames the guest must
    /// receive even into a guest-read-only mapping (vdso vvar, the signal frame,
    /// bootstrap): the host backing page is writable; only the guest-visible
    /// permission is bypassed. Default: the permission-checked `write_bytes` (the
    /// in-memory backend and the KVM backend model no such distinction). The HVF
    /// backend overrides this to its unchecked writer.
    fn write_bytes_unchecked(&mut self, address: u64, bytes: &[u8]) -> Result<(), MemoryError> {
        self.write_bytes_raw(address, bytes)
    }

    /// Make a writable guest range resident before a privileged host copyout.
    /// Backends with eager backing need no preparation. A lazy backend must
    /// publish first-touch residency through its exact-MM authority here;
    /// retaining an invalid leaf's output address alone is insufficient.
    fn prepare_host_write(&mut self, _address: u64, _length: usize) -> Result<(), MemoryError> {
        Ok(())
    }

    /// Guest-visible, permission-checked counterpart to
    /// [`prepare_host_write`](Self::prepare_host_write). Callers that consume
    /// from a non-seekable host fd (pipe, socket, tty) call this before the
    /// host read so `PROT_NONE`/`PROT_READ`/unmapped faults and root
    /// contention (`MemoryError::OwnerWait`) stop before any byte is taken.
    fn prepare_host_write_checked(
        &mut self,
        address: u64,
        length: usize,
    ) -> Result<(), MemoryError> {
        if length == 0 {
            return Ok(());
        }
        if self
            .protections()
            .is_some_and(|p| p.range_write_denied(address, length))
        {
            return Err(MemoryError::OutOfBounds { address, length });
        }
        match self.guest_range_is_writable(address, length) {
            Ok(true) => Ok(()),
            Ok(false) => Err(MemoryError::OutOfBounds { address, length }),
            Err(wait) => Err(MemoryError::OwnerWait(wait)),
        }
    }

    /// Zero `[address, address+len)` in the PHYSICAL backing, bypassing the
    /// guest-visible protection (`set_no_access` / a non-writable mapping).
    /// Used to scrub a reused anon region whose stale content must never reach
    /// the guest: a region just reclaimed from `munmap` (stage-1-invalidated) or
    /// mapped `PROT_NONE` has no write permission, so the permission-checked
    /// `write_bytes` deliberately faults and CANNOT scrub it — leaving the prior
    /// mapping's bytes to surface after a later `mprotect`. Default: the checked
    /// `write_bytes` (the in-memory backend models no protection, so it always
    /// writes); the HVF backend overrides this to write the host backing raw.
    fn zero_backing(&mut self, address: u64, len: usize) -> Result<(), MemoryError> {
        // Raw write: scrubbing a reused PROT_NONE / unmapped region must bypass
        // the gate (the checked path would EFAULT and leave stale bytes).
        // Streamed in fixed chunks so a large scrub allocates nothing.
        zero_range_chunked(address, len, |addr, bytes| {
            self.write_bytes_raw(addr, bytes)
        })
    }

    /// Complete backing maintenance for an exact pending owner retirement.
    /// Generic raw zeroing cannot manufacture this operation. Owner backends
    /// authenticate the request and incarnation before selecting physical bytes.
    fn zero_pending_backing(
        &mut self,
        _pending: carrick_el1_abi::ReservationRequest,
    ) -> Result<(), MemoryError> {
        Err(MemoryError::Unsupported)
    }

    /// Discard private anonymous backing while preserving the semantic mapping
    /// and its exact permissions. The caller holds current-MM mutation exclusion
    /// and has authenticated private-anonymous VMA provenance. `Ok(false)` means
    /// unsupported with no mutation; the caller uses authenticated zero_backing.
    /// `Ok(true)` guarantees fresh-zero future access with fork peers preserved.
    /// Any failure after translation publication begins is indeterminate and
    /// must fail stopped, never fall through to a scrub of uncertain ownership.
    fn discard_private_anonymous(
        &mut self,
        _address: u64,
        _len: usize,
    ) -> Result<bool, RepointPrivateError> {
        Ok(false)
    }

    /// Re-establish zero-filled anonymous backing for a reused mapping without
    /// changing its physical sharing contract. Identity-native backends may
    /// implement [`zero_backing`](Self::zero_backing) by replacing a hole with a
    /// host anonymous mapping; this typed seam prevents that replacement from
    /// silently choosing `MAP_PRIVATE` for a guest `MAP_SHARED` range. VMM and
    /// byte-backed implementations can use the default because their raw scrub
    /// does not replace the underlying mapping object.
    fn zero_anonymous_reuse(
        &mut self,
        address: u64,
        len: usize,
        _sharing: MappingSharing,
    ) -> Result<(), MemoryError> {
        self.zero_backing(address, len)
    }

    /// PERMISSION-CHECKED zeroing of a guest range, the counterpart to
    /// [`zero_backing`](Self::zero_backing): use this when the guest legitimately
    /// OWNS the bytes and a PROT_NONE / read-only overlap must EFAULT — e.g.
    /// `select`/`pselect` zeroing its fd-sets on timeout, an `mremap` clearing a
    /// reused destination, or io_uring ring init. Streams `ZERO_CHUNK` through
    /// the gated [`write_bytes`](Self::write_bytes) so a large clear allocates
    /// nothing; on the first faulting chunk it returns the error and stops,
    /// exactly as the single `write_bytes` it replaces. Do NOT override — override
    /// `write_bytes_raw` for a faster backing path.
    fn zero_guest_range(&mut self, address: u64, len: usize) -> Result<(), MemoryError> {
        zero_range_chunked(address, len, |addr, bytes| self.write_bytes(addr, bytes))
    }

    /// Whether every byte of `[address, address+length)` is currently guest-WRITABLE
    /// (used by signal delivery to detect an unwritable SA_ONSTACK alt-stack →
    /// Linux force_sigsegv). Returns `Err(wait)` when the exact-MM root is
    /// contended (`Busy`) so callers wait and re-probe instead of treating
    /// contention as unwritable. Default: `Ok(true)` (the in-memory backend
    /// models no protection).
    fn guest_range_is_writable(
        &self,
        _address: u64,
        _length: usize,
    ) -> Result<bool, carrick_el1_abi::PortalOwnerWait> {
        Ok(true)
    }

    /// Mark a guest range `PROT_NONE` (`no_access=true`) or accessible again
    /// (`false`). carrick backs the whole mmap arena with one accessible host
    /// region, so a `PROT_NONE` mmap is otherwise readable/writable on the
    /// syscall path — a guest passing such a buffer to a syscall must instead
    /// see EFAULT (LTP's `tst_get_bad_addr` mmaps a `PROT_NONE` page as a
    /// guaranteed-faulting address). The backend records these ranges and makes
    /// `read_bytes`/`write_bytes` fault on overlap, so every handler that maps a
    /// memory error to EFAULT gets it for free. Default: no-op (the in-memory
    /// backend and unit tests don't model protections).
    fn set_no_access(&mut self, _address: u64, _len: usize, _no_access: bool) {}

    /// A private-file page wholly beyond EOF must not retain EL1-private
    /// authority from prepared backing. Called after its guest protection is
    /// invalidated and before the BUS fault range becomes visible.
    fn mark_bus_fault(&mut self, _address: u64, _len: usize) -> Result<(), MemoryError> {
        Ok(())
    }

    /// Mark a guest range read-only for syscall writes (`no_write=true`) or clear
    /// it when the range becomes writable/unmapped. This is the host-side EFAULT
    /// counterpart to guest-visible page-table write protection: a syscall that
    /// writes into a `PROT_READ` buffer must fail with `EFAULT`, while reads from
    /// the same buffer remain allowed. Default: no-op for memory models that do
    /// not track read-only syscall buffers.
    fn set_no_write(&mut self, _address: u64, _len: usize, _no_write: bool) {}

    /// Mark a guest range as removed from the VMA set (`unmapped=true`) or
    /// clear that state on reuse. Real backends with protection metadata
    /// override this so fault delivery can distinguish post-`munmap`
    /// `SEGV_MAPERR` from mapped `PROT_NONE` `SEGV_ACCERR`. The fallback keeps
    /// the historical syscall-buffer EFAULT behavior for simple test models.
    fn set_unmapped(&mut self, address: u64, len: usize, unmapped: bool) {
        if unmapped {
            self.set_no_write(address, len, false);
        }
        self.set_no_access(address, len, unmapped);
    }

    /// Drop every host protection fact for `[address, address + len)` without
    /// marking it unmapped: the range's placement and permissions now belong
    /// to the MM's EL1 reservation root (a reconciled deferred return), which
    /// may place a new mapping there without the host. A host `unmapped` mark
    /// would outlive that placement and refuse every host copyout into it.
    fn return_to_root(&mut self, address: u64, len: usize) {
        // `set_unmapped(true)` clears every other fact; `false` then clears
        // the unmapped mark itself.
        self.set_unmapped(address, len, true);
        self.set_unmapped(address, len, false);
    }

    /// Drop the host protection facts for the pages of a live root-owned
    /// mapping `[address, address + len)` whose permissions the root and
    /// guest EL1 decide: pages with no terminal yet, or with an EL1-private
    /// terminal (which carries its own permissions). A guest-venue edit
    /// never updates the host registry, so a fact left there goes stale the
    /// moment EL1 edits the page. Pages whose terminal the host owns keep
    /// their facts (every edit of them reaches the host). The default (no
    /// page tables) treats every page as root-decided.
    fn release_root_facts(&mut self, address: u64, len: usize) {
        self.return_to_root(address, len);
    }

    /// Publish all permission metadata for one live mapping as a single state
    /// transition. Real shared-memory backends override this to keep sibling
    /// vCPUs from observing an accessible gap between separate updates.
    fn set_mapping_protection(
        &mut self,
        address: u64,
        len: usize,
        no_access: bool,
        no_write: bool,
    ) {
        self.set_no_access(address, len, no_access);
        self.set_no_write(address, len, no_write);
    }

    /// Publish whether a live mapping has private or mutable shared backing.
    ///
    /// The default is intentionally a no-op: VMM backends execute guest bytes
    /// directly and remain coherent with their own stage-1 mappings without a
    /// host translation cache. Native translation backends override this seam
    /// and use it to refuse persistent translations of every executable shared
    /// span. A caller must publish `Shared` only after the backing and requested
    /// host protection are installed successfully.
    fn set_mapping_sharing(&mut self, _address: u64, _len: usize, _sharing: MappingSharing) {}

    /// Atomically publish protection plus backing sharing for a replacement
    /// mapping where the backend has a unified metadata registry. The default
    /// preserves existing VMM behavior while still invoking the typed sharing
    /// seam. Native identity memory overrides this to use one protection-lock
    /// transition after successful host backing/protection.
    fn set_mapping_protection_and_sharing(
        &mut self,
        address: u64,
        len: usize,
        no_access: bool,
        no_write: bool,
        sharing: MappingSharing,
    ) {
        self.set_mapping_protection(address, len, no_access, no_write);
        self.set_mapping_sharing(address, len, sharing);
    }

    /// Change the guest-VISIBLE protection of `[address, address+len)` by
    /// editing the EL1 stage-1 page descriptors and flushing the stage-1 TLB,
    /// so a guest access that violates `prot` faults during EL0 execution
    /// (delivered as SIGSEGV) — not only on host-side `read_bytes` checks.
    /// `prot` is the Linux PROT mask (0 = PROT_NONE). Default: no-op (the
    /// in-memory backend has no stage-1 tables; it relies on `set_no_access`).
    fn protect_range(&mut self, _address: u64, _len: usize, _prot: u64) -> Result<(), MemoryError> {
        Ok(())
    }

    /// Claim `[address, address+len)`, private anonymous memory about to be
    /// mapped, before the bytes under it go.
    fn claim_untouched(&mut self, address: u64, len: usize) -> UntouchedClaim {
        UntouchedClaim::unrecorded(address, len)
    }

    /// Hide the claimed range now that its old bytes are gone. Like
    /// [`Self::protect_range`] with `PROT_NONE`, and the backend may record
    /// the pages untouched unless a host store reached them since the claim,
    /// so that a fork child need not inherit them.
    /// `owner_reserved`: publish as [`Self::protect_owner_reserved_range`].
    fn hide_untouched_private_range(
        &mut self,
        claim: UntouchedClaim,
        owner_reserved: bool,
    ) -> Result<(), MemoryError> {
        if owner_reserved {
            return self.protect_owner_reserved_range(claim.address(), claim.len(), 0);
        }
        self.protect_range(claim.address(), claim.len(), 0)
    }

    /// A guest `mprotect`: [`Self::protect_range`] over memory that stays the
    /// same mapping's. Pages recorded as untouched stay so while inaccessible.
    /// `owner_reserved`: publish as [`Self::protect_owner_reserved_range`].
    fn reprotect_range(
        &mut self,
        address: u64,
        len: usize,
        prot: u64,
        owner_reserved: bool,
    ) -> Result<(), MemoryError> {
        if owner_reserved {
            return self.protect_owner_reserved_range(address, len, prot);
        }
        self.protect_range(address, len, prot)
    }

    /// Publish a protection edit already admitted by the exact anonymous
    /// reservation owner. Hidden pages remain unbacked; the owner supplies
    /// them on first touch. Other backends use their ordinary protection path.
    fn protect_owner_reserved_range(
        &mut self,
        address: u64,
        len: usize,
        prot: u64,
    ) -> Result<(), MemoryError> {
        self.protect_range(address, len, prot)
    }

    /// Bind the pristine backing authority of this exact MM. Copied MMs must
    /// receive a fork-private state before guest execution; shared MMs share it.
    fn bind_deferred_anonymous_state(&mut self, _state: std::sync::Arc<DeferredAnonymousState>) {}

    /// Whether private anonymous mappings can start with no physical backing
    /// and be populated through the runtime's first-touch fault plan. Other
    /// backends keep eager protection publication. MAP_POPULATE and locked
    /// mappings must not use this capability. An opting-in backend must also
    /// support kernel copyin/copyout and authenticated foreign reads before a
    /// guest first touch, preserve exact VMA permissions, and materialize only
    /// the faulted range without replacing live neighboring pages. Missing
    /// translations alone never authorize reading zeros.
    fn supports_lazy_anonymous_mmap(&self) -> bool {
        false
    }

    /// Whether this backend materializes outside-layout anonymous root
    /// reservations (`!in_arena && !in_heap`, at any canonical 48-bit user VA,
    /// low or high) lazily on first touch through its alias arena rather than
    /// via an eager `MapHostAlias` snapshot (#3294, #4118).
    ///
    /// Backends opting in must retire prior stage-1 leaves and stage-2 aliases
    /// in `unmap_range` / `discard_private_anonymous`, leave unbacked gaps
    /// unmapped in `protect_owner_reserved_range`, and materialize touched
    /// pages in `protect_range` and authenticated host reads/writes.
    fn supports_lazy_external_anonymous_mmap(&self) -> bool {
        false
    }

    /// Whether an accepted private mapping of an immutable file can retain only
    /// its semantic file-view recipe until the first permitted access. Mmap
    /// itself publishes an invalid stage-1 reservation; the backend's MM-owned
    /// fault transaction later installs the private view. Backends must preserve
    /// fork, partial-unmap and first-write COW semantics before opting in.
    fn supports_lazy_private_file_mmap(&self) -> bool {
        false
    }

    /// Whether this backend can safely publish executable protection changes
    /// while sibling guest threads remain live. Backends default to the
    /// conservative answer; translation-backed execution can opt in when
    /// executable guest bytes are never run directly.
    fn supports_concurrent_exec_protection(&self) -> bool {
        false
    }

    /// Make `[address, address+len)` unmapped in stage-1 (faults until reused),
    /// for guest `munmap`. Default: no-op.
    fn unmap_range(&mut self, _address: u64, _len: usize) -> Result<(), MemoryError> {
        Ok(())
    }

    /// Retire physical mappings before committing a semantic replacement.
    /// A backend may report `Clean` only if every predecessor translation and
    /// backing remains intact. Untyped unmap errors prove no such guarantee.
    fn retire_mapping(
        &mut self,
        address: GuestVa,
        len: usize,
    ) -> Result<(), MappingRetirementError> {
        self.unmap_range(address.raw(), len)
            .map_err(MappingRetirementError::Indeterminate)
    }

    /// `munmap` of a high-VA alias mapping: like `unmap_range`, but the HVF
    /// backend ALSO reclaims the now-empty per-alias stage-1 sub-table back to
    /// the spare pool (a high-VA alias is torn down completely, vs the low-VA
    /// arena whose pages are reused in place). Default: same as `unmap_range`
    /// (the in-memory backend has no sub-table pool to leak).
    fn unmap_alias_range(&mut self, address: u64, len: usize) -> Result<(), MemoryError> {
        self.unmap_range(address, len)
    }

    /// Repoint guest VA `[va, va+len)` to a slot in the boot-mapped PRIVATE
    /// overlay aperture (`overlay_ipa`, identity IPA==VA), seeding the slot with
    /// the exact `len`-byte `content` snapshot first. Used for file-backed or
    /// anonymous `MAP_FIXED|MAP_PRIVATE` over a shared-aperture VA: after this,
    /// the guest's stores to `va` hit the per-process materialized overlay, not
    /// the shared backing. Implementations must classify a failure as
    /// [`RepointPrivateError::Clean`] only when the old guest-visible translation
    /// is certainly intact. Any error after live page-table/host-mapping
    /// publication begins is [`RepointPrivateError::Indeterminate`]; the caller
    /// will fail stopped without recycling the candidate. The caller publishes
    /// Private sharing and executable eligibility only after success. The repoint is a stage-1
    /// page-table edit + TLB flush only — the overlay window was `hv_vm_map`'d at
    /// boot, so no post-vCPU stage-2 mutation happens. Identity-native backends
    /// instead perform an exact anonymous MAP_PRIVATE replacement at `va`.
    /// Default: no-op (the in-memory backend and unit tests have no stage-1
    /// tables and don't model the overlay).
    fn repoint_private(
        &mut self,
        _va: u64,
        _overlay_ipa: u64,
        _len: usize,
        _content: &[u8],
    ) -> Result<(), RepointPrivateError> {
        Ok(())
    }

    /// Repoint guest VA `[va, va+len)` to target stage-1 output IPA `target_ipa`.
    /// Used for `MREMAP_FIXED` moves of pages within an existing shared extent:
    /// the destination leaf is repointed to the existing extent's IPA for that
    /// file offset without minting a new host mmap or stage-2 mapping. The
    /// destination leaves carry exactly the moved mapping's Linux `prot`.
    fn repoint_shared_leaf(
        &mut self,
        _va: u64,
        _target_ipa: u64,
        _len: usize,
        _prot: u64,
    ) -> Result<(), MemoryError> {
        Ok(())
    }

    /// Translate guest VA `va` to its stage-1 physical address (IPA), if translated.
    /// Default: `None` (identity or untranslated memory).
    fn translate_va(&self, _va: u64) -> Option<u64> {
        None
    }

    /// Restore `[va, va+len)` to the boot shared aperture's identity backing
    /// after a private overlay was unmapped. This is distinct from
    /// `protect_range`: protection edits must preserve an existing non-identity
    /// output address, so making an invalid stale overlay leaf valid would
    /// otherwise resurrect private storage as a shared mapping. Backends without
    /// stage-1 translation keep the default no-op.
    fn restore_shared_identity(&mut self, _va: u64, _len: usize) -> Result<(), MemoryError> {
        Ok(())
    }

    /// Back `[address,address+len)` with a file view of `host_fd` at `offset`,
    /// avoiding the eager zero buffer, `pread`, and guest copy. Immutable lower
    /// files may use a host-private snapshot. Mutable files need a live shared
    /// host view plus backend-owned guest-page COW so clean pages observe later
    /// file writes while guest stores remain private. `Ok(true)` means backing
    /// is installed; the caller then publishes protection, sharing, and the
    /// beyond-EOF `BUS_ADRERR` tail. Errors degrade to the eager fallback rather
    /// than becoming guest-visible mmap errors.
    fn map_private_file_backed(
        &mut self,
        _address: u64,
        _len: usize,
        _host_fd: std::os::fd::BorrowedFd<'_>,
        _offset: u64,
        _source: PrivateFileSource,
    ) -> Result<bool, MemoryError> {
        Ok(false)
    }

    /// Retain an immutable private file-view recipe without publishing physical
    /// backing. Called only when `supports_lazy_private_file_mmap` is true and
    /// the map is neither populated nor locked. A fixed mapping is eligible
    /// only after EL1 owner admission; its first permitted access must use
    /// the owner's retained-source transaction.
    fn defer_private_file_backed(
        &mut self,
        _address: u64,
        _len: usize,
        _host_fd: std::os::fd::BorrowedFd<'_>,
        _offset: u64,
        _source: PrivateFileSource,
    ) -> Result<bool, MemoryError> {
        Ok(false)
    }

    /// Optional live residency vector for a backend whose guest pages are
    /// directly queryable at host level. One byte per guest page, with bit 0
    /// matching Linux `mincore(2)`. Translation/page-table backends return
    /// `None` and let the dispatcher use its portable residency metadata.
    fn resident_pages(
        &self,
        _start: GuestVa,
        _page_count: u64,
        _page_size: u64,
    ) -> Option<Vec<u8>> {
        None
    }

    /// Fork-coherent host location for the guest futex word at `guest_addr`, but
    /// ONLY when it lies in a guest `MAP_SHARED` region. Returns `None` for
    /// private/anon guest memory, which stays in-process via the parking-lot
    /// table. Default: `None`.
    fn shared_futex_location(&self, _guest_addr: u64) -> Option<SharedFutexLocation> {
        None
    }

    /// Admitted zero-copy SOURCE for a host call that reads a CONTIGUOUS guest
    /// range straight out of guest memory (send/write/pwritev). Returns `None`
    /// when zero-copy is not applicable (multi-region, unmapped, PROT_NONE, or
    /// the backing could not be retained); the caller MUST then fall back to
    /// `read_bytes`/`read_into`, whose copy is retained the same way.
    ///
    /// The returned [`HostRead`] is the only way to obtain the host pointer and
    /// it retains the exact backing owner (owner, host VA and generation) until
    /// it drops: a sibling's `munmap`/`MAP_FIXED`/`mremap` or a COW repoint
    /// retires the frame only after the host call ends, so the host can never
    /// read a recycled frame that another address space now owns. Hold it
    /// across the whole host call. A concurrent guest write to those bytes is a
    /// guest race (matches Linux) and tolerated.
    fn host_read(&self, _address: u64, _len: usize) -> Option<HostRead> {
        None
    }
    /// Host pointer for a CONTIGUOUS, guest-writable range usable as a
    /// zero-copy DESTINATION (recv/read straight into guest memory), or `None`
    /// (multi-region, unmapped, read-only); the caller then uses
    /// `write_bytes`. The pointer is a request, not a grant: dereference it only
    /// inside a [`HostWriteGuard`] built from it, which re-validates and retains
    /// the exact backing.
    fn host_ptr_for_write(&mut self, _address: u64, _len: usize) -> Option<*mut u8> {
        None
    }

    /// Retain and admit the exact raw destinations passed to one host syscall.
    /// Backends authenticate both the guest range and selected host address;
    /// stale pointers must fail before the host syscall can consume input.
    /// Callers must use [`HostWriteGuard`]. Finish must undo partial admission
    /// too: the guard calls it on error and unwind from begin.
    fn begin_host_write(&mut self, _ranges: &[HostWriteRange]) -> Result<(), MemoryError> {
        Ok(())
    }
    fn finish_host_write(&mut self, _ranges: &[HostWriteRange]) {}

    /// The vCPU executing this syscall, lent for a host-driven EL1 descriptor
    /// drain of ANOTHER address space ([`CallerEl1Call`]). `None` when this
    /// memory is not backed by a live vCPU with an EL1 slot; guest-owned
    /// foreign publication then refuses before any mutation.
    fn caller_el1_call(&mut self) -> Option<&mut dyn CallerEl1Call> {
        None
    }
}

/// The calling vCPU, borrowed for one host-driven EL1 descriptor drain of an
/// exact other address space while the host holds that space's page-table
/// pause. Lent only through the syscall's own memory borrow, never retained.
pub trait CallerEl1Call {
    /// This vCPU's EL1 slot: its descriptor-slot search starts here and EL1
    /// runs the call on this slot's stack.
    fn slot(&self) -> Option<usize>;

    /// Run EL1's host-driven descriptor drain for `mm_key` on this vCPU with
    /// TTBR0_EL1 = `ttbr0` (the target's root and ASID) installed for exactly
    /// the call, so EL1's copy window and ASID maintenance address the target.
    /// `admission` is armed before the TTBR0 is installed; the vCPU's own
    /// TTBR0 is restored before returning. Returns EL1's answer word (applied
    /// count, plus the blocked bit).
    fn drain_foreign(
        &mut self,
        mm_key: u64,
        ttbr0: u64,
        admission: &mut dyn BorrowedTtbr0Admission,
    ) -> Result<u64, String>;
}

/// Admission of the target address space's ASID generation for vCPUs that
/// borrow its TTBR0 without running it, minted by the owner of ASID
/// residency. While it lives the generation cannot finish retirement; once
/// armed, the generation's retirement owes (and waits to issue) a broadcast
/// invalidation that reaches every vCPU that borrowed it.
pub trait BorrowedTtbr0Admission: Send {
    /// Record that a vCPU may now cache this generation's translations.
    /// Called before the TTBR0 is installed; idempotent.
    fn arm(&mut self) -> Result<(), String>;
}

/// Marker trait for guest memory views that genuinely represent the currently
/// executing task's address space.
///
/// Deliberately has no blanket implementation for all [`GuestMemory`] types.
/// Concrete production engines, wrappers whose inner memory is `CurrentMmMemory`,
/// and test doubles that represent the current address space implement this
/// explicitly.
pub trait CurrentMmMemory: GuestMemory {}

/// Backend retention behind a [`HostRead`]: whatever keeps the exact guest
/// backing alive and un-recycled. [`HostRead`] calls [`Self::release`] exactly
/// once, when it drops. Backends can usually coerce an `Arc` they already
/// hold, so admitting a read allocates nothing.
pub trait HostReadRetention: Send + Sync {
    fn release(&self);
}

/// An admitted zero-copy source: `len` bytes of guest memory at a host pointer
/// whose backing the issuing backend retains until this value drops. Obtained
/// only from [`GuestMemory::host_read`]; it is deliberately not `Send` and not
/// a slice, so its bytes are never viewed as a Rust reference (other vCPUs may
/// write them concurrently).
pub struct HostRead {
    guest: GuestVa,
    host: *const u8,
    len: usize,
    retention: Option<std::sync::Arc<dyn HostReadRetention>>,
}

impl HostRead {
    /// Backend constructor. `retention` must keep `[host, host+len)` mapped
    /// and owned by `guest`'s address space until it is released. `None` is
    /// only for backends whose backing is never unmapped or recycled while the
    /// guest memory value lives (in-process test memories, VM-control
    /// apertures).
    ///
    /// # Safety
    /// `host` must be valid for reads of `len` bytes until the returned value
    /// drops.
    pub unsafe fn retained(
        guest: GuestVa,
        host: *const u8,
        len: usize,
        retention: Option<std::sync::Arc<dyn HostReadRetention>>,
    ) -> Self {
        Self {
            guest,
            host,
            len,
            retention,
        }
    }

    pub fn guest(&self) -> GuestVa {
        self.guest
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The host pointer, for passing straight to a host call (or a raw copy)
    /// while `self` is alive. Never build a Rust reference over it.
    pub fn as_ptr(&self) -> *const u8 {
        self.host
    }

    /// Raw copy of the retained bytes into private host memory.
    ///
    /// Copies `min(dst.len(), self.len())` bytes and returns that count.
    pub fn copy_into(&self, dst: &mut [u8]) -> usize {
        let len = dst.len().min(self.len);
        // SAFETY: `retained`'s contract keeps `[host, host+len)` readable while
        // `self` lives; `dst` is private and cannot overlap guest memory.
        unsafe { std::ptr::copy_nonoverlapping(self.host, dst.as_mut_ptr(), len) };
        len
    }
}

impl Drop for HostRead {
    fn drop(&mut self) {
        if let Some(retention) = self.retention.take() {
            retention.release();
        }
    }
}

impl std::fmt::Debug for HostRead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostRead")
            .field("guest", &self.guest)
            .field("len", &self.len)
            .field("retained", &self.retention.is_some())
            .finish()
    }
}

/// One already-resolved zero-copy destination. This is a request, not a grant;
/// constructing it does not authorize a write or retain its backing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostWriteRange {
    pub guest: GuestVa,
    pub len: usize,
    pub host: HostVa,
}

/// Panic-safe lifetime bracket for a host syscall that may write through raw
/// guest-memory pointers. Construction marks every exposed range in progress;
/// Drop always closes the bracket, including `?`, early return, and unwind paths.
pub struct HostWriteGuard<'a, M: GuestMemory + ?Sized> {
    memory: &'a mut M,
    ranges: &'a [HostWriteRange],
}

impl<'a, M: GuestMemory + ?Sized> HostWriteGuard<'a, M> {
    pub fn new(memory: &'a mut M, ranges: &'a [HostWriteRange]) -> Result<Self, MemoryError> {
        let guard = Self { memory, ranges };
        guard.memory.begin_host_write(ranges)?;
        Ok(guard)
    }
}

impl<M: GuestMemory + ?Sized> Drop for HostWriteGuard<'_, M> {
    fn drop(&mut self) {
        self.memory.finish_host_write(self.ranges);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, ::thiserror::Error)]
pub enum MemoryError {
    #[error("owner memory incarnation retired: {0:?}")]
    OwnerRetired(carrick_el1_abi::El1MmHandle),
    #[error("owner read retains completed progress: {0:?}")]
    ReadSuspended(Box<MemoryReadSuspension>),
    #[error("physical memory preparation awaits retained code readers")]
    Physical(OwnedMemoryWait),
    #[error("owner memory wait: {0:?}")]
    OwnerWait(carrick_el1_abi::PortalOwnerWait),
    #[error("owner memory supply: {0:?}")]
    Supply(Box<MemorySupplyRequest>),

    #[error("guest memory read is out of bounds at 0x{address:x} for {length} bytes")]
    OutOfBounds { address: u64, length: usize },
    /// The backend can't service a real shared file-backed mapping (e.g.
    /// the non-HVF AddressSpace/LinearMemory used in unit tests). Callers
    /// fall back to the private-snapshot mmap path.
    #[error("operation unsupported by this guest-memory backend")]
    Unsupported,
    /// A host-side mapping operation (mmap/hv_vm_map/...) failed.
    #[error("host mapping operation failed: {0}")]
    HostMap(String),
    /// Host metadata allocation refused during page table edit/publication.
    #[error("metadata allocation refused")]
    MetadataAllocation,
}

#[cfg(test)]
mod zero_tests {
    use super::*;
    use crate::protections::MemoryProtections;

    /// Minimal Vec-backed [`GuestMemory`] for exercising the zero helpers without
    /// a hypervisor: `write_bytes_raw`/`read_bytes_raw` hit a flat buffer, and the
    /// `protections()` gate is honoured by the trait's default `write_bytes`.
    struct MockMem {
        buf: Vec<u8>,
        prot: MemoryProtections,
    }

    impl MockMem {
        fn new(len: usize, fill: u8) -> Self {
            Self {
                buf: vec![fill; len],
                prot: MemoryProtections::default(),
            }
        }
    }

    impl GuestMemory for MockMem {
        fn protections(&self) -> Option<LegacyProtectionRead<'_>> {
            Some(LegacyProtectionRead::borrowed(&self.prot))
        }
        fn read_bytes_raw(&self, address: u64, length: usize) -> Result<Vec<u8>, MemoryError> {
            let a = address as usize;
            self.buf
                .get(a..a + length)
                .map(<[u8]>::to_vec)
                .ok_or(MemoryError::OutOfBounds { address, length })
        }
        fn write_bytes_raw(&mut self, address: u64, bytes: &[u8]) -> Result<(), MemoryError> {
            let a = address as usize;
            match self.buf.get_mut(a..a + bytes.len()) {
                Some(slot) => {
                    slot.copy_from_slice(bytes);
                    Ok(())
                }
                None => Err(MemoryError::OutOfBounds {
                    address,
                    length: bytes.len(),
                }),
            }
        }
    }

    #[test]
    fn zero_range_chunked_streams_contiguous_chunks_without_full_alloc() {
        // 2 full chunks + a partial: proves the helper never hands the writer a
        // slice larger than ZERO_CHUNK (no len-sized temp), the slices are all
        // zero, and together they cover [base, base+len) exactly once, contiguously.
        let len = ZERO_CHUNK.len() * 2 + 1234;
        let base = 0x4000u64;
        let mut chunks: Vec<(u64, usize)> = Vec::new();
        let mut all_zero = true;
        zero_range_chunked(base, len, |addr, bytes| {
            all_zero &= bytes.iter().all(|&b| b == 0);
            assert!(bytes.len() <= ZERO_CHUNK.len(), "chunk exceeds ZERO_CHUNK");
            chunks.push((addr, bytes.len()));
            Ok(())
        })
        .expect("chunked zero succeeds");
        assert!(all_zero, "every chunk is zero bytes");
        assert_eq!(chunks.len(), 3, "two full chunks + remainder");
        let mut cursor = base;
        let mut total = 0usize;
        for (addr, n) in &chunks {
            assert_eq!(*addr, cursor, "chunks are contiguous, no gaps/overlap");
            cursor += *n as u64;
            total += *n;
        }
        assert_eq!(total, len, "covers the whole range");
    }

    #[test]
    fn zero_range_chunked_zero_len_never_calls_writer() {
        let mut calls = 0u32;
        zero_range_chunked(0x1000, 0, |_, _| {
            calls += 1;
            Ok(())
        })
        .expect("zero-length is a no-op Ok");
        assert_eq!(calls, 0, "no writer call for an empty range");
    }

    #[test]
    fn zero_range_chunked_propagates_writer_error() {
        let err = zero_range_chunked(0x1000, 10, |_, _| {
            Err(MemoryError::OutOfBounds {
                address: 0x1000,
                length: 10,
            })
        })
        .unwrap_err();
        assert!(matches!(err, MemoryError::OutOfBounds { .. }));
    }

    #[test]
    fn zero_guest_range_zeros_a_writable_range_across_chunks() {
        let len = ZERO_CHUNK.len() + 7;
        let mut mem = MockMem::new(0x2000 + len, 0xAB);
        mem.zero_guest_range(0x2000, len)
            .expect("zero a writable range");
        assert!(
            mem.buf[0x2000..0x2000 + len].iter().all(|&b| b == 0),
            "target range zeroed"
        );
        assert!(
            mem.buf[..0x2000].iter().all(|&b| b == 0xAB),
            "bytes before the range are untouched"
        );
    }

    #[test]
    fn zero_guest_range_faults_on_prot_none_and_scrubs_nothing() {
        // The permission-checked path: a range overlapping a PROT_NONE window must
        // EFAULT and write nothing — identical to the single `write_bytes` it replaces.
        let mut mem = MockMem::new(0x100, 0xAB);
        mem.prot.set_no_access(0x40, 0x20, true);
        let err = mem.zero_guest_range(0x30, 0x40).unwrap_err();
        assert!(matches!(err, MemoryError::OutOfBounds { .. }));
        assert!(
            mem.buf[0x30..0x70].iter().all(|&b| b == 0xAB),
            "no bytes scrubbed when the gate faults"
        );
    }

    #[test]
    fn zero_backing_bypasses_the_prot_none_gate() {
        // zero_backing is the deliberate BYPASS — scrubbing a reused PROT_NONE /
        // unmapped region is its entire purpose, so it must succeed where
        // zero_guest_range faults.
        let mut mem = MockMem::new(0x100, 0xAB);
        mem.prot.set_no_access(0x40, 0x20, true);
        mem.zero_backing(0x30, 0x40)
            .expect("backing scrub ignores the gate");
        assert!(
            mem.buf[0x30..0x70].iter().all(|&b| b == 0),
            "the protected range is scrubbed"
        );
    }

    #[test]
    fn zero_backing_scrubs_across_multiple_chunks() {
        let len = ZERO_CHUNK.len() * 2 + 1;
        let mut mem = MockMem::new(len, 0xCD);
        mem.zero_backing(0, len).expect("multi-chunk scrub");
        assert!(mem.buf.iter().all(|&b| b == 0), "whole region scrubbed");
    }

    #[repr(C)]
    #[derive(
        Debug,
        Clone,
        Copy,
        PartialEq,
        Eq,
        zerocopy::FromBytes,
        zerocopy::IntoBytes,
        zerocopy::Immutable,
    )]
    struct PaddingFreeRecord {
        magic: u64,
        flags: u32,
        tag: u32,
    }

    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, zerocopy::FromBytes)]
    struct PaddedRecord {
        kind: u8,
        value: u64,
    }

    #[repr(C)]
    #[derive(
        Debug,
        Clone,
        Copy,
        PartialEq,
        Eq,
        zerocopy::FromBytes,
        zerocopy::IntoBytes,
        zerocopy::Immutable,
    )]
    struct LargeRecord {
        head: u64,
        body: [u64; 36],
        tail: u64,
    }

    /// GuestMemory venue that overrides `read_into_raw` directly (matching the
    /// HVF/native fast path) and asserts `dst` is already zero-initialized.
    struct DirectReadIntoMem {
        buf: Vec<u8>,
        prot: MemoryProtections,
    }

    impl GuestMemory for DirectReadIntoMem {
        fn protections(&self) -> Option<LegacyProtectionRead<'_>> {
            Some(LegacyProtectionRead::borrowed(&self.prot))
        }
        fn read_bytes_raw(&self, address: u64, length: usize) -> Result<Vec<u8>, MemoryError> {
            let a = address as usize;
            self.buf
                .get(a..a + length)
                .map(<[u8]>::to_vec)
                .ok_or(MemoryError::OutOfBounds { address, length })
        }
        fn read_into_raw(&self, address: u64, dst: &mut [u8]) -> Result<(), MemoryError> {
            assert!(
                dst.iter().all(|&b| b == 0),
                "read_into_raw must receive an initialized zeroed slice"
            );
            let a = address as usize;
            let src = self
                .buf
                .get(a..a + dst.len())
                .ok_or(MemoryError::OutOfBounds {
                    address,
                    length: dst.len(),
                })?;
            dst.copy_from_slice(src);
            Ok(())
        }
        fn write_bytes_raw(&mut self, address: u64, bytes: &[u8]) -> Result<(), MemoryError> {
            let a = address as usize;
            match self.buf.get_mut(a..a + bytes.len()) {
                Some(slot) => {
                    slot.copy_from_slice(bytes);
                    Ok(())
                }
                None => Err(MemoryError::OutOfBounds {
                    address,
                    length: bytes.len(),
                }),
            }
        }
    }

    #[test]
    fn read_struct_and_va_decode_padding_free_and_padded_records_across_venues() {
        let expected = PaddingFreeRecord {
            magic: 0xDEAD_BEEF_CAFE_BABEu64,
            flags: 0x8000_00A5u32,
            tag: 0xF00D_1234u32,
        };
        let large = LargeRecord {
            head: 0x9123_4567_89AB_CDEFu64,
            body: [0xA5A5_5A5A_1122_3344u64; 36],
            tail: 0x8000_0000_0000_0001u64,
        };

        // Venue 1: default read_into_raw (read_bytes_raw + copy)
        let mut default_mem = MockMem::new(0x400, 0x55);
        default_mem
            .write_struct(0x20, &expected)
            .expect("write small record");
        default_mem
            .write_struct(0x80, &large)
            .expect("write large record");
        let mut padded_bytes = [0xCCu8; core::mem::size_of::<PaddedRecord>()];
        padded_bytes[0] = 0x81;
        padded_bytes[8..16].copy_from_slice(&0xFEDC_BA98_7654_3210u64.to_ne_bytes());
        default_mem
            .write_bytes(0x40, &padded_bytes)
            .expect("write padded record");

        assert_eq!(
            default_mem
                .read_struct::<PaddingFreeRecord>(0x20)
                .expect("read_struct small"),
            expected
        );
        assert_eq!(
            default_mem
                .read_struct_va::<PaddingFreeRecord>(GuestVa::new(0x20))
                .expect("read_struct_va small"),
            expected
        );
        let padded: PaddedRecord = default_mem.read_struct(0x40).expect("read padded struct");
        assert_eq!(padded.kind, 0x81);
        assert_eq!(padded.value, 0xFEDC_BA98_7654_3210u64);
        assert_eq!(
            default_mem
                .read_struct::<LargeRecord>(0x80)
                .expect("read_struct large"),
            large
        );
        // Negative witness: PROT_NONE range refuses with OutOfBounds.
        default_mem.prot.set_no_access(0x20, 0x10, true);
        assert!(matches!(
            default_mem.read_struct_va::<PaddingFreeRecord>(GuestVa::new(0x20)),
            Err(MemoryError::OutOfBounds {
                address: 0x20,
                length: 16
            })
        ));

        // Venue 2: direct read_into_raw override (HVF/native fast path)
        let mut direct_mem = DirectReadIntoMem {
            buf: vec![0x55; 0x400],
            prot: MemoryProtections::default(),
        };
        direct_mem
            .write_struct_va(GuestVa::new(0x20), &expected)
            .expect("write small record on direct venue");
        direct_mem
            .write_struct_va(GuestVa::new(0x80), &large)
            .expect("write large record on direct venue");
        assert_eq!(
            direct_mem
                .read_struct::<PaddingFreeRecord>(0x20)
                .expect("direct read_struct small"),
            expected
        );
        assert_eq!(
            direct_mem
                .read_struct_va::<LargeRecord>(GuestVa::new(0x80))
                .expect("direct read_struct_va large"),
            large
        );
    }

    #[test]
    fn read_bytes_prefix_paged_stops_at_fault_and_propagates_non_oob_errors() {
        struct PagedMem {
            buf: Vec<u8>,
            prot: MemoryProtections,
            suspend_at: Option<u64>,
        }
        impl GuestMemory for PagedMem {
            fn protections(&self) -> Option<LegacyProtectionRead<'_>> {
                Some(LegacyProtectionRead::borrowed(&self.prot))
            }
            fn read_bytes_raw(&self, address: u64, length: usize) -> Result<Vec<u8>, MemoryError> {
                if self.suspend_at.is_some_and(|bad| {
                    address <= bad && address.saturating_add(length as u64) > bad
                }) {
                    return Err(MemoryError::HostMap("injected non-oob".into()));
                }
                let start = usize::try_from(address)
                    .map_err(|_| MemoryError::OutOfBounds { address, length })?;
                let end = start
                    .checked_add(length)
                    .ok_or(MemoryError::OutOfBounds { address, length })?;
                let slice = self
                    .buf
                    .get(start..end)
                    .ok_or(MemoryError::OutOfBounds { address, length })?;
                Ok(slice.to_vec())
            }
            fn write_bytes_raw(&mut self, _: u64, _: &[u8]) -> Result<(), MemoryError> {
                Ok(())
            }
        }

        let mut mem = PagedMem {
            buf: vec![b'A'; 4096],
            prot: MemoryProtections::default(),
            suspend_at: None,
        };
        mem.buf.extend(vec![b'B'; 4096]);
        mem.prot.set_unmapped(4096, 4096, true);

        // Zero-length never touches memory.
        assert_eq!(read_bytes_prefix_paged(&mem, 4096, 0).unwrap(), b"");
        // [RW][unmapped]+3 returns exact 4093-byte prefix.
        let prefix = read_bytes_prefix_paged(&mem, 3, 4093 + 64).unwrap();
        assert_eq!(prefix.len(), 4093);
        assert!(prefix.iter().all(|&b| b == b'A'));
        // First byte unmapped returns OutOfBounds verbatim.
        assert!(matches!(
            read_bytes_prefix_paged(&mem, 4096, 64),
            Err(MemoryError::OutOfBounds {
                address: 4096,
                length: 64
            })
        ));
        // Non-OutOfBounds errors after a readable prefix propagate instead of
        // becoming a silent short read.
        mem.prot.set_unmapped(4096, 4096, false);
        mem.suspend_at = Some(4096);
        assert!(matches!(
            read_bytes_prefix_paged(&mem, 3, 4093 + 64),
            Err(MemoryError::HostMap(_))
        ));
    }

    #[test]
    fn read_bytes_prefix_paged_whole_range_first_and_never_returns_partial_continuation() {
        use std::cell::RefCell;

        #[derive(Debug)]
        struct RangeReceipt {
            address: u64,
            length: usize,
        }

        struct OwnerLikeMem {
            buf: Vec<u8>,
            calls: RefCell<Vec<(u64, usize)>>,
            whole_range_result: RefCell<Option<Result<Vec<u8>, MemoryError>>>,
            suspend_page: RefCell<Option<u64>>,
            unmapped_page: Option<u64>,
        }

        fn make_suspension(address: u64, length: usize) -> MemoryError {
            let handle = unsafe {
                carrick_el1_abi::El1MmHandle::from_admitted_owner(
                    core::num::NonZeroU64::new(1).unwrap(),
                    carrick_el1_abi::ReservationMm::new(2).unwrap(),
                    core::num::NonZeroU64::new(3).unwrap(),
                )
            };
            let wait = unsafe {
                carrick_el1_abi::PortalOwnerWait::from_owner(
                    handle,
                    carrick_el1_abi::PortalWaitCause::Editor,
                    7,
                )
            };
            MemoryError::ReadSuspended(Box::new(MemoryReadSuspension {
                wait: MemoryReadWait::Owner(wait),
                continuation: OwnedReadContinuation::new(RangeReceipt { address, length }),
            }))
        }

        impl GuestMemory for OwnerLikeMem {
            fn read_bytes_raw(&self, address: u64, length: usize) -> Result<Vec<u8>, MemoryError> {
                self.calls.borrow_mut().push((address, length));
                if length > 4096
                    && let Some(res) = self.whole_range_result.borrow_mut().take()
                {
                    return res;
                }
                if self.suspend_page.borrow().as_ref() == Some(&address) {
                    return Err(make_suspension(address, length));
                }
                if let Some(bad) = self.unmapped_page
                    && address <= bad
                    && address.saturating_add(length as u64) > bad
                {
                    return Err(MemoryError::OutOfBounds { address, length });
                }
                let start = address as usize;
                self.buf
                    .get(start..start + length)
                    .map(|s| s.to_vec())
                    .ok_or(MemoryError::OutOfBounds { address, length })
            }
            fn write_bytes_raw(&mut self, _: u64, _: &[u8]) -> Result<(), MemoryError> {
                unreachable!()
            }
        }

        let mut buf = vec![b'A'; 4096];
        buf.extend(vec![b'B'; 4096]);

        // 1. Whole-range suspension propagates directly with full-range continuation.
        let mem = OwnerLikeMem {
            buf: buf.clone(),
            calls: RefCell::new(Vec::new()),
            whole_range_result: RefCell::new(Some(Err(make_suspension(3, 4093 + 64)))),
            suspend_page: RefCell::new(Some(4096)),
            unmapped_page: None,
        };
        let err = read_bytes_prefix_paged(&mem, 3, 4093 + 64).unwrap_err();
        let MemoryError::ReadSuspended(suspension) = err else {
            panic!("expected ReadSuspended, got {err:?}");
        };
        let receipt = suspension.continuation.take::<RangeReceipt>().unwrap();
        assert_eq!((receipt.address, receipt.length), (3, 4093 + 64));
        assert_eq!(mem.calls.borrow().as_slice(), &[(3, 4093 + 64)]);

        // 2. Whole-range OutOfBounds falls back to paging; if page 1 races into
        //    ReadSuspended, return the readable page-0 prefix instead of a
        //    page-1-only continuation or dropping page 0.
        let mem = OwnerLikeMem {
            buf: buf.clone(),
            calls: RefCell::new(Vec::new()),
            whole_range_result: RefCell::new(Some(Err(MemoryError::OutOfBounds {
                address: 3,
                length: 4093 + 64,
            }))),
            suspend_page: RefCell::new(Some(4096)),
            unmapped_page: Some(4096),
        };
        let got = read_bytes_prefix_paged(&mem, 3, 4093 + 64).unwrap();
        assert_eq!(got, vec![b'A'; 4093]);

        // 3. Whole-range OutOfBounds falls back to paging; if page 0 races into
        //    ReadSuspended on a multi-page read, retry whole-range rather than
        //    returning a page-0-only continuation.
        let mem = OwnerLikeMem {
            buf,
            calls: RefCell::new(Vec::new()),
            whole_range_result: RefCell::new(Some(Err(MemoryError::OutOfBounds {
                address: 3,
                length: 4093 + 64,
            }))),
            suspend_page: RefCell::new(Some(3)),
            unmapped_page: None,
        };
        // Re-running whole-range after page-0 suspend sees no scripted OOB and
        // succeeds with the full 4157-byte buffer rather than truncating to 4093.
        let err_or_ok = read_bytes_prefix_paged(&mem, 3, 4093 + 64);
        match err_or_ok {
            Ok(bytes) => assert_eq!(bytes.len(), 4093 + 64),
            Err(MemoryError::ReadSuspended(s)) => {
                let r = s.continuation.take::<RangeReceipt>().unwrap();
                assert_eq!((r.address, r.length), (3, 4093 + 64));
            }
            Err(other) => panic!("unexpected error {other:?}"),
        }
        assert!(
            mem.calls
                .borrow()
                .iter()
                .filter(|&&(a, l)| a == 3 && l == 4093 + 64)
                .count()
                >= 2,
            "page-0 suspension must retry the whole range: {:?}",
            mem.calls.borrow()
        );
    }
}

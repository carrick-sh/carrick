//! Exit handlers: the Rust half of the copy-through engine. A block exits
//! before an instruction it cannot run natively; the handler performs that one
//! instruction against `CpuState` and `GuestMemory` and leaves `cpu.pc` at the
//! next guest PC (the exception vector, the branch target or PC+4).
//! Semantics: Arm ARM DDI0487G.a C6.2 instruction pages (LDR/STR/LDP/STP,
//! LDXR/STXR, LDADD, BR/BLR/RET, MSR immediate), D1.10/D1.11 exception entry
//! and return (via `exception`), and D13.2 register access (via `state`).
//! Data alignment is checked before translation; with SCTLR_EL1.M set every
//! access uses stage-1 translation (`mmu`) and its faults are
//! taken as EL1 data aborts.
use crate::exception::{
    DataAccess, Exception, ExceptionOutcome, ProviderExit, WaitInstruction, eret, take_exception,
};
use crate::mmu::{self, AccessClass, Stage1Error, Stage1MemoryType};
use crate::state::{
    CpuState, DC_ZVA_BYTES, ExceptionLevel, InterruptMasks, ProgramCounter, RegisterValue,
    StackSelect, SystemAccessException, SystemValue, VirtualAddress,
};
use crate::translate::GuestInstruction;
use crate::{
    AtomicRmwOp, AtomicTransferKind, Barrier, BarrierKind, Branch, Crc32, CrcPolynomial, Decoded,
    ExceptionKind, Extend, GUEST_CPU_PROFILE, Hint, IcOperation, Immediate16, Instruction,
    MemoryAddress, MemoryIndex, MemoryOperation, MemoryRegister, MemorySize, OperandRegister,
    PstateField, RegisterBranch, StructureLayout, StructureMemory, StructureWriteback,
    SystemDirection, SystemRegister, TlbiOperation, Width,
};
use alloc::boxed::Box;
use alloc::vec::Vec;
use carrick_guest_arch::{FrameGpa, Gpa, GuestVa};
use carrick_mmu_core::aarch64::stage1_walk::Aarch64Fault;
use carrick_mmu_core::stage1::{LeafAccess, Stage1Leaf};
use carrick_softmmu::ExclusiveFrame;
#[cfg(not(all(test, feature = "loom")))]
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering as HostOrdering};
#[cfg(all(test, feature = "loom"))]
use loom::sync::atomic::{AtomicBool, AtomicU64, Ordering as HostOrdering};

#[inline]
fn exclusive_spin_hint() {
    #[cfg(all(test, feature = "loom"))]
    loom::thread::yield_now();
    #[cfg(not(all(test, feature = "loom")))]
    core::hint::spin_loop();
}

/// A guest access guest memory cannot serve (an unbacked physical address,
/// such as MMIO). Not an architectural abort: stage-1 faults are delivered
/// as aborts through `mmu`; this is the provider's boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryFault {
    pub address: VirtualAddress,
}

/// Identifies the bytes and backing of one guest-physical code frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodeGeneration(pub u64);

/// Naturally aligned scalar width for host-coherent atomic memory operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AtomicWidth {
    U8,
    U16,
    U32,
    U64,
}

impl AtomicWidth {
    pub const fn bytes(self) -> usize {
        match self {
            Self::U8 => 1,
            Self::U16 => 2,
            Self::U32 => 4,
            Self::U64 => 8,
        }
    }

    pub const fn mask(self) -> u64 {
        match self {
            Self::U8 => 0xff,
            Self::U16 => 0xffff,
            Self::U32 => 0xffff_ffff,
            Self::U64 => u64::MAX,
        }
    }

    pub(crate) const fn from_memory_size(size: MemorySize) -> Option<Self> {
        match size {
            MemorySize::Byte => Some(Self::U8),
            MemorySize::Half => Some(Self::U16),
            MemorySize::Word => Some(Self::U32),
            MemorySize::Double => Some(Self::U64),
            MemorySize::Quad => None,
        }
    }
}

/// Memory ordering for host-coherent atomic memory operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AtomicOrdering {
    Relaxed,
    Acquire,
    Release,
    AcqRel,
}

/// Apply one ARMv8.1 LSE scalar RMW operation (`LDADD`/`LDCLR`/`LDEOR`/`LDSET`/
/// `LDSMAX`/`LDSMIN`/`LDUMAX`/`LDUMIN`/`SWP`) to a zero-extended `old` word
/// and `operand` at `width`, returning the masked new value.
#[must_use]
pub const fn apply_atomic_rmw(width: AtomicWidth, op: AtomicRmwOp, old: u64, operand: u64) -> u64 {
    let mask = width.mask();
    let old = old & mask;
    let operand = operand & mask;
    let result = match op {
        AtomicRmwOp::Add => old.wrapping_add(operand),
        AtomicRmwOp::Clear => old & !operand,
        AtomicRmwOp::Xor => old ^ operand,
        AtomicRmwOp::Set => old | operand,
        AtomicRmwOp::Swap => operand,
        AtomicRmwOp::Umax => {
            if old > operand {
                old
            } else {
                operand
            }
        }
        AtomicRmwOp::Umin => {
            if old < operand {
                old
            } else {
                operand
            }
        }
        AtomicRmwOp::Smax => match width {
            AtomicWidth::U8 => {
                let a = old as u8 as i8;
                let b = operand as u8 as i8;
                (if a > b { a } else { b }) as u8 as u64
            }
            AtomicWidth::U16 => {
                let a = old as u16 as i16;
                let b = operand as u16 as i16;
                (if a > b { a } else { b }) as u16 as u64
            }
            AtomicWidth::U32 => {
                let a = old as u32 as i32;
                let b = operand as u32 as i32;
                (if a > b { a } else { b }) as u32 as u64
            }
            AtomicWidth::U64 => {
                let a = old as i64;
                let b = operand as i64;
                (if a > b { a } else { b }) as u64
            }
        },
        AtomicRmwOp::Smin => match width {
            AtomicWidth::U8 => {
                let a = old as u8 as i8;
                let b = operand as u8 as i8;
                (if a < b { a } else { b }) as u8 as u64
            }
            AtomicWidth::U16 => {
                let a = old as u16 as i16;
                let b = operand as u16 as i16;
                (if a < b { a } else { b }) as u16 as u64
            }
            AtomicWidth::U32 => {
                let a = old as u32 as i32;
                let b = operand as u32 as i32;
                (if a < b { a } else { b }) as u32 as u64
            }
            AtomicWidth::U64 => {
                let a = old as i64;
                let b = operand as i64;
                (if a < b { a } else { b }) as u64
            }
        },
    };
    result & mask
}

/// 64-byte Exclusives Reservation Granule size (Arm ARM DDI 0487 B2.9.2,
/// matching `DC_ZVA_BYTES` and within `CTR_EL0.ERG = 0`'s `[16, 2048]` bound).
pub const EXCLUSIVE_GRANULE_BYTES: u64 = 64;
const EXCLUSIVE_GRANULE_SHIFT: u32 = 6;
const EXCLUSIVE_GRANULE_MASK: u64 = !(EXCLUSIVE_GRANULE_BYTES - 1);

#[cfg(not(all(test, feature = "loom")))]
const EXCLUSIVE_STRIPE_COUNT: usize = 1024;
#[cfg(all(test, feature = "loom"))]
const EXCLUSIVE_STRIPE_COUNT: usize = 4;

#[cfg(not(all(test, feature = "loom")))]
const EXCLUSIVE_WATCH_SLOTS: usize = 8;
#[cfg(all(test, feature = "loom"))]
const EXCLUSIVE_WATCH_SLOTS: usize = 2;

/// Width and layout of an Armv8-A Load-Exclusive / Store-Exclusive transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExclusiveShape {
    Scalar(AtomicWidth),
    /// 64-bit exclusive pair (`LDXP W` / `STXP W`): two distinct 32-bit halves
    /// so shared memory never overlaps an `AtomicU64` with `AtomicU32`.
    PairU64,
    /// 128-bit exclusive pair (`LDXP X` / `STXP X`): two distinct 64-bit halves
    /// synchronized under `ExclusiveGranuleTable`, never casting to `AtomicU128`.
    PairU128,
}

impl ExclusiveShape {
    #[must_use]
    pub const fn bytes(self) -> usize {
        match self {
            Self::Scalar(width) => width.bytes(),
            Self::PairU64 => 8,
            Self::PairU128 => 16,
        }
    }
}

/// Payload read by `LoadExclusive` or written by `StoreExclusive`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExclusiveValue {
    Scalar(u64),
    PairU64(u32, u32),
    PairU128(u64, u64),
}

/// Opaque, linear, unforgeable proof of the 64-byte granule generation
/// observed by [`GuestMemory::exclusive_load`] in one exact
/// [`ExclusiveGranuleTable`].
///
/// External crates cannot construct, clone, copy, or double-spend a granule
/// generation token:
///
/// ```compile_fail,E0423
/// use carrick_softcpu_aarch64::handler::ExclusiveToken;
/// let _ = ExclusiveToken(0);
/// ```
///
/// ```compile_fail,E0451
/// use carrick_softcpu_aarch64::handler::ExclusiveToken;
/// let _ = ExclusiveToken { 0: 0 };
/// ```
///
/// ```compile_fail,E0599
/// use carrick_softcpu_aarch64::handler::ExclusiveToken;
/// let token = ExclusiveToken::unprovable();
/// let _ = token.clone();
/// ```
///
/// ```compile_fail,E0382
/// use carrick_guest_arch::FrameGpa;
/// use carrick_softcpu_aarch64::handler::{AtomicWidth, ExclusiveGranuleTable, ExclusiveShape};
/// use carrick_softmmu::{ExclusiveFrame, PAGE_SIZE_4K_USIZE};
/// #[repr(align(4096))]
/// struct Page([u8; PAGE_SIZE_4K_USIZE]);
/// let mut page = Page([0; PAGE_SIZE_4K_USIZE]);
/// // SAFETY: `page` lives for the example and nothing else writes it.
/// let frame =
///     unsafe { ExclusiveFrame::new(FrameGpa::new(0x1000), core::ptr::NonNull::from(&mut page.0)) };
/// let table = ExclusiveGranuleTable::new();
/// let shape = ExclusiveShape::Scalar(AtomicWidth::U64);
/// let (_, token) = table.exclusive_load(0x1000, &frame, shape).unwrap();
/// let _ = table.try_exclusive_commit(0x1000, token, || -> Result<(), ()> { Ok(()) });
/// let _ = table.try_exclusive_commit(0x1000, token, || -> Result<(), ()> { Ok(()) });
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct ExclusiveToken(ExclusiveTokenInner);

#[derive(Debug, PartialEq, Eq)]
enum ExclusiveTokenInner {
    /// Exact 64-byte granule reservation watch in one specific
    /// [`ExclusiveGranuleTable`], keyed by the owning table's unique non-zero
    /// identity, aligned granule PA, stripe watch slot, and monotonic
    /// non-zero ticket.
    Granule {
        table_id: core::num::NonZeroU64,
        granule: u64,
        ticket: u64,
        slot: u8,
    },
    /// Exclusivity cannot be proven (e.g., a host-shared ABI page mutated by
    /// raw host atomics outside [`ExclusiveGranuleTable`]): `StoreExclusive`
    /// fails closed (`status = 1`) without mutating memory.
    Unprovable,
}

impl ExclusiveToken {
    /// Token marking a reservation whose exclusivity cannot be proven against
    /// uncoordinated observers. Any `StoreExclusive` presenting this token
    /// returns `Ok(false)` (`status = 1`) without mutating memory.
    #[must_use]
    pub const fn unprovable() -> Self {
        Self(ExclusiveTokenInner::Unprovable)
    }

    #[must_use]
    pub const fn is_unprovable(&self) -> bool {
        matches!(self.0, ExclusiveTokenInner::Unprovable)
    }
}

static NEXT_EXCLUSIVE_TABLE_ID: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(1);

fn next_exclusive_table_id() -> core::num::NonZeroU64 {
    loop {
        let id = NEXT_EXCLUSIVE_TABLE_ID.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        if let Some(nz) = core::num::NonZeroU64::new(id) {
            return nz;
        }
    }
}

enum StripeLockSet {
    Empty,
    One(usize),
    Two([usize; 2]),
    Many(Vec<usize>),
}

impl StripeLockSet {
    fn for_range(pa: u64, len: usize) -> Self {
        if len == 0 {
            return Self::Empty;
        }
        let first_g = pa >> EXCLUSIVE_GRANULE_SHIFT;
        let last_g = pa.saturating_add(len as u64 - 1) >> EXCLUSIVE_GRANULE_SHIFT;
        let count = last_g - first_g + 1;
        let mask = EXCLUSIVE_STRIPE_COUNT - 1;
        if count == 1 {
            return Self::One((first_g as usize) & mask);
        }
        if count == 2 {
            let a = (first_g as usize) & mask;
            let b = (last_g as usize) & mask;
            return if a < b {
                Self::Two([a, b])
            } else {
                Self::Two([b, a])
            };
        }
        if count >= EXCLUSIVE_STRIPE_COUNT as u64 {
            return Self::Many((0..EXCLUSIVE_STRIPE_COUNT).collect());
        }
        let mut idxs: Vec<usize> = (first_g..=last_g).map(|g| (g as usize) & mask).collect();
        idxs.sort_unstable();
        idxs.dedup();
        Self::Many(idxs)
    }
}

enum HeldStripes {
    Empty,
    One(usize),
    Two([usize; 2]),
    Many(Vec<usize>),
}

struct StripeGuard<'a> {
    table: &'a ExclusiveGranuleTable,
    held: HeldStripes,
    /// When `Some((first_granule, last_granule))`, drop invalidates every active
    /// watch slot in the held stripes whose exact 64-byte granule PA falls
    /// within `[first_granule, last_granule]` before releasing the stripe locks.
    invalidate_granules: Option<(u64, u64)>,
}

impl Drop for StripeGuard<'_> {
    fn drop(&mut self) {
        let invalidate = |idx: usize| {
            let stripe = &self.table.stripes[idx];
            if let Some((first_granule, last_granule)) = self.invalidate_granules {
                stripe.invalidate_range_locked(first_granule, last_granule);
            }
            stripe.lock.store(false, HostOrdering::Release);
        };
        match &self.held {
            HeldStripes::Empty => {}
            HeldStripes::One(idx) => invalidate(*idx),
            HeldStripes::Two([i0, i1]) => {
                invalidate(*i1);
                invalidate(*i0);
            }
            HeldStripes::Many(entries) => {
                for &idx in entries.iter().rev() {
                    invalidate(idx);
                }
            }
        }
    }
}

/// One active 64-byte granule reservation slot inside an [`ExclusiveStripe`].
///
/// Accessed exclusively while the owning stripe's `lock` is held, using
/// `Relaxed` atomics so `carrick-softcpu-aarch64` stays `#![forbid(unsafe_code)]`
/// and `loom`-verifiable.
#[derive(Debug)]
struct GranuleWatchSlot {
    /// Aligned 64-byte granule PA (`pa & EXCLUSIVE_GRANULE_MASK`), valid iff
    /// `ticket != 0`.
    granule: AtomicU64,
    /// Non-zero monotonic ticket within the stripe; `0` means vacant/invalidated.
    ticket: AtomicU64,
}

impl GranuleWatchSlot {
    fn new() -> Self {
        Self {
            granule: AtomicU64::new(0),
            ticket: AtomicU64::new(0),
        }
    }
}

/// One hash stripe of [`ExclusiveGranuleTable`]: mutual exclusion for all
/// guest accesses hashing to this stripe plus a fixed bank of exact-granule
/// reservation watches so writes to a different granule (`+64 KiB`) never
/// alias or revoke an unrelated open reservation.
#[derive(Debug)]
struct ExclusiveStripe {
    lock: AtomicBool,
    next_ticket: AtomicU64,
    evict_cursor: AtomicU64,
    watches: [GranuleWatchSlot; EXCLUSIVE_WATCH_SLOTS],
}

impl ExclusiveStripe {
    fn new() -> Self {
        Self {
            lock: AtomicBool::new(false),
            next_ticket: AtomicU64::new(0),
            evict_cursor: AtomicU64::new(0),
            watches: core::array::from_fn(|_| GranuleWatchSlot::new()),
        }
    }

    fn acquire_watch_locked(&self, granule: u64) -> (u8, u64) {
        let mut vacant = None;
        for (slot, watch) in self.watches.iter().enumerate() {
            let ticket = watch.ticket.load(HostOrdering::Relaxed);
            if ticket != 0 {
                if watch.granule.load(HostOrdering::Relaxed) == granule {
                    return (slot as u8, ticket);
                }
            } else if vacant.is_none() {
                vacant = Some(slot);
            }
        }
        let slot = match vacant {
            Some(slot) => slot,
            None => {
                let cursor = self.evict_cursor.load(HostOrdering::Relaxed);
                self.evict_cursor
                    .store(cursor.wrapping_add(1), HostOrdering::Relaxed);
                (cursor as usize) % EXCLUSIVE_WATCH_SLOTS
            }
        };
        let next = self.next_ticket.load(HostOrdering::Relaxed).wrapping_add(1);
        let ticket = if next == 0 { 1 } else { next };
        self.next_ticket.store(ticket, HostOrdering::Relaxed);
        self.watches[slot]
            .granule
            .store(granule, HostOrdering::Relaxed);
        self.watches[slot]
            .ticket
            .store(ticket, HostOrdering::Relaxed);
        (slot as u8, ticket)
    }

    fn invalidate_range_locked(&self, first_granule: u64, last_granule: u64) {
        for watch in &self.watches {
            if watch.ticket.load(HostOrdering::Relaxed) != 0 {
                let g = watch.granule.load(HostOrdering::Relaxed);
                if g >= first_granule && g <= last_granule {
                    watch.ticket.store(0, HostOrdering::Relaxed);
                }
            }
        }
    }
}

/// Shared striped 64-byte granule monitor and mutual-exclusion table
/// (Arm ARM DDI 0487 B2.9.4 Global Exclusive Monitor).
///
/// Every stripe holds a mutual-exclusion lock plus a bank of exact-granule
/// reservation watches keyed by aligned 64-byte physical granule PA and a
/// monotonic non-zero ticket. Any write to `[pa, pa + len)` acquires every
/// touched stripe in ascending index order and invalidates ONLY active watches
/// whose granule PA falls within `[first_granule, last_granule]`:
/// - Writes to the same 64-byte granule (including A→A, A→B→A, and writes to
///   other words in the same 64-byte granule) always invalidate the watch.
/// - Writes to a different 64-byte granule that hashes to the same stripe
///   (e.g. `+64 KiB`) leave the watch untouched and never cause false `STLXR`
///   failures or livelock under a continuous unrelated writer.
///
/// Each table owns a unique non-zero identity and cannot be cloned, so
/// [`ExclusiveToken`] proofs minted by one table can never commit in another:
///
/// ```compile_fail,E0599
/// use carrick_softcpu_aarch64::handler::ExclusiveGranuleTable;
/// let table = ExclusiveGranuleTable::new();
/// let _ = table.clone();
/// ```
#[derive(Debug)]
pub struct ExclusiveGranuleTable {
    id: core::num::NonZeroU64,
    stripes: Box<[ExclusiveStripe]>,
}

impl Default for ExclusiveGranuleTable {
    fn default() -> Self {
        Self::new()
    }
}

impl ExclusiveGranuleTable {
    #[must_use]
    pub fn new() -> Self {
        let mut stripes = Vec::with_capacity(EXCLUSIVE_STRIPE_COUNT);
        for _ in 0..EXCLUSIVE_STRIPE_COUNT {
            stripes.push(ExclusiveStripe::new());
        }
        Self {
            id: next_exclusive_table_id(),
            stripes: stripes.into_boxed_slice(),
        }
    }

    #[inline]
    const fn stripe_index(pa: u64) -> usize {
        ((pa >> EXCLUSIVE_GRANULE_SHIFT) as usize) & (EXCLUSIVE_STRIPE_COUNT - 1)
    }

    #[inline]
    const fn granule_range(pa: u64, len: usize) -> Option<(u64, u64)> {
        if len == 0 {
            return None;
        }
        let first = pa & EXCLUSIVE_GRANULE_MASK;
        let last = pa.saturating_add(len as u64 - 1) & EXCLUSIVE_GRANULE_MASK;
        Some((first, last))
    }

    fn lock_stripe(&self, idx: usize) {
        let lock = &self.stripes[idx].lock;
        while lock
            .compare_exchange_weak(false, true, HostOrdering::Acquire, HostOrdering::Relaxed)
            .is_err()
        {
            while lock.load(HostOrdering::Relaxed) {
                exclusive_spin_hint();
            }
        }
    }

    fn lock_range(&self, pa: u64, len: usize) -> StripeGuard<'_> {
        let held = match StripeLockSet::for_range(pa, len) {
            StripeLockSet::Empty => HeldStripes::Empty,
            StripeLockSet::One(idx) => {
                self.lock_stripe(idx);
                HeldStripes::One(idx)
            }
            StripeLockSet::Two([i0, i1]) => {
                self.lock_stripe(i0);
                self.lock_stripe(i1);
                HeldStripes::Two([i0, i1])
            }
            StripeLockSet::Many(idxs) => {
                let mut locked = Vec::with_capacity(idxs.len());
                for idx in idxs {
                    self.lock_stripe(idx);
                    locked.push(idx);
                }
                HeldStripes::Many(locked)
            }
        };
        StripeGuard {
            table: self,
            held,
            invalidate_granules: None,
        }
    }

    /// Perform a `LoadExclusive` of `shape` at guest physical `pa`, reading
    /// it in place from `frame`, the provider-vouched host backing of `pa`'s
    /// frame: under the 64-byte granule's stripe lock, register the
    /// exact-granule watch, read, and return the value read with the
    /// [`ExclusiveToken`] bound to `(table, granule, slot, ticket)`.
    ///
    /// This is the only way to mint a committable token, and the read that
    /// earns it runs here, in the owning crate, never in a caller closure.
    /// It refuses (`None`, with no watch registered) a `frame` that does not
    /// back `pa`, and an access that is not naturally aligned in it. Only the
    /// memory provider can build an [`ExclusiveFrame`] (its constructor is
    /// `unsafe`), so safe code cannot hand in a buffer of its own. The
    /// closure entry that handed out the token is gone:
    ///
    /// ```compile_fail,E0599
    /// use carrick_softcpu_aarch64::handler::ExclusiveGranuleTable;
    /// let table = ExclusiveGranuleTable::new();
    /// let token = table.with_read_lock(0x1000, |token| token);
    /// ```
    ///
    /// and so is the public view a caller could build over its own atomic:
    ///
    /// ```compile_fail,E0603
    /// use carrick_softcpu_aarch64::handler::ExclusiveView;
    /// ```
    #[must_use]
    pub fn exclusive_load(
        &self,
        pa: u64,
        frame: &ExclusiveFrame<'_>,
        shape: ExclusiveShape,
    ) -> Option<(ExclusiveValue, ExclusiveToken)> {
        if frame.frame().raw() != pa & !PAGE_OFFSET_MASK {
            return None;
        }
        let view = ExclusiveView::of(frame, (pa & PAGE_OFFSET_MASK) as usize, shape)?;
        Some(self.exclusive_load_locked(pa, || view.read()))
    }

    /// The `LoadExclusive` critical section: `read` runs under the granule's
    /// stripe lock, after the watch is registered, and the token is minted
    /// here. Private, so only this crate's reads earn a token; the loom models
    /// drive it with an instrumented read.
    fn exclusive_load_locked<V>(&self, pa: u64, read: impl FnOnce() -> V) -> (V, ExclusiveToken) {
        let granule = pa & EXCLUSIVE_GRANULE_MASK;
        let idx = Self::stripe_index(granule);
        self.lock_stripe(idx);
        let _guard = StripeGuard {
            table: self,
            held: HeldStripes::One(idx),
            invalidate_granules: None,
        };
        let (slot, ticket) = self.stripes[idx].acquire_watch_locked(granule);
        let value = read();
        (
            value,
            ExclusiveToken(ExclusiveTokenInner::Granule {
                table_id: self.id,
                granule,
                ticket,
                slot,
            }),
        )
    }

    /// Acquire every granule stripe covering `[pa, pa + len)` in ascending
    /// order for a synchronized read, releasing without invalidating watches.
    pub fn with_read_range<R>(&self, pa: u64, len: usize, f: impl FnOnce() -> R) -> R {
        let _guard = self.lock_range(pa, len);
        f()
    }

    /// Acquire every granule stripe covering `[pa, pa + len)` in ascending
    /// order for a write. Invalidates exact-granule watches overlapping
    /// `[pa, pa + len)` iff `f` returns `Ok`; on `Err` or panic, unlocks
    /// without invalidating any watch.
    pub fn with_write_range<R, E>(
        &self,
        pa: u64,
        len: usize,
        f: impl FnOnce() -> Result<R, E>,
    ) -> Result<R, E> {
        let mut guard = self.lock_range(pa, len);
        let value = f()?;
        guard.invalidate_granules = Self::granule_range(pa, len);
        Ok(value)
    }

    /// Invalidate exact-granule watches overlapping `[pa, pa + len)` (used
    /// after a host-shared ABI atomic write so any guest monitor observing
    /// those granules is invalidated).
    pub fn bump_write_range(&self, pa: u64, len: usize) {
        let mut guard = self.lock_range(pa, len);
        guard.invalidate_granules = Self::granule_range(pa, len);
    }

    /// Attempt to commit a `StoreExclusive` at `pa` under linear `token`.
    ///
    /// Returns `Ok(None)` without calling `f` or mutating table state if
    /// `token` is unprovable, belongs to a different [`ExclusiveGranuleTable`],
    /// if `pa`'s 64-byte granule does not match `token`, or if ANY observer
    /// wrote ANY byte in that exact 64-byte granule since `token` was minted
    /// (including A→B→A and writes to another word in the granule).
    /// Otherwise holds exclusive mutual exclusion on the granule's stripe while
    /// `f` runs, invalidating the granule watch iff `f` returns `Ok`.
    pub fn try_exclusive_commit<R, E>(
        &self,
        pa: u64,
        token: ExclusiveToken,
        f: impl FnOnce() -> Result<R, E>,
    ) -> Result<Option<R>, E> {
        let ExclusiveTokenInner::Granule {
            table_id,
            granule,
            ticket,
            slot,
        } = token.0
        else {
            return Ok(None);
        };
        let target_granule = pa & EXCLUSIVE_GRANULE_MASK;
        let slot_idx = usize::from(slot);
        if table_id != self.id
            || target_granule != granule
            || slot_idx >= EXCLUSIVE_WATCH_SLOTS
            || ticket == 0
        {
            return Ok(None);
        }
        let idx = Self::stripe_index(granule);
        self.lock_stripe(idx);
        let mut guard = StripeGuard {
            table: self,
            held: HeldStripes::One(idx),
            invalidate_granules: None,
        };
        let watch = &self.stripes[idx].watches[slot_idx];
        if watch.ticket.load(HostOrdering::Relaxed) != ticket
            || watch.granule.load(HostOrdering::Relaxed) != granule
        {
            return Ok(None);
        }
        let value = f()?;
        guard.invalidate_granules = Some((granule, granule));
        Ok(Some(value))
    }
}

const PAGE_OFFSET_MASK: u64 = 0xfff;

/// Same-width atomic views of the guest bytes a `LoadExclusive` reads, taken
/// from a provider-vouched [`ExclusiveFrame`]: a 4-byte read stays an
/// `AtomicU32` access, as the host's shared futex word is, and a pair reads
/// two distinct halves, never one wider access. Private: only
/// [`ExclusiveGranuleTable::exclusive_load`] builds one.
#[derive(Debug, Clone, Copy)]
enum ExclusiveView<'a> {
    U8(&'a core::sync::atomic::AtomicU8),
    U16(&'a core::sync::atomic::AtomicU16),
    U32(&'a core::sync::atomic::AtomicU32),
    U64(&'a core::sync::atomic::AtomicU64),
    PairU64(
        &'a core::sync::atomic::AtomicU32,
        &'a core::sync::atomic::AtomicU32,
    ),
    PairU128(
        &'a core::sync::atomic::AtomicU64,
        &'a core::sync::atomic::AtomicU64,
    ),
}

impl<'a> ExclusiveView<'a> {
    /// The view of `shape` at `offset` in `frame`, when it is in the page and
    /// naturally aligned.
    fn of(frame: &'a ExclusiveFrame<'_>, offset: usize, shape: ExclusiveShape) -> Option<Self> {
        Some(match shape {
            ExclusiveShape::Scalar(AtomicWidth::U8) => Self::U8(frame.u8_at(offset)?),
            ExclusiveShape::Scalar(AtomicWidth::U16) => Self::U16(frame.u16_at(offset)?),
            ExclusiveShape::Scalar(AtomicWidth::U32) => Self::U32(frame.u32_at(offset)?),
            ExclusiveShape::Scalar(AtomicWidth::U64) => Self::U64(frame.u64_at(offset)?),
            ExclusiveShape::PairU64 if offset.is_multiple_of(8) => {
                Self::PairU64(frame.u32_at(offset)?, frame.u32_at(offset + 4)?)
            }
            ExclusiveShape::PairU128 if offset.is_multiple_of(16) => {
                Self::PairU128(frame.u64_at(offset)?, frame.u64_at(offset + 8)?)
            }
            ExclusiveShape::PairU64 | ExclusiveShape::PairU128 => return None,
        })
    }

    /// Relaxed loads: the caller holds the stripe lock, whose acquire orders
    /// them after every table write to the granule.
    fn read(self) -> ExclusiveValue {
        use core::sync::atomic::Ordering::Relaxed;
        match self {
            Self::U8(v) => ExclusiveValue::Scalar(u64::from(v.load(Relaxed))),
            Self::U16(v) => ExclusiveValue::Scalar(u64::from(v.load(Relaxed))),
            Self::U32(v) => ExclusiveValue::Scalar(u64::from(v.load(Relaxed))),
            Self::U64(v) => ExclusiveValue::Scalar(v.load(Relaxed)),
            Self::PairU64(lo, hi) => ExclusiveValue::PairU64(lo.load(Relaxed), hi.load(Relaxed)),
            Self::PairU128(lo, hi) => ExclusiveValue::PairU128(lo.load(Relaxed), hi.load(Relaxed)),
        }
    }
}

/// Guest memory as the handlers see it. Little-endian data. Addresses are
/// physical: with SCTLR_EL1.M clear they equal the virtual address, with M
/// set they are the stage-1 output.
pub trait GuestMemory {
    fn read(&mut self, address: VirtualAddress, bytes: &mut [u8]) -> Result<(), MemoryFault>;
    fn write(&mut self, address: VirtualAddress, bytes: &[u8]) -> Result<(), MemoryFault>;

    /// Naturally aligned, coherent atomic load of `width` bytes.
    fn atomic_load(
        &mut self,
        address: VirtualAddress,
        width: AtomicWidth,
        _ordering: AtomicOrdering,
    ) -> Result<u64, MemoryFault> {
        let mut bytes = [0u8; 8];
        self.read(address, &mut bytes[..width.bytes()])?;
        Ok(u64::from_le_bytes(bytes))
    }

    /// Naturally aligned, coherent atomic store of `width` bytes.
    fn atomic_store(
        &mut self,
        address: VirtualAddress,
        width: AtomicWidth,
        value: u64,
        _ordering: AtomicOrdering,
    ) -> Result<(), MemoryFault> {
        self.write(address, &value.to_le_bytes()[..width.bytes()])
    }

    /// Naturally aligned, coherent ARMv8.1 LSE compare-and-swap of `width`
    /// bytes. Returns the previous zero-extended value observed in memory
    /// (replacing memory with `desired` iff the observed value equalled
    /// `expected & width.mask()`).
    fn atomic_compare_exchange_value(
        &mut self,
        address: VirtualAddress,
        width: AtomicWidth,
        expected: u64,
        desired: u64,
        _success: AtomicOrdering,
        _failure: AtomicOrdering,
    ) -> Result<u64, MemoryFault> {
        let current = self.atomic_load(address, width, AtomicOrdering::Relaxed)?;
        if current == (expected & width.mask()) {
            self.atomic_store(address, width, desired, AtomicOrdering::Relaxed)?;
        }
        Ok(current)
    }

    /// Naturally aligned, coherent ARMv8.1 LSE atomic RMW (`LDADD`/`LDCLR`/
    /// `LDEOR`/`LDSET`/`LDSMAX`/`LDSMIN`/`LDUMAX`/`LDUMIN`/`SWP`).
    /// Returns the previous zero-extended value.
    fn atomic_rmw(
        &mut self,
        address: VirtualAddress,
        width: AtomicWidth,
        op: AtomicRmwOp,
        operand: u64,
        _ordering: AtomicOrdering,
    ) -> Result<u64, MemoryFault> {
        let old = self.atomic_load(address, width, AtomicOrdering::Relaxed)?;
        let next = apply_atomic_rmw(width, op, old, operand);
        self.atomic_store(address, width, next, AtomicOrdering::Relaxed)?;
        Ok(old)
    }

    /// Load-Exclusive (`LDXR`/`LDAXR`/`LDXP`/`LDAXP`) returning the loaded
    /// value and an unforgeable [`ExclusiveToken`] bound to the 64-byte granule
    /// generation. Defaults fail closed (`ExclusiveToken::unprovable()`) so
    /// providers that do not wire an [`ExclusiveGranuleTable`] never silently
    /// fall back to value-CAS.
    fn exclusive_load(
        &mut self,
        address: VirtualAddress,
        shape: ExclusiveShape,
        ordering: AtomicOrdering,
    ) -> Result<(ExclusiveValue, ExclusiveToken), MemoryFault> {
        let value = match shape {
            ExclusiveShape::Scalar(width) => {
                ExclusiveValue::Scalar(self.atomic_load(address, width, ordering)?)
            }
            ExclusiveShape::PairU64 => {
                let lo = self.atomic_load(address, AtomicWidth::U32, ordering)? as u32;
                let hi = self.atomic_load(
                    VirtualAddress(address.0.wrapping_add(4)),
                    AtomicWidth::U32,
                    ordering,
                )? as u32;
                ExclusiveValue::PairU64(lo, hi)
            }
            ExclusiveShape::PairU128 => {
                let lo = self.atomic_load(address, AtomicWidth::U64, ordering)?;
                let hi = self.atomic_load(
                    VirtualAddress(address.0.wrapping_add(8)),
                    AtomicWidth::U64,
                    ordering,
                )?;
                ExclusiveValue::PairU128(lo, hi)
            }
        };
        Ok((value, ExclusiveToken::unprovable()))
    }

    /// Store-Exclusive (`STXR`/`STLXR`/`STXP`/`STLXP`) committing `value` iff
    /// `token` still matches the 64-byte granule generation with zero
    /// intervening observer writes. Defaults fail closed (`Ok(false)`).
    fn exclusive_store(
        &mut self,
        _address: VirtualAddress,
        _token: ExclusiveToken,
        _shape: ExclusiveShape,
        _value: ExclusiveValue,
        _ordering: AtomicOrdering,
    ) -> Result<bool, MemoryFault> {
        Ok(false)
    }

    /// Fetch instruction bytes from a physical address. Defaults to
    /// [`Self::read`] for flat memory providers; stage-2 memory providers
    /// enforce stage-2 execute permission here independently of stage-1
    /// `UXN`/`PXN`.
    fn fetch(&mut self, address: VirtualAddress, bytes: &mut [u8]) -> Result<(), MemoryFault> {
        self.read(address, bytes)
    }

    /// Resolve one 4 KiB guest-physical RAM frame to a lifetime-bound,
    /// non-`Copy`, permission-typed [`carrick_softmmu::InlineRamPage`] tied
    /// directly to `&self`.
    ///
    /// Borrowing `&self` ensures safe code cannot unmap, re-protect, or drop
    /// `self` while the returned loan exists. For exclusive dispatcher runs
    /// that also mutate guest memory (`read`/`write`/`mark_code_page`),
    /// providers expose pinned run-scoped loans through
    /// [`Self::enter_inline_run`] / [`InlineRunMemory::inline_ram_page_for_run`].
    fn inline_ram_page(
        &self,
        _frame: FrameGpa,
        _writable: bool,
    ) -> Option<carrick_softmmu::InlineRamPage<'_>> {
        None
    }

    /// Enter an exclusive dispatch run over `&mut self` with a rank-2 scoped
    /// [`InlineRunMemory<'run>`] view whose lifetime `'run` strictly confines
    /// any pinned [`carrick_softmmu::InlineRamPage<'run>`] loans to the body
    /// of `f`.
    ///
    /// Default wraps `&mut self` in an unpinned view whose
    /// [`InlineRunMemory::inline_ram_page_for_run`] returns `None`. Audited
    /// stage-2 providers (`SoftStage2`, `SoftMemory`) override this with a
    /// private run view that holds `&'run mut Self` exclusively and exposes no
    /// unmap or permission-downgrade methods during `'run`.
    fn enter_inline_run<R>(
        &mut self,
        f: impl for<'a, 'run> FnOnce(&'a mut (dyn InlineRunMemory<'run> + 'a)) -> R,
    ) -> R
    where
        Self: Sized,
    {
        let mut view = UnpinnedRunView(self);
        f(&mut view)
    }

    /// Identify the inventory whose code generations stay valid across
    /// dispatcher calls. The dispatcher still rechecks the execute mapping
    /// and frame generation at every cold entry. Memory without this
    /// guarantee keeps residency scoped to one dispatcher call.
    fn code_cache_domain(&self) -> Option<carrick_softmmu::ExtentTableId> {
        None
    }

    /// Monotonic non-zero domain code-invalidation epoch (`0` when untracked
    /// or exhausted, failing closed so in-JIT chain links do not persist
    /// across dispatcher calls). Must advance on every code-page write,
    /// `invalidate_code_frame`, execute-permission removal, or extent unmap.
    fn code_epoch(&self) -> u64 {
        0
    }

    /// Monotonic non-zero stage-1/stage-2 TLB invalidation epoch (`0` when
    /// untracked or exhausted, failing closed so `PhysicalTlb` and chain links
    /// do not persist across dispatcher calls). Must advance on every stage-2
    /// unmap/permission edit and every guest `TLBI` via [`Self::record_tlbi`].
    fn tlb_generation(&self) -> u64 {
        0
    }

    /// Record a guest `TLBI` against a shared memory owner so peer vCPUs
    /// observe the bumped [`Self::tlb_generation`].
    fn record_tlbi(&mut self) {}

    /// A generation is supplied only for a fully readable code frame whose
    /// memory owner tracks all guest and host writes and backing changes.
    /// The owner must never reuse a generation for changed bytes or backing
    /// during a run, and must exclude concurrent mutation during dispatch.
    /// Untracked memory is translated afresh.
    fn code_generation(&self, _frame: FrameGpa) -> Option<CodeGeneration> {
        None
    }

    /// Invalidate all resident translations for this frame, including aliases.
    /// False asks the dispatcher to discard its cache when the provider
    /// cannot revoke a physical code identity.
    fn invalidate_code_frame(&mut self, _frame: FrameGpa) -> Result<bool, MemoryFault> {
        Ok(false)
    }

    /// Activate tracking for a frame before publishing a resident block.
    /// Owners that already track every frame can return the current generation.
    fn mark_code_page(&mut self, frame: FrameGpa) -> Option<CodeGeneration> {
        self.code_generation(frame)
    }

    /// Whether this provider serves one local stage-1 seat for the duration
    /// of a dispatcher run. Shared providers must leave this disabled until
    /// their external invalidations are delivered before translation reuse.
    fn stage1_is_local(&self) -> bool {
        false
    }

    /// Translate a single-page access with stage 1 enabled, retaining its
    /// `MAIR_EL1`-selected [`Stage1MemoryType`]. The dispatcher wrapper may
    /// reuse successful walks within the current run and install `Normal`
    /// pages into `SoftTlbPlane`.
    #[doc(hidden)]
    fn translate_stage1_with_type(
        &mut self,
        cpu: &CpuState,
        va: GuestVa,
        access: LeafAccess,
        class: AccessClass,
    ) -> Result<(Gpa, Stage1MemoryType), Stage1Error>
    where
        Self: Sized,
    {
        mmu::walk(cpu, self, va.raw(), access, class).map(|leaf| {
            (
                Gpa::from_frame_gpa(leaf.output()),
                Stage1MemoryType::from_mair(cpu.el1.mair.0, leaf.attr_index()),
            )
        })
    }

    /// Translate a single-page access with stage 1 enabled. The dispatcher
    /// wrapper may reuse successful walks within the current run.
    #[doc(hidden)]
    fn translate_stage1(
        &mut self,
        cpu: &CpuState,
        va: GuestVa,
        access: LeafAccess,
        class: AccessClass,
    ) -> Result<Gpa, Stage1Error>
    where
        Self: Sized,
    {
        self.translate_stage1_with_type(cpu, va, access, class)
            .map(|(pa, _)| pa)
    }

    /// Observe an attempted hardware-format stage-1 walk, including faults.
    fn record_stage1_walk(&mut self) {}
}

/// Guest-memory view active for one rank-2 exclusive dispatch run `'run`
/// entered through [`GuestMemory::enter_inline_run`].
///
/// Deliberately does **not** extend [`GuestMemory`] and exposes **no**
/// `mark_code_page`, unmap, permission-downgrade, or drop operations. Because
/// `'run` is universally quantified (`for<'run>`) and nothing reachable through
/// `InlineRunMemory<'run>` can unmap a frame, downgrade stage-2 permissions,
/// or transition a writable non-code frame into a code-tracked frame, every
/// [`carrick_softmmu::InlineRamPage<'run>`] returned by
/// [`Self::inline_ram_page_for_run`] remains valid for the entire run `'run`
/// and can never escape the closure or outlive a code-page transition.
pub trait InlineRunMemory<'run> {
    fn read(&mut self, address: VirtualAddress, bytes: &mut [u8]) -> Result<(), MemoryFault>;
    fn write(&mut self, address: VirtualAddress, bytes: &[u8]) -> Result<(), MemoryFault>;

    fn atomic_load(
        &mut self,
        address: VirtualAddress,
        width: AtomicWidth,
        _ordering: AtomicOrdering,
    ) -> Result<u64, MemoryFault> {
        let mut bytes = [0u8; 8];
        self.read(address, &mut bytes[..width.bytes()])?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn atomic_store(
        &mut self,
        address: VirtualAddress,
        width: AtomicWidth,
        value: u64,
        _ordering: AtomicOrdering,
    ) -> Result<(), MemoryFault> {
        self.write(address, &value.to_le_bytes()[..width.bytes()])
    }

    fn atomic_compare_exchange_value(
        &mut self,
        address: VirtualAddress,
        width: AtomicWidth,
        expected: u64,
        desired: u64,
        _success: AtomicOrdering,
        _failure: AtomicOrdering,
    ) -> Result<u64, MemoryFault> {
        let current = self.atomic_load(address, width, AtomicOrdering::Relaxed)?;
        if current == (expected & width.mask()) {
            self.atomic_store(address, width, desired, AtomicOrdering::Relaxed)?;
        }
        Ok(current)
    }

    fn atomic_rmw(
        &mut self,
        address: VirtualAddress,
        width: AtomicWidth,
        op: AtomicRmwOp,
        operand: u64,
        _ordering: AtomicOrdering,
    ) -> Result<u64, MemoryFault> {
        let old = self.atomic_load(address, width, AtomicOrdering::Relaxed)?;
        let next = apply_atomic_rmw(width, op, old, operand);
        self.atomic_store(address, width, next, AtomicOrdering::Relaxed)?;
        Ok(old)
    }

    fn exclusive_load(
        &mut self,
        address: VirtualAddress,
        shape: ExclusiveShape,
        ordering: AtomicOrdering,
    ) -> Result<(ExclusiveValue, ExclusiveToken), MemoryFault> {
        let value = match shape {
            ExclusiveShape::Scalar(width) => {
                ExclusiveValue::Scalar(self.atomic_load(address, width, ordering)?)
            }
            ExclusiveShape::PairU64 => {
                let lo = self.atomic_load(address, AtomicWidth::U32, ordering)? as u32;
                let hi = self.atomic_load(
                    VirtualAddress(address.0.wrapping_add(4)),
                    AtomicWidth::U32,
                    ordering,
                )? as u32;
                ExclusiveValue::PairU64(lo, hi)
            }
            ExclusiveShape::PairU128 => {
                let lo = self.atomic_load(address, AtomicWidth::U64, ordering)?;
                let hi = self.atomic_load(
                    VirtualAddress(address.0.wrapping_add(8)),
                    AtomicWidth::U64,
                    ordering,
                )?;
                ExclusiveValue::PairU128(lo, hi)
            }
        };
        Ok((value, ExclusiveToken::unprovable()))
    }

    fn exclusive_store(
        &mut self,
        _address: VirtualAddress,
        _token: ExclusiveToken,
        _shape: ExclusiveShape,
        _value: ExclusiveValue,
        _ordering: AtomicOrdering,
    ) -> Result<bool, MemoryFault> {
        Ok(false)
    }

    fn fetch(&mut self, address: VirtualAddress, bytes: &mut [u8]) -> Result<(), MemoryFault> {
        self.read(address, bytes)
    }

    fn code_cache_domain(&self) -> Option<carrick_softmmu::ExtentTableId> {
        None
    }

    fn code_epoch(&self) -> u64 {
        0
    }

    fn tlb_generation(&self) -> u64 {
        0
    }

    fn record_tlbi(&mut self) {}

    fn code_generation(&self, _frame: FrameGpa) -> Option<CodeGeneration> {
        None
    }

    fn invalidate_code_frame(&mut self, _frame: FrameGpa) -> Result<bool, MemoryFault> {
        Ok(false)
    }

    fn stage1_is_local(&self) -> bool {
        false
    }

    fn record_stage1_walk(&mut self) {}

    /// Resolve one 4 KiB RAM frame into a pinned loan valid for the entire
    /// rank-2 run `'run`, or `None` when stage-2 lacks the requested
    /// permission, the frame is code-tracked on a write request, or the
    /// provider does not pin RAM across runs.
    fn inline_ram_page_for_run(
        &self,
        _frame: FrameGpa,
        _writable: bool,
    ) -> Option<carrick_softmmu::InlineRamPage<'run>> {
        None
    }
}

pub(crate) struct UnpinnedRunView<'a, M: ?Sized>(pub(crate) &'a mut M);

impl<M: GuestMemory + ?Sized> InlineRunMemory<'_> for UnpinnedRunView<'_, M> {
    fn read(&mut self, address: VirtualAddress, bytes: &mut [u8]) -> Result<(), MemoryFault> {
        self.0.read(address, bytes)
    }

    fn write(&mut self, address: VirtualAddress, bytes: &[u8]) -> Result<(), MemoryFault> {
        self.0.write(address, bytes)
    }

    fn atomic_load(
        &mut self,
        address: VirtualAddress,
        width: AtomicWidth,
        ordering: AtomicOrdering,
    ) -> Result<u64, MemoryFault> {
        self.0.atomic_load(address, width, ordering)
    }

    fn atomic_store(
        &mut self,
        address: VirtualAddress,
        width: AtomicWidth,
        value: u64,
        ordering: AtomicOrdering,
    ) -> Result<(), MemoryFault> {
        self.0.atomic_store(address, width, value, ordering)
    }

    fn atomic_compare_exchange_value(
        &mut self,
        address: VirtualAddress,
        width: AtomicWidth,
        expected: u64,
        desired: u64,
        success: AtomicOrdering,
        failure: AtomicOrdering,
    ) -> Result<u64, MemoryFault> {
        self.0
            .atomic_compare_exchange_value(address, width, expected, desired, success, failure)
    }

    fn atomic_rmw(
        &mut self,
        address: VirtualAddress,
        width: AtomicWidth,
        op: AtomicRmwOp,
        operand: u64,
        ordering: AtomicOrdering,
    ) -> Result<u64, MemoryFault> {
        self.0.atomic_rmw(address, width, op, operand, ordering)
    }

    fn exclusive_load(
        &mut self,
        address: VirtualAddress,
        shape: ExclusiveShape,
        ordering: AtomicOrdering,
    ) -> Result<(ExclusiveValue, ExclusiveToken), MemoryFault> {
        self.0.exclusive_load(address, shape, ordering)
    }

    fn exclusive_store(
        &mut self,
        address: VirtualAddress,
        token: ExclusiveToken,
        shape: ExclusiveShape,
        value: ExclusiveValue,
        ordering: AtomicOrdering,
    ) -> Result<bool, MemoryFault> {
        self.0
            .exclusive_store(address, token, shape, value, ordering)
    }

    fn fetch(&mut self, address: VirtualAddress, bytes: &mut [u8]) -> Result<(), MemoryFault> {
        self.0.fetch(address, bytes)
    }

    fn code_cache_domain(&self) -> Option<carrick_softmmu::ExtentTableId> {
        self.0.code_cache_domain()
    }

    fn code_epoch(&self) -> u64 {
        self.0.code_epoch()
    }

    fn tlb_generation(&self) -> u64 {
        self.0.tlb_generation()
    }

    fn record_tlbi(&mut self) {
        self.0.record_tlbi();
    }

    fn code_generation(&self, frame: FrameGpa) -> Option<CodeGeneration> {
        self.0.code_generation(frame)
    }

    fn invalidate_code_frame(&mut self, frame: FrameGpa) -> Result<bool, MemoryFault> {
        self.0.invalidate_code_frame(frame)
    }

    fn stage1_is_local(&self) -> bool {
        self.0.stage1_is_local()
    }

    fn record_stage1_walk(&mut self) {
        self.0.record_stage1_walk();
    }
}

#[derive(Debug, PartialEq, Eq)]
struct ExclusiveReservation {
    va: u64,
    pa: u64,
    shape: ExclusiveShape,
    token: ExclusiveToken,
}

/// The virtual per-CPU exclusive monitor (Arm ARM DDI 0487 B2.9.2 local
/// monitor): records the guest VA, translated physical address, access shape,
/// and linear [`ExclusiveToken`] minted by the provider's
/// [`ExclusiveGranuleTable`] so `StoreExclusive` commits iff no observer wrote
/// any byte in the 64-byte Exclusives Reservation Granule in between.
///
/// The monitor owns a linear [`ExclusiveToken`] and cannot be cloned or copied
/// to duplicate an open reservation:
///
/// ```compile_fail,E0599
/// use carrick_softcpu_aarch64::handler::ExclusiveMonitor;
/// let monitor = ExclusiveMonitor::default();
/// let _ = monitor.clone();
/// ```
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ExclusiveMonitor {
    reservation: Option<ExclusiveReservation>,
    /// Spike #4398: the next load-exclusive takes the handler.
    pub(crate) whole_window: bool,
}

impl ExclusiveMonitor {
    pub fn clear(&mut self) {
        self.reservation = None;
    }

    pub fn is_open(&self) -> bool {
        self.reservation.is_some()
    }

    fn invalidate_range(&mut self, pa: u64, len: usize) {
        let Some(res) = self.reservation.as_ref() else {
            return;
        };
        if len == 0 {
            return;
        }
        let res_granule = res.pa & EXCLUSIVE_GRANULE_MASK;
        let first = pa & EXCLUSIVE_GRANULE_MASK;
        let last = pa.saturating_add(len as u64 - 1) & EXCLUSIVE_GRANULE_MASK;
        if res_granule >= first && res_granule <= last {
            self.reservation = None;
        }
    }
}

/// Architectural `TLBI` operation together with its source register value `Xt`
/// (Arm ARM D5.10.2: `VA[55:12]` in `[43:0]`, `ASID` in `[63:48]`, `TTL` in
/// `[47:44]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlbiNotice {
    pub operation: TlbiOperation,
    pub operand: u64,
}

/// Something the handler's owner must apply or decide; the instruction has
/// retired unless stated otherwise.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// HVC at EL1: Carrick's provider boundary. PC is the next instruction.
    ProviderExit(ProviderExit),
    Tlbi(TlbiNotice),
    Ic(IcOperation),
    /// The physical owner has invalidated the translated frame generation.
    IcFrame(FrameGpa),
    Hint(Hint),
    /// MSR SCTLR_EL1 would set M under a TCR_EL1 the stage-1 walker does
    /// not admit. Not retired.
    MmuEnable {
        value: SystemValue,
    },
    /// Not retired: guest memory could not serve this (physical) access.
    MemoryFault(MemoryFault),
    /// Not retired: the stage-1 walk could not run (descriptor memory
    /// refused, or translation enabled under an unadmitted TCR_EL1).
    Translation(Stage1Error),
    /// Not retired: decoded, but not implemented by this slice.
    Unsupported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Retired; continue at `cpu.pc` (including SVC's exception entry).
    Continue,
    /// Entered a guest exception without retiring the instruction.
    Fault,
    Event(Event),
}

fn next(cpu: &mut CpuState) {
    cpu.pc = ProgramCounter(cpu.pc.0.wrapping_add(4));
}

fn undefined(cpu: &mut CpuState) -> Outcome {
    take_exception(cpu, Exception::Unknown);
    Outcome::Fault
}

pub(crate) fn operand(cpu: &CpuState, r: OperandRegister) -> u64 {
    cpu.read_operand(r).0
}

fn set_operand(cpu: &mut CpuState, r: OperandRegister, value: u64) {
    cpu.write_operand(r, RegisterValue(value));
}

/// D13.2.116: SCTLR_EL1 is op0=3, op1=0, CRn=1, CRm=0, op2=0.
fn is_sctlr(r: SystemRegister) -> bool {
    (r.op0, r.op1, r.crn, r.crm, r.op2) == (3, 0, 1, 0, 0)
}

fn read_system_register(
    cpu: &mut CpuState,
    register: SystemRegister,
    rt: OperandRegister,
) -> Result<SystemValue, SystemAccessException> {
    if let Some(value) = GUEST_CPU_PROFILE.read_id(register, cpu.pstate.el) {
        return Ok(value);
    }
    // D13.8 CNTPCT_EL0 and CNTKCTL_EL1. Without an EL2 counter offset,
    // physical and virtual views read the same provider-owned count.
    if (
        register.op0,
        register.op1,
        register.crn,
        register.crm,
        register.op2,
    ) == (3, 3, 14, 0, 1)
    {
        if cpu.pstate.el == ExceptionLevel::El0 && cpu.el1.cntkctl.0 & 1 == 0 {
            return Err(SystemAccessException::sys64(register, rt, true));
        }
        cpu.sample_counter();
        return Ok(cpu.named.cntvct);
    }
    cpu.mrs(register, rt)
}

/// The physical address a by-address cache operation acts on, or how it traps
/// or faults. It is translated as a data read, not a fetch: execute permission
/// isn't needed.
fn maintenance_address(
    cpu: &mut CpuState,
    memory: &mut impl GuestMemory,
    word: u32,
    rt: OperandRegister,
) -> Result<u64, Outcome> {
    if cpu.pstate.el == ExceptionLevel::El0 && !cpu.el1.sctlr.uci() {
        return Err(sys_trap(cpu, word, rt));
    }
    let address = operand(cpu, rt);
    match mmu::translate(
        cpu,
        memory,
        address,
        LeafAccess::Read,
        AccessClass::Ordinary,
    ) {
        Ok(pa) => Ok(pa),
        Err(Stage1Error::Abort(fault)) => Err(enter_memory_exception(
            cpu,
            mmu::fault_status(fault).map(|status| Exception::CacheMaintenanceAbort {
                status,
                address: VirtualAddress(fault.va.raw()),
            }),
        )),
        Err(error) => Err(Outcome::Event(Event::Translation(error))),
    }
}

/// Perform the instruction a block exited on. `cpu.pc` must equal `i.pc()`.
pub fn execute(
    cpu: &mut CpuState,
    monitor: &mut ExclusiveMonitor,
    memory: &mut impl GuestMemory,
    i: &GuestInstruction,
) -> Outcome {
    debug_assert_eq!(cpu.pc, i.pc());
    if !GUEST_CPU_PROFILE.admits(i.instruction(), cpu.pstate.el) {
        return undefined(cpu);
    }
    match i.instruction() {
        Instruction::Crc32(crc) => {
            execute_crc32(cpu, crc);
            next(cpu);
            Outcome::Continue
        }
        Instruction::SystemAccess(a) => match a.direction {
            SystemDirection::Read => match read_system_register(cpu, a.encoding, a.rt) {
                Ok(v) => {
                    set_operand(cpu, a.rt, v.0);
                    next(cpu);
                    Outcome::Continue
                }
                Err(e) => system_trap(cpu, e),
            },
            SystemDirection::Write => {
                let value = SystemValue(operand(cpu, a.rt));
                // Setting M under a TCR_EL1 the walker does not admit stops;
                // an admitted regime enables translation (`mmu`).
                if is_sctlr(a.encoding)
                    && cpu.pstate.el == ExceptionLevel::El1
                    && value.0 & 1 != 0
                    && cpu.el1.sctlr.0 & 1 == 0
                    && mmu::regime(cpu).is_err()
                {
                    return Outcome::Event(Event::MmuEnable { value });
                }
                match cpu.msr(a.encoding, a.rt, value) {
                    Ok(()) => {
                        next(cpu);
                        Outcome::Continue
                    }
                    Err(e) => system_trap(cpu, e),
                }
            }
        },
        Instruction::PstateImmediate(p) => pstate(cpu, i.word(), p.field, p.immediate),
        Instruction::InstructionCache(op) => match op {
            IcOperation::Ialluis | IcOperation::Iallu => {
                // C5.3 Table C5-6: the whole-cache forms require EL1.
                if cpu.pstate.el == ExceptionLevel::El0 {
                    return undefined(cpu);
                }
                next(cpu);
                Outcome::Event(Event::Ic(op))
            }
            IcOperation::Ivau(rt) => match maintenance_address(cpu, memory, i.word(), rt) {
                Ok(pa) => {
                    let frame = FrameGpa::new(pa & !(PAGE - 1));
                    let event = match memory.invalidate_code_frame(frame) {
                        Ok(true) => Event::IcFrame(frame),
                        Ok(false) => Event::Ic(op),
                        Err(fault) => return Outcome::Event(Event::MemoryFault(fault)),
                    };
                    next(cpu);
                    Outcome::Event(event)
                }
                Err(outcome) => outcome,
            },
        },
        // Nothing to clean: this engine fetches guest code as data.
        Instruction::DataCacheClean(rt) => match maintenance_address(cpu, memory, i.word(), rt) {
            Ok(_) => {
                next(cpu);
                Outcome::Continue
            }
            Err(outcome) => outcome,
        },
        Instruction::DataCacheZero(rt) => {
            if cpu.pstate.el == ExceptionLevel::El0 && !cpu.el1.sctlr.dze() {
                return sys_trap(cpu, i.word(), rt);
            }
            let result = dc_zva(cpu, monitor, memory, operand(cpu, rt));
            finish_memory(cpu, result.map(Some))
        }
        Instruction::SystemOperation(op) => {
            // C5.4: op1 selects the minimum EL for these TLBI encodings.
            if cpu.pstate.el == ExceptionLevel::El0 || op.op1 != 0 {
                return undefined(cpu);
            }
            let xt = operand(cpu, op.rt);
            next(cpu);
            Outcome::Event(Event::Tlbi(TlbiNotice {
                operation: op.operation,
                operand: xt,
            }))
        }
        Instruction::CensusGap(Decoded::AddressTranslate { op, xt }) => {
            // C5.3, Table C5-3: only the op1=0 AT aliases are available at EL1.
            if cpu.pstate.el == ExceptionLevel::El0 {
                return undefined(cpu);
            }
            let va = match crate::Gpr::new(xt.number()) {
                Some(r) => cpu.read_operand(OperandRegister::Gpr(r)).0,
                None => 0, // C6.2.21: Rt=31 is XZR.
            };
            let Some(result) = mmu::address_translate(cpu, memory, op, va) else {
                return undefined(cpu);
            };
            match result {
                Ok(par) => {
                    cpu.named.par = SystemValue(par);
                    next(cpu);
                    Outcome::Continue
                }
                Err(error) => Outcome::Event(Event::Translation(error)),
            }
        }
        Instruction::CensusGap(Decoded::ClearExclusive { .. }) => {
            monitor.clear();
            next(cpu);
            Outcome::Continue
        }
        Instruction::CensusGap(Decoded::Breakpoint { immediate }) => {
            take_exception(cpu, Exception::Brk(immediate.value()));
            Outcome::Fault
        }
        Instruction::ExceptionGeneration(e) => {
            let immediate = Immediate16::new(e.immediate);
            let exception = match e.kind {
                ExceptionKind::Svc => Exception::Svc(immediate),
                ExceptionKind::Hvc => Exception::Hvc(immediate),
                ExceptionKind::Brk => Exception::Brk(e.immediate),
                // No EL2/EL3, no halting debug: SMC, HLT and DCPS are undefined.
                _ => Exception::Unknown,
            };
            match take_exception(cpu, exception) {
                ExceptionOutcome::Entered if e.kind == ExceptionKind::Svc => Outcome::Continue,
                ExceptionOutcome::Entered => Outcome::Fault,
                ExceptionOutcome::ProviderExit(exit) => {
                    next(cpu);
                    Outcome::Event(Event::ProviderExit(exit))
                }
            }
        }
        Instruction::Eret => match eret(cpu) {
            Ok(()) => {
                monitor.clear();
                Outcome::Continue
            }
            Err(_) => undefined(cpu),
        },
        Instruction::Barrier(Barrier {
            kind: BarrierKind::Isb,
            ..
        }) => {
            // B2.3.4: the next guest fetch must occur after this boundary.
            next(cpu);
            Outcome::Continue
        }
        Instruction::Hint(h) => {
            // Hint_WFE consumes a pending event before testing for a trap.
            if h == Hint::Wfe && cpu.consume_local_event() {
                next(cpu);
                return Outcome::Continue;
            }
            if matches!(h, Hint::Sev | Hint::Sevl) {
                cpu.signal_local_event();
            }
            let wait = match h {
                Hint::Wfi => Some(WaitInstruction::Wfi),
                Hint::Wfe => Some(WaitInstruction::Wfe),
                _ => None,
            };
            // This dispatcher surfaces waits that would otherwise suspend the CPU.
            if cpu.pstate.el == ExceptionLevel::El0
                && let Some(wait) = wait
                && cpu.el1.sctlr.traps_el0_wait(wait)
            {
                take_exception(cpu, Exception::WaitTrap(wait));
                return Outcome::Fault;
            }
            next(cpu);
            Outcome::Event(Event::Hint(h))
        }
        Instruction::Unallocated => undefined(cpu),
        Instruction::Branch(Branch::Register { op, rn }) => {
            let target = operand(cpu, rn);
            if op == RegisterBranch::Call {
                let link = cpu.pc.0.wrapping_add(4);
                set_operand(cpu, OperandRegister::Gpr(LINK), link);
            }
            cpu.pc = ProgramCounter(target);
            Outcome::Continue
        }
        _ => {
            let result = memory_operation(cpu, monitor, memory, i);
            finish_memory(cpu, result)
        }
    }
}

// DDI0487 CRC32 pseudocode, using reflected polynomials and the operand
// in little-endian byte order. The architectural accumulator is uncomplemented.
fn execute_crc32(cpu: &mut CpuState, crc: Crc32) {
    let mut value = operand(cpu, crc.accumulator) as u32;
    let polynomial = match crc.polynomial {
        CrcPolynomial::Ieee => 0xedb8_8320,
        CrcPolynomial::Castagnoli => 0x82f6_3b78,
    };
    let mut data = operand(cpu, crc.data);
    for _ in 0..8 * crc.size.bytes() {
        let bit = (value ^ data as u32) & 1;
        value = (value >> 1) ^ (polynomial & 0u32.wrapping_sub(bit));
        data >>= 1;
    }
    set_operand(cpu, crc.destination, u64::from(value));
}

fn enter_memory_exception(cpu: &mut CpuState, exception: Option<Exception>) -> Outcome {
    match exception {
        Some(exception) => {
            take_exception(cpu, exception);
            Outcome::Fault
        }
        None => Outcome::Event(Event::Unsupported),
    }
}

fn finish_memory(cpu: &mut CpuState, result: Result<Option<()>, MemoryAccessError>) -> Outcome {
    match result {
        Ok(Some(())) => {
            next(cpu);
            Outcome::Continue
        }
        Ok(None) => Outcome::Event(Event::Unsupported),
        Err(MemoryAccessError::Provider(fault)) => Outcome::Event(Event::MemoryFault(fault)),
        Err(MemoryAccessError::Alignment { access, address }) => {
            enter_memory_exception(cpu, Some(Exception::Alignment { access, address }))
        }
        Err(MemoryAccessError::Abort(fault)) => {
            enter_memory_exception(cpu, mmu::fault_exception(fault))
        }
        Err(MemoryAccessError::Translation(error)) => Outcome::Event(Event::Translation(error)),
    }
}

/// DC ZVA translates the operand as a store and zeros a single aligned block.
/// At 64 bytes the block cannot straddle this profile's 4 KiB translation.
/// Routing through `mmu::translate_with_type` reuses `PhysicalTlb` and warms
/// `INLINE_WRITE_TLB` for writable Normal non-code pages while still rejecting
/// Device memory and flat mode (`SCTLR_EL1.M == 0`) with `Alignment`.
fn dc_zva(
    cpu: &CpuState,
    monitor: &mut ExclusiveMonitor,
    memory: &mut impl GuestMemory,
    address: u64,
) -> Result<(), MemoryAccessError> {
    let (pa, mem_type) = mmu::translate_with_type(
        cpu,
        memory,
        address,
        LeafAccess::Write,
        AccessClass::Ordinary,
    )?;
    if !mem_type.is_normal() {
        return Err(MemoryAccessError::Alignment {
            access: DataAccess::Write,
            address: VirtualAddress(address),
        });
    }
    let base = pa & !(DC_ZVA_BYTES as u64 - 1);
    memory.write(VirtualAddress(base), &[0; DC_ZVA_BYTES])?;
    monitor.invalidate_range(base, DC_ZVA_BYTES);
    Ok(())
}

const LINK: crate::Gpr = match crate::Gpr::new(30) {
    Some(r) => r,
    None => panic!("X30 is a general-purpose register"),
};

fn system_trap(cpu: &mut CpuState, e: SystemAccessException) -> Outcome {
    take_exception(cpu, Exception::SystemAccess(e));
    Outcome::Fault
}

fn sys_trap(cpu: &mut CpuState, word: u32, rt: OperandRegister) -> Outcome {
    system_trap(
        cpu,
        SystemAccessException::sys64(SystemRegister::from_word(word), rt, false),
    )
}

/// C6.2.195 MSR (immediate), C5.2.2 DAIF, C5.2.10 PAN, C5.2.16 SPSel.
/// At EL0, DAIFSet/DAIFClr trap with EC=0x18 unless SCTLR_EL1.UMA; every other
/// field is undefined there. DIT, SSBS and TCO are not implemented, so those
/// encodings are undefined.
fn pstate(cpu: &mut CpuState, word: u32, field: PstateField, immediate: u8) -> Outcome {
    let el0 = cpu.pstate.el == ExceptionLevel::El0;
    match field {
        PstateField::DaifSet | PstateField::DaifClr => {
            if el0 && cpu.el1.sctlr.0 & (1 << 9) == 0 {
                let iss = (u64::from((word >> 5) & 7) << 17)
                    | (u64::from((word >> 16) & 7) << 14)
                    | (4 << 10)
                    | (31 << 5)
                    | (u64::from((word >> 8) & 15) << 1);
                return system_trap(
                    cpu,
                    SystemAccessException {
                        syndrome: crate::exception::Syndrome((0x18 << 26) | (1 << 25) | iss),
                    },
                );
            }
            let daif = cpu.pstate.daif.0;
            cpu.pstate.daif = InterruptMasks(if field == PstateField::DaifSet {
                daif | immediate
            } else {
                daif & !immediate
            });
        }
        PstateField::SpSel if !el0 => {
            cpu.pstate.sp = if immediate & 1 == 0 {
                StackSelect::El0
            } else {
                StackSelect::El1
            };
        }
        PstateField::Pan if !el0 => cpu.pstate.pan = immediate & 1 != 0,
        PstateField::Uao if !el0 => cpu.pstate.uao = immediate & 1 != 0,
        _ => return undefined(cpu),
    }
    next(cpu);
    Outcome::Continue
}

fn extend(value: u64, e: Extend) -> u64 {
    match e {
        Extend::Uxtb => value & 0xff,
        Extend::Uxth => value & 0xffff,
        Extend::Uxtw => value & 0xffff_ffff,
        Extend::Uxtx | Extend::Sxtx => value,
        Extend::Sxtb => value as u8 as i8 as i64 as u64,
        Extend::Sxth => value as u16 as i16 as i64 as u64,
        Extend::Sxtw => value as u32 as i32 as i64 as u64,
    }
}

/// One data access at `address`: stage-1 translated piecewise when
/// SCTLR_EL1.M is set (`mmu`), every page translated before any byte moves,
/// so a fault on the second page of a crossing access writes nothing.
struct DataAccessor {
    class: AccessClass,
}

impl DataAccessor {
    /// The physical pieces of `[address, address + len)`, at most two.
    ///
    /// Enforces Arm ARM D5.2.9 / B2.5.2 Device-memory alignment whenever
    /// `align > 1`:
    /// - When stage-1 translation is disabled (`SCTLR_EL1.M == 0`), data
    ///   accesses have Device-nGnRnE memory type, so any misaligned access
    ///   returns `MemoryAccessError::Alignment` before any byte is read or
    ///   written.
    /// - When stage-1 translation is enabled (`SCTLR_EL1.M == 1`), if `address`
    ///   is not aligned to `align` and any touched page has
    ///   `Stage1MemoryType::Device`, returns `MemoryAccessError::Alignment`
    ///   before any byte is read or written.
    fn pieces_checked(
        &self,
        cpu: &CpuState,
        memory: &mut impl GuestMemory,
        address: u64,
        len: usize,
        align: u64,
        access: LeafAccess,
    ) -> Result<([(u64, usize); 2], usize), MemoryAccessError> {
        let fault_access = if access == LeafAccess::Write {
            DataAccess::Write
        } else {
            DataAccess::Read
        };
        let misaligned = align > 1 && !address.is_multiple_of(align);
        if !mmu::enabled(cpu) {
            if misaligned {
                return Err(MemoryAccessError::Alignment {
                    access: fault_access,
                    address: VirtualAddress(address),
                });
            }
            return Ok(([(address, len), (0, 0)], 1));
        }
        let first = (PAGE - (address & (PAGE - 1))) as usize;
        let (pa, mem_type) = mmu::translate_with_type(cpu, memory, address, access, self.class)?;
        if misaligned && mem_type.is_device() {
            return Err(MemoryAccessError::Alignment {
                access: fault_access,
                address: VirtualAddress(address),
            });
        }
        if len <= first {
            return Ok(([(pa, len), (0, 0)], 1));
        }
        // FAR for a second-page fault is the lowest address it touches.
        let (next, next_type) = mmu::translate_with_type(
            cpu,
            memory,
            address.wrapping_add(first as u64),
            access,
            self.class,
        )?;
        if misaligned && next_type.is_device() {
            return Err(MemoryAccessError::Alignment {
                access: fault_access,
                address: VirtualAddress(address),
            });
        }
        if next == pa.wrapping_add(first as u64) {
            return Ok(([(pa, len), (0, 0)], 1));
        }
        Ok(([(pa, first), (next, len - first)], 2))
    }

    fn translate_aligned(
        &self,
        cpu: &CpuState,
        memory: &mut impl GuestMemory,
        address: u64,
        access: LeafAccess,
    ) -> Result<u64, MemoryAccessError> {
        if !mmu::enabled(cpu) {
            return Ok(address);
        }
        let (pa, _) = mmu::translate_with_type(cpu, memory, address, access, self.class)?;
        Ok(pa)
    }

    fn read_checked(
        &self,
        cpu: &CpuState,
        memory: &mut impl GuestMemory,
        address: u64,
        bytes: &mut [u8],
        align: u64,
    ) -> Result<(), MemoryAccessError> {
        let (pieces, count) =
            self.pieces_checked(cpu, memory, address, bytes.len(), align, LeafAccess::Read)?;
        let mut at = 0;
        for &(pa, len) in &pieces[..count] {
            memory.read(VirtualAddress(pa), &mut bytes[at..at + len])?;
            at += len;
        }
        Ok(())
    }

    fn write_checked(
        &self,
        cpu: &CpuState,
        monitor: &mut ExclusiveMonitor,
        memory: &mut impl GuestMemory,
        address: u64,
        bytes: &[u8],
        align: u64,
    ) -> Result<(), MemoryAccessError> {
        let (pieces, count) =
            self.pieces_checked(cpu, memory, address, bytes.len(), align, LeafAccess::Write)?;
        let mut at = 0;
        for &(pa, len) in &pieces[..count] {
            memory.write(VirtualAddress(pa), &bytes[at..at + len])?;
            monitor.invalidate_range(pa, len);
            at += len;
        }
        Ok(())
    }
}

const PAGE: u64 = 4096;

/// Sign-extend a `size`-byte value to `width` (W results are zero-extended
/// into the X register, C6.2.142 LDRSB and friends).
fn sign_extend(value: u64, size: MemorySize, width: Width) -> u64 {
    let bits = 8 * u32::from(size.bytes());
    let wide = ((value << (64 - bits)) as i64 >> (64 - bits)) as u64;
    match width {
        Width::X64 => wide,
        Width::W32 => wide & 0xffff_ffff,
    }
}

fn loaded(value: u64, size: MemorySize, op: MemoryOperation, width: Width) -> u64 {
    if op == MemoryOperation::LoadSigned {
        sign_extend(value, size, width)
    } else {
        value
    }
}

fn register_bytes(cpu: &CpuState, register: MemoryRegister) -> [u8; 16] {
    match register {
        MemoryRegister::Integer { register, .. } => u128::from(operand(cpu, register)),
        MemoryRegister::Vector(register) => cpu.read_vector(register),
    }
    .to_le_bytes()
}

fn set_memory_register(
    cpu: &mut CpuState,
    register: MemoryRegister,
    bytes: [u8; 16],
    size: MemorySize,
    op: MemoryOperation,
) {
    let value = u128::from_le_bytes(bytes);
    match register {
        MemoryRegister::Integer { register, width } => {
            set_operand(cpu, register, loaded(value as u64, size, op, width));
        }
        // A narrow SIMD&FP load zeros the upper bits of the 128-bit register.
        MemoryRegister::Vector(register) => cpu.write_vector(register, value),
    }
}

enum MemoryAccessError {
    Provider(MemoryFault),
    Alignment {
        access: DataAccess,
        address: VirtualAddress,
    },
    Abort(Aarch64Fault),
    Translation(Stage1Error),
}

impl From<MemoryFault> for MemoryAccessError {
    fn from(fault: MemoryFault) -> Self {
        Self::Provider(fault)
    }
}

impl From<Stage1Error> for MemoryAccessError {
    fn from(error: Stage1Error) -> Self {
        match error {
            Stage1Error::Abort(fault) => Self::Abort(fault),
            other => Self::Translation(other),
        }
    }
}

fn data_access(operation: MemoryOperation) -> DataAccess {
    if operation == MemoryOperation::Store {
        DataAccess::Write
    } else {
        DataAccess::Read
    }
}

/// DDI0487G.a J1.1 AArch64.CheckAlignment; this profile lacks FEAT_LSE2.
fn check_alignment(address: u64, bytes: u64, access: DataAccess) -> Result<(), MemoryAccessError> {
    if !address.is_multiple_of(bytes) {
        return Err(MemoryAccessError::Alignment {
            access,
            address: VirtualAddress(address),
        });
    }
    Ok(())
}

/// A structure instruction touches at most 64 bytes, even if its vector list
/// wraps from V31 to V0. Stage-1 faults precede any load result or writeback.
fn structure_access(
    cpu: &mut CpuState,
    monitor: &mut ExclusiveMonitor,
    memory: &mut impl GuestMemory,
    m: StructureMemory,
) -> Result<(), MemoryAccessError> {
    let address = operand(cpu, m.base);
    let access = data_access(m.operation);
    let element = usize::from(m.element.bytes());
    if cpu.el1.sctlr.alignment_check() {
        check_alignment(address, element as u64, access)?;
    }
    let register_count = usize::from(m.register_count);
    let vector_bytes = usize::from(m.vector_bytes);
    let lanes = vector_bytes / element;
    let transfer_lanes = match m.layout {
        StructureLayout::Sequential | StructureLayout::Interleaved => lanes,
        StructureLayout::Lane(_) | StructureLayout::Replicate => 1,
    };
    let len = register_count * transfer_lanes * element;
    let mut buffer = [0; 64];
    let data = DataAccessor {
        class: AccessClass::Ordinary,
    };
    if access == DataAccess::Read {
        data.read_checked(cpu, memory, address, &mut buffer[..len], element as u64)?;
    }
    for register in 0..register_count {
        let index = (usize::from(m.first.number()) + register) % cpu.vectors.len();
        let mut bytes =
            if access == DataAccess::Write || matches!(m.layout, StructureLayout::Lane(_)) {
                cpu.vectors[index].to_le_bytes()
            } else {
                [0; 16]
            };
        let result_lanes = if matches!(m.layout, StructureLayout::Replicate) {
            lanes
        } else {
            transfer_lanes
        };
        for lane in 0..result_lanes {
            let (in_memory, in_vector) = match m.layout {
                StructureLayout::Sequential => (register * lanes + lane, lane),
                StructureLayout::Interleaved => (lane * register_count + register, lane),
                StructureLayout::Lane(index) => (register, usize::from(index)),
                StructureLayout::Replicate => (register, lane),
            };
            let mem = &mut buffer[in_memory * element..][..element];
            let reg = &mut bytes[in_vector * element..][..element];
            if access == DataAccess::Read {
                reg.copy_from_slice(mem);
            } else {
                mem.copy_from_slice(reg);
            }
        }
        if access == DataAccess::Read {
            cpu.vectors[index] = u128::from_le_bytes(bytes);
        }
    }
    if access == DataAccess::Write {
        data.write_checked(
            cpu,
            monitor,
            memory,
            address,
            &buffer[..len],
            element as u64,
        )?;
    }
    match m.writeback {
        StructureWriteback::None => {}
        StructureWriteback::TransferBytes => {
            set_operand(cpu, m.base, address.wrapping_add(len as u64));
        }
        StructureWriteback::Register(r) => {
            let offset = operand(cpu, OperandRegister::Gpr(r));
            set_operand(cpu, m.base, address.wrapping_add(offset));
        }
    }
    Ok(())
}

/// Returns Ok(None) when the instruction is not a supported memory form.
fn memory_operation(
    cpu: &mut CpuState,
    monitor: &mut ExclusiveMonitor,
    memory: &mut impl GuestMemory,
    i: &GuestInstruction,
) -> Result<Option<()>, MemoryAccessError> {
    match i.instruction() {
        Instruction::Prefetch => {}
        Instruction::StructureMemory(m) => structure_access(cpu, monitor, memory, m)?,
        Instruction::ScalarMemory(m) | Instruction::UnprivilegedMemory(m) => {
            let data = DataAccessor {
                class: if matches!(i.instruction(), Instruction::UnprivilegedMemory(_)) {
                    AccessClass::Unprivileged
                } else {
                    AccessClass::Ordinary
                },
            };
            let (address, writeback) = match m.address {
                MemoryAddress::Immediate {
                    base,
                    offset,
                    index,
                    ..
                } => {
                    let b = operand(cpu, base);
                    let moved = b.wrapping_add(offset.bytes() as i64 as u64);
                    match index {
                        MemoryIndex::Offset => (moved, None),
                        MemoryIndex::Pre => (moved, Some((base, moved))),
                        MemoryIndex::Post => (b, Some((base, moved))),
                    }
                }
                MemoryAddress::Register {
                    base,
                    offset,
                    extend: e,
                    scaled,
                } => {
                    let shift = if scaled {
                        m.size.bytes().trailing_zeros()
                    } else {
                        0
                    };
                    let index = extend(operand(cpu, offset), e) << shift;
                    (operand(cpu, base).wrapping_add(index), None)
                }
                MemoryAddress::Literal(offset) => {
                    (cpu.pc.0.wrapping_add(offset.bytes() as u64), None)
                }
            };
            let access = data_access(m.operation);
            if cpu.el1.sctlr.alignment_check() {
                check_alignment(address, u64::from(m.size.bytes()), access)?;
            }
            let size = usize::from(m.size.bytes());
            let align = u64::from(m.size.bytes());
            if access == DataAccess::Write {
                data.write_checked(
                    cpu,
                    monitor,
                    memory,
                    address,
                    &register_bytes(cpu, m.register)[..size],
                    align,
                )?;
            } else {
                let mut bytes = [0; 16];
                data.read_checked(cpu, memory, address, &mut bytes[..size], align)?;
                set_memory_register(cpu, m.register, bytes, m.size, m.operation);
            }
            if let Some((base, value)) = writeback {
                set_operand(cpu, base, value);
            }
        }
        Instruction::PairMemory(p) => {
            let b = operand(cpu, p.base);
            let moved = b.wrapping_add(p.offset.bytes() as i64 as u64);
            let address = if p.index == MemoryIndex::Post {
                b
            } else {
                moved
            };
            let step = u64::from(p.size.bytes());
            let access = data_access(p.operation);
            let data = DataAccessor {
                class: AccessClass::Ordinary,
            };
            if cpu.el1.sctlr.alignment_check() {
                check_alignment(address, step, access)?;
            }
            let size = usize::from(p.size.bytes());
            let next_address = address.wrapping_add(step);
            if access == DataAccess::Write {
                // Both halves translate and pass Device alignment before either is written.
                data.pieces_checked(cpu, memory, address, 2 * size, step, LeafAccess::Write)?;
                data.write_checked(
                    cpu,
                    monitor,
                    memory,
                    address,
                    &register_bytes(cpu, p.first)[..size],
                    step,
                )?;
                data.write_checked(
                    cpu,
                    monitor,
                    memory,
                    next_address,
                    &register_bytes(cpu, p.second)[..size],
                    step,
                )?;
            } else {
                let mut first = [0; 16];
                let mut second = [0; 16];
                data.read_checked(cpu, memory, address, &mut first[..size], step)?;
                data.read_checked(cpu, memory, next_address, &mut second[..size], step)?;
                set_memory_register(cpu, p.first, first, p.size, p.operation);
                set_memory_register(cpu, p.second, second, p.size, p.operation);
            }
            if p.index != MemoryIndex::Offset {
                set_operand(cpu, p.base, moved);
            }
        }
        Instruction::AtomicTransfer(t) => {
            let Some(width) = AtomicWidth::from_memory_size(t.size) else {
                return Ok(None);
            };
            let data = DataAccessor {
                class: AccessClass::Ordinary,
            };
            let address = operand(cpu, t.base);
            let step = width.bytes() as u64;
            let count = if t.second.is_some() { 2 } else { 1 };
            // An exclusive pair checks its full size. Check before the
            // reservation test, the early-fault choice permitted by STXR.
            let access = match t.kind {
                AtomicTransferKind::LoadAcquire | AtomicTransferKind::LoadExclusive { .. } => {
                    DataAccess::Read
                }
                AtomicTransferKind::StoreRelease | AtomicTransferKind::StoreExclusive { .. } => {
                    DataAccess::Write
                }
            };
            check_alignment(address, step * count, access)?;
            match t.kind {
                AtomicTransferKind::LoadAcquire => {
                    let pa = data.translate_aligned(cpu, memory, address, LeafAccess::Read)?;
                    let value =
                        memory.atomic_load(VirtualAddress(pa), width, AtomicOrdering::Acquire)?;
                    set_operand(cpu, t.first, value);
                }
                AtomicTransferKind::StoreRelease => {
                    let pa = data.translate_aligned(cpu, memory, address, LeafAccess::Write)?;
                    memory.atomic_store(
                        VirtualAddress(pa),
                        width,
                        operand(cpu, t.first),
                        AtomicOrdering::Release,
                    )?;
                    monitor.invalidate_range(pa, width.bytes());
                }
                AtomicTransferKind::LoadExclusive { acquire } => {
                    let pa = data.translate_aligned(cpu, memory, address, LeafAccess::Read)?;
                    let ordering = if acquire {
                        AtomicOrdering::Acquire
                    } else {
                        AtomicOrdering::Relaxed
                    };
                    let shape = match (t.second, width) {
                        (None, width) => ExclusiveShape::Scalar(width),
                        (Some(_), AtomicWidth::U32) => ExclusiveShape::PairU64,
                        (Some(_), AtomicWidth::U64) => ExclusiveShape::PairU128,
                        (Some(_), _) => return Ok(None),
                    };
                    let (value, token) =
                        memory.exclusive_load(VirtualAddress(pa), shape, ordering)?;
                    match (t.second, value) {
                        (None, ExclusiveValue::Scalar(val)) => set_operand(cpu, t.first, val),
                        (Some(second), ExclusiveValue::PairU64(lo, hi)) => {
                            set_operand(cpu, t.first, u64::from(lo));
                            set_operand(cpu, second, u64::from(hi));
                        }
                        (Some(second), ExclusiveValue::PairU128(lo, hi)) => {
                            set_operand(cpu, t.first, lo);
                            set_operand(cpu, second, hi);
                        }
                        _ => return Ok(None),
                    }
                    monitor.reservation = Some(ExclusiveReservation {
                        va: address,
                        pa,
                        shape,
                        token,
                    });
                }
                AtomicTransferKind::StoreExclusive { release, status } => {
                    let success_ord = if release {
                        AtomicOrdering::Release
                    } else {
                        AtomicOrdering::Relaxed
                    };
                    let shape = match (t.second, width) {
                        (None, width) => ExclusiveShape::Scalar(width),
                        (Some(_), AtomicWidth::U32) => ExclusiveShape::PairU64,
                        (Some(_), AtomicWidth::U64) => ExclusiveShape::PairU128,
                        (Some(_), _) => return Ok(None),
                    };
                    let matched_pa = monitor
                        .reservation
                        .as_ref()
                        .filter(|res| res.va == address && res.shape == shape)
                        .map(|res| res.pa);
                    let succeeded = if let Some(expected_pa) = matched_pa {
                        let pa = data.translate_aligned(cpu, memory, address, LeafAccess::Write)?;
                        if pa != expected_pa {
                            false
                        } else {
                            let desired = match (t.second, shape) {
                                (None, ExclusiveShape::Scalar(w)) => {
                                    ExclusiveValue::Scalar(operand(cpu, t.first) & w.mask())
                                }
                                (Some(second), ExclusiveShape::PairU64) => ExclusiveValue::PairU64(
                                    operand(cpu, t.first) as u32,
                                    operand(cpu, second) as u32,
                                ),
                                (Some(second), ExclusiveShape::PairU128) => {
                                    ExclusiveValue::PairU128(
                                        operand(cpu, t.first),
                                        operand(cpu, second),
                                    )
                                }
                                _ => return Ok(None),
                            };
                            if let Some(res) = monitor.reservation.take() {
                                memory.exclusive_store(
                                    VirtualAddress(pa),
                                    res.token,
                                    shape,
                                    desired,
                                    success_ord,
                                )?
                            } else {
                                false
                            }
                        }
                    } else {
                        false
                    };
                    monitor.clear();
                    set_operand(cpu, status, u64::from(!succeeded));
                }
            }
        }
        Instruction::AtomicRmw(a) => {
            let Some(width) = AtomicWidth::from_memory_size(a.size) else {
                return Ok(None);
            };
            let address = operand(cpu, a.base);
            // TranslateAddressForAtomicAccess checks alignment as a read.
            check_alignment(address, width.bytes() as u64, DataAccess::Read)?;
            let data = DataAccessor {
                class: AccessClass::Ordinary,
            };
            let pa = data.translate_aligned(cpu, memory, address, LeafAccess::Write)?;
            let ordering = match (a.acquires(), a.release) {
                (false, false) => AtomicOrdering::Relaxed,
                (true, false) => AtomicOrdering::Acquire,
                (false, true) => AtomicOrdering::Release,
                (true, true) => AtomicOrdering::AcqRel,
            };
            let src = operand(cpu, a.source);
            let old = memory.atomic_rmw(VirtualAddress(pa), width, a.op, src, ordering)?;
            monitor.invalidate_range(pa, width.bytes());
            set_operand(cpu, a.destination, old);
        }
        Instruction::AtomicCas(c) => {
            let Some(width) = AtomicWidth::from_memory_size(c.size) else {
                return Ok(None);
            };
            let address = operand(cpu, c.base);
            // TranslateAddressForAtomicAccess checks alignment as a read.
            check_alignment(address, width.bytes() as u64, DataAccess::Read)?;
            let data = DataAccessor {
                class: AccessClass::Ordinary,
            };
            let pa = data.translate_aligned(cpu, memory, address, LeafAccess::Write)?;
            let success_ord = match (c.acquire, c.release) {
                (false, false) => AtomicOrdering::Relaxed,
                (true, false) => AtomicOrdering::Acquire,
                (false, true) => AtomicOrdering::Release,
                (true, true) => AtomicOrdering::AcqRel,
            };
            let failure_ord = if c.acquire {
                AtomicOrdering::Acquire
            } else {
                AtomicOrdering::Relaxed
            };
            let expected = operand(cpu, c.compare);
            let desired = operand(cpu, c.value);
            let old = memory.atomic_compare_exchange_value(
                VirtualAddress(pa),
                width,
                expected,
                desired,
                success_ord,
                failure_ord,
            )?;
            monitor.invalidate_range(pa, width.bytes());
            set_operand(cpu, c.compare, old);
        }
        _ => return Ok(None),
    }
    Ok(Some(()))
}

#[cfg(all(test, feature = "loom"))]
mod loom_models {
    use super::*;
    use loom::sync::{Arc, Mutex};
    use loom::thread;

    /// Exhaustively verify under Loom that concurrent 128-bit `LDXP`/`STXP`
    /// (two 64-bit halves under `ExclusiveGranuleTable`) racing against a
    /// 64-bit upper-word write never overlaps in the critical section
    /// (`try_lock` succeeds on every interleaving -> strict happens-before,
    /// zero mixed-size concurrent access) and loses zero updates.
    #[test]
    fn loom_pair128_exclusive_vs_u64_peer_is_race_free_and_lossless() {
        loom::model(|| {
            let table = Arc::new(ExclusiveGranuleTable::new());
            let storage = Arc::new(Mutex::new([0u8; 128]));

            let t_peer = Arc::clone(&table);
            let s_peer = Arc::clone(&storage);
            let peer = thread::spawn(move || {
                // Coherent 64-bit increment on upper word (+8) of granule 0.
                t_peer
                    .with_write_range(8, 8, || -> Result<(), ()> {
                        let mut bytes = s_peer
                            .try_lock()
                            .expect("DATA RACE: concurrent write inside granule stripe lock");
                        let hi = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
                        bytes[8..16].copy_from_slice(&hi.wrapping_add(1).to_le_bytes());
                        Ok(())
                    })
                    .unwrap();
            });

            // Guest 128-bit LDAXP/STLXP retry loop on [0..16] incrementing both
            // lo (+0) and hi (+8) atomically as two 64-bit halves under the
            // granule stripe lock.
            loop {
                let ((lo, hi), token) = table.exclusive_load_locked(0, || {
                    let bytes = storage
                        .try_lock()
                        .expect("DATA RACE: concurrent read inside granule stripe lock");
                    let lo = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
                    let hi = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
                    (lo, hi)
                });
                let committed = table
                    .try_exclusive_commit(0, token, || -> Result<(), ()> {
                        let mut bytes = storage
                            .try_lock()
                            .expect("DATA RACE: concurrent STXP inside granule stripe lock");
                        bytes[0..8].copy_from_slice(&lo.wrapping_add(1).to_le_bytes());
                        bytes[8..16].copy_from_slice(&hi.wrapping_add(1).to_le_bytes());
                        Ok(())
                    })
                    .unwrap();
                if committed.is_some() {
                    break;
                }
            }

            peer.join().unwrap();
            let bytes = storage.try_lock().expect("quiesced after join");
            let lo = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
            let hi = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
            assert_eq!((lo, hi), (1, 2));
        });
    }

    /// Exhaustively verify under Loom that an intervening A->B->A peer write
    /// and a peer write to another word in the same 64-byte granule ALWAYS
    /// invalidate `try_exclusive_commit`, while a write to a different granule
    /// (+64) lets `try_exclusive_commit` succeed.
    #[test]
    fn loom_aba_and_same_granule_other_word_always_fail_stxr() {
        loom::model(|| {
            let table = Arc::new(ExclusiveGranuleTable::new());
            let storage = Arc::new(Mutex::new([0u8; 128]));

            // Seed initial value A = 0x11 at offset 0.
            table
                .with_write_range(0, 1, || -> Result<(), ()> {
                    storage.try_lock().expect("seed lock")[0] = 0x11;
                    Ok(())
                })
                .unwrap();

            // Guest LDXRB samples token before peer runs.
            let (obs, token) =
                table.exclusive_load_locked(0, || storage.try_lock().expect("read lock")[0]);
            assert_eq!(obs, 0x11);

            let t_peer = Arc::clone(&table);
            let s_peer = Arc::clone(&storage);
            let peer = thread::spawn(move || {
                // Peer writes A -> B -> A on byte 0.
                t_peer
                    .with_write_range(0, 1, || -> Result<(), ()> {
                        s_peer.try_lock().expect("peer B lock")[0] = 0x22;
                        Ok(())
                    })
                    .unwrap();
                t_peer
                    .with_write_range(0, 1, || -> Result<(), ()> {
                        s_peer.try_lock().expect("peer A lock")[0] = 0x11;
                        Ok(())
                    })
                    .unwrap();
            });
            peer.join().unwrap();

            // Guest STXRB MUST fail even though byte 0 is 0x11 again.
            let committed = table
                .try_exclusive_commit(0, token, || -> Result<(), ()> {
                    storage.try_lock().expect("commit lock")[0] = 0xff;
                    Ok(())
                })
                .unwrap();
            assert!(committed.is_none(), "STXRB must fail after A->B->A");
            assert_eq!(storage.try_lock().expect("check A")[0], 0x11);

            // Same-granule different-word (+56) must invalidate reservation on 0.
            let token2 = table.exclusive_load_locked(0, || ()).1;
            let t_peer2 = Arc::clone(&table);
            let s_peer2 = Arc::clone(&storage);
            let peer2 = thread::spawn(move || {
                t_peer2
                    .with_write_range(56, 8, || -> Result<(), ()> {
                        s_peer2.try_lock().expect("same-granule lock")[56..64]
                            .copy_from_slice(&0xdead_beefu64.to_le_bytes());
                        Ok(())
                    })
                    .unwrap();
            });
            peer2.join().unwrap();
            let committed2 = table
                .try_exclusive_commit(0, token2, || -> Result<(), ()> {
                    storage.try_lock().expect("commit2 lock")[0] = 0xee;
                    Ok(())
                })
                .unwrap();
            assert!(
                committed2.is_none(),
                "STXR must fail after same-granule different-word write"
            );

            // Different granule (+64) must allow commit.
            let token3 = table.exclusive_load_locked(0, || ()).1;
            let t_peer3 = Arc::clone(&table);
            let s_peer3 = Arc::clone(&storage);
            let peer3 = thread::spawn(move || {
                t_peer3
                    .with_write_range(64, 8, || -> Result<(), ()> {
                        s_peer3.try_lock().expect("other-granule lock")[64..72]
                            .copy_from_slice(&0xcafe_babeu64.to_le_bytes());
                        Ok(())
                    })
                    .unwrap();
            });
            peer3.join().unwrap();
            let committed3 = table
                .try_exclusive_commit(0, token3, || -> Result<(), ()> {
                    storage.try_lock().expect("commit3 lock")[0] = 0x77;
                    Ok(())
                })
                .unwrap();
            assert!(
                committed3.is_some(),
                "STXR must succeed after different-granule write"
            );
            assert_eq!(storage.try_lock().expect("check committed")[0], 0x77);
        });
    }

    /// P0 #2 loom witness: a concurrent write to a different 64-byte granule
    /// that aliases the EXACT same stripe (`+ EXCLUSIVE_STRIPE_COUNT * 64`)
    /// MUST NEVER invalidate an open reservation on granule 0, in any
    /// interleaving.
    #[test]
    fn loom_stripe_aliased_unrelated_granule_never_invalidates_reservation() {
        loom::model(|| {
            let table = Arc::new(ExclusiveGranuleTable::new());
            let alias_pa = (EXCLUSIVE_STRIPE_COUNT as u64) << EXCLUSIVE_GRANULE_SHIFT;
            assert_eq!(
                ExclusiveGranuleTable::stripe_index(0),
                ExclusiveGranuleTable::stripe_index(alias_pa),
                "test setup must hash both granules to the exact same stripe"
            );

            let token = table.exclusive_load_locked(0, || ()).1;
            let t_peer = Arc::clone(&table);
            let peer = thread::spawn(move || {
                t_peer
                    .with_write_range(alias_pa, 8, || -> Result<(), ()> { Ok(()) })
                    .unwrap();
            });

            let committed = table
                .try_exclusive_commit(0, token, || -> Result<u64, ()> { Ok(0xfeed_face) })
                .unwrap();
            peer.join().unwrap();
            assert_eq!(
                committed,
                Some(0xfeed_face),
                "stripe-aliased write to different granule must never fail exclusive commit"
            );
        });
    }

    /// Foreign-table authority witness: an `ExclusiveToken` minted by table A
    /// must be refused by table B even when table B independently registered
    /// the exact same granule PA in the same watch slot with the same ticket,
    /// leaving table B's own watch untouched.
    #[test]
    fn loom_foreign_table_exclusive_token_is_refused_without_mutating_target() {
        loom::model(|| {
            let table_a = ExclusiveGranuleTable::new();
            let table_b = ExclusiveGranuleTable::new();
            let token_a = table_a.exclusive_load_locked(0x1000, || ()).1;
            let token_b = table_b.exclusive_load_locked(0x1000, || ()).1;

            let mut foreign_called = false;
            let refused = table_b
                .try_exclusive_commit(0x1000, token_a, || -> Result<u64, ()> {
                    foreign_called = true;
                    Ok(7)
                })
                .unwrap();
            assert_eq!(
                refused, None,
                "foreign ExclusiveToken from table A must be refused by table B"
            );
            assert!(
                !foreign_called,
                "refused foreign ExclusiveToken must not invoke commit closure"
            );

            let own = table_b
                .try_exclusive_commit(0x1000, token_b, || -> Result<u64, ()> { Ok(99) })
                .unwrap();
            assert_eq!(
                own,
                Some(99),
                "refused foreign token must leave table B's own reservation intact"
            );
        });
    }
}

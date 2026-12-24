//! The software MMU's physical-retirement venue on the neutral invalidation
//! domain (`crate::invalidation`, #681 slice 2, #607).
//!
//! An [`ExtentTable`](crate::ExtentTable) owns one domain. Every soft vCPU is
//! a member holding a [`SoftVcpuSeat`]; its translation cache is its
//! [`SoftTlb`]. Physical ownership retirement (an extent removed or replaced,
//! a root generation removed or replaced) is keyed by the frame, not by one
//! address space, so it is a domain-wide request: every seated member owes
//! it, whatever root it runs. The venue:
//! - kick: the member's exit flag. It tells an embedder's run loop. A running
//!   member comes back to block entry without it: translated code follows
//!   links for a few hundred blocks at most (`block_cache::CHAIN_QUANTUM`);
//! - safe point: block entry, a lock-free own-line `has_debt` check;
//! - local invalidation: [`SoftTlb::flush_all`] for
//!   [`InvalidationKind::Unmap`], [`SoftTlb::flush_write_plane`] for
//!   [`InvalidationKind::RevokeWrite`] (#684).
//!
//! Running is a scope, not a flag a caller must remember to clear: a CPU
//! runs only inside a [`RunningSeat`] (or an embedder's guard built on the
//! `unsafe` unguarded entry points), whose drop parks it, and host-side
//! access of a parked CPU runs inside a [`SeatAdmission`], whose drop parks
//! it again. A parked CPU is never waited on.
//!
//! A running member serves at block entry. A pointer translated inside a block
//! stays usable until the block ends, because no request it owes can complete
//! before its next safe point. The one exception is a CPU that has to wait in
//! the middle ([`SoftVcpuSeat::stop`] and its sisters). It is parked meanwhile,
//! and serves when it comes in again. So these borrow its translations, and a
//! pointer from before doesn't survive them.
//!
//! No coordinator is needed: completion is the neutral
//! [`PendingInvalidation::try_complete`], and retired identities wait in a
//! [`ReclaimQueue`](crate::invalidation::ReclaimQueue)
//! that only a [`DomainCompletion`] drains.
use alloc::sync::Arc;
use core::convert::Infallible;
use core::num::NonZeroU64;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use crate::code::{Changing, Code};
use crate::domains::{AuthenticatedGpa, RootGpa};
use crate::everyone::{Alone, Everyone};
use crate::invalidation::{
    DomainCompletion, DomainNonce, InvalidationGeneration, InvalidationKind, InvalidationScope,
    InvalidationVenue, MemberSeat, PendingInvalidation, ReclaimTag, SeatError, ServedTable,
    ServedWord, TableHandle,
};
use carrick_wire::{CpuId, wrong};

use crate::{tlb::SoftTlb, walker::ExtentTableId};

/// Soft vCPUs one physical inventory can seat: the neutral table's
/// counted-mask width.
pub const SOFT_VCPU_MEMBERS: usize = crate::invalidation::SERVED_TABLE_MAX_MEMBERS;
const _: () = assert!(SOFT_VCPU_MEMBERS <= crate::everyone::MOST_CPUS);

/// One member's exit flag and runner token, alone on its coherence granule
/// so a kick never bounces another member's line.
#[repr(C, align(128))]
#[derive(Debug)]
struct MemberSlot {
    exit: AtomicBool,
    /// Identity of the thread running this member, zero when parked. Written
    /// only on a park/run transition, never per block.
    runner: AtomicUsize,
}

impl MemberSlot {
    const fn new() -> Self {
        Self {
            exit: AtomicBool::new(false),
            runner: AtomicUsize::new(0),
        }
    }
}

/// The calling thread's identity: the address of a thread-local, unique
/// among live threads. 1.7b does without it: there a CPU can't leave its thread.
pub(crate) fn current_thread_token() -> usize {
    std::thread_local! {
        static TOKEN: u8 = const { 0 };
    }
    TOKEN.with(|token| core::ptr::from_ref(token) as usize)
}

/// The terminal flag alone on its line: read (never written) per block.
#[repr(C, align(128))]
#[derive(Debug)]
struct TerminalLine(AtomicBool);

/// The invalidation domain of one physical inventory: the neutral served
/// table, one slot per member, the terminal flag and the kick count.
#[derive(Debug)]
pub(crate) struct SoftDomain<W: ServedWord = AtomicU64> {
    table: ServedTable<SOFT_VCPU_MEMBERS, W>,
    slots: [MemberSlot; SOFT_VCPU_MEMBERS],
    /// Set once, when a retirement could not be published: every member
    /// refuses to translate from then on.
    terminal: TerminalLine,
    /// Which frames hold code.
    code: Code,
    /// Which CPUs may use an address, and who waits.
    everyone: Everyone,
    /// Kicks issued by retirements (a retirement-path RMW, never per block).
    kicks: AtomicU64,
}

/// Owning handle to a `SoftDomain`: a soft vCPU outlives any borrow of its
/// inventory, so its seat holds the domain through this handle.
#[derive(Debug)]
pub struct SoftDomainHandle<W: ServedWord = AtomicU64>(Arc<SoftDomain<W>>);

impl<W: ServedWord> Clone for SoftDomainHandle<W> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

// SAFETY: every clone shares one `Arc`, so every call returns the same table.
unsafe impl<W: ServedWord> TableHandle<SOFT_VCPU_MEMBERS, W> for SoftDomainHandle<W> {
    fn table(&self) -> &ServedTable<SOFT_VCPU_MEMBERS, W> {
        &self.0.table
    }
}

impl<W: ServedWord> SoftDomainHandle<W> {
    pub(crate) fn new() -> Self {
        Self::with_code_epoch(1)
    }

    pub(crate) fn with_code_epoch(initial: u64) -> Self {
        /// How many tables there have been. It belongs to no machine: a completion may outlive the table that it is
        /// from, and must mean nothing to any other. An address in memory comes back, a count doesn't.
        static TABLES: AtomicU64 = AtomicU64::new(1);
        let number = TABLES.fetch_add(1, Ordering::Relaxed);
        let number = NonZeroU64::new(number).expect("nobody makes 2^64 tables");
        Self(Arc::new(SoftDomain {
            // SAFETY: nobody else gets this number.
            table: ServedTable::with_domain(unsafe { DomainNonce::from_issued(number) }),
            slots: [const { MemberSlot::new() }; SOFT_VCPU_MEMBERS],
            terminal: TerminalLine(AtomicBool::new(false)),
            code: Code::new(initial),
            everyone: Everyone::default(),
            kicks: AtomicU64::new(0),
        }))
    }

    pub(crate) fn nonce(&self) -> core::num::NonZeroU64 {
        self.table().domain().get()
    }

    pub fn same_domain(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    fn venue<'a, F>(&'a self, tlb: Option<&'a mut SoftTlb>, relax: F) -> SoftVenue<'a, F> {
        SoftVenue {
            tlb,
            slots: &self.0.slots,
            kicks: &self.0.kicks,
            relax,
        }
    }

    pub(crate) fn kicks(&self) -> u64 {
        self.0.kicks.load(Ordering::Relaxed)
    }

    /// Stop every member: the domain can no longer publish retirements, so
    /// no CPU may keep translating through caches it cannot invalidate.
    pub(crate) fn make_terminal(&self) {
        self.0.terminal.0.store(true, Ordering::SeqCst);
    }

    pub(crate) fn is_terminal(&self) -> bool {
        self.0.terminal.0.load(Ordering::Acquire)
    }

    /// Whether `seat` belongs to this invalidation domain (lock-free pointer check).
    pub fn is_member(&self, seat: &SoftVcpuSeat<W>) -> bool {
        seat.belongs_to(self)
    }

    pub(crate) fn code(&self) -> &Code {
        &self.0.code
    }

    pub(crate) fn everyone(&self) -> &Everyone {
        &self.0.everyone
    }

    #[cfg(test)]
    pub(crate) fn table_for_test(&self) -> &ServedTable<SOFT_VCPU_MEMBERS, W> {
        &self.0.table
    }
}

type NoRelax = fn() -> Result<(), Infallible>;

const fn no_relax() -> Result<(), Infallible> {
    Ok(())
}

/// The soft venue: the member's own [`SoftTlb`] (absent for a host
/// requester, which caches no translations), the domain's member slots, and
/// the wait policy of whoever waits.
pub(crate) struct SoftVenue<'a, F> {
    tlb: Option<&'a mut SoftTlb>,
    slots: &'a [MemberSlot],
    kicks: &'a AtomicU64,
    relax: F,
}

// SAFETY:
// - one cache owner per seat: a `SoftVcpuSeat` is owned by exactly one soft
//   CPU context together with its one `SoftTlb`, and every serve passes that
//   TLB; a fresh seat is claimed with the TLB it will serve;
// - `invalidate_local` is complete on return: the soft TLB is plain memory
//   owned by the calling thread, and both flushes overwrite every entry the
//   kind makes stale (all three planes for Unmap, the write plane and its
//   large-page shifts for RevokeWrite), for every root at once. A host
//   requester (`tlb: None`) caches no translations, so its flush is vacuous;
// - stopped: a member runs only inside a `RunningSeat`/`SeatAdmission` (or
//   an unguarded entry whose caller parks on every path), whose drop parks;
//   every return to translation enters first;
// - kick: a running member reaches block entry (its safe point) after a
//   few hundred blocks at the latest, kicked or not;
// - no `install`: requests here are domain-wide and never match a context.
unsafe impl<F, E> InvalidationVenue for SoftVenue<'_, F>
where
    F: FnMut() -> Result<(), E>,
{
    type Tag = RootGpa;
    type Error = E;
    const SCOPE: InvalidationScope = InvalidationScope::PerCpu;

    fn kick(&self, cpu: CpuId) {
        if let Some(slot) = usize::try_from(cpu.0)
            .ok()
            .and_then(|index| self.slots.get(index))
        {
            slot.exit.store(true, Ordering::Release);
            self.kicks.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn invalidate_local(
        &mut self,
        kind: InvalidationKind,
        _scope: InvalidationScope,
    ) -> Result<(), E> {
        if let Some(tlb) = self.tlb.as_deref_mut() {
            match kind {
                InvalidationKind::Unmap => tlb.flush_all(),
                InvalidationKind::RevokeWrite => tlb.flush_write_plane(),
            }
        }
        Ok(())
    }

    fn relax(&mut self) -> Result<(), E> {
        (self.relax)()
    }
}

/// Why a soft vCPU could not join an inventory's domain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SoftSeatError {
    /// Every member of the domain is seated.
    Full,
}

/// The inventory can no longer publish retirements: no CPU may translate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InventoryTerminal;

/// Why [`SoftVcpu::admit`] refused before touching the TLB.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SoftAdmitError {
    /// The vCPU is not seated in the given inventory's invalidation domain.
    ForeignInventory,
    /// The inventory went terminal: no CPU may translate.
    Terminal,
}

/// How a host-side guest access was admitted by an unguarded entry; hand it
/// back to [`SoftVcpuSeat::release`] after the access.
#[must_use = "a parked CPU stays admitted until the admission is released"]
#[derive(Debug, Eq, PartialEq)]
pub enum LookupAdmission {
    /// The CPU was already running; nothing to undo.
    Running,
    /// The CPU was parked and entered for this access; it parks again.
    Entered,
}

/// One soft vCPU's membership in its inventory's domain: the only writer of
/// its member words. Dropping it stops the member and frees the seat.
///
/// The split-field entry points on this type ([`Self::block_entry_unguarded`],
/// [`Self::admit_unguarded`], [`SoftRequester::new_unguarded`]) are `unsafe`
/// primitives for embedders such as `SoftCpuContext` whose `#[repr(C)]` JIT
/// layout places [`SoftTlb`] and [`SoftVcpuSeat`] in separate private fields.
/// Safe callers use [`SoftVcpu`], which owns the seat and its [`SoftTlb`]
/// together so they can never be mismatched.
#[derive(Debug)]
pub struct SoftVcpuSeat<W: ServedWord = AtomicU64> {
    seat: MemberSeat<SoftDomainHandle<W>, SOFT_VCPU_MEMBERS, W>,
    domain: SoftDomainHandle<W>,
    running: bool,
    enters: u64,
}

impl<W: ServedWord> SoftVcpuSeat<W> {
    /// Claim a seat for `tlb` without bundling them into a [`SoftVcpu`].
    ///
    /// # Safety
    /// The caller pairs the returned seat 1:1 with `tlb` for the seat's
    /// entire lifetime, never swaps `tlb` with another [`SoftTlb`], and
    /// passes that exact `tlb` to every [`Self::block_entry_unguarded`],
    /// [`Self::admit_unguarded`], and [`SoftRequester::new_unguarded`] call
    /// on this seat.
    pub(crate) unsafe fn claim_unguarded(
        domain: &SoftDomainHandle<W>,
        tlb: &mut SoftTlb,
    ) -> Result<Self, SoftSeatError> {
        for index in 0..SOFT_VCPU_MEMBERS {
            let cpu = CpuId(index as u32);
            let mut venue = domain.venue(Some(&mut *tlb), no_relax as NoRelax);
            match MemberSeat::claim(domain.clone(), cpu, &mut venue) {
                Ok(seat) => {
                    let slot = &domain.0.slots[index];
                    slot.exit.store(false, Ordering::Release);
                    slot.runner.store(0, Ordering::Release);
                    return Ok(Self {
                        seat,
                        domain: domain.clone(),
                        running: false,
                        enters: 0,
                    });
                }
                Err(SeatError::Claimed) => {}
                Err(SeatError::OutOfRange) => break,
                Err(SeatError::Venue(never)) => match never {},
            }
        }
        Err(SoftSeatError::Full)
    }

    /// This member's index in the domain.
    pub fn cpu(&self) -> CpuId {
        self.seat.cpu()
    }

    /// The inventory that this CPU is seated in.
    pub fn inventory(&self) -> ExtentTableId {
        ExtentTableId(self.domain.nonce())
    }

    /// Whether this CPU is admitted to translate.
    pub fn is_running(&self) -> bool {
        self.running
    }

    /// Whether this seat is a member of `domain`.
    pub(crate) fn belongs_to(&self, domain: &SoftDomainHandle<W>) -> bool {
        self.domain.same_domain(domain)
    }

    fn slot(&self) -> &MemberSlot {
        &self.domain.0.slots[self.seat.cpu().0 as usize]
    }

    /// Number of times this seat transitioned from parked to running.
    pub fn enter_count(&self) -> u64 {
        self.enters
    }

    /// Which frames hold code. All CPUs share it.
    pub fn code(&self) -> &Code {
        self.domain.code()
    }

    /// The code is as it should be again, after a store.
    pub fn changed(&self, changing: Changing) {
        self.domain.code().changed(changing, self.domain.everyone());
    }

    fn index(&self) -> usize {
        self.seat.cpu().0 as usize
    }

    /// If another CPU is alone, this waits. What the CPU owes, it serves before it looks anything up.
    fn enter(&mut self, tlb: &mut SoftTlb) {
        self.domain.everyone().come_in(self.index());
        // From here on `park` must take it out again, even if it gets no further than this.
        self.running = true;
        // Clear any advisory exit flag left from before this CPU parked,
        // before `seat.enter` sets `running = 1` and serves `owed`: a kick
        // from a concurrent request only fires after observing `running = 1`,
        // so it lands after this store and stays set.
        self.slot().exit.store(false, Ordering::SeqCst);
        self.slot()
            .runner
            .store(current_thread_token(), Ordering::Relaxed);
        let mut venue = self.domain.venue(Some(tlb), no_relax as NoRelax);
        let Ok(()) = self.seat.enter(&mut venue);
        // For a moment it was in and hadn't served. Whoever waits for that may have looked just then.
        if !wrong!(ServesAndTellsNobody) {
            self.domain.everyone().wake();
        }
        self.enters = self.enters.saturating_add(1);
    }

    /// Block entry without a guard. A parked CPU enters (serving what it owes
    /// before its first translation); a running CPU checks its own debt with
    /// own-line loads and serves only when it owes. Returns whether it
    /// flushed, or refuses once the inventory is terminal.
    ///
    /// # Safety
    /// - `tlb` is the exact [`SoftTlb`] this seat was claimed with.
    /// - The caller is a guard owning this seat whose drop calls
    ///   [`Self::park`], on every path (unwinding included), before the
    ///   thread blocks or stops stepping blocks: a running member that never
    ///   reaches block entry again wedges every retirement until its waiter's
    ///   bound. [`RunningSeat`] is that guard; an embedder that holds the seat
    ///   inside a larger CPU object uses this with its own.
    pub unsafe fn block_entry_unguarded(
        &mut self,
        tlb: &mut SoftTlb,
    ) -> Result<bool, InventoryTerminal> {
        if self.domain.is_terminal() {
            self.park();
            return Err(InventoryTerminal);
        }
        if self.domain.everyone().somebody_else_is_alone(self.index()) {
            self.park();
        }
        if !self.running {
            let owed = self.seat.has_debt();
            self.enter(tlb);
            return Ok(owed);
        }
        if self.seat.has_debt() {
            // Clear the advisory exit flag before serving: a kick for a
            // later request that lands after this store stays set.
            self.slot().exit.store(false, Ordering::SeqCst);
            let mut venue = self.domain.venue(Some(tlb), no_relax as NoRelax);
            let Ok(()) = self.seat.serve(&mut venue);
            self.domain.everyone().wake();
            return Ok(true);
        }
        Ok(false)
    }

    /// Stop translating: the CPU will not use its TLB again until it enters.
    /// Always safe; the guards call it on drop.
    pub fn park(&mut self) {
        if self.running {
            self.seat.stop();
            self.slot().runner.store(0, Ordering::Relaxed);
            self.running = false;
            self.domain.everyone().go_out(self.index());
        }
    }

    /// Admission without a guard. A running CPU needs nothing: requests it
    /// owes cannot complete before its next block entry. A parked CPU enters,
    /// serving its debt first.
    ///
    /// # Safety
    /// - `tlb` is the exact [`SoftTlb`] this seat was claimed with.
    /// - The caller already verified that this seat belongs to the inventory
    ///   being accessed.
    /// - The caller is a guard owning this seat that passes the admission to
    ///   [`Self::release`] on every path after the last use of the translations
    ///   the access produced. Leaking an `Entered` admission leaves the CPU
    ///   running with no safe point to come.
    pub unsafe fn admit_unguarded(
        &mut self,
        tlb: &mut SoftTlb,
    ) -> Result<LookupAdmission, InventoryTerminal> {
        if self.domain.is_terminal() {
            self.park();
            return Err(InventoryTerminal);
        }
        if self.running {
            return Ok(LookupAdmission::Running);
        }
        self.enter(tlb);
        Ok(LookupAdmission::Entered)
    }

    /// End a host-side access admitted by [`Self::admit_unguarded`].
    pub fn release(&mut self, admission: LookupAdmission) {
        if admission == LookupAdmission::Entered {
            self.park();
        }
    }

    /// Whether a retirement asked this CPU to reach block entry.
    pub fn exit_requested(&self) -> bool {
        self.slot().exit.load(Ordering::Acquire)
    }
}

/// What a CPU waits for in the middle of a block. It is out meanwhile, so afterwards it looks up every address again.
/// That is why these take its translations: whoever still holds a [`Checked`](crate::Checked) can't call them.
///
/// # Safety
/// For each of them, `tlb` is the exact [`SoftTlb`] that the seat was claimed with.
impl<W: ServedWord> SoftVcpuSeat<W> {
    /// Every other CPU leaves translated code, until [`go`](Self::go) gets what is in `alone` then. It is there before the CPU
    /// goes in again, so that somebody can still let the others go if that panics.
    ///
    /// # Safety
    /// See above.
    pub unsafe fn stop(&mut self, tlb: &mut SoftTlb, alone: &mut Option<Alone>) {
        self.park();
        *alone = Some(self.domain.everyone().stop(self.index()));
        self.enter(tlb);
    }

    pub fn go(&self, alone: Alone) {
        self.domain.everyone().go(alone);
    }
}
/// The same.
///
/// # Safety
/// The same.
impl SoftVcpuSeat {
    /// Waits until the stores to `frame` that somebody is in the middle of are done.
    ///
    /// # Safety
    /// See above.
    pub unsafe fn wait_for_store(&mut self, tlb: &mut SoftTlb, frame: AuthenticatedGpa) {
        self.park();
        let domain = &self.domain;
        (domain.everyone()).wait_until(|| !domain.code().is_changing(frame));
        self.enter(tlb);
    }

    /// Makes `frame` into code: when this returns, no CPU can store there without asking. `since` is from
    /// [`Open::Becoming`](crate::code::Open::Becoming).
    ///
    /// # Safety
    /// See above.
    pub unsafe fn make_code(
        &mut self,
        tlb: &mut SoftTlb,
        frame: AuthenticatedGpa,
        since: u64,
    ) -> Result<(), InventoryTerminal> {
        let domain = self.domain.clone();
        if wrong!(OnlyTheFirstWaits) {
            // Others may still store there. Long enough for a second CPU to come, translate the page, and run it.
            (0..4).for_each(|_| crate::linger());
        }
        tlb.flush_write_plane();
        let own = SoftRequester {
            seat: &mut *self,
            tlb: &mut *tlb,
        };
        let Ok(pending) = commit_domain(&domain, InvalidationKind::RevokeWrite, Some(own)) else {
            domain.make_terminal();
            self.park();
            return Err(InventoryTerminal);
        };
        self.park();
        let mut pending = Some(pending);
        domain.everyone().wait_until(|| {
            let Some(still) = pending.take() else {
                return true;
            };
            pending = still.try_complete().err();
            pending.is_none()
        });
        domain.code().became(frame, since);
        domain.everyone().wake();
        self.enter(tlb);
        Ok(())
    }
}

impl<W: ServedWord> Drop for SoftVcpuSeat<W> {
    fn drop(&mut self) {
        self.park();
        self.slot().exit.store(false, Ordering::Release);
    }
}

/// A soft vCPU seated in an inventory's invalidation domain together with
/// the one [`SoftTlb`] it serves.
///
/// Owning the seat and its [`SoftTlb`] together makes the venue's 1:1
/// cache-owner invariant structural in safe code: neither [`RunningSeat`] nor
/// [`SeatAdmission`] accepts an external [`SoftTlb`] or hands out `&mut SoftTlb`
/// that could be swapped with another instance.
///
/// ```compile_fail,E0061
/// use carrick_soft::{ExtentTable, SoftTlb};
///
/// let table = ExtentTable::new();
/// let mut vcpu = table.register_vcpu(SoftTlb::new()).unwrap();
/// let mut decoy = SoftTlb::new();
/// let mut run = vcpu.run();
/// // `block_entry` serves the vCPU's own TLB and rejects any decoy argument.
/// run.block_entry(&mut decoy);
/// ```
#[derive(Debug)]
pub struct SoftVcpu<W: ServedWord = AtomicU64> {
    seat: SoftVcpuSeat<W>,
    tlb: SoftTlb,
}

impl<W: ServedWord> SoftVcpu<W> {
    pub(crate) fn claim(
        domain: &SoftDomainHandle<W>,
        mut tlb: SoftTlb,
    ) -> Result<Self, SoftSeatError> {
        // SAFETY: `tlb` moves into `Self` alongside `seat` and is never
        // exposed by `&mut SoftTlb` outside `Self`, so the 1:1 pairing holds
        // for the seat's entire lifetime.
        let seat = unsafe { SoftVcpuSeat::claim_unguarded(domain, &mut tlb) }?;
        Ok(Self { seat, tlb })
    }

    /// This member's index in the domain.
    pub fn cpu(&self) -> CpuId {
        self.seat.cpu()
    }

    /// Whether this CPU is admitted to translate.
    pub fn is_running(&self) -> bool {
        self.seat.is_running()
    }

    /// The underlying seat handle.
    pub fn seat(&self) -> &SoftVcpuSeat<W> {
        &self.seat
    }

    /// Read-only view of this vCPU's [`SoftTlb`].
    pub fn tlb(&self) -> &SoftTlb {
        &self.tlb
    }

    #[cfg(test)]
    pub(crate) fn tlb_mut_for_test(&mut self) -> &mut SoftTlb {
        &mut self.tlb
    }

    /// Run a sequence of blocks; the CPU parks when the guard drops.
    pub fn run(&mut self) -> RunningSeat<'_, W> {
        RunningSeat { vcpu: self }
    }

    /// Stop translating: the CPU will not use its TLB again until it enters.
    pub fn park(&mut self) {
        self.seat.park();
    }

    /// Whether a retirement asked this CPU to reach block entry.
    pub fn exit_requested(&self) -> bool {
        self.seat.exit_requested()
    }
}

impl SoftVcpu<AtomicU64> {
    /// Admit a host-side guest access through `extents`; a parked CPU enters
    /// (serving its debt first) and parks again when the returned guard drops.
    pub fn admit(
        &mut self,
        extents: &crate::walker::ExtentTable,
    ) -> Result<SeatAdmission<'_>, SoftAdmitError> {
        if !extents.is_member(&self.seat) {
            return Err(SoftAdmitError::ForeignInventory);
        }
        if extents.is_terminal() {
            self.seat.park();
            return Err(SoftAdmitError::Terminal);
        }
        // SAFETY: `self.tlb` is the exact TLB paired with `self.seat`,
        // membership in `extents` was just verified, and `SeatAdmission`
        // releases the admission on drop.
        let admission = unsafe { self.seat.admit_unguarded(&mut self.tlb) }
            .map_err(|InventoryTerminal| SoftAdmitError::Terminal)?;
        Ok(SeatAdmission {
            vcpu: self,
            admission: Some(admission),
        })
    }

    /// Probe this vCPU's [`SoftTlb`] through `extents`: a parked CPU enters
    /// (serving its retirement debt first) and parks again on return, while a
    /// foreign or terminal inventory is refused.
    pub fn probe(
        &mut self,
        extents: &crate::walker::ExtentTable,
        va: crate::domains::GuestVa,
        access_len: usize,
        access: crate::domains::Access,
        mode: crate::domains::CpuAccessMode,
    ) -> Result<Option<usize>, SoftAdmitError> {
        let mut admitted = self.admit(extents)?;
        Ok(admitted.probe(va, access_len, access, mode))
    }

    /// This vCPU as the requester of a retirement it issues itself.
    pub fn requester(&mut self) -> SoftRequester<'_> {
        // SAFETY: `self.seat` and `self.tlb` are the paired seat and TLB
        // owned by `self`.
        unsafe { SoftRequester::new_unguarded(&mut self.seat, &mut self.tlb) }
    }
}

/// A run of blocks on one [`SoftVcpu`]. Block entry inside the run costs
/// own-line loads only; dropping the guard parks the CPU, so a finished run
/// never holds a retirement up.
#[derive(Debug)]
pub struct RunningSeat<'s, W: ServedWord = AtomicU64> {
    vcpu: &'s mut SoftVcpu<W>,
}

impl<W: ServedWord> RunningSeat<'_, W> {
    /// The block-entry safe point on this vCPU's own [`SoftTlb`]. Returns
    /// whether it flushed.
    pub fn block_entry(&mut self) -> Result<bool, InventoryTerminal> {
        // SAFETY: `self.vcpu.tlb` is the exact TLB paired with
        // `self.vcpu.seat`, and this guard parks the seat on drop.
        unsafe { self.vcpu.seat.block_entry_unguarded(&mut self.vcpu.tlb) }
    }

    pub fn seat(&self) -> &SoftVcpuSeat<W> {
        &self.vcpu.seat
    }

    pub fn tlb(&self) -> &SoftTlb {
        &self.vcpu.tlb
    }

    #[cfg(test)]
    pub(crate) fn tlb_mut_for_test(&mut self) -> &mut SoftTlb {
        &mut self.vcpu.tlb
    }

    /// Whether a retirement asked this CPU to reach block entry.
    pub fn exit_requested(&self) -> bool {
        self.vcpu.seat.exit_requested()
    }
}

impl<'s> RunningSeat<'s, AtomicU64> {
    /// Probe this running vCPU's [`SoftTlb`] through `extents` (using the
    /// zero-shared-write running admission fast path after `block_entry`).
    pub fn probe(
        &mut self,
        extents: &crate::walker::ExtentTable,
        va: crate::domains::GuestVa,
        access_len: usize,
        access: crate::domains::Access,
        mode: crate::domains::CpuAccessMode,
    ) -> Result<Option<usize>, SoftAdmitError> {
        self.vcpu.probe(extents, va, access_len, access, mode)
    }

    /// This running CPU as the requester of a retirement it issues itself.
    pub fn requester(&mut self) -> SoftRequester<'_> {
        // SAFETY: `self.vcpu.seat` and `self.vcpu.tlb` are the paired seat
        // and TLB owned by `self.vcpu`.
        unsafe { SoftRequester::new_unguarded(&mut self.vcpu.seat, &mut self.vcpu.tlb) }
    }
}

impl<W: ServedWord> Drop for RunningSeat<'_, W> {
    fn drop(&mut self) {
        self.vcpu.park();
    }
}

/// A host-side access of one [`SoftVcpu`]; a parked CPU parks again on drop.
#[derive(Debug)]
pub struct SeatAdmission<'s, W: ServedWord = AtomicU64> {
    vcpu: &'s mut SoftVcpu<W>,
    admission: Option<LookupAdmission>,
}

impl<W: ServedWord> SeatAdmission<'_, W> {
    pub fn seat(&self) -> &SoftVcpuSeat<W> {
        &self.vcpu.seat
    }

    pub fn tlb(&self) -> &SoftTlb {
        &self.vcpu.tlb
    }

    /// The admitted cache, for a walk that fills it. `None` if the domain became terminal.
    ///
    /// # Safety
    /// The caller leaves this very [`SoftTlb`] in its place, and fills it only from the memory that
    /// this seat belongs to.
    pub unsafe fn tlb_mut(&mut self) -> Option<&mut SoftTlb> {
        if self.vcpu.seat.domain.is_terminal() {
            self.vcpu.seat.park();
            return None;
        }
        Some(&mut self.vcpu.tlb)
    }

    #[cfg(test)]
    pub(crate) fn tlb_mut_for_test(&mut self) -> &mut SoftTlb {
        &mut self.vcpu.tlb
    }

    /// Probe the admitted [`SoftTlb`] for a cached translation, returning
    /// `None` if the domain became terminal.
    pub fn probe(
        &mut self,
        va: crate::domains::GuestVa,
        access_len: usize,
        access: crate::domains::Access,
        mode: crate::domains::CpuAccessMode,
    ) -> Option<usize> {
        if self.vcpu.seat.domain.is_terminal() {
            self.vcpu.seat.park();
            return None;
        }
        self.vcpu.tlb.probe(va, access_len, access, mode)
    }
}

impl<W: ServedWord> Drop for SeatAdmission<'_, W> {
    fn drop(&mut self) {
        if let Some(admission) = self.admission.take() {
            self.vcpu.seat.release(admission);
        }
    }
}

/// A soft vCPU retiring from inside its own execution: its seat is served
/// inline and never kicked, so it cannot wait on itself.
#[derive(Debug)]
pub struct SoftRequester<'a> {
    pub(crate) seat: &'a mut SoftVcpuSeat,
    pub(crate) tlb: &'a mut SoftTlb,
}

impl<'a> SoftRequester<'a> {
    /// Construct a requester from a split-field `(seat, tlb)` pair.
    ///
    /// # Safety
    /// `tlb` is the exact [`SoftTlb`] that `seat` was claimed with. Safe
    /// callers obtain a [`SoftRequester`] through [`RunningSeat::requester`]
    /// or `SoftCpuContext::requester`.
    pub unsafe fn new_unguarded(seat: &'a mut SoftVcpuSeat, tlb: &'a mut SoftTlb) -> Self {
        Self { seat, tlb }
    }
}

/// Why [`PendingRetirement::wait`] handed the retirement back.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RetirementWaitError<E> {
    /// The waiting thread itself runs a CPU that owes this retirement and
    /// is not the passed requester: it would wait on its own safe point.
    /// Retry with that CPU as the requester, or park it first.
    SelfWait,
    /// The passed requester belongs to another inventory's domain.
    ForeignRequester,
    /// The caller's relax policy ended the wait.
    Relax(E),
}

/// A published retirement. Not cloneable; completes into the
/// [`DomainCompletion`] that [`ExtentTable::reclaim`](crate::ExtentTable::reclaim)
/// takes. Dropping it loses only the proof: every member's debt stays
/// recorded, the retired identities stay refused, and any later completed
/// retirement of the same inventory releases them
/// ([`ExtentTable::retire_abandoned`](crate::ExtentTable::retire_abandoned)
/// issues one on demand).
#[must_use = "retired identities stay refused until a retirement completes"]
#[derive(Debug)]
pub struct PendingRetirement {
    pending: PendingInvalidation<SoftDomainHandle, SOFT_VCPU_MEMBERS>,
}

impl PendingRetirement {
    pub(crate) fn new(pending: PendingInvalidation<SoftDomainHandle, SOFT_VCPU_MEMBERS>) -> Self {
        Self { pending }
    }

    pub fn generation(&self) -> InvalidationGeneration {
        self.pending.generation()
    }

    /// Members that owe this retirement (its per-member work).
    pub fn counted_members(&self) -> u32 {
        self.pending.counted_members()
    }

    pub(crate) fn reclaim_tag(&self) -> ReclaimTag {
        self.pending.reclaim_tag()
    }

    /// Whether `cpu` owes this retirement.
    pub fn counts(&self, cpu: CpuId) -> bool {
        self.pending.counts(cpu)
    }

    /// Lock-free completion check.
    pub fn try_complete(self) -> Result<DomainCompletion, Self> {
        self.pending
            .try_complete()
            .map_err(|pending| Self { pending })
    }

    /// Wait for every running member to reach block entry. `relax` owns the
    /// wait policy and its bound; an error hands the retirement back. A soft
    /// vCPU waiting on its own retirement passes itself as `requester` and
    /// keeps serving its own debt between polls; a thread that runs a
    /// counted CPU other than `requester` is refused
    /// ([`RetirementWaitError::SelfWait`]) instead of waiting on itself, and
    /// a `requester` from another inventory is refused with
    /// [`RetirementWaitError::ForeignRequester`].
    ///
    /// Don't hold the table's lock while you wait. A running CPU may need the
    /// table before it gets to its next block, and then each waits for the
    /// other until `relax` gives up. Take the lock for the edit, let go of it,
    /// wait, and take it again for
    /// [`ExtentTable::reclaim`](crate::ExtentTable::reclaim).
    pub fn wait<F, E>(
        self,
        requester: Option<SoftRequester<'_>>,
        mut relax: F,
    ) -> Result<DomainCompletion, (Self, RetirementWaitError<E>)>
    where
        F: FnMut() -> Result<(), E>,
    {
        let domain = self.pending.handle().clone();
        match requester {
            Some(SoftRequester { seat, tlb }) => {
                if !seat.belongs_to(&domain) {
                    return Err((self, RetirementWaitError::ForeignRequester));
                }
                if self.waits_on_current_thread(&domain, Some(seat.cpu())) {
                    return Err((self, RetirementWaitError::SelfWait));
                }
                let exit = &domain.0.slots[seat.cpu().0 as usize].exit;
                exit.store(false, Ordering::SeqCst);
                let mut venue = domain.venue(Some(tlb), || {
                    // It serves others while it waits.
                    domain.everyone().wake();
                    let res = relax();
                    if res.is_ok() {
                        exit.store(false, Ordering::SeqCst);
                    }
                    res
                });
                let done = self.pending.wait(Some(&mut seat.seat), &mut venue);
                domain.everyone().wake();
                done.map_err(|(pending, error)| {
                    (Self { pending }, RetirementWaitError::Relax(error))
                })
            }
            None => {
                if self.waits_on_current_thread(&domain, None) {
                    return Err((self, RetirementWaitError::SelfWait));
                }
                let mut venue = domain.venue(None, relax);
                self.pending
                    .wait(None, &mut venue)
                    .map_err(|(pending, error)| {
                        (Self { pending }, RetirementWaitError::Relax(error))
                    })
            }
        }
    }

    /// Whether a counted member other than `requester_cpu` that still owes
    /// this specific retirement's generation and kind is running on the
    /// calling thread.
    fn waits_on_current_thread(
        &self,
        domain: &SoftDomainHandle,
        requester_cpu: Option<CpuId>,
    ) -> bool {
        let token = current_thread_token();
        token != 0
            && domain.0.slots.iter().enumerate().any(|(index, slot)| {
                let cpu = CpuId(index as u32);
                requester_cpu != Some(cpu)
                    && self.pending.still_owes(cpu)
                    && slot.runner.load(Ordering::Relaxed) == token
            })
    }
}

/// Commit a domain-wide request for `kind`. The requester, when given,
/// belongs to `domain` (checked by the caller before any edit).
pub(crate) fn commit_domain(
    domain: &SoftDomainHandle,
    kind: InvalidationKind,
    requester: Option<SoftRequester<'_>>,
) -> Result<PendingRetirement, CommitRefused> {
    use crate::invalidation::{CommitError, stage_domain};
    let staged = stage_domain::<_, SOFT_VCPU_MEMBERS, AtomicU64, RootGpa>(domain.clone(), kind);
    let result = match requester {
        Some(SoftRequester { seat, tlb }) => {
            seat.slot().exit.store(false, Ordering::SeqCst);
            let mut venue = domain.venue(Some(tlb), no_relax as NoRelax);
            let done = staged.commit(Some(&mut seat.seat), &mut venue);
            // It has served what it owed to others, too.
            domain.everyone().wake();
            done
        }
        None => {
            let mut venue = domain.venue(None, no_relax as NoRelax);
            staged.commit(None, &mut venue)
        }
    };
    match result {
        Ok(pending) => Ok(PendingRetirement::new(pending)),
        Err(CommitError::Venue { error, .. }) => match error {},
        Err(CommitError::Exhausted) => Err(CommitRefused::Exhausted),
        Err(CommitError::ForeignSeat) => Err(CommitRefused::ForeignRequester),
    }
}

/// A commit that published nothing after the caller's edit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CommitRefused {
    Exhausted,
    ForeignRequester,
}

#[cfg(test)]
mod tests;

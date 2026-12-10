//! The wire record of a borrowing vfork child's lifecycle-only loan (#3799,
//! the director's option (A)).
//!
//! A `CLONE_VM|CLONE_VFORK` child runs on its parent's MM. It borrows only
//! a lifecycle record and a control window from the carrier's fork stock
//! (`carrick-hal`'s `ForkStock::lend_lifecycle`), never a fork loan with
//! tables. The record crosses on the fork-stock venue ([`FORK_STOCK_PORT`]
//! on x86, `HVC #6` with [`GRANT_OP_FORK_STOCK`] on AArch64), told apart
//! from the fork-stock records by its own tag words, which
//! [`ForkStockKind::decode`] never accepts.
//!
//! The record carries no MM or binding: the carrier lends against the
//! stopped execution it authenticated itself, and returns a loan only to an
//! execution running on the lender's exact address context. Both requests
//! name the borrowing task ([`VforkBorrower`], `words[7]`): the loan binds
//! to that task incarnation, and only a return naming it ends the loan. The
//! layout is ISA-neutral and pinned below with literals.
//!
//! [`FORK_STOCK_PORT`]: crate::FORK_STOCK_PORT
//! [`GRANT_OP_FORK_STOCK`]: crate::GRANT_OP_FORK_STOCK
//! [`ForkStockKind::decode`]: crate::ForkStockKind::decode

use core::num::NonZeroU64;

use carrick_guest_arch::KernelVa;

use crate::{ForkLifecycleLoan, ForkStockRefusal};

/// Which lifecycle-only request a [`VforkLifecycleExchange`] carries.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VforkLifecycleKind {
    /// Lend a record and control window to the child being created.
    Lend,
    /// Return a cleared record (an aborted clone, or the child's exit
    /// before exec).
    Return,
}

impl VforkLifecycleKind {
    pub const fn word(self) -> u64 {
        match self {
            // "CRVFLEND"
            Self::Lend => 0x4352_5646_4c45_4e44,
            // "CRVFRETN"
            Self::Return => 0x4352_5646_5245_544e,
        }
    }

    pub fn decode(word: u64) -> Option<Self> {
        [Self::Lend, Self::Return]
            .into_iter()
            .find(|kind| kind.word() == word)
    }
}

/// The borrowing vfork child's task incarnation: its `TaskKey` (task id
/// and serial) packed into one wire word. The task id is the low 32 bits,
/// the serial the high 32. A key that can't be packed exactly (a negative
/// id, a serial past 32 bits) has no borrower word: it is refused, never
/// truncated into another task's.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct VforkBorrower(NonZeroU64);

impl VforkBorrower {
    /// The borrower word of task `key`, or `None` when `key` doesn't fit
    /// one word exactly.
    pub const fn of(key: carrick_sched_core::process::TaskKey) -> Option<Self> {
        let id = key.id.raw();
        let serial = key.serial.raw();
        if id <= 0 || serial > u32::MAX as u64 {
            return None;
        }
        match NonZeroU64::new((serial << 32) | id as u64) {
            Some(word) => Some(Self(word)),
            None => None,
        }
    }

    /// Decode a wire word: both halves must be issued (nonzero) and the
    /// task id positive.
    pub const fn from_wire(word: u64) -> Option<Self> {
        let id = word as u32;
        let serial = word >> 32;
        if id == 0 || id > i32::MAX as u32 || serial == 0 {
            return None;
        }
        match NonZeroU64::new(word) {
            Some(word) => Some(Self(word)),
            None => None,
        }
    }

    pub const fn wire(self) -> u64 {
        self.0.get()
    }

    /// The borrowing task's id: the low half of the word, and the only
    /// half an entry binding's task key ever carries. The serial (the high
    /// half) draws from the same small integers, so it is never compared
    /// with a task id.
    pub const fn task_id(self) -> u32 {
        self.0.get() as u32
    }
}

// Status 0 is a pending (unanswered) record.
const ANSWERED: u64 = 1;
const REFUSED: u64 = 2;

/// One synchronous lifecycle-only request on its stopped CPU's supervisor
/// stack. Words: tag, loan id, lifecycle page, control array, control
/// window base, status, refusal, borrower ([`VforkBorrower`]).
#[repr(C, align(64))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VforkLifecycleExchange {
    words: [u64; 8],
}

impl VforkLifecycleExchange {
    /// The word the borrower occupies.
    const BORROWER: usize = 7;

    /// A request to lend to the vfork child `borrower`.
    pub const fn lend(borrower: VforkBorrower) -> Self {
        let mut words = [0; 8];
        words[0] = VforkLifecycleKind::Lend.word();
        words[Self::BORROWER] = borrower.wire();
        Self { words }
    }

    /// A request to return loan `id`, lent to `borrower`.
    pub const fn return_loan(id: NonZeroU64, borrower: VforkBorrower) -> Self {
        let mut words = [0; 8];
        words[0] = VforkLifecycleKind::Return.word();
        words[1] = id.get();
        words[Self::BORROWER] = borrower.wire();
        Self { words }
    }

    /// The request a carrier must serve, or `None` for a malformed or
    /// already answered record.
    pub fn kind(&self) -> Option<VforkLifecycleKind> {
        let kind = VforkLifecycleKind::decode(self.words[0])?;
        let id_ok = match kind {
            VforkLifecycleKind::Lend => self.words[1] == 0,
            VforkLifecycleKind::Return => self.words[1] != 0,
        };
        (id_ok
            && self.words[2..Self::BORROWER].iter().all(|word| *word == 0)
            && VforkBorrower::from_wire(self.words[Self::BORROWER]).is_some())
        .then_some(kind)
    }

    /// The borrowing task a pending request names. The carrier binds a lend
    /// to it and refuses a return that names another.
    pub fn borrower(&self) -> Option<VforkBorrower> {
        self.kind()?;
        VforkBorrower::from_wire(self.words[Self::BORROWER])
    }

    /// Whether this record, pending or answered, names exactly `borrower`.
    /// An answer keeps its request's borrower word, so the guest binds the
    /// answer it reads to the borrower it asked for.
    pub fn names(&self, borrower: VforkBorrower) -> bool {
        self.words[Self::BORROWER] == borrower.wire()
    }

    /// The loan a [`VforkLifecycleKind::Return`] request names.
    pub fn returned_id(&self) -> Option<NonZeroU64> {
        (self.kind()? == VforkLifecycleKind::Return)
            .then(|| NonZeroU64::new(self.words[1]))
            .flatten()
    }

    /// Answer a pending lend with its grant. False, with the record
    /// unchanged, for any other record.
    pub fn grant(&mut self, id: NonZeroU64, lifecycle: ForkLifecycleLoan, control: u64) -> bool {
        if self.kind() != Some(VforkLifecycleKind::Lend) || control == 0 {
            return false;
        }
        self.words[1..6].copy_from_slice(&[
            id.get(),
            lifecycle.page.raw(),
            lifecycle.controls.raw(),
            control,
            ANSWERED,
        ]);
        true
    }

    /// Answer a pending return as done. False, with the record unchanged,
    /// for any other record.
    pub fn accept_return(&mut self) -> bool {
        if self.kind() != Some(VforkLifecycleKind::Return) {
            return false;
        }
        self.words[5] = ANSWERED;
        true
    }

    /// Answer a pending request with a typed refusal.
    pub fn refuse(&mut self, refusal: ForkStockRefusal) -> bool {
        if self.kind().is_none() {
            return false;
        }
        self.words[5] = REFUSED;
        self.words[6] = refusal.wire();
        true
    }

    fn refusal(&self) -> Option<ForkStockRefusal> {
        (self.words[5] == REFUSED)
            .then(|| ForkStockRefusal::from_wire(self.words[6]))
            .flatten()
    }

    /// The guest's read of its answered lend: the loan id, its record, and
    /// its control window base. `None` while unanswered or malformed.
    #[allow(clippy::type_complexity)]
    pub fn take_lend(
        &self,
    ) -> Option<Result<(NonZeroU64, ForkLifecycleLoan, u64), ForkStockRefusal>> {
        if self.words[0] != VforkLifecycleKind::Lend.word() {
            return None;
        }
        match self.words[5] {
            ANSWERED => {
                let id = NonZeroU64::new(self.words[1])?;
                let lifecycle = ForkLifecycleLoan::new(
                    KernelVa::new(self.words[2]),
                    KernelVa::new(self.words[3]),
                )?;
                let control = NonZeroU64::new(self.words[4])?.get();
                Some(Ok((id, lifecycle, control)))
            }
            REFUSED => self.refusal().map(Err),
            _ => None,
        }
    }

    /// The guest's read of its answered return of loan `id`.
    pub fn take_return(&self, id: NonZeroU64) -> Option<Result<(), ForkStockRefusal>> {
        if self.words[0] != VforkLifecycleKind::Return.word() || self.words[1] != id.get() {
            return None;
        }
        match self.words[5] {
            ANSWERED => Some(Ok(())),
            REFUSED => self.refusal().map(Err),
            _ => None,
        }
    }
}

// The wire layout, pinned with literals on every image ABI.
const _: () = {
    assert!(core::mem::size_of::<VforkLifecycleExchange>() == 64);
    assert!(core::mem::align_of::<VforkLifecycleExchange>() == 64);
    assert!(core::mem::offset_of!(VforkLifecycleExchange, words) == 0);
    assert!(VforkLifecycleKind::Lend.word() == 0x4352_5646_4c45_4e44);
    assert!(VforkLifecycleKind::Return.word() == 0x4352_5646_5245_544e);
    // The borrower word: offset 56 (word 7), task id low, serial high.
    assert!(VforkLifecycleExchange::BORROWER * 8 == 56);
    let borrower = match VforkBorrower::from_wire(0x8000_0001_7fff_fffe) {
        Some(borrower) => borrower,
        None => panic!("a packed borrower word"),
    };
    let lend = VforkLifecycleExchange::lend(borrower);
    assert!(lend.words[7] == 0x8000_0001_7fff_fffe);
    assert!(lend.words[0] == 0x4352_5646_4c45_4e44);
    let returned = VforkLifecycleExchange::return_loan(NonZeroU64::MIN, borrower);
    assert!(returned.words[7] == 0x8000_0001_7fff_fffe);
    assert!(returned.words[1] == 1);
};

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::{ForkCapacityResource, ForkStockKind};

    fn record() -> ForkLifecycleLoan {
        ForkLifecycleLoan::X86_DEFAULT
    }

    fn words(exchange: &VforkLifecycleExchange) -> [u64; 8] {
        exchange.words
    }

    fn key(id: i32, serial: u64) -> carrick_sched_core::process::TaskKey {
        carrick_sched_core::process::TaskKey {
            id: carrick_sched_core::process::TaskId::from_registry_allocation(
                core::num::NonZeroI32::new(id).unwrap(),
            ),
            serial: carrick_sched_core::process::TaskSerial::from_registry_allocation(
                NonZeroU64::new(serial).unwrap(),
            ),
        }
    }

    /// Task 0x7fff_fffe, serial 0x8000_0001: high bits in both halves, so a
    /// swap, a truncation or a sign extension shows.
    fn borrower() -> VforkBorrower {
        VforkBorrower::of(key(0x7fff_fffe, 0x8000_0001)).unwrap()
    }

    const BORROWER: u64 = 0x8000_0001_7fff_fffe;

    #[test]
    fn a_borrower_packs_its_task_and_serial_exactly() {
        assert_eq!(borrower().wire(), BORROWER);
        assert_eq!(VforkBorrower::from_wire(BORROWER), Some(borrower()));
        // Another incarnation of the same task id is another borrower.
        let next = VforkBorrower::of(key(0x7fff_fffe, 0x8000_0002)).unwrap();
        assert_ne!(next, borrower());
        assert_eq!(next.wire(), 0x8000_0002_7fff_fffe);
        // A key one word can't hold exactly has no borrower word.
        assert_eq!(VforkBorrower::of(key(-5, 1)), None, "negative task id");
        assert_eq!(
            VforkBorrower::of(key(5, 0x1_0000_0001)),
            None,
            "a serial past 32 bits is never truncated"
        );
        // Unissued or out-of-range halves don't decode.
        assert_eq!(VforkBorrower::from_wire(0), None);
        assert_eq!(VforkBorrower::from_wire(0x0000_0000_0000_0005), None);
        assert_eq!(VforkBorrower::from_wire(0x0000_0001_0000_0000), None);
        assert_eq!(VforkBorrower::from_wire(0x0000_0001_8000_0000), None);
    }

    #[test]
    fn the_lifecycle_tags_are_never_fork_stock_records() {
        for kind in [VforkLifecycleKind::Lend, VforkLifecycleKind::Return] {
            assert_eq!(ForkStockKind::decode(kind.word()), None);
            assert_eq!(VforkLifecycleKind::decode(kind.word()), Some(kind));
        }
        assert_eq!(VforkLifecycleKind::decode(ForkStockKind::Loan.word()), None);
    }

    #[test]
    fn a_lend_round_trips_at_its_pinned_offsets() {
        let mut exchange = VforkLifecycleExchange::lend(borrower());
        assert_eq!(exchange.kind(), Some(VforkLifecycleKind::Lend));
        assert_eq!(exchange.borrower(), Some(borrower()));
        assert_eq!(exchange.take_lend(), None, "unanswered");
        // High-bit values, distinct per word, so a truncation shows.
        let id = NonZeroU64::new(0x8000_0000_0000_0b0b).unwrap();
        let control = 0x8000_0000_0020_0000;
        assert!(exchange.grant(id, record(), control));
        assert_eq!(
            words(&exchange),
            [
                0x4352_5646_4c45_4e44,
                0x8000_0000_0000_0b0b,
                record().page.raw(),
                record().controls.raw(),
                control,
                1,
                0,
                BORROWER,
            ]
        );
        assert_eq!(exchange.take_lend(), Some(Ok((id, record(), control))));
        // Answered once: a second grant is refused and changes nothing.
        let answered = exchange;
        assert!(!exchange.grant(NonZeroU64::new(5).unwrap(), record(), control));
        assert_eq!(exchange, answered);
        assert_eq!(exchange.take_return(id), None, "a lend is not a return");
    }

    #[test]
    fn a_return_names_its_loan_and_is_answered_once() {
        let id = NonZeroU64::new(0x8000_0000_0000_0c0c).unwrap();
        let mut exchange = VforkLifecycleExchange::return_loan(id, borrower());
        assert_eq!(exchange.kind(), Some(VforkLifecycleKind::Return));
        assert_eq!(exchange.borrower(), Some(borrower()));
        assert_eq!(exchange.returned_id(), Some(id));
        assert!(!exchange.grant(id, record(), 0x1000), "a return is no lend");
        assert!(exchange.accept_return());
        assert_eq!(
            words(&exchange),
            [
                0x4352_5646_5245_544e,
                0x8000_0000_0000_0c0c,
                0,
                0,
                0,
                1,
                0,
                BORROWER
            ]
        );
        assert_eq!(exchange.take_return(id), Some(Ok(())));
        let other = NonZeroU64::new(id.get() + 1).unwrap();
        assert_eq!(exchange.take_return(other), None, "another loan's answer");
        assert!(!exchange.accept_return(), "answered once");
        assert_eq!(exchange.returned_id(), None);
    }

    #[test]
    fn a_refusal_crosses_typed() {
        let mut exchange = VforkLifecycleExchange::lend(borrower());
        let refusal = ForkStockRefusal::Capacity(ForkCapacityResource::Lifecycle);
        assert!(exchange.refuse(refusal));
        assert_eq!(exchange.take_lend(), Some(Err(refusal)));
        assert!(!exchange.refuse(ForkStockRefusal::Stale), "answered once");
        assert_eq!(exchange.take_lend(), Some(Err(refusal)));
    }

    #[test]
    fn malformed_requests_are_not_served() {
        let mut lend_with_id = VforkLifecycleExchange::lend(borrower());
        lend_with_id.words[1] = 9;
        assert_eq!(lend_with_id.kind(), None);
        assert!(!lend_with_id.grant(NonZeroU64::new(9).unwrap(), record(), 0x1000));
        let mut dirty =
            VforkLifecycleExchange::return_loan(NonZeroU64::new(3).unwrap(), borrower());
        dirty.words[6] = 1;
        assert_eq!(dirty.kind(), None);
        assert_eq!(dirty.returned_id(), None);
        assert!(!dirty.accept_return());
        // A request naming no borrower, or an unissued one, is not served.
        for bad in [0, 0x0000_0000_0000_0005, 0x0000_0001_8000_0000] {
            let mut lend = VforkLifecycleExchange::lend(borrower());
            lend.words[7] = bad;
            assert_eq!(lend.kind(), None, "borrower word {bad:#x}");
            assert_eq!(lend.borrower(), None);
            assert!(!lend.grant(NonZeroU64::new(9).unwrap(), record(), 0x1000));
            let mut ret =
                VforkLifecycleExchange::return_loan(NonZeroU64::new(3).unwrap(), borrower());
            ret.words[7] = bad;
            assert_eq!(ret.returned_id(), None);
            assert!(!ret.accept_return());
        }
        let mut unknown = VforkLifecycleExchange::lend(borrower());
        unknown.words[0] = ForkStockKind::Loan.word();
        assert_eq!(unknown.kind(), None);
        assert!(!unknown.refuse(ForkStockRefusal::Invalid));
    }
}

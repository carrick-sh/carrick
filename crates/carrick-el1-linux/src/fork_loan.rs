//! Guest side of giving back a granted fork-stock loan that the fork never
//! committed, shared by every guest ISA's native process service.
//!
//! Once the stock crossing granted a loan, the carrier holds it as this
//! CPU's pending loan until a settlement arrives. Every error after the
//! crossing must therefore send an abort settlement, or each later fork on
//! the CPU is refused for capacity. The abort is accepted only when every
//! loaned table page is zero again, so a fork whose publish stored into
//! those pages first scrubs them here.

use carrick_el1_abi::{ForkStockLoan, THREAD_POOL_ENTRIES, ThreadControlSlot, ThreadLifecyclePage};
use carrick_mmu_core::live_descriptor_words::LiveDescriptorWords;

/// Zero the lifecycle page and thread controls the guest initialized for
/// `loan`.
///
/// # Safety
///
/// The caller exclusively owns the never-committed loan: no birth was
/// published from its record, so nothing else reads or writes it.
pub unsafe fn clear_lifecycle(loan: &ForkStockLoan) {
    // SAFETY: the caller's exclusive custody of the loaned record; both
    // extents are the exact sizes the carrier loaned.
    unsafe {
        core::ptr::write_bytes(
            loan.lifecycle.page.raw() as *mut u8,
            0,
            core::mem::size_of::<ThreadLifecyclePage>(),
        );
        core::ptr::write_bytes(
            loan.lifecycle.controls.raw() as *mut u8,
            0,
            core::mem::size_of::<ThreadControlSlot>() * (THREAD_POOL_ENTRIES + 1),
        );
    }
}

/// Zero every nonzero word of the loan's child and parent table arenas.
///
/// Valid only once no walker can reach those pages: the fork's publish
/// refused and rolled back its parent edits, so the loaned tables are
/// unlinked. False when a word could not be read or replaced; the loan then
/// stays pending rather than returning dirty pages to the stock.
pub fn scrub_tables<W: LiveDescriptorWords + ?Sized>(words: &W, loan: &ForkStockLoan) -> bool {
    for arena in [loan.request.child_tables, loan.request.parent_tables] {
        let Some(end) = arena.base.checked_add(arena.len) else {
            return false;
        };
        for pa in (arena.base..end).step_by(8) {
            match words.load(pa) {
                Ok(0) => {}
                Ok(word) => {
                    if words.compare_exchange(pa, word, 0) != Ok(true) {
                        return false;
                    }
                }
                Err(_) => return false,
            }
        }
    }
    words.publish_barrier();
    true
}

/// How a venue hands over a lent control window.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LentControls {
    /// Plain cleared storage: every slot is written fresh (x86).
    Fresh,
    /// Slots that keep the owner's retained aliases: each is reset in
    /// place (AArch64).
    Retained,
}

/// Borrow a lifecycle record and control window for the vfork child
/// `borrower` (#3799 step 4), shared by every guest ISA's native process
/// service. `cross` is the ISA's fork-stock crossing and is the only ISA
/// mechanic: it carries the on-stack record to the carrier and back.
/// `own_page` is the calling task's own lifecycle page; the carrier lending
/// that record is a broken invariant and fatal under the loan-mismatch
/// code. `refusal` names the carrier's typed refusal as the ISA's fork
/// census counts it. The returned record is initialised for one fork
/// leader of `parent_page`'s process.
///
/// # Safety
///
/// `cross` must reach the carrier's fork-stock venue, so that an answered
/// record names storage the carrier lent exclusively to this clone and
/// mapped in the running root for `'a`.
pub unsafe fn lend_vfork_lifecycle<'a>(
    borrower: carrick_el1_abi::VforkBorrower,
    own_page: u64,
    parent_page: &ThreadLifecyclePage,
    controls: LentControls,
    cross: impl Fn(
        &mut carrick_el1_abi::VforkLifecycleExchange,
    ) -> Result<(), super::native_process_runtime::NativeProcessError>,
    refusal: impl FnOnce(
        carrick_el1_abi::ForkStockRefusal,
    ) -> super::native_process_runtime::NativeProcessError,
) -> Result<
    (
        super::native_process_runtime::LentVforkLifecycle,
        super::native_process_runtime::NativeLifecycleResources<'a>,
    ),
    super::native_process_runtime::NativeProcessError,
> {
    use super::native_process_runtime::{
        LentVforkLifecycle, NativeLifecycleResources, NativeProcessError,
    };
    let mut exchange = carrick_el1_abi::VforkLifecycleExchange::lend(borrower);
    let crossed = cross(&mut exchange);
    let loan = match LentVforkLifecycle::from_answer(borrower, &exchange) {
        Some(Ok(loan)) => {
            crossed?;
            loan
        }
        Some(Err(reply)) => return Err(refusal(reply)),
        None => {
            crossed?;
            return Err(NativeProcessError::Stale);
        }
    };
    let lifecycle = loan.lifecycle();
    // The carrier never lends a record a live MM uses (the caller's is
    // charged to it): a custody fault. It can't be returned (the carrier
    // would clear the live record) and must not be kept.
    if lifecycle.page.raw() == own_page {
        super::dispatch::invalid_completion(super::dispatch::NativeInvariant::PhysicalCustody(
            super::dispatch::PhysicalCustodyInvariant::VforkLoanMismatch,
        ));
    }
    let slots = lifecycle.controls.raw() as *mut ThreadControlSlot;
    // SAFETY: the caller's contract: exclusive, mapped, lent storage of
    // exactly these extents.
    let ready = unsafe {
        ThreadLifecyclePage::initialize_fork_child_at(
            lifecycle.page.raw() as *mut ThreadLifecyclePage,
            parent_page,
        );
        match controls {
            LentControls::Fresh => {
                for index in 0..=THREAD_POOL_ENTRIES {
                    slots.add(index).write(ThreadControlSlot::new());
                }
                true
            }
            LentControls::Retained => (0..=THREAD_POOL_ENTRIES).all(|index| {
                (*slots.add(index))
                    .reset_for_host_birth(carrick_el1_abi::BlockedMask(0))
                    .is_ok()
            }),
        }
    };
    if !ready {
        // A slot still referenced: give the record back and refuse.
        let _ = return_vfork_lifecycle(loan, &cross);
        return Err(NativeProcessError::Stale);
    }
    // SAFETY: as above; the record outlives the loan the runtime holds.
    let resources = unsafe {
        NativeLifecycleResources {
            page: &*(lifecycle.page.raw() as *const ThreadLifecyclePage),
            controls: core::slice::from_raw_parts(slots, THREAD_POOL_ENTRIES + 1),
        }
    };
    Ok((loan, resources))
}

/// Return `loan` through the ISA's fork-stock crossing `cross` (#3799 step
/// 6). The carrier clears the record itself and accepts the return only
/// from an execution on the lender's exact context naming the borrower. A
/// refused or unanswered return hands the loan back.
pub fn return_vfork_lifecycle(
    loan: super::native_process_runtime::LentVforkLifecycle,
    cross: impl FnOnce(
        &mut carrick_el1_abi::VforkLifecycleExchange,
    ) -> Result<(), super::native_process_runtime::NativeProcessError>,
) -> Result<
    (),
    (
        super::native_process_runtime::NativeProcessError,
        super::native_process_runtime::LentVforkLifecycle,
    ),
> {
    let mut exchange = loan.return_request();
    let crossed = cross(&mut exchange);
    loan.returned(&exchange).map_err(|(_, loan)| {
        (
            crossed
                .err()
                .unwrap_or(super::native_process_runtime::NativeProcessError::Stale),
            loan,
        )
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use carrick_mmu_core::descriptor_refusal::DescriptorRefusal;
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    /// Descriptor words over a sparse map; `fail` refuses one address.
    struct Words {
        words: Mutex<BTreeMap<u64, u64>>,
        fail: Option<u64>,
    }

    impl LiveDescriptorWords for Words {
        fn load(&self, pa: u64) -> Result<u64, DescriptorRefusal> {
            if self.fail == Some(pa) {
                return Err(DescriptorRefusal::MissingTable);
            }
            Ok(self.words.lock().unwrap().get(&pa).copied().unwrap_or(0))
        }
        fn compare_exchange(
            &self,
            pa: u64,
            current: u64,
            new: u64,
        ) -> Result<bool, DescriptorRefusal> {
            let mut words = self.words.lock().unwrap();
            let word = words.entry(pa).or_insert(0);
            if *word != current {
                return Ok(false);
            }
            *word = new;
            Ok(true)
        }
        fn store_unlinked(&self, _: u64, _: u64) -> Result<(), DescriptorRefusal> {
            Err(DescriptorRefusal::Contended)
        }
        fn publish_barrier(&self) {}
        fn invalidate_range(&self, _: u64, _: u64) {}
    }

    fn loan() -> ForkStockLoan {
        let request = carrick_el1_abi::PortalForkRequest {
            operation: carrick_el1_abi::PortalOperation {
                carrier: core::num::NonZeroU64::MIN,
                mm: carrick_el1_abi::ReservationMm::new(1).unwrap(),
                incarnation: core::num::NonZeroU64::MIN,
                sequence: core::num::NonZeroU64::MIN,
            },
            parent_generation: carrick_el1_abi::ReservationGeneration::new(1).unwrap(),
            child_mm: carrick_el1_abi::ReservationMm::new(2).unwrap(),
            child_tables: carrick_el1_abi::PortalForkTableArena::new(0x10000, 0x2000).unwrap(),
            parent_tables: carrick_el1_abi::PortalForkTableArena::new(0x20000, 0x1000).unwrap(),
            kernel_control_ipa: 0x30000,
        };
        ForkStockLoan {
            id: core::num::NonZeroU64::MIN,
            request,
            lifecycle: carrick_el1_abi::ForkLifecycleLoan::new(
                carrick_guest_arch::KernelVa::new(0x40000),
                carrick_guest_arch::KernelVa::new(0x41000),
            )
            .unwrap(),
            asid: None,
        }
    }

    #[test]
    fn scrub_zeroes_every_stored_word_of_both_arenas_and_nothing_else() {
        let stored = [
            (0x10000, 0x8000_0003),
            (0x11ff8, 7),
            (0x20010, 9),
            (0x50000, 11),
        ];
        let words = Words {
            words: Mutex::new(stored.into_iter().collect()),
            fail: None,
        };
        assert!(scrub_tables(&words, &loan()));
        let left = words.words.lock().unwrap();
        assert!(left.range(0x10000..0x12000).all(|(_, word)| *word == 0));
        assert!(left.range(0x20000..0x21000).all(|(_, word)| *word == 0));
        // A word outside the loaned arenas is never touched.
        assert_eq!(left.get(&0x50000), Some(&11));
    }

    /// #3860 review P0-4: a lend is bound to the borrower it asked for. A
    /// record the carrier answered for another borrower (here one whose
    /// task id is the asker's serial and whose serial is the asker's task
    /// id) makes no loan: the shared lend refuses it as stale, before it
    /// reads the record it names. The same answer read by the borrower it
    /// names is a loan, so only the binding refuses it.
    #[test]
    fn a_lend_answered_for_another_borrower_makes_no_loan() {
        use super::super::native_process_runtime::{LentVforkLifecycle, NativeProcessError};
        use carrick_el1_abi::{VforkBorrower, VforkLifecycleExchange};
        let asked = VforkBorrower::from_wire(0x7fff_fff2_7fff_fff1).unwrap();
        let answered = VforkBorrower::from_wire(0x7fff_fff1_7fff_fff2).unwrap();
        let answer = |exchange: &mut VforkLifecycleExchange| {
            *exchange = VforkLifecycleExchange::lend(answered);
            assert!(exchange.grant(
                core::num::NonZeroU64::new(0x9000_0000_0000_0007).unwrap(),
                carrick_el1_abi::ForkLifecycleLoan::ARM_DEFAULT,
                0x41000,
            ));
        };
        let mut record = VforkLifecycleExchange::lend(asked);
        answer(&mut record);
        assert!(
            LentVforkLifecycle::from_answer(asked, &record).is_none(),
            "an answer naming another borrower is no loan for the asker"
        );
        assert!(matches!(
            LentVforkLifecycle::from_answer(answered, &record),
            Some(Ok(_))
        ));
        let parent_page = carrick_el1_abi::ThreadLifecyclePage::new();
        // SAFETY: the refused answer is never dereferenced; the assertion
        // above stops this test before the call if the binding is gone.
        let lent = unsafe {
            lend_vfork_lifecycle(
                asked,
                0,
                &parent_page,
                LentControls::Fresh,
                |exchange| {
                    answer(exchange);
                    Ok(())
                },
                |_| NativeProcessError::Exhausted,
            )
        };
        assert!(matches!(lent, Err(NativeProcessError::Stale)));
    }

    #[test]
    fn scrub_refuses_when_a_loaned_word_cannot_be_read() {
        let words = Words {
            words: Mutex::new(BTreeMap::from([(0x10000, 3)])),
            fail: Some(0x20008),
        };
        assert!(!scrub_tables(&words, &loan()));
    }
}

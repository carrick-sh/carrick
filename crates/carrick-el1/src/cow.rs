//! Guest EL1 fork-COW resolution with host-provisioned replacement frames.
//!
//! The caller holds the faulting MM's exact page-table editor. EL1 then
//! classifies the write fault
//! ([`classify_guest_cow_write`](carrick_mmu_core::aarch64::descriptor_txn::guest_cow::classify_guest_cow_write)),
//! takes one of
//! the MM's ready grants from the shared [`carrick_el1_abi::CowGrantPool`], copies the run's
//! pages from the still-shared compound into the grant through the MM's
//! two temporary copy-window aliases, repoints the run with the shared
//! descriptor executor, invalidates the MM's ASID and only then records the
//! completion for the host. Data-only runs make no host crossing. A caller
//! with a bounded executable-publication capability invokes the existing host
//! I2 cache authority after the copy and before an executable repoint. Other
//! fault callers retain their existing decline path.

/// Leaf lock serializing access to a live MM's x86 `COW_COPY_WINDOW_BASE` pair
/// across concurrent COW copy-out and `build_exec_successor` on a vfork-shared
/// MM (#3799; tracked for per-MM/per-slot lease retirement in #3896). Never
/// acquire any other lock while held; [`crate::lock::SpinLock::lock`] calls
/// `masked_wait_relax()` so waiters acknowledge TLB shootdowns issued by the
/// holder's `invalidate_range`.
static X86_COPY_WINDOW_LOCK: crate::lock::SpinLock<()> = crate::lock::SpinLock::new(());

/// Run `body` with exclusive ownership of the x86 copy-window PTE pair.
pub fn with_x86_copy_window_lock<R>(body: impl FnOnce() -> R) -> R {
    let _guard = X86_COPY_WINDOW_LOCK.lock();
    body()
}

pub use carrick_core::mm::cow::{CowError, GuestCowOutcome};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Aarch64CowMmu;

impl carrick_core::mm::cow::OwnerCowMmu for Aarch64CowMmu {
    const CARRIER_MAINT_ROOT_BASE: u64 = carrick_el1_abi::EL1_CARRIER_MAINT_ROOT_BASE;
    const DEFAULT_COW_COPY_BASE: u64 = carrick_el1_abi::EL1_COW_COPY_BASE;

    fn classify_cow_write<
        W: carrick_mmu_core::aarch64::descriptor_txn::LiveDescriptorWords + ?Sized,
    >(
        words: &W,
        root: u64,
        far: u64,
        publish_executable: bool,
    ) -> carrick_core::mm::cow::CowClassifyOutcome {
        use carrick_mmu_core::aarch64::SubstrateGpa;
        use carrick_mmu_core::aarch64::descriptor_txn::guest_cow::{
            GuestCowClass, GuestCowNotArmed, classify_guest_cow_write,
        };
        match classify_guest_cow_write(words, SubstrateGpa(root), far, publish_executable) {
            Ok(run) => carrick_core::mm::cow::CowClassifyOutcome::Armed(
                carrick_core::mm::cow::GuestCowRun {
                    va: run.va,
                    len: run.len,
                    old_ipa: run.old_ipa.raw(),
                    compound_offset: run.compound_offset(),
                    executable: run.executable,
                    split_tables: run.split_tables,
                },
            ),
            Err(GuestCowClass::AlreadyWritable) => {
                carrick_core::mm::cow::CowClassifyOutcome::AlreadyWritable
            }
            Err(class @ (GuestCowClass::NotArmed(_) | GuestCowClass::Unreachable(_))) => {
                let reason = match class {
                    GuestCowClass::NotArmed(GuestCowNotArmed::Unmapped) => {
                        carrick_el1_abi::CowDecline::Unmapped
                    }
                    GuestCowClass::NotArmed(GuestCowNotArmed::NotCowArmed) => {
                        carrick_el1_abi::CowDecline::NotCowArmed
                    }
                    GuestCowClass::NotArmed(GuestCowNotArmed::NotEl1Private) => {
                        carrick_el1_abi::CowDecline::NotEl1Private
                    }
                    GuestCowClass::NotArmed(GuestCowNotArmed::NoWriteIntent) => {
                        carrick_el1_abi::CowDecline::NoWriteIntent
                    }
                    GuestCowClass::NotArmed(GuestCowNotArmed::Executable) => {
                        carrick_el1_abi::CowDecline::Executable
                    }
                    _ => carrick_el1_abi::CowDecline::Unreachable,
                };
                carrick_core::mm::cow::CowClassifyOutcome::Declined(reason)
            }
        }
    }

    fn plan_cow_repoint<
        W: carrick_mmu_core::aarch64::descriptor_txn::LiveDescriptorWords + ?Sized,
    >(
        words: &W,
        root: u64,
        op: carrick_core::mm::cow::CowRepointOp,
    ) -> bool {
        use carrick_mmu_core::aarch64::SubstrateGpa;
        use carrick_mmu_core::aarch64::descriptor_txn::{
            CowRepointAccess, DescriptorOp, plan_descriptor_op,
        };
        let desc_op = DescriptorOp::CowRepoint {
            access: CowRepointAccess::RecordedPrivate,
            va: op.va,
            len: op.len,
            old_ipa: SubstrateGpa(op.old_ipa),
            new_ipa: SubstrateGpa(op.new_ipa),
            backing: op.backing,
        };
        // A repoint inside an armed block splits it with the grant's tables
        // (#2276); otherwise the repoint links nothing.
        match plan_descriptor_op(words, SubstrateGpa(root), desc_op) {
            Ok(plan) => plan.table_grants <= op.tables.len(),
            _ => false,
        }
    }

    fn with_copy_aliases<
        W: carrick_mmu_core::aarch64::descriptor_txn::LiveDescriptorWords + ?Sized,
        F: FnMut(u64, u64),
    >(
        words: &W,
        root: u64,
        copy_base: u64,
        source_ipa: u64,
        destination_ipa: u64,
        effect: &mut F,
    ) -> Result<(), carrick_core::mm::cow::CowRepointOutcome> {
        use carrick_mmu_core::aarch64::SubstrateGpa;
        use carrick_mmu_core::aarch64::descriptor_txn::DescriptorOutcome;
        carrick_mmu_core::aarch64::descriptor_txn::copy_window::with_cow_copy_aliases(
            words,
            SubstrateGpa(root),
            copy_base,
            SubstrateGpa(source_ipa),
            SubstrateGpa(destination_ipa),
            effect,
        )
        .map_err(|e| match e {
            DescriptorOutcome::Indeterminate(_) => {
                carrick_core::mm::cow::CowRepointOutcome::Indeterminate
            }
            DescriptorOutcome::RolledBack(_) => {
                carrick_core::mm::cow::CowRepointOutcome::RolledBack
            }
            _ => carrick_core::mm::cow::CowRepointOutcome::Refused,
        })
    }

    fn execute_cow_repoint<
        W: carrick_mmu_core::aarch64::descriptor_txn::LiveDescriptorWords + ?Sized,
    >(
        words: &W,
        root: u64,
        op: carrick_core::mm::cow::CowRepointOp,
    ) -> carrick_core::mm::cow::CowRepointOutcome {
        use carrick_mmu_core::aarch64::SubstrateGpa;
        use carrick_mmu_core::aarch64::descriptor_txn::{
            CowRepointAccess, DescriptorOp, DescriptorOutcome, InlineJournal, TableGrants,
            execute_descriptor_op,
        };
        let desc_op = DescriptorOp::CowRepoint {
            access: CowRepointAccess::RecordedPrivate,
            va: op.va,
            len: op.len,
            old_ipa: SubstrateGpa(op.old_ipa),
            new_ipa: SubstrateGpa(op.new_ipa),
            backing: op.backing,
        };
        let mut pages = [SubstrateGpa(0); carrick_el1_abi::COW_GRANT_MAX_SPLIT_TABLES];
        for (page, table) in pages.iter_mut().zip(op.tables.as_slice()) {
            *page = SubstrateGpa(*table);
        }
        let Some(tables) = TableGrants::new(&pages[..op.tables.len()]) else {
            return carrick_core::mm::cow::CowRepointOutcome::Refused;
        };
        let mut journal = InlineJournal::new();
        match execute_descriptor_op(words, SubstrateGpa(root), desc_op, &tables, &mut journal) {
            DescriptorOutcome::Applied(applied) => {
                carrick_core::mm::cow::CowRepointOutcome::Applied {
                    flush_required: applied.flush_required,
                    tables_linked: applied.tables_linked,
                }
            }
            DescriptorOutcome::Refused(_) => carrick_core::mm::cow::CowRepointOutcome::Refused,
            DescriptorOutcome::RolledBack(_) => {
                carrick_core::mm::cow::CowRepointOutcome::RolledBack
            }
            DescriptorOutcome::Indeterminate(_) => {
                carrick_core::mm::cow::CowRepointOutcome::Indeterminate
            }
        }
    }
}

pub type CowCopyWindow<'a> = carrick_core::mm::cow::CowCopyWindow<'a, Aarch64CowMmu>;
pub type GuestCowVenue<'a, W> = carrick_core::mm::cow::GuestCowVenue<'a, Aarch64CowMmu, W>;

pub fn resolve_guest_cow<
    W: carrick_mmu_core::aarch64::descriptor_txn::LiveDescriptorWords + ?Sized,
    C: FnMut(u64, u64),
    I: FnMut(),
>(
    venue: &GuestCowVenue<'_, W>,
    mm_key: u64,
    far: u64,
    copy_page: C,
    invalidate_asid: I,
) -> Result<GuestCowOutcome, CowError> {
    carrick_core::mm::cow::resolve_guest_cow::<Aarch64CowMmu, W, C, I>(
        venue,
        mm_key,
        far,
        copy_page,
        invalidate_asid,
    )
}

/// CPL0's owner adapter reuses the common claim/copy/repoint/completion
/// policy. The x86 projection retains the caller's descriptor-word authority
/// for classification, copy-alias authentication and descriptor publication.
#[cfg(any(test, all(target_os = "none", target_arch = "x86_64")))]
pub struct X86CowMmu;

/// The grant's split tables as x86 table roots, in the order offered.
#[cfg(any(test, all(target_os = "none", target_arch = "x86_64")))]
fn x86_split_tables(
    tables: carrick_el1_abi::CowSplitTables,
) -> Option<[carrick_guest_arch::RootGpa; carrick_el1_abi::COW_GRANT_MAX_SPLIT_TABLES]> {
    use carrick_guest_arch::{FrameGpa, RootGpa};
    let mut roots =
        [RootGpa::page_aligned(FrameGpa::new(4096))?; carrick_el1_abi::COW_GRANT_MAX_SPLIT_TABLES];
    for (root, page) in roots.iter_mut().zip(tables.as_slice()) {
        *root = RootGpa::page_aligned(FrameGpa::new(*page))?;
    }
    Some(roots)
}

#[cfg(any(test, all(target_os = "none", target_arch = "x86_64")))]
impl carrick_core::mm::cow::OwnerCowMmu for X86CowMmu {
    const CARRIER_MAINT_ROOT_BASE: u64 = 0;
    const DEFAULT_COW_COPY_BASE: u64 = carrick_mmu_core::x86::copy_window::COW_COPY_WINDOW_BASE;

    fn classify_cow_write<
        W: carrick_mmu_core::aarch64::descriptor_txn::LiveDescriptorWords + ?Sized,
    >(
        words: &W,
        root: u64,
        far: u64,
        publish_executable: bool,
    ) -> carrick_core::mm::cow::CowClassifyOutcome {
        use carrick_core::mm::cow::{CowClassifyOutcome, GuestCowRun};
        use carrick_guest_arch::{FrameGpa, RootGpa, UserVa};
        use carrick_mmu_core::x86::descriptor_txn::{CowClass, classify_guest_cow_write};
        let Some(root) = RootGpa::page_aligned(FrameGpa::new(root)) else {
            return CowClassifyOutcome::Declined(carrick_el1_abi::CowDecline::Unreachable);
        };
        match classify_guest_cow_write(words, root, UserVa::new(far), publish_executable) {
            Ok(run) => CowClassifyOutcome::Armed(GuestCowRun {
                va: run.va,
                len: run.len,
                old_ipa: run.old_ipa.raw(),
                compound_offset: run.compound_offset,
                executable: run.executable,
                split_tables: run.split_tables,
            }),
            Err(CowClass::AlreadyWritable) => CowClassifyOutcome::AlreadyWritable,
            Err(reason) => CowClassifyOutcome::Declined(match reason {
                CowClass::Unmapped => carrick_el1_abi::CowDecline::Unmapped,
                CowClass::NotCowArmed => carrick_el1_abi::CowDecline::NotCowArmed,
                CowClass::AncestorNotWritable => carrick_el1_abi::CowDecline::NotEl1Private,
                CowClass::NoWriteIntent => carrick_el1_abi::CowDecline::NoWriteIntent,
                CowClass::ExecutableDenied => carrick_el1_abi::CowDecline::Executable,
                CowClass::Unreachable => carrick_el1_abi::CowDecline::Unreachable,
                CowClass::AlreadyWritable => carrick_el1_abi::CowDecline::Unreachable,
            }),
        }
    }

    fn plan_cow_repoint<
        W: carrick_mmu_core::aarch64::descriptor_txn::LiveDescriptorWords + ?Sized,
    >(
        words: &W,
        root: u64,
        op: carrick_core::mm::cow::CowRepointOp,
    ) -> bool {
        use carrick_guest_arch::{FrameGpa, RootGpa};
        use carrick_mmu_core::x86::descriptor_txn::{
            DescriptorOp, DescriptorTxn, DescriptorTxnId, PageSpan, plan_descriptor_txn,
        };
        use core::num::NonZeroU64;
        let Some(root) = RootGpa::page_aligned(FrameGpa::new(root)) else {
            return false;
        };
        let (Some(mm_key), Some(generation)) =
            (NonZeroU64::new(op.mm_key), NonZeroU64::new(op.grant_epoch))
        else {
            return false;
        };
        let Some(tables) = x86_split_tables(op.tables) else {
            return false;
        };
        let txn = DescriptorTxn {
            id: DescriptorTxnId { mm_key, generation },
            root,
            op: DescriptorOp::CowRepoint {
                span: PageSpan::new(op.va, op.len),
                old: FrameGpa::new(op.old_ipa),
                new: FrameGpa::new(op.new_ipa),
                backing: op.backing,
            },
            tables: &tables[..op.tables.len()],
        };
        if plan_descriptor_txn(words, &txn, root).is_err() {
            return false;
        }
        // `build_exec_successor` maps the vfork-shared predecessor MM's
        // `COW_COPY_WINDOW_BASE` under `X86_COPY_WINDOW_LOCK` without holding
        // `SpaceEditor`. Validate under the same leaf lock (matching
        // `with_copy_aliases` below) so a concurrent exec build never makes
        // `plan_cow_repoint` observe a live copy-window PTE as `Contended` and
        // turn a sibling's valid COW fault into `CowDecline::Refused` (#4009).
        with_x86_copy_window_lock(|| {
            carrick_mmu_core::x86::copy_window::validate_cow_copy_window(words, root).is_ok()
        })
    }

    fn with_copy_aliases<
        W: carrick_mmu_core::aarch64::descriptor_txn::LiveDescriptorWords + ?Sized,
        F: FnMut(u64, u64),
    >(
        words: &W,
        root: u64,
        copy_base: u64,
        source_ipa: u64,
        destination_ipa: u64,
        effect: &mut F,
    ) -> Result<(), carrick_core::mm::cow::CowRepointOutcome> {
        use carrick_core::mm::cow::CowRepointOutcome;
        use carrick_guest_arch::{FrameGpa, RootGpa};
        use carrick_mmu_core::x86::descriptor_txn::DescriptorOutcome;
        let Some(root) = RootGpa::page_aligned(FrameGpa::new(root)) else {
            return Err(CowRepointOutcome::Refused);
        };
        if copy_base != carrick_mmu_core::x86::copy_window::COW_COPY_WINDOW_BASE {
            return Err(CowRepointOutcome::Refused);
        }
        with_x86_copy_window_lock(|| {
            carrick_mmu_core::x86::copy_window::with_cow_copy_aliases(
                words,
                root,
                FrameGpa::new(source_ipa),
                FrameGpa::new(destination_ipa),
                effect,
            )
        })
        .map_err(|outcome| match outcome {
            DescriptorOutcome::Indeterminate(_) => CowRepointOutcome::Indeterminate,
            _ => CowRepointOutcome::Refused,
        })
    }

    fn execute_cow_repoint<
        W: carrick_mmu_core::aarch64::descriptor_txn::LiveDescriptorWords + ?Sized,
    >(
        words: &W,
        root: u64,
        op: carrick_core::mm::cow::CowRepointOp,
    ) -> carrick_core::mm::cow::CowRepointOutcome {
        use carrick_core::mm::cow::CowRepointOutcome;
        use carrick_guest_arch::{FrameGpa, RootGpa};
        use carrick_mmu_core::x86::descriptor_txn::{
            DescriptorOp, DescriptorOutcome, DescriptorTxn, DescriptorTxnId, InlineJournal,
            PageSpan, execute_descriptor_txn,
        };
        use core::num::NonZeroU64;
        let (Some(root), Some(mm_key), Some(generation)) = (
            RootGpa::page_aligned(FrameGpa::new(root)),
            NonZeroU64::new(op.mm_key),
            NonZeroU64::new(op.grant_epoch),
        ) else {
            return CowRepointOutcome::Refused;
        };
        let Some(tables) = x86_split_tables(op.tables) else {
            return CowRepointOutcome::Refused;
        };
        let txn = DescriptorTxn {
            id: DescriptorTxnId { mm_key, generation },
            root,
            op: DescriptorOp::CowRepoint {
                span: PageSpan::new(op.va, op.len),
                old: FrameGpa::new(op.old_ipa),
                new: FrameGpa::new(op.new_ipa),
                backing: op.backing,
            },
            tables: &tables[..op.tables.len()],
        };
        match execute_descriptor_txn(words, &txn, root, &mut InlineJournal::new()).outcome {
            DescriptorOutcome::Applied { tables_linked, .. } => CowRepointOutcome::Applied {
                // The supplied words acknowledge their exact-root drain before
                // the shared descriptor executor returns an Applied receipt.
                flush_required: false,
                tables_linked: u8::try_from(tables_linked).unwrap_or(u8::MAX),
            },
            DescriptorOutcome::Refused(_) => CowRepointOutcome::Refused,
            DescriptorOutcome::RolledBack(_) => CowRepointOutcome::RolledBack,
            DescriptorOutcome::Indeterminate(_) => CowRepointOutcome::Indeterminate,
        }
    }
}

/// Resolve one CPL3 write fault with the common COW grant protocol and the
/// shared x86 descriptor transaction. The caller retains the exact-MM editor.
///
/// # Safety
/// The venue must retain authenticated table mappings and acknowledge their
/// descriptor drains. Its root must be the live CR3 root for
/// `mm_key`; the caller excludes other descriptor writers throughout.
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub unsafe fn resolve_x86_guest_cow<
    W: carrick_mmu_core::aarch64::descriptor_txn::LiveDescriptorWords,
    C: FnMut(u64, u64),
    I: FnMut(),
>(
    venue: &carrick_core::mm::cow::GuestCowVenue<'_, X86CowMmu, W>,
    mm_key: u64,
    far: u64,
    copy_page: C,
    invalidate: I,
) -> Result<GuestCowOutcome, CowError> {
    use carrick_guest_arch::{FrameGpa, RootGpa};
    let root_gpa =
        RootGpa::page_aligned(FrameGpa::new(venue.root.raw())).ok_or(CowError::Refused)?;
    if crate::isa::x86::hardware_live_root().map_err(|_| CowError::Refused)? != root_gpa
        || mm_key == 0
    {
        return Err(CowError::Refused);
    }
    carrick_core::mm::cow::resolve_guest_cow(venue, mm_key, far, copy_page, invalidate)
}

#[cfg(any(test, feature = "host-test"))]
pub mod test_support;

#[cfg(test)]
mod tests {
    //! The real descriptor executor and copy window over host memory: a
    //! table arena at `ROOT` (the primary arena EL1 edits through its alias)
    //! and a page-granular model of guest-physical memory that the copy
    //! window's live alias leaves select from.
    use super::*;
    use carrick_el1_abi::{CowDecline, CowGrantCompletion, CowGrantPool};
    use carrick_mmu_core::aarch64::SubstrateGpa;
    use carrick_mmu_core::aarch64::descriptor_txn::LiveDescriptorWords;

    const PAGE: u64 = 4096;

    use crate::fault::{
        CowResolver, GrantMailboxes, NoopPreparedResolver, PreparedFaultPath,
        dispatch_fault_with_prepared,
    };
    use carrick_el1_abi::{
        Action, COW_GRANT_SIZE, Counters, CurrentTask, EL1_COW_COPY_BASE, FrameGrantMailbox,
        TrapFrame,
    };
    use carrick_mmu_core::aarch64::descriptor_txn::PrimaryTableWords;
    use carrick_mmu_core::aarch64::indices;
    use carrick_sched_core::AddressSpaces;
    use core::cell::Cell;
    use core::sync::atomic::{AtomicU64, Ordering};

    use super::test_support::*;

    fn resolve(
        arena: &Arena,
        memory: &Memory,
        pool: &CowGrantPool,
        far: u64,
        invalidations: &Cell<usize>,
    ) -> GuestCowOutcome {
        resolve_guest_cow(
            &GuestCowVenue {
                publish_executable: None,
                words: &arena.words(),
                root: SubstrateGpa(ROOT),
                pool,
                residency: &residency_table(),
                copy_window: crate::cow::CowCopyWindow::target(&arena.words(), SubstrateGpa(ROOT)),
            },
            MM,
            far,
            |source, destination| memory.copy_through(arena, source, destination),
            || invalidations.set(invalidations.get() + 1),
        )
        .unwrap()
    }

    #[test]
    fn maintenance_copy_failed_alias_install_restores_before_slot_reuse() {
        use carrick_el1_abi::{
            EL1_CARRIER_MAINT_ROOT_BASE as SERVICE_ROOT, EL1_SERVICE_COPY_TABLE_BASE,
            ServiceCopyTable, SlotId,
        };
        use carrick_mmu_core::aarch64::descriptor_txn::{DescriptorRefusal, TableWindow};
        struct FailDestination<'a> {
            words: &'a dyn LiveDescriptorWords,
            destination: u64,
        }
        impl LiveDescriptorWords for FailDestination<'_> {
            fn load(&self, pa: u64) -> Result<u64, DescriptorRefusal> {
                self.words.load(pa)
            }
            fn compare_exchange(
                &self,
                pa: u64,
                old: u64,
                new: u64,
            ) -> Result<bool, DescriptorRefusal> {
                if pa == self.destination && new & 1 != 0 {
                    Ok(false)
                } else {
                    self.words.compare_exchange(pa, old, new)
                }
            }
            fn store_unlinked(&self, pa: u64, value: u64) -> Result<(), DescriptorRefusal> {
                self.words.store_unlinked(pa, value)
            }
            fn publish_barrier(&self) {
                self.words.publish_barrier();
            }
            fn invalidate_range(&self, va: u64, len: u64) {
                self.words.invalidate_range(va, len);
            }
        }
        let image = carrick_mem::memory::stage1_carrier_maintenance_page_tables();
        let root: Vec<AtomicU64> = image
            .chunks_exact(8)
            .map(|bytes| AtomicU64::new(u64::from_le_bytes(bytes.try_into().unwrap())))
            .collect();
        let table = ServiceCopyTable::new();
        let slot = SlotId::new(19);
        let lease = table.try_claim(slot).unwrap();
        let words = unsafe {
            PrimaryTableWords::new(
                root.as_ptr().cast_mut(),
                SERVICE_ROOT,
                root.len() * 8,
                &MAINTENANCE,
            )
            .unwrap()
            .with_window(TableWindow {
                words: (&table as *const ServiceCopyTable).cast_mut().cast(),
                physical_base: EL1_SERVICE_COPY_TABLE_BASE,
                byte_len: 4096,
            })
            .unwrap()
        };
        let failing = FailDestination {
            words: &words,
            destination: EL1_SERVICE_COPY_TABLE_BASE + (u64::from(slot.raw()) * 2 + 1) * 8,
        };
        let (target, _) = forked(false);
        let pool = CowGrantPool::new();
        pool.publish(MM, GRANT, backing()).unwrap();
        let outcome = resolve_guest_cow(
            &GuestCowVenue {
                words: &target.words(),
                root: SubstrateGpa(ROOT),
                pool: &pool,
                residency: &residency_table(),
                copy_window: CowCopyWindow::maintenance(&failing, SERVICE_ROOT, &lease).unwrap(),
                publish_executable: None,
            },
            MM,
            VA,
            |_, _| panic!("failed destination publication must not copy"),
            || {},
        );
        assert_eq!(outcome, Ok(GuestCowOutcome::Declined(CowDecline::Refused)));
        assert_eq!(target.leaf(VA), armed(OLD, true));
        drop(lease);
        drop(table.try_claim(slot).unwrap());
        assert!(
            pool.claim(MM, 0).is_some(),
            "failed copy returns its physical grant"
        );
    }

    #[test]
    fn maintenance_copy_two_live_same_va_mms_use_disjoint_slots_and_restore() {
        use carrick_el1_abi::{
            EL1_CARRIER_MAINT_ROOT_BASE as SERVICE_ROOT, EL1_SERVICE_COPY_TABLE_BASE,
            ServiceCopyTable, SlotId,
        };
        use carrick_mmu_core::aarch64::descriptor_txn::TableWindow;
        let service_image = carrick_mem::memory::stage1_carrier_maintenance_page_tables();
        let service_root: Vec<AtomicU64> = service_image
            .chunks_exact(8)
            .map(|bytes| AtomicU64::new(u64::from_le_bytes(bytes.try_into().unwrap())))
            .collect();
        let table = ServiceCopyTable::new();
        let rendezvous = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            for index in 0..2_u8 {
                let table = &table;
                let service_root = &service_root;
                let rendezvous = &rendezvous;
                scope.spawn(move || {
                    let (target, memory) = forked(false);
                    let mm = MM + u64::from(index);
                    let source_ipa = OLD + u64::from(index) * 0x10000;
                    let replacement_ipa = GRANT + u64::from(index) * 0x10000;
                    for page in 0..4 {
                        target
                            .set_leaf(VA + page * PAGE, armed(source_ipa + page * PAGE, page != 3));
                        memory
                            .0
                            .borrow_mut()
                            .insert(source_ipa + page * PAGE, vec![index + 11; 4096]);
                    }
                    let pool = CowGrantPool::new();
                    pool.publish(mm, replacement_ipa, backing()).unwrap();
                    let slot = SlotId::new(index);
                    let lease = table.try_claim(slot).unwrap();
                    let service_words = unsafe {
                        PrimaryTableWords::new(
                            service_root.as_ptr().cast_mut(),
                            SERVICE_ROOT,
                            service_root.len() * 8,
                            &MAINTENANCE,
                        )
                        .unwrap()
                        .with_window(TableWindow {
                            words: (table as *const ServiceCopyTable).cast_mut().cast(),
                            physical_base: EL1_SERVICE_COPY_TABLE_BASE,
                            byte_len: 4096,
                        })
                        .unwrap()
                    };
                    assert!(
                        CowCopyWindow::maintenance(&service_words, SERVICE_ROOT + 4096, &lease)
                            .is_none()
                    );
                    let aliases =
                        CowCopyWindow::maintenance(&service_words, SERVICE_ROOT, &lease).unwrap();
                    let outcome = resolve_guest_cow(
                        &GuestCowVenue {
                            words: &target.words(),
                            root: SubstrateGpa(ROOT),
                            pool: &pool,
                            residency: &residency_table(),
                            copy_window: aliases,
                            publish_executable: None,
                        },
                        mm,
                        VA,
                        |source, destination| {
                            rendezvous.wait(); // Both MMs have live aliases simultaneously.
                            assert!(table.try_claim(slot).is_none());
                            let leaf = |va| {
                                service_words
                                    .load(EL1_SERVICE_COPY_TABLE_BASE + indices(va)[3] as u64 * 8)
                                    .unwrap()
                            };
                            let from = leaf(source);
                            let to = leaf(destination);
                            assert_eq!(from & (3 << 6), 2 << 6);
                            assert_eq!(to & (3 << 6), 0);
                            assert_eq!(from & XN, XN);
                            assert_eq!(to & XN, XN);
                            assert!((source_ipa..source_ipa + 4 * PAGE).contains(&(from & PA)));
                            assert!(
                                (replacement_ipa..replacement_ipa + 4 * PAGE).contains(&(to & PA))
                            );
                            let copied = memory.page(from & PA);
                            memory.0.borrow_mut().insert(to & PA, copied);
                            rendezvous.wait();
                        },
                        || {},
                    );
                    assert!(
                        matches!(outcome, Ok(GuestCowOutcome::Resolved(_))),
                        "{outcome:?}"
                    );
                    assert_eq!(memory.page(replacement_ipa), vec![index + 11; 4096]);
                    assert_eq!(target.leaf(VA) & PA, replacement_ipa);
                    drop(lease); // Asserts both leaves have been restored before reuse.
                    drop(table.try_claim(slot).unwrap());
                });
            }
        });
    }

    #[test]
    fn maintenance_copy_uses_service_root_without_target_aliases() {
        let (target, memory) = forked(false);
        let service = Arena::new(true);
        let before = service.image();
        let pool = CowGrantPool::new();
        pool.publish(MM, GRANT, backing()).unwrap();
        let outcome = resolve_guest_cow(
            &GuestCowVenue {
                publish_executable: None,
                words: &target.words(),
                root: SubstrateGpa(ROOT),
                pool: &pool,
                residency: &residency_table(),
                copy_window: crate::cow::CowCopyWindow::target(
                    &service.words(),
                    SubstrateGpa(ROOT),
                ),
            },
            MM,
            VA,
            |source, destination| memory.copy_through(&service, source, destination),
            || {},
        );
        assert!(
            matches!(outcome, Ok(GuestCowOutcome::Resolved(_))),
            "maintenance-root COW must resolve without target-root copy aliases: {outcome:?}"
        );
        assert_eq!(memory.page(GRANT), memory.page(OLD));
        assert_eq!(
            service.image(),
            before,
            "all service aliases must be restored"
        );
    }

    #[test]
    fn cow_replaces_the_residency_identity_with_the_granted_owner() {
        let (arena, memory) = forked(true);
        let pool = CowGrantPool::new();
        let grant = pool.publish(MM, GRANT, backing()).unwrap();
        let residency = residency_table();
        let old = carrick_el1_abi::FrameGrantResidencyIdentity {
            mm_key: MM,
            semantic_base: VA,
            physical_ipa: OLD,
            len: 4 * PAGE,
            mapping_id: 101,
            frame_id: 102,
            owner_generation: 103,
            inventory_revision: 104,
        };
        residency.publish(old).unwrap();
        let stale = residency.lookup(MM, VA).unwrap();
        assert!(residency.record_commit(stale));
        let outcome = resolve_guest_cow(
            &GuestCowVenue {
                publish_executable: None,
                words: &arena.words(),
                root: SubstrateGpa(ROOT),
                pool: &pool,
                residency: &residency,
                copy_window: crate::cow::CowCopyWindow::target(&arena.words(), SubstrateGpa(ROOT)),
            },
            MM,
            VA,
            |source, destination| memory.copy_through(&arena, source, destination),
            || {},
        );
        assert!(matches!(outcome, Ok(GuestCowOutcome::Resolved(_))));
        assert!(!residency.record_commit(stale));
        for offset in (0..4 * PAGE).step_by(PAGE as usize) {
            let page = residency.lookup(MM, VA + offset).unwrap();
            assert_eq!(page.expected_ipa, GRANT + offset);
            assert_eq!(
                page.identity.owner_generation,
                grant.backing.owner_generation.get()
            );
            assert_eq!(page.identity.frame_id, grant.backing.frame_id.get());
            assert!(residency.is_guest_committed(MM, VA + offset));
        }
    }

    /// #2813: a COW never leaves a live page without its residency row.
    /// The source row covers eight pages and the run replaces its lower
    /// four, so the COW needs two slots (the replacement row and the row's
    /// upper fragment) and the table has none: the old row keeps its slot
    /// until the replacement commits. A row that found no slot was silently
    /// dropped; now the COW changes nothing, answers `ResidencyCapacity`,
    /// and succeeds once there is room.
    #[test]
    fn cow_with_no_residency_slot_loses_no_row() {
        let (arena, memory) = forked(true);
        let pool = CowGrantPool::new();
        pool.publish(MM, GRANT, backing()).unwrap();
        let residency = residency_table();
        let old = carrick_el1_abi::FrameGrantResidencyIdentity {
            mm_key: MM,
            semantic_base: VA,
            physical_ipa: OLD,
            len: 8 * PAGE,
            mapping_id: 101,
            frame_id: 102,
            owner_generation: 103,
            inventory_revision: 104,
        };
        residency.publish(old).unwrap();
        for offset in (0..8 * PAGE).step_by(PAGE as usize) {
            assert!(residency.record_commit(residency.lookup(MM, VA + offset).unwrap()));
        }
        // Every other slot holds a one-page row of the same MM.
        let filler = |index: u64| carrick_el1_abi::FrameGrantResidencyIdentity {
            semantic_base: 0x1_0000_0000 + index * PAGE,
            physical_ipa: 0x00a0_0000_0000 + index * PAGE,
            len: PAGE,
            ..old
        };
        for index in 0..4 * residency.slot_capacity() as u64 {
            if residency.observed_slots_used() == residency.slot_capacity() {
                break;
            }
            let _ = residency.publish(filler(index));
        }
        assert_eq!(residency.observed_slots_used(), residency.slot_capacity());

        let words = arena.words();
        let venue = GuestCowVenue {
            publish_executable: None,
            words: &arena.words(),
            root: SubstrateGpa(ROOT),
            pool: &pool,
            residency: &residency,
            copy_window: crate::cow::CowCopyWindow::target(&words, SubstrateGpa(ROOT)),
        };
        let outcome = resolve_guest_cow(
            &venue,
            MM,
            VA,
            |source, destination| memory.copy_through(&arena, source, destination),
            || {},
        );
        assert!(outcome.is_ok(), "{outcome:?}");
        for offset in (0..8 * PAGE).step_by(PAGE as usize) {
            assert!(
                residency.is_guest_committed(MM, VA + offset),
                "page {offset:#x} lost its residency row: {outcome:?}"
            );
        }
        // Nothing changed: the leaf, the source row and the ready grant.
        assert_eq!(outcome, Ok(GuestCowOutcome::ResidencyCapacity));
        assert_eq!(arena.leaf(VA) & PA, OLD);
        let source = residency.lookup(MM, VA).unwrap();
        assert_eq!((source.identity, source.expected_ipa), (old, OLD));
        assert!(
            residency.pin_transfer(source).is_some(),
            "admission reopened"
        );
        assert_eq!(pool.ready(MM).count(), 1);
        assert_eq!(residency.observed_slots_used(), residency.slot_capacity());

        // With room (every filler retired) the same COW resolves, and both
        // the replacement row and the upper fragment are published.
        assert!(residency.retire_overlapping(MM, 0x1_0000_0000, 1 << 40));
        let outcome = resolve_guest_cow(
            &venue,
            MM,
            VA,
            |source, destination| memory.copy_through(&arena, source, destination),
            || {},
        );
        assert!(
            matches!(outcome, Ok(GuestCowOutcome::Resolved(_))),
            "{outcome:?}"
        );
        for offset in (0..8 * PAGE).step_by(PAGE as usize) {
            let page = residency.lookup(MM, VA + offset).unwrap();
            let expected = if offset < 4 * PAGE { GRANT } else { OLD };
            assert_eq!(page.expected_ipa, expected + offset);
            assert!(residency.is_guest_committed(MM, VA + offset));
        }
    }

    #[test]
    fn cow_defers_before_copying_a_leased_grant_window() {
        let (arena, memory) = forked(true);
        let pool = CowGrantPool::new();
        pool.publish(MM, GRANT, backing()).unwrap();
        let residency = residency_table();
        let identity = carrick_el1_abi::FrameGrantResidencyIdentity {
            mm_key: MM,
            semantic_base: VA,
            physical_ipa: OLD,
            len: 4 * PAGE,
            mapping_id: 101,
            frame_id: 102,
            owner_generation: 103,
            inventory_revision: 104,
        };
        residency.publish(identity).unwrap();
        let page = residency.lookup(MM, VA).unwrap();
        let lease = residency.pin_transfer(page).unwrap();
        let words = arena.words();
        let venue = GuestCowVenue {
            publish_executable: None,
            words: &arena.words(),
            root: SubstrateGpa(ROOT),
            pool: &pool,
            residency: &residency,
            copy_window: crate::cow::CowCopyWindow::target(&words, SubstrateGpa(ROOT)),
        };
        assert_eq!(
            resolve_guest_cow(
                &venue,
                MM,
                VA,
                |_, _| panic!("leased grant must not be copied"),
                || panic!("unchanged leaves")
            ),
            Ok(GuestCowOutcome::Declined(CowDecline::Refused))
        );
        assert_eq!(arena.leaf(VA) & PA, OLD);
        assert_eq!(residency.lookup(MM, VA).unwrap(), page);
        drop(lease);
        assert!(matches!(
            resolve_guest_cow(
                &venue,
                MM,
                VA,
                |source, destination| memory.copy_through(&arena, source, destination),
                || {}
            ),
            Ok(GuestCowOutcome::Resolved(_))
        ));
    }

    #[test]
    fn el1_copies_and_repoints_a_forked_compound_with_a_pool_grant() {
        let (arena, memory) = forked(true);
        let window_before = [
            arena.leaf(EL1_COW_COPY_BASE),
            arena.leaf(EL1_COW_COPY_BASE + 4096),
        ];
        let pool = CowGrantPool::new();
        let grant = pool.publish(MM, GRANT, backing()).unwrap();
        let invalidations = Cell::new(0);

        let outcome = resolve(&arena, &memory, &pool, VA + 0x1abc, &invalidations);

        let expected = CowGrantCompletion {
            purpose: carrick_el1_abi::CowGrantPurpose::UserWrite,
            grant,
            span_va: VA,
            span_len: 4 * 4096,
            old_ipa: OLD,
            new_ipa: GRANT,
            tables_linked: 0,
        };
        assert_eq!(outcome, GuestCowOutcome::Resolved(expected));
        for lane in 0..4 {
            let leaf = arena.leaf(VA + lane * 4096);
            assert_eq!(
                leaf & PA,
                GRANT + lane * 4096,
                "lane {lane} moved to the grant"
            );
            assert_eq!(leaf & COW, 0, "lane {lane} is private now");
            let writable = leaf & (0b11 << 6) == AP_RW_EL0;
            assert_eq!(
                writable,
                lane != 3,
                "lane {lane} recovers its recorded intent"
            );
            assert_eq!(
                memory.page(GRANT + lane * 4096),
                memory.page(OLD + lane * 4096),
                "lane {lane} bytes copied"
            );
        }
        assert_eq!(
            [
                arena.leaf(EL1_COW_COPY_BASE),
                arena.leaf(EL1_COW_COPY_BASE + 4096)
            ],
            window_before,
            "the copy window is idle again"
        );
        assert!(
            invalidations.get() >= 1,
            "the MM's stale RO translations are invalidated"
        );
        let spaces = AddressSpaces::new();
        let excluded = spaces.unpublished(MM).unwrap();
        assert_eq!(
            pool.completions(&excluded).collect::<Vec<_>>(),
            vec![expected]
        );
        assert_eq!(pool.resolved(), 1);
        assert_eq!(pool.ready(MM).count(), 0);
    }

    #[test]
    fn el1_moves_only_the_run_of_the_faulting_compound() {
        let (arena, memory) = forked(true);
        // Lane 0 was already privatized by an earlier COW.
        arena.set_leaf(
            VA,
            (0x0077_0000_0000 | 3 | AF | SH | NG | XN | PRIVATE | MAY_WRITE) | AP_RW_EL0,
        );
        let pool = CowGrantPool::new();
        let grant = pool.publish(MM, GRANT, backing()).unwrap();
        let outcome = resolve(&arena, &memory, &pool, VA + 2 * 4096, &Cell::new(0));
        assert_eq!(
            outcome,
            GuestCowOutcome::Resolved(CowGrantCompletion {
                purpose: carrick_el1_abi::CowGrantPurpose::UserWrite,
                grant,
                span_va: VA + 4096,
                span_len: 3 * 4096,
                old_ipa: OLD + 4096,
                new_ipa: GRANT + 4096,
                tables_linked: 0,
            })
        );
        assert_eq!(
            arena.leaf(VA) & PA,
            0x0077_0000_0000,
            "the private lane is untouched"
        );
    }

    #[test]
    fn an_empty_pool_or_another_mms_grant_leaves_the_fault_to_the_host() {
        let (arena, memory) = forked(true);
        let before = arena.image();
        let pool = CowGrantPool::new();
        pool.publish(MM + 1, GRANT, backing()).unwrap();
        assert_eq!(
            resolve(&arena, &memory, &pool, VA, &Cell::new(0)),
            GuestCowOutcome::Declined(CowDecline::PoolEmpty)
        );
        assert_eq!(arena.image(), before);
        assert_eq!(
            pool.ready(MM + 1).count(),
            1,
            "the other MM's grant is untouched"
        );
        assert_eq!(pool.declined()[CowDecline::PoolEmpty as usize], 1);
    }

    #[test]
    fn unclassified_writes_keep_their_grant_ready() {
        let (arena, memory) = forked(true);
        // mprotect(PROT_READ) after the fork: an armed page without write
        // intent is a SIGSEGV for the host to deliver, never a copy.
        arena.set_leaf(VA, armed(OLD, false));
        let pool = CowGrantPool::new();
        pool.publish(MM, GRANT, backing()).unwrap();
        let before = arena.image();
        assert_eq!(
            resolve(&arena, &memory, &pool, VA, &Cell::new(0)),
            GuestCowOutcome::Declined(CowDecline::NoWriteIntent)
        );
        // An untagged backend leaf.
        arena.set_leaf(VA, OLD | 3 | AF | SH | AP_RO_EL0 | NG);
        assert_eq!(
            resolve(&arena, &memory, &pool, VA, &Cell::new(0)),
            GuestCowOutcome::Declined(CowDecline::NotEl1Private)
        );
        assert_eq!(pool.ready(MM).count(), 1);
        arena.set_leaf(VA, before[((Arena::leaf_pa(VA) - ROOT) / 8) as usize]);
        assert_eq!(arena.image(), before);
    }

    #[test]
    fn a_refused_copy_returns_the_grant_and_changes_nothing() {
        // No copy window provisioned in this MM's tables.
        let (arena, memory) = forked(false);
        let before = arena.image();
        let pool = CowGrantPool::new();
        let grant = pool.publish(MM, GRANT, backing()).unwrap();
        assert_eq!(
            resolve(&arena, &memory, &pool, VA, &Cell::new(0)),
            GuestCowOutcome::Declined(CowDecline::Refused)
        );
        assert_eq!(arena.image(), before);
        assert_eq!(pool.ready(MM).collect::<Vec<_>>(), vec![grant]);
        assert!(
            memory.0.borrow().get(&GRANT).is_none(),
            "nothing was copied"
        );
    }

    #[test]
    fn an_already_writable_leaf_retries_after_invalidation() {
        let (arena, memory) = forked(true);
        arena.set_leaf(
            VA,
            (OLD | 3 | AF | SH | NG | XN | PRIVATE | MAY_WRITE) | AP_RW_EL0,
        );
        let pool = CowGrantPool::new();
        pool.publish(MM, GRANT, backing()).unwrap();
        let invalidations = Cell::new(0);
        assert_eq!(
            resolve(&arena, &memory, &pool, VA, &invalidations),
            GuestCowOutcome::AlreadyWritable
        );
        assert_eq!(invalidations.get(), 1);
        assert_eq!(pool.ready(MM).count(), 1);
    }

    /// The fault dispatcher's resolver over the model arena.
    struct ArenaResolver<'a> {
        arena: &'a Arena,
        memory: &'a Memory,
        pool: &'a CowGrantPool,
    }

    impl CowResolver for ArenaResolver<'_> {
        fn resolve_cow(&mut self, ttbr0: u64, mm_key: u64, far: u64) -> bool {
            assert_eq!(ttbr0 & PA, ROOT);
            let outcome = resolve_guest_cow(
                &GuestCowVenue {
                    publish_executable: None,
                    words: &self.arena.words(),
                    root: SubstrateGpa(ttbr0 & PA),
                    pool: self.pool,
                    residency: &residency_table(),
                    copy_window: crate::cow::CowCopyWindow::target(
                        &self.arena.words(),
                        SubstrateGpa(ttbr0 & PA),
                    ),
                },
                mm_key,
                far,
                |source, destination| self.memory.copy_through(self.arena, source, destination),
                || {},
            );
            crate::fault::handle_cow_outcome(outcome, &mut None)
                == crate::fault::CowResolution::Resolved
        }
        fn editor_busy(&mut self) {
            self.pool.note_declined(CowDecline::EditorBusy);
        }
    }

    fn dispatch(spaces: &AddressSpaces, resolver: &mut ArenaResolver<'_>) -> Action {
        let task = CurrentTask::new();
        task.mm.key.store(MM, Ordering::Release);
        let mut frame = TrapFrame {
            esr: (0x24 << 26) | (1 << 6) | 0x0f,
            far: VA + 0x10,
            slot: 0,
            ..TrapFrame::default()
        };
        dispatch_fault_with_prepared(
            &mut frame,
            &Counters::default(),
            &[task],
            carrick_sched_core::spaces::notification::SpaceAccess::source_free(spaces),
            GrantMailboxes::own(&FrameGrantMailbox::new()),
            None::<PreparedFaultPath<'_, NoopPreparedResolver>>,
            resolver,
        )
    }

    #[test]
    fn a_guest_cow_fault_is_served_in_el1_unless_the_host_holds_the_mm() {
        let (arena, memory) = forked(true);
        let pool = CowGrantPool::new();
        pool.publish(MM, GRANT, backing()).unwrap();
        let mut resolver = ArenaResolver {
            arena: &arena,
            memory: &memory,
            pool: &pool,
        };
        // A host pause of the MM closes its gate: EL1 never edits under it.
        let closed = AddressSpaces::new();
        closed.publish_closed(MM, ROOT | ASID, ROOT | ASID).unwrap();
        let before = arena.image();
        assert_eq!(dispatch(&closed, &mut resolver), Action::Forward);
        assert_eq!(arena.image(), before);
        assert_eq!(pool.declined()[CowDecline::EditorBusy as usize], 1);
        assert_eq!(pool.ready(MM).count(), 1);

        let open = AddressSpaces::new();
        let index = open.publish_closed(MM, ROOT | ASID, ROOT | ASID).unwrap();
        open.open(index);
        assert_eq!(dispatch(&open, &mut resolver), Action::Served);
        // The host settles with the MM's editor excluded (here: unpublished).
        let host = AddressSpaces::new();
        let excluded = host.unpublished(MM).unwrap();
        assert_eq!(pool.completions(&excluded).count(), 1);
        assert_eq!(arena.leaf(VA) & PA, GRANT);
        const _: () = assert!(GRANT.is_multiple_of(COW_GRANT_SIZE));
    }
    #[test]
    fn admitted_private_file_source_resolves_in_el1_and_preserves_source_bytes() {
        use carrick_mmu_core::aarch64::descriptor_txn::{
            DescriptorOp, DescriptorOutcome, DescriptorTxn, DescriptorTxnId, InlineJournal,
            PageSpan, TableGrants, TerminalEdit, execute_descriptor_txn,
        };
        use carrick_mmu_core::aarch64::{PtOp, TerminalRule, UntouchedTag};
        let (arena, memory) = forked(true);
        for lane in 0..4 {
            arena.set_leaf(
                VA + lane * 4096,
                (OLD + lane * 4096) | 3 | AF | SH | AP_RO_EL0 | NG | XN,
            );
        }
        let txn = DescriptorTxn {
            id: DescriptorTxnId {
                mm_key: nz(MM),
                generation: nz(1),
            },
            root: SubstrateGpa(ROOT),
            tables: TableGrants::new(&[]).unwrap(),
            op: DescriptorOp::Terminal {
                span: PageSpan::new(VA, 4 * 4096),
                edit: TerminalEdit {
                    rule: TerminalRule::Pt {
                        op: Some(PtOp::ReadWrite { exec: false }),
                        reset_retired: false,
                        deny_host_buffers: false,
                        fork_arm: true,
                        adopt_private: true,
                        untouched: UntouchedTag::Drop,
                    },
                    asid_scoped: true,
                    excluded_ipa: 0,
                    excluded_len: 0,
                    reclaim_budget: 0,
                },
            },
        };
        assert!(matches!(
            execute_descriptor_txn(
                &arena.words(),
                SubstrateGpa(ROOT),
                &txn,
                &mut InlineJournal::new()
            )
            .outcome,
            DescriptorOutcome::Applied(_)
        ));
        let source = memory.page(OLD + 4096);
        let adjacent = memory.page(OLD);
        let pool = CowGrantPool::new();
        pool.publish(MM, GRANT, backing()).unwrap();
        assert!(matches!(
            resolve(&arena, &memory, &pool, VA + 4096, &Cell::new(0)),
            GuestCowOutcome::Resolved(_)
        ));
        assert_eq!(memory.page(GRANT + 4096), source);
        memory.0.borrow_mut().get_mut(&(GRANT + 4096)).unwrap()[..4].copy_from_slice(b"edit");
        assert_eq!(memory.page(OLD + 4096), source);
        assert_eq!(memory.page(OLD), adjacent);
        assert_eq!(&memory.page(GRANT + 4096)[..4], b"edit");
    }

    #[test]
    #[should_panic(expected = "EL1 COW translation state indeterminate")]
    fn a_failed_copy_window_restore_panics_and_does_not_forward() {
        let (arena, memory) = forked(true);
        let pool = CowGrantPool::new();
        pool.publish(MM, GRANT, backing()).unwrap();

        let open = AddressSpaces::new();
        let index = open.publish_closed(MM, ROOT | ASID, ROOT | ASID).unwrap();
        open.open(index);

        struct CorruptingResolver<'a> {
            arena: &'a Arena,
            memory: &'a Memory,
            pool: &'a CowGrantPool,
        }

        impl CowResolver for CorruptingResolver<'_> {
            fn resolve_cow(&mut self, ttbr0: u64, mm_key: u64, far: u64) -> bool {
                assert_eq!(ttbr0 & PA, ROOT);
                let outcome = resolve_guest_cow(
                    &GuestCowVenue {
                        publish_executable: None,
                        words: &self.arena.words(),
                        root: SubstrateGpa(ttbr0 & PA),
                        pool: self.pool,
                        residency: &residency_table(),
                        copy_window: crate::cow::CowCopyWindow::target(
                            &self.arena.words(),
                            SubstrateGpa(ttbr0 & PA),
                        ),
                    },
                    mm_key,
                    far,
                    |source, destination| {
                        self.memory.copy_through(self.arena, source, destination);
                        // Corrupt the alias descriptor in the arena after copying so the copy window restore CAS fails
                        self.arena.set_leaf(EL1_COW_COPY_BASE, 0xdead_beef);
                    },
                    || {},
                );
                assert_eq!(outcome, Err(CowError::Indeterminate));
                crate::fault::handle_cow_outcome(outcome, &mut None)
                    == crate::fault::CowResolution::Resolved
            }
            fn editor_busy(&mut self) {
                self.pool.note_declined(CowDecline::EditorBusy);
            }
        }

        let mut resolver = CorruptingResolver {
            arena: &arena,
            memory: &memory,
            pool: &pool,
        };

        let task = CurrentTask::new();
        task.mm.key.store(MM, Ordering::Release);
        let mut frame = TrapFrame {
            esr: (0x24 << 26) | (1 << 6) | 0x0f,
            far: VA + 0x10,
            slot: 0,
            ..TrapFrame::default()
        };
        let action = dispatch_fault_with_prepared(
            &mut frame,
            &Counters::default(),
            &[task],
            carrick_sched_core::spaces::notification::SpaceAccess::source_free(&open),
            GrantMailboxes::own(&FrameGrantMailbox::new()),
            None::<PreparedFaultPath<'_, NoopPreparedResolver>>,
            &mut resolver,
        );
        // The old code returned Action::Forward instead of terminating.
        assert_ne!(
            action,
            Action::Forward,
            "must not continue via Action::Forward"
        );
    }
}

#[cfg(test)]
mod x86_cow_tests {
    use super::X86CowMmu;
    use carrick_core::mm::cow::OwnerCowMmu;
    use carrick_mmu_core::aarch64::descriptor_txn::{DescriptorRefusal, LiveDescriptorWords};
    use carrick_mmu_core::x86::descriptor_txn::{ADDRESS, PRESENT, WRITE};
    use core::cell::{Cell, RefCell};
    use std::collections::BTreeMap;

    const ROOT: u64 = 0x4001000;
    const SOURCE: u64 = 0x4100000;
    const DESTINATION: u64 = 0x800000;

    struct Words {
        image: RefCell<BTreeMap<u64, u64>>,
        next: Cell<u64>,
        loads: Cell<usize>,
        drains: Cell<usize>,
    }
    impl Words {
        fn new() -> Self {
            Self {
                image: RefCell::new(BTreeMap::new()),
                next: Cell::new(ROOT + 4096),
                loads: Cell::new(0),
                drains: Cell::new(0),
            }
        }
        fn map_leaf(&self, va: u64, output: u64, flags: u64) -> u64 {
            let mut table = ROOT;
            for shift in [39, 30, 21] {
                let pa = table + ((va >> shift) & 511) * 8;
                let existing = self.image.borrow().get(&pa).copied();
                table = match existing {
                    Some(word) => word & ADDRESS,
                    None => {
                        let next = self.next.get();
                        self.next.set(next + 4096);
                        self.image
                            .borrow_mut()
                            .insert(pa, next | PRESENT | WRITE | 4);
                        next
                    }
                };
            }
            let leaf_pa = table + ((va >> 12) & 511) * 8;
            self.image.borrow_mut().insert(leaf_pa, output | flags);
            leaf_pa
        }
        fn map(&self, va: u64, output: u64, flags: u64) {
            let _ = self.map_leaf(va, output, flags);
        }
    }
    impl LiveDescriptorWords for Words {
        fn load(&self, pa: u64) -> Result<u64, DescriptorRefusal> {
            self.loads.set(self.loads.get() + 1);
            Ok(self.image.borrow().get(&pa).copied().unwrap_or(0))
        }
        fn compare_exchange(&self, pa: u64, old: u64, new: u64) -> Result<bool, DescriptorRefusal> {
            let mut image = self.image.borrow_mut();
            if image.get(&pa).copied().unwrap_or(0) != old {
                return Ok(false);
            }
            image.insert(pa, new);
            Ok(true)
        }
        fn store_unlinked(&self, pa: u64, value: u64) -> Result<(), DescriptorRefusal> {
            self.image.borrow_mut().insert(pa, value);
            Ok(())
        }
        fn publish_barrier(&self) {}
        fn invalidate_range(&self, _va: u64, _len: u64) {
            self.drains.set(self.drains.get() + 1);
        }
    }

    #[test]
    fn x86_cow_maps_private_scratch_pair_for_high_physical_replacement() {
        use carrick_guest_arch::{FrameGpa, RootGpa, UserVa};
        use carrick_mmu_core::x86::descriptor_txn::{Access, NX, translate};
        let base = 0xffff_fe00_0000_0000;
        let words = Words::new();
        let root = RootGpa::page_aligned(FrameGpa::new(ROOT)).unwrap();
        let flags = PRESENT | WRITE | NX | (1 << 5);
        words.image.borrow_mut().extend([
            (ROOT + 508 * 8, (ROOT + 4096) | flags),
            (ROOT + 4096, (ROOT + 8192) | flags),
            (ROOT + 8192, (ROOT + 12288) | flags),
        ]);
        let destination = 0x2_0000_0000;
        let mut copies = 0;
        let result = X86CowMmu::with_copy_aliases(
            &words,
            ROOT,
            base,
            SOURCE,
            destination,
            &mut |source, target| {
                copies += 1;
                assert_eq!((source, target), (base, base + 4096));
                assert_eq!(
                    translate(&words, root, UserVa::new(source), Access::Read, false),
                    Ok(FrameGpa::new(SOURCE))
                );
                assert_eq!(
                    translate(&words, root, UserVa::new(target), Access::Write, false),
                    Ok(FrameGpa::new(destination))
                );
                assert!(
                    translate(&words, root, UserVa::new(source), Access::Write, false).is_err()
                );
                assert!(translate(&words, root, UserVa::new(target), Access::Read, true).is_err());
            },
        );
        assert_eq!(
            result,
            Ok(()),
            "the MM-private pair must map real cold COW frames"
        );
        assert_eq!(copies, 1);
        assert_eq!(words.load(ROOT + 12288).unwrap(), 0);
        assert_eq!(words.load(ROOT + 12288 + 8).unwrap(), 0);
        assert_eq!(words.drains.get(), 2, "publish and restore must both drain");
    }

    #[test]
    fn x86_cow_refuses_permanent_aliases_without_private_copy_window() {
        let words = Words::new();
        let source = carrick_core_abi::X86_CPL0_INITIAL_EXTENT_VA + SOURCE
            - carrick_core_abi::X86_CPL0_INITIAL_EXTENT_GPA;
        let destination = carrick_el1_abi::X86_CPL0_DIRECT_VA + DESTINATION;
        words.map(source, SOURCE, PRESENT);
        words.map(destination, DESTINATION, PRESENT | WRITE);
        let mut aliases = None;
        let result = X86CowMmu::with_copy_aliases(
            &words,
            ROOT,
            carrick_el1_abi::X86_CPL0_DIRECT_VA,
            SOURCE,
            DESTINATION,
            &mut |from, to| aliases = Some((from, to)),
        );
        assert_eq!(
            result,
            Err(carrick_core::mm::cow::CowRepointOutcome::Refused)
        );
        assert_eq!(aliases, None);
        assert_eq!(words.loads.get(), 0);
    }
    #[test]
    fn x86_cow_repoint_executes_and_drains_supplied_words() {
        use carrick_core::mm::cow::{CowRepointOp, CowRepointOutcome};
        use carrick_guest_arch::{FrameGpa, RootGpa, UserVa};
        use carrick_mmu_core::x86::descriptor_txn::{
            Access, BackingIdentity, COW, MAY_WRITE, NX, PRIVATE, USER, translate,
        };
        use core::num::NonZeroU64;
        let words = Words::new();
        let va = 0x401000;
        words.map(va, SOURCE, PRESENT | USER | NX | COW | PRIVATE | MAY_WRITE);
        let id = NonZeroU64::new(1).unwrap();
        let outcome = X86CowMmu::execute_cow_repoint(
            &words,
            ROOT,
            CowRepointOp {
                mm_key: 77,
                grant_epoch: 1,
                va,
                len: 4096,
                old_ipa: SOURCE,
                new_ipa: DESTINATION,
                backing: BackingIdentity {
                    frame_id: id,
                    mapping_id: id,
                    owner_generation: id,
                    inventory_revision: id,
                },
                tables: Default::default(),
            },
        );
        assert_eq!(
            outcome,
            CowRepointOutcome::Applied {
                flush_required: false,
                tables_linked: 0,
            }
        );
        assert_eq!(
            words.drains.get(),
            1,
            "supplied words acknowledge descriptor publication drain"
        );
        assert_eq!(
            translate(
                &words,
                RootGpa::page_aligned(FrameGpa::new(ROOT)).unwrap(),
                UserVa::new(va),
                Access::Write,
                true
            ),
            Ok(FrameGpa::new(DESTINATION))
        );
    }
    /// #2276: owner fork arms a private 2 MiB page in place. Its first COW
    /// write is the owner's: classification names one page and one split
    /// table, a table-less repoint refuses before storing, and the repoint
    /// with the grant's table splits exactly that PDE (directory attributes
    /// only, no NX) and moves only the written page.
    #[test]
    fn x86_cow_splits_an_armed_large_page_with_the_grant_table() {
        use carrick_core::mm::cow::{CowClassifyOutcome, CowRepointOp, CowRepointOutcome};
        use carrick_core_abi::CowSplitTables;
        use carrick_guest_arch::{FrameGpa, RootGpa, UserVa};
        use carrick_mmu_core::x86::descriptor_txn::{
            Access, BackingIdentity, COW, FaultClass, HUGE, MAY_WRITE, NX, PRIVATE, USER,
            translate, translate_leaf,
        };
        use core::num::NonZeroU64;
        const LARGE: u64 = 0x4200000;
        const TABLE: u64 = ROOT + 0x10_0000;
        let words = Words::new();
        let va = 0x4060_0000;
        let far = va + 0x1_2345;
        let armed = LARGE | PRESENT | USER | NX | HUGE | COW | PRIVATE | MAY_WRITE;
        words.image.borrow_mut().extend([
            (ROOT, (ROOT + 4096) | PRESENT | WRITE | USER),
            (
                ROOT + 4096 + ((va >> 30) & 511) * 8,
                (ROOT + 8192) | PRESENT | WRITE | USER,
            ),
            (ROOT + 8192 + ((va >> 21) & 511) * 8, armed),
        ]);
        let root = RootGpa::page_aligned(FrameGpa::new(ROOT)).unwrap();
        // The MM's private copy window, as the host provisions it.
        let window = |page: u64| RootGpa::page_aligned(FrameGpa::new(ROOT + page * 4096)).unwrap();
        carrick_mmu_core::x86::copy_window::provision_cow_copy_window(
            &words,
            root,
            [window(32), window(33), window(34)],
        )
        .unwrap();
        let CowClassifyOutcome::Armed(run) =
            X86CowMmu::classify_cow_write(&words, ROOT, far, false)
        else {
            panic!("an armed large page is the owner's COW")
        };
        assert_eq!(
            (run.va, run.len, run.split_tables),
            (va + 0x1_2000, 4096, 1)
        );
        assert_eq!(run.old_ipa, LARGE + 0x1_2000);
        let id = NonZeroU64::new(1).unwrap();
        let op = |tables| CowRepointOp {
            mm_key: 77,
            grant_epoch: 1,
            va: run.va,
            len: run.len,
            old_ipa: run.old_ipa,
            new_ipa: DESTINATION,
            backing: BackingIdentity {
                frame_id: id,
                mapping_id: id,
                owner_generation: id,
                inventory_revision: id,
            },
            tables,
        };
        assert!(!X86CowMmu::plan_cow_repoint(
            &words,
            ROOT,
            op(CowSplitTables::NONE)
        ));
        let tables = CowSplitTables::new(&[TABLE]).unwrap();
        assert!(X86CowMmu::plan_cow_repoint(&words, ROOT, op(tables)));
        assert_eq!(
            X86CowMmu::execute_cow_repoint(&words, ROOT, op(tables)),
            CowRepointOutcome::Applied {
                flush_required: false,
                tables_linked: 1,
            }
        );
        assert_eq!(
            words.load(ROOT + 8192 + ((va >> 21) & 511) * 8).unwrap(),
            TABLE | PRESENT | WRITE | USER,
            "the split directory entry restricts nothing"
        );
        assert_eq!(
            translate(&words, root, UserVa::new(far), Access::Write, true),
            Ok(FrameGpa::new(DESTINATION + 0x345))
        );
        let neighbour = UserVa::new(va + 0x10_0000);
        assert_eq!(
            translate(&words, root, neighbour, Access::Read, true),
            Ok(FrameGpa::new(LARGE + 0x10_0000))
        );
        assert_eq!(
            translate_leaf(&words, root, neighbour, Access::Write, true).map(|leaf| leaf.output),
            Err(FaultClass::CowWrite),
            "every unmoved page stays COW-armed"
        );
    }

    #[test]
    fn x86_cow_refuses_wrong_or_nonwritable_copy_aliases_without_copying() {
        use carrick_core::mm::cow::CowRepointOutcome;
        let source = carrick_core_abi::X86_CPL0_INITIAL_EXTENT_VA + SOURCE
            - carrick_core_abi::X86_CPL0_INITIAL_EXTENT_GPA;
        let destination = carrick_el1_abi::X86_CPL0_DIRECT_VA + DESTINATION;
        for (source_output, destination_output, destination_flags) in [
            (SOURCE + 4096, DESTINATION, PRESENT | WRITE),
            (SOURCE, DESTINATION + 4096, PRESENT | WRITE),
            (SOURCE, DESTINATION, PRESENT),
        ] {
            let words = Words::new();
            words.map(source, source_output, PRESENT);
            words.map(destination, destination_output, destination_flags);
            let mut copies = 0;
            assert_eq!(
                X86CowMmu::with_copy_aliases(
                    &words,
                    ROOT,
                    carrick_el1_abi::X86_CPL0_DIRECT_VA,
                    SOURCE,
                    DESTINATION,
                    &mut |_, _| copies += 1
                ),
                Err(CowRepointOutcome::Refused)
            );
            assert_eq!(copies, 0);
            assert!(
                words.loads.get() <= 8,
                "at most two bounded permission walks"
            );
            assert_eq!(words.drains.get(), 0);
        }
    }
    #[test]
    fn x86_cow_refuses_unpublished_high_gpa_copy_alias() {
        use carrick_core::mm::cow::CowRepointOutcome;
        let words = Words::new();
        let destination_gpa = 0x2_0000_0000;
        assert!(
            carrick_el1_abi::X86_CPL0_DIRECT_VA
                .checked_add(destination_gpa)
                .is_none()
        );
        let source = carrick_core_abi::X86_CPL0_INITIAL_EXTENT_VA + SOURCE
            - carrick_core_abi::X86_CPL0_INITIAL_EXTENT_GPA;
        words.map(source, SOURCE, PRESENT);
        let mut copies = 0;
        assert_eq!(
            X86CowMmu::with_copy_aliases(
                &words,
                ROOT,
                carrick_el1_abi::X86_CPL0_DIRECT_VA,
                SOURCE,
                destination_gpa,
                &mut |_, _| copies += 1
            ),
            Err(CowRepointOutcome::Refused)
        );
        assert_eq!(copies, 0);
    }

    #[test]
    fn x86_copy_window_lock_serializes_concurrent_window_users() {
        use carrick_guest_arch::{FrameGpa, RootGpa};
        use carrick_mmu_core::x86::copy_window::{COW_COPY_WINDOW_BASE, with_copy_window_frames};
        use carrick_mmu_core::x86::descriptor_txn::NX;
        use std::sync::{Barrier, Mutex};

        struct SyncWords {
            image: Mutex<BTreeMap<u64, u64>>,
        }
        impl LiveDescriptorWords for SyncWords {
            fn load(&self, pa: u64) -> Result<u64, DescriptorRefusal> {
                Ok(self.image.lock().unwrap().get(&pa).copied().unwrap_or(0))
            }
            fn compare_exchange(
                &self,
                pa: u64,
                old: u64,
                new: u64,
            ) -> Result<bool, DescriptorRefusal> {
                let mut image = self.image.lock().unwrap();
                if image.get(&pa).copied().unwrap_or(0) != old {
                    return Ok(false);
                }
                image.insert(pa, new);
                Ok(true)
            }
            fn store_unlinked(&self, pa: u64, value: u64) -> Result<(), DescriptorRefusal> {
                self.image.lock().unwrap().insert(pa, value);
                Ok(())
            }
            fn publish_barrier(&self) {}
            fn invalidate_range(&self, _va: u64, _len: u64) {}
        }

        let flags = PRESENT | WRITE | NX | (1 << 5);
        let words = SyncWords {
            image: Mutex::new(BTreeMap::from([
                (ROOT + 508 * 8, (ROOT + 4096) | flags),
                (ROOT + 4096, (ROOT + 8192) | flags),
                (ROOT + 8192, (ROOT + 12288) | flags),
            ])),
        };
        let root = RootGpa::page_aligned(FrameGpa::new(ROOT)).unwrap();
        let start = Barrier::new(2);
        std::thread::scope(|scope| {
            let cow_thread = scope.spawn(|| {
                start.wait();
                for _ in 0..200 {
                    let result = X86CowMmu::with_copy_aliases(
                        &words,
                        ROOT,
                        COW_COPY_WINDOW_BASE,
                        SOURCE,
                        DESTINATION,
                        &mut |_, _| std::thread::yield_now(),
                    );
                    assert_eq!(
                        result,
                        Ok(()),
                        "COW alias must never contend on the copy window"
                    );
                }
            });
            let exec_thread = scope.spawn(|| {
                start.wait();
                for _ in 0..200 {
                    let result = super::with_x86_copy_window_lock(|| {
                        with_copy_window_frames(
                            &words,
                            root,
                            Some(FrameGpa::new(SOURCE + 4096)),
                            None,
                            |_, _| std::thread::yield_now(),
                        )
                    });
                    assert_eq!(
                        result,
                        Ok(()),
                        "exec build copy window must never contend with concurrent COW/exec"
                    );
                }
            });
            cow_thread.join().unwrap();
            exec_thread.join().unwrap();
        });
        assert_eq!(words.load(ROOT + 12288).unwrap(), 0);
        assert_eq!(words.load(ROOT + 12288 + 8).unwrap(), 0);
    }

    /// #4009: production `resolve_guest_cow::<X86CowMmu, _>` must serialize its
    /// `plan_cow_repoint -> validate_cow_copy_window` check with a concurrent
    /// `exec_build` copy-window user on the same vfork-shared MM. Without
    /// `with_x86_copy_window_lock` around `validate_cow_copy_window`, the
    /// planner reads the live copy-window PTE, returns `false`, and turns a
    /// valid sibling COW write into `GuestCowOutcome::Declined(CowDecline::Refused)`
    /// (`FaultVerdict::CowRefused` -> `BrokenReason::FaultSupplyCowRefused` ->
    /// port `0xcc`).
    ///
    /// Synchronization holds the live copy window continuously until the COW
    /// thread itself either passively records real contention on
    /// `X86_COPY_WINDOW_LOCK` (fixed path) or reads the live non-zero
    /// `COPY_PT0_PA` (unlocked removal mutant), eliminating any yield-count
    /// ordering gap under arbitrary host scheduling delays.
    #[test]
    fn x86_cow_resolve_serializes_plan_with_concurrent_exec_copy_window() {
        use carrick_core::mm::cow::{
            CowCopyWindow, GuestCowOutcome, GuestCowVenue, resolve_guest_cow,
        };
        use carrick_el1_abi::{CowGrantPool, FrameGrantResidencyTable};
        use carrick_guest_arch::{FrameGpa, RootGpa, UserVa};
        use carrick_mmu_core::aarch64::SubstrateGpa;
        use carrick_mmu_core::x86::copy_window::{
            COW_COPY_WINDOW_BASE, provision_cow_copy_window, with_copy_window_frames,
        };
        use carrick_mmu_core::x86::descriptor_txn::{
            Access, BackingIdentity, COW, MAY_WRITE, NX, PRIVATE, USER, translate,
        };
        use core::num::NonZeroU64;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex, mpsc};

        const MM_KEY: u64 = 77;
        const STACK_VA: u64 = 0x4001_f000;
        const STACK_FAR: u64 = 0x4001_fff8;
        const COW_LEAF_PA: u64 = ROOT + 0x4000 + ((STACK_VA >> 12) & 511) * 8;
        const COPY_PT0_PA: u64 = ROOT + 0x22_000;

        struct HandshakeWords {
            image: Mutex<BTreeMap<u64, u64>>,
            leaf_reads: AtomicUsize,
            plan_entered: Mutex<Option<mpsc::Sender<()>>>,
            pt0_observed_nonzero: AtomicBool,
        }
        impl LiveDescriptorWords for HandshakeWords {
            fn load(&self, pa: u64) -> Result<u64, DescriptorRefusal> {
                let value = self.image.lock().unwrap().get(&pa).copied().unwrap_or(0);
                if pa == COW_LEAF_PA {
                    let count = self.leaf_reads.fetch_add(1, Ordering::AcqRel) + 1;
                    // 1st read is `classify_cow_write`; 2nd read is `plan_descriptor_txn`
                    // immediately before `validate_cow_copy_window`.
                    if count == 2
                        && let Some(tx) = self.plan_entered.lock().unwrap().take()
                    {
                        let _ = tx.send(());
                    }
                }
                if pa == COPY_PT0_PA && value != 0 {
                    self.pt0_observed_nonzero.store(true, Ordering::Release);
                }
                Ok(value)
            }
            fn compare_exchange(
                &self,
                pa: u64,
                old: u64,
                new: u64,
            ) -> Result<bool, DescriptorRefusal> {
                let mut image = self.image.lock().unwrap();
                if image.get(&pa).copied().unwrap_or(0) != old {
                    return Ok(false);
                }
                image.insert(pa, new);
                Ok(true)
            }
            fn store_unlinked(&self, pa: u64, value: u64) -> Result<(), DescriptorRefusal> {
                self.image.lock().unwrap().insert(pa, value);
                Ok(())
            }
            fn publish_barrier(&self) {}
            fn invalidate_range(&self, _va: u64, _len: u64) {}
        }

        let root = RootGpa::page_aligned(FrameGpa::new(ROOT)).unwrap();
        let copy_tables = [
            RootGpa::page_aligned(FrameGpa::new(ROOT + 0x20_000)).unwrap(),
            RootGpa::page_aligned(FrameGpa::new(ROOT + 0x21_000)).unwrap(),
            RootGpa::page_aligned(FrameGpa::new(COPY_PT0_PA)).unwrap(),
        ];

        for round in 0..20u64 {
            let words = HandshakeWords {
                image: Mutex::new(BTreeMap::from([
                    (
                        ROOT + ((STACK_VA >> 39) & 511) * 8,
                        (ROOT + 0x1000) | PRESENT | WRITE | USER,
                    ),
                    (
                        ROOT + 0x1000 + ((STACK_VA >> 30) & 511) * 8,
                        (ROOT + 0x2000) | PRESENT | WRITE | USER,
                    ),
                    (
                        ROOT + 0x2000 + ((STACK_VA >> 21) & 511) * 8,
                        (ROOT + 0x4000) | PRESENT | WRITE | USER,
                    ),
                    (
                        COW_LEAF_PA,
                        SOURCE | PRESENT | USER | NX | COW | PRIVATE | MAY_WRITE,
                    ),
                ])),
                leaf_reads: AtomicUsize::new(0),
                plan_entered: Mutex::new(None),
                pt0_observed_nonzero: AtomicBool::new(false),
            };
            provision_cow_copy_window(&words, root, copy_tables).unwrap();

            let pool = CowGrantPool::new();
            let id = NonZeroU64::new(round + 1).unwrap();
            pool.publish(
                MM_KEY,
                DESTINATION,
                BackingIdentity {
                    frame_id: id,
                    mapping_id: id,
                    owner_generation: id,
                    inventory_revision: id,
                },
            )
            .unwrap();
            let residency = Box::new(FrameGrantResidencyTable::new());

            let (window_live_tx, window_live_rx) = mpsc::channel::<()>();
            let (plan_entered_tx, plan_entered_rx) = mpsc::channel::<()>();
            *words.plan_entered.lock().unwrap() = Some(plan_entered_tx);
            let plan_lock_contended = Arc::new(AtomicUsize::new(0));
            let cow_finished = Arc::new(AtomicBool::new(false));

            let words_ref = &words;
            let contended_holder = Arc::clone(&plan_lock_contended);
            let finished_holder = Arc::clone(&cow_finished);
            let (cow_outcome, copies) = std::thread::scope(|scope| {
                let exec_holder = scope.spawn(move || {
                    let result = super::with_x86_copy_window_lock(|| {
                        with_copy_window_frames(
                            words_ref,
                            root,
                            Some(FrameGpa::new(SOURCE + 0x2000)),
                            Some(FrameGpa::new(DESTINATION + 0x2000)),
                            |_, _| {
                                window_live_tx.send(()).unwrap();
                                // Wait until the sibling COW fault has reached
                                // `plan_descriptor_txn`, then keep the live
                                // copy-window PTEs mapped until the COW thread
                                // either passively records real contention on
                                // `X86_COPY_WINDOW_LOCK` or reads live
                                // `COPY_PT0_PA != 0`.
                                plan_entered_rx
                                    .recv_timeout(std::time::Duration::from_secs(5))
                                    .unwrap();
                                let deadline =
                                    std::time::Instant::now() + std::time::Duration::from_secs(5);
                                while contended_holder.load(Ordering::Acquire) == 0
                                    && !words_ref.pt0_observed_nonzero.load(Ordering::Acquire)
                                    && !finished_holder.load(Ordering::Acquire)
                                {
                                    assert!(
                                        std::time::Instant::now() < deadline,
                                        "round {round}: timed out waiting for COW planner to contend on X86_COPY_WINDOW_LOCK or observe live COPY_PT0_PA"
                                    );
                                    std::thread::yield_now();
                                }
                            },
                        )
                    });
                    assert_eq!(result, Ok(()));
                });

                window_live_rx
                    .recv_timeout(std::time::Duration::from_secs(5))
                    .unwrap();
                let mut copies = 0usize;
                let venue = GuestCowVenue::<X86CowMmu, _> {
                    words: &words,
                    root: SubstrateGpa(ROOT),
                    pool: &pool,
                    residency: &residency,
                    copy_window: CowCopyWindow::target(&words, SubstrateGpa(ROOT)),
                    publish_executable: None,
                };
                let _observer = super::X86_COPY_WINDOW_LOCK
                    .observe_contention(Arc::clone(&plan_lock_contended));
                let outcome = resolve_guest_cow(
                    &venue,
                    MM_KEY,
                    STACK_FAR,
                    |from, to| {
                        assert_eq!(
                            (from, to),
                            (COW_COPY_WINDOW_BASE, COW_COPY_WINDOW_BASE + 4096)
                        );
                        copies += 1;
                    },
                    || {},
                );
                cow_finished.store(true, Ordering::Release);
                exec_holder.join().unwrap();
                (outcome, copies)
            });

            assert!(
                matches!(cow_outcome, Ok(GuestCowOutcome::Resolved(_))),
                "round {round}: concurrent exec copy-window must serialize with COW plan, not decline: {cow_outcome:?}"
            );
            assert!(
                plan_lock_contended.load(Ordering::Acquire) >= 1,
                "round {round}: plan_cow_repoint must actually contend on X86_COPY_WINDOW_LOCK while exec_build holds the copy window"
            );
            assert!(
                !words.pt0_observed_nonzero.load(Ordering::Acquire),
                "round {round}: plan_cow_repoint read non-zero copy-window PTE while exec_build held X86_COPY_WINDOW_LOCK"
            );
            assert_eq!(copies, 1);
            assert_eq!(
                translate(&words, root, UserVa::new(STACK_FAR), Access::Write, true),
                Ok(FrameGpa::new(DESTINATION + 0xff8))
            );
            assert_eq!(words.load(COPY_PT0_PA).unwrap(), 0);
            assert_eq!(words.load(COPY_PT0_PA + 8).unwrap(), 0);
        }
    }

    /// Negative witness: with `X86_COPY_WINDOW_LOCK` unheld, a genuinely stuck
    /// non-zero copy-window PTE must still cause `plan_cow_repoint` and
    /// `resolve_guest_cow` to refuse without copying or modifying the guest
    /// leaf or any descriptor table word, and abandon the claimed grant.
    #[test]
    fn x86_cow_resolve_refuses_stuck_copy_window_when_lock_unheld() {
        use carrick_core::mm::cow::{
            CowCopyWindow, GuestCowOutcome, GuestCowVenue, resolve_guest_cow,
        };
        use carrick_el1_abi::{CowDecline, CowGrantPool, FrameGrantResidencyTable};
        use carrick_guest_arch::{FrameGpa, RootGpa, UserVa};
        use carrick_mmu_core::aarch64::SubstrateGpa;
        use carrick_mmu_core::x86::copy_window::provision_cow_copy_window;
        use carrick_mmu_core::x86::descriptor_txn::{
            Access, BackingIdentity, COW, FaultClass, MAY_WRITE, NX, PRIVATE, USER, translate,
            translate_leaf,
        };
        use core::num::NonZeroU64;

        const MM_KEY: u64 = 78;
        const STACK_VA: u64 = 0x4001_f000;
        const STACK_FAR: u64 = 0x4001_fff8;
        const COPY_PT0_PA: u64 = ROOT + 0x22_000;

        let expected_leaf = SOURCE | PRESENT | USER | NX | COW | PRIVATE | MAY_WRITE;
        let words = Words::new();
        let cow_leaf_pa = words.map_leaf(
            STACK_VA,
            SOURCE,
            PRESENT | USER | NX | COW | PRIVATE | MAY_WRITE,
        );
        let root = RootGpa::page_aligned(FrameGpa::new(ROOT)).unwrap();
        let copy_tables = [
            RootGpa::page_aligned(FrameGpa::new(ROOT + 0x20_000)).unwrap(),
            RootGpa::page_aligned(FrameGpa::new(ROOT + 0x21_000)).unwrap(),
            RootGpa::page_aligned(FrameGpa::new(COPY_PT0_PA)).unwrap(),
        ];
        provision_cow_copy_window(&words, root, copy_tables).unwrap();
        // Inject a stuck non-zero copy-window PTE with no lock holder.
        words
            .image
            .borrow_mut()
            .insert(COPY_PT0_PA, (SOURCE + 0x2000) | PRESENT | NX);

        let leaf_before = words.load(cow_leaf_pa).unwrap();
        assert_eq!(leaf_before, expected_leaf);
        let image_before = words.image.borrow().clone();

        let id = NonZeroU64::new(9).unwrap();
        let backing = BackingIdentity {
            frame_id: id,
            mapping_id: id,
            owner_generation: id,
            inventory_revision: id,
        };
        assert!(
            !X86CowMmu::plan_cow_repoint(
                &words,
                ROOT,
                carrick_core::mm::cow::CowRepointOp {
                    mm_key: MM_KEY,
                    grant_epoch: 1,
                    va: STACK_VA,
                    len: 4096,
                    old_ipa: SOURCE,
                    new_ipa: DESTINATION,
                    backing,
                    tables: Default::default(),
                },
            ),
            "plan_cow_repoint must still refuse a stuck non-idle copy-window PTE when lock is unheld"
        );
        assert_eq!(
            words.load(cow_leaf_pa).unwrap(),
            leaf_before,
            "refused plan_cow_repoint must leave exact raw guest leaf descriptor bits unchanged"
        );
        assert_eq!(
            *words.image.borrow(),
            image_before,
            "refused plan_cow_repoint must leave the entire descriptor table image unchanged"
        );

        let pool = CowGrantPool::new();
        pool.publish(MM_KEY, DESTINATION, backing).unwrap();
        let residency = Box::new(FrameGrantResidencyTable::new());
        let mut copies = 0usize;
        let venue = GuestCowVenue::<X86CowMmu, _> {
            words: &words,
            root: SubstrateGpa(ROOT),
            pool: &pool,
            residency: &residency,
            copy_window: CowCopyWindow::target(&words, SubstrateGpa(ROOT)),
            publish_executable: None,
        };
        let outcome = resolve_guest_cow(&venue, MM_KEY, STACK_FAR, |_, _| copies += 1, || {});
        assert_eq!(outcome, Ok(GuestCowOutcome::Declined(CowDecline::Refused)));
        assert_eq!(copies, 0);
        assert_eq!(
            words.load(cow_leaf_pa).unwrap(),
            leaf_before,
            "refused resolve_guest_cow must leave exact raw guest leaf descriptor bits unchanged"
        );
        assert_eq!(
            *words.image.borrow(),
            image_before,
            "refused resolve_guest_cow must leave the entire descriptor table image unchanged"
        );
        assert_eq!(
            translate(&words, root, UserVa::new(STACK_FAR), Access::Read, true),
            Ok(FrameGpa::new(SOURCE + 0xff8)),
            "refused plan must preserve the exact SOURCE backing frame on read"
        );
        assert_eq!(
            translate_leaf(&words, root, UserVa::new(STACK_FAR), Access::Write, true)
                .map(|leaf| leaf.output),
            Err(FaultClass::CowWrite),
            "refused plan must leave the guest leaf COW-armed on write"
        );
        // The claimed grant must have been abandoned back to the pool.
        assert!(
            pool.claim(MM_KEY, 0).is_some(),
            "refused plan must abandon the claimed COW grant"
        );
    }
}

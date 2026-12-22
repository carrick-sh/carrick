//! Native process user-copy mechanics.
use super::*;
use carrick_core::mm::transaction::{
    CopyoutRequest, HeldWrite, SelectionVenues, Supply, UserAccess, UserWriteError,
    UserWriteTarget, UserWriteVenue, VenueRefusal,
};
use carrick_el1_abi::KernelFaultVenues;

/// Physical crossings and ISA byte access for the shared native-write protocol.
struct NativeWriteVenue<'a> {
    supply: Supply,
    task: &'a CurrentTask,
    address: UserVa,
    slot: SlotId,
    pool: &'a carrick_el1_abi::CowGrantPool,
    slots: &'a MmPortalSlots,
    prepared: carrick_el1::fault::X86PreparedResolver<'a, InitialWords>,
    cow: carrick_el1_linux::cow_resolver::X86CowResolver<'a, InitialWords>,
}
impl NativeWriteVenue<'_> {
    /// Ring the settlement of this MM's copy-on-write completions. A
    /// completion is the MM's, in its pool, and the carrier settles every
    /// one of the MM under one exclusion: whichever member sees one rings,
    /// from either CPU, a sibling's completion included (#2749). One still
    /// in the pool after the crossing means the carrier met the MM's editor
    /// held on the other CPU: the copy is contended, and its retry rings
    /// again.
    fn settle_cow_grants(
        &mut self,
        handle: carrick_el1_abi::El1MmHandle,
    ) -> Result<(), VenueRefusal<NativeProcessError>> {
        let mm = handle.mm().raw();
        if !self.pool.has_completions_for(mm) {
            return Ok(());
        }
        #[cfg(feature = "test-support")]
        crate::test_support::hold_editor_for_copy_cow_settle(
            carrick_x86_carrier::native_execution::source(self.slot).zone,
            u32::from(self.slot.raw()),
            handle,
        );
        carrick_x86_carrier::entry::cross_owner_grant(
            carrick_guest_arch::CpuId::new(u32::from(self.slot.raw())),
            self.address,
        );
        if self.pool.has_completions_for(mm) {
            #[cfg(feature = "test-support")]
            crate::test_support::record_copy_cow_editor_held();
            return Err(VenueRefusal::EditorHeld);
        }
        Ok(())
    }
}
impl<'a> UserWriteVenue<ParkedContextWords> for NativeWriteVenue<'a> {
    type Prepared = carrick_el1::fault::X86PreparedResolver<'a, InitialWords>;
    type Cow = carrick_el1_linux::cow_resolver::X86CowResolver<'a, InitialWords>;
    type Error = NativeProcessError;

    fn selection_venues(&mut self) -> SelectionVenues<'_, Self::Prepared, Self::Cow> {
        let residency = self.cow.residency;
        SelectionVenues {
            prepared: &mut self.prepared,
            cow: &mut self.cow,
            residency,
            slot: u32::from(self.slot.raw()),
        }
    }
    fn settle_completions(
        &mut self,
        handle: carrick_el1_abi::El1MmHandle,
    ) -> Result<(), VenueRefusal<Self::Error>> {
        self.settle_cow_grants(handle)
    }
    fn supply_cow(
        &mut self,
        window: carrick_el1_abi::PortalGrantWindow,
    ) -> Result<(), VenueRefusal<Self::Error>> {
        let cpu = carrick_guest_arch::CpuId::new(u32::from(self.slot.raw()));
        self.slots
            .grant(usize::from(self.slot.raw()))
            .ok_or(NativeProcessError::Stale)?
            .supply_cow_selection(window, || {
                // The crossing names the selected page: a copy that spans
                // pages may need its grant for a later page than the one it
                // starts on.
                carrick_x86_carrier::entry::cross_owner_grant(cpu, UserVa::new(window.fault_page));
                Ok::<(), NativeProcessError>(())
            })
            // The carrier met this MM's editor held on the other CPU and
            // supplied nothing; the lane withdrew its selection. The copy is
            // contended, not failed: it waits for the editor's release.
            .map_err(NativeProcessError::venue_cow_supply)
    }
    fn supply_backing(
        &mut self,
        window: carrick_el1_abi::PortalGrantWindow,
    ) -> Option<Result<(), VenueRefusal<Self::Error>>> {
        if self.supply == Supply::Refuses {
            return None;
        }
        Some((|| {
            let slot = self
                .slots
                .grant(usize::from(self.slot.raw()))
                .ok_or(NativeProcessError::Stale)?;
            let zone = carrick_x86_carrier::native_execution::source(self.slot).zone;
            let access = Venue::space_access(zone, self.slot);
            let mm = window.operation.mm.raw();
            let index = access.find(mm).ok_or(NativeProcessError::Stale)?;
            let owner = carrick_sched_core::EditorHolder::from_slot(self.slot);
            let editor = access
                .try_begin_edit(index, mm, owner)
                .ok_or(VenueRefusal::EditorHeld)?;
            if !editor.publish_selection(|| {
                slot.publish_fault_selection(window.operation.sequence.get(), window)
            }) {
                return Err(NativeProcessError::Busy.into());
            }
            // The shared service owner retains its reply across MM waits and
            // CPU migration; a per-CPU physical reply cannot survive that park.
            Err(NativeProcessError::SupplySelected.into())
        })())
    }
    /// The page lies in an owed return (#3312): ring this MM's settlement
    /// doorbell, as the anonymous venue does for a call.
    fn settle_owed_returns(&mut self) -> carrick_core::mm::transaction::OwedSettlement {
        let zone = carrick_x86_carrier::native_execution::source(self.slot).zone;
        let slot = self.slot;
        carrick_el1::memory::settle_owed_for_transfer(
            self.task,
            carrick_core::wait::space_access(zone, slot, crate::native_process::release),
            carrick_el1::memory::reservations::shared_x86_cpl0_guest(),
            u32::from(slot.raw()),
            |record| {
                carrick_x86_carrier::entry::cross_return_settlement(
                    carrick_guest_arch::CpuId::new(u32::from(slot.raw())),
                    record,
                )
            },
        )
    }
    fn copy(&mut self, held: &carrick_core::mm::transaction::HeldOutput<'_>, bytes: &[u8]) -> bool {
        // SAFETY: the shared exact-MM hold retains this user-write span;
        // the protocol supplies exactly its bounded source bytes.
        unsafe {
            carrick_el1::isa::x86::user_access::copy(
                self.task,
                held.address().raw() as *mut u8,
                bytes.as_ptr(),
                bytes.len(),
                held.address().raw(),
                true,
            )
        }
    }
}

impl Service {
    pub(super) fn copy_user_bytes(
        &mut self,
        mm: &Mm,
        address: UserVa,
        bytes: &[u8],
    ) -> Result<(), NativeProcessError> {
        self.access_user_target(
            mm,
            address,
            carrick_guest_arch::GuestLen::new(bytes.len() as u64),
            UserAccess::Write(HeldWrite::Bytes(bytes), Supply::Refuses),
        )
    }

    /// An owned answer's write, for the caller that retains the answer.
    pub(super) fn write_owned(
        &mut self,
        mm: &Mm,
        request: CopyoutRequest,
        write: HeldWrite<'_>,
        supply: Supply,
    ) -> Result<(), NativeProcessError> {
        #[cfg(feature = "test-support")]
        let answer = if let HeldWrite::Bytes(bytes) = write {
            if crate::test_support::take_owned_copy_busy(true) {
                return Err(NativeProcessError::Busy);
            }
            Some((bytes, crate::test_support::begin_owned_copy()))
        } else {
            None
        };
        let written = self.access_user_target(
            mm,
            request.address,
            request.len,
            UserAccess::Write(write, supply),
        );
        #[cfg(feature = "test-support")]
        if let Some((bytes, rerun)) = answer {
            if written.is_ok() {
                crate::test_support::hold_armed_owned_publication(bytes);
            } else {
                crate::test_support::abort_owned_copy(rerun);
            }
        }
        written
    }

    pub(super) fn access_user_target(
        &mut self,
        mm: &Mm,
        address: UserVa,
        len: carrick_guest_arch::GuestLen,
        access: UserAccess<'_>,
    ) -> Result<(), NativeProcessError> {
        // Reading the live root is a CPU fact, not owner contention.
        let live = carrick_el1::isa::x86::hardware_live_root()
            .map_err(|_: carrick_el1::isa::ArchError| NativeProcessError::Fault)?;
        if live != mm.root {
            return Err(NativeProcessError::Stale);
        }
        let owner = portal()?;
        let mm_key = ReservationMm::new(mm.mm.raw().get()).ok_or(NativeProcessError::Stale)?;
        let words = anonymous::live_words(mm_key).ok_or(NativeProcessError::Stale)?;
        let handle = owner
            .admitted_handle(mm_key, self.worker())
            .map_err(|error| NativeProcessError::from_user_write(UserWriteError::Owner(error)))?;
        let venues = KernelFaultVenues::derive(carrick_el1::isa::x86_kernel_layout())
            .and_then(KernelFaultVenues::require_upper_half)
            .ok_or(NativeProcessError::Stale)?;
        // SAFETY: boot retains the actual residency and physical replacement
        // pool; the Core owner authenticates each exact source before using it.
        let (residency, pool, slots) = unsafe {
            (
                &*(venues.residency.raw() as *const carrick_el1_abi::FrameGrantResidencyTable),
                &*(venues.cow_pool.raw() as *const carrick_el1_abi::CowGrantPool),
                &*(carrick_el1::isa::x86_kernel_layout().portal.raw() as *const MmPortalSlots),
            )
        };
        // SAFETY: the shared protocol acquires this MM's exact editor for
        // every selection before invoking the prepared resolver.
        let prepared =
            unsafe { carrick_el1::fault::X86PreparedResolver::under_editor(mm.mm.raw(), &words) };
        let mut venue = NativeWriteVenue {
            supply: access.supply(),
            task: self.task,
            address,
            slot: self.slot,
            pool,
            slots,
            prepared,
            cow: carrick_el1_linux::cow_resolver::X86CowResolver {
                words: &words,
                pool,
                residency,
                completion: None,
            },
        };
        #[cfg(feature = "test-support")]
        let held = crate::test_support::hold_editor_for_early_release(self.task);
        let target = UserWriteTarget {
            handle,
            address,
            len,
            slot: self.slot,
        };
        let result = owner.access_user(target, access, &words, &mut venue);
        #[cfg(feature = "test-support")]
        crate::test_support::release_editor_before_park(
            held,
            matches!(
                result,
                Err(UserWriteError::Owner(
                    carrick_core::mm::transaction::MmError::Wait(_)
                ))
            ),
            carrick_x86_carrier::native_execution::source(self.slot),
            self.task,
        );
        result.map_err(NativeProcessError::from_user_write)
    }
}

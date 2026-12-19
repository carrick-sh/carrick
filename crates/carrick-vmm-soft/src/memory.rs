//! Soft carrier physical memory: the [`CarrierMemoryIo`] slot table the
//! shared [`carrick_x86_cpl0_host::carrier_memory::CarrierMemory`] registers
//! into, and the [`SoftMmuMemory`] view a [`carrick_softcpu_x86::SoftMachine`]
//! translates through.
//!
//! The KVM carrier registers each retained allocation (bootstrap windows,
//! IPC backings, the kernel file region, the initial extent) as its own
//! memslot. [`SoftVm`] records the same registrations and owns the shared
//! [`ExtentTable`] invalidation domain and [`ApicCluster`]; [`SoftCarrierMemory`]
//! places each slot as one linear segment, so the soft CPU reads and writes
//! the very allocations `CarrierMemory` owns while every seated vCPU shares
//! one code-page and retirement domain.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};

use carrick_hal::{OsError, TrapError};
use carrick_kernel_arena::wait::SpinYield;
use carrick_softcpu_x86::apic::MonotonicTscClock;
use carrick_softcpu_x86::{
    ApicCluster, ExtentRecord, ExtentTable, FrameGpa, LinearPlacement, MmioHoles, OwnerGeneration,
    RootGpa, SoftMmuMemory,
};
use carrick_softmmu::{
    ExtentEpoch, ExtentRefresh, ExtentViewCursor, HostWriteError, PAGE_SIZE_4K, PlacementSegment,
};
use carrick_x86_cpl0_host::carrier_memory::{BackingExtent, CarrierMemoryIo, CarrierMemoryRegion};
use carrick_x86_cpl0_host::cpl0_boot::retained_slots::RetainedCarrierSlots;
use carrick_x86_cpl0_host::cpl0_boot::{ProductionCpuFactory, fail};

use crate::carrier::SoftCpuIo;

/// One owner generation authenticates every registered slot and root.
const BOOT_GENERATION: OwnerGeneration = OwnerGeneration::FIRST;

/// The soft carrier's slot namespace: the memory registrations a
/// `CarrierMemory<SoftVm>` makes, keyed by slot, plus the shared invalidation
/// domain (`ExtentTable`) and APIC cluster (`ApicCluster`). Clones share all
/// three.
#[derive(Clone)]
pub struct SoftVm {
    slots: Arc<Mutex<SlotTable>>,
    extents: Arc<RwLock<ExtentTable>>,
    domain: carrick_softmmu::SoftDomainHandle,
    cluster: Arc<ApicCluster>,
    placement: Arc<RwLock<Option<Arc<PublishedPlacement>>>>,
    sync_lock: Arc<Mutex<()>>,
    split_lock: Arc<AtomicBool>,
    tsc_clock: Arc<MonotonicTscClock>,
}

impl Default for SoftVm {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Default)]
struct SlotTable {
    regions: BTreeMap<u32, CarrierMemoryRegion>,
    retained: Option<Arc<RetainedSlots>>,
    dirty: bool,
    retained_seq: u64,
    published_seq: u64,
    host_write_seq: u64,
    host_writes: BTreeMap<FrameGpa, u64>,
    published_extents: BTreeMap<u32, CarrierMemoryRegion>,
}

type RetainedSlots = BTreeMap<u32, RetainedSlot>;

struct PublishedPlacement {
    placement: LinearPlacement,
    _retained: Arc<RetainedSlots>,
}

struct RetainedSlot {
    region: CarrierMemoryRegion,
    _backing: Arc<BackingExtent>,
}

impl SoftVm {
    pub fn new() -> Self {
        #[allow(clippy::expect_used)]
        let extents = ExtentTable::new().expect("fresh soft ExtentTable domain");
        let domain = extents.domain_handle();
        Self {
            slots: Arc::new(Mutex::new(SlotTable::default())),
            extents: Arc::new(RwLock::new(extents)),
            domain,
            cluster: Arc::new(ApicCluster::new()),
            placement: Arc::new(RwLock::new(None)),
            sync_lock: Arc::new(Mutex::new(())),
            split_lock: Arc::new(AtomicBool::new(false)),
            tsc_clock: Arc::new(MonotonicTscClock::with_block_floor(
                0,
                crate::carrier::SOFT_TSC_TICKS_PER_BLOCK.get(),
            )),
        }
    }

    /// Shared APIC cluster for MSI / IPI delivery across soft vCPUs.
    pub fn cluster(&self) -> Arc<ApicCluster> {
        Arc::clone(&self.cluster)
    }

    pub(crate) fn tsc_clock(&self) -> Arc<MonotonicTscClock> {
        Arc::clone(&self.tsc_clock)
    }

    fn slots(&self) -> MutexGuard<'_, SlotTable> {
        self.slots.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn with_extents<R>(&self, f: impl FnOnce(&ExtentTable) -> R) -> R {
        let guard = self.extents.read().unwrap_or_else(PoisonError::into_inner);
        f(&guard)
    }

    pub fn is_seat_member(&self, seat: &carrick_softmmu::SoftVcpuSeat) -> bool {
        self.domain.is_member(seat)
    }

    pub fn with_extents_mut<R>(&self, f: impl FnOnce(&mut ExtentTable) -> R) -> R {
        let mut guard = self.extents.write().unwrap_or_else(PoisonError::into_inner);
        f(&mut guard)
    }

    pub(crate) fn publish_backings(
        memory: RetainedCarrierSlots<'_, Self>,
    ) -> Result<(), TrapError> {
        let mut slots = memory.vm().slots();
        if !slots.dirty && slots.retained.is_some() {
            return Ok(());
        }

        let backings: BTreeMap<_, _> = memory
            .backings()
            .map(|backing| (backing.base.raw(), backing))
            .collect();
        if slots.regions.len() != backings.len() {
            return Err(fail("soft slot and retained backing counts differ"));
        }
        let retained = slots
            .regions
            .iter()
            .map(|(&slot, region)| {
                let backing = backings
                    .get(&region.guest_phys_addr)
                    .filter(|backing| backing.matches_slot_region(region))
                    .ok_or_else(|| {
                        fail(format!(
                            "soft slot {:#x}+{:#x} names no retained backing",
                            region.guest_phys_addr, region.memory_size
                        ))
                    })?;
                Ok((
                    slot,
                    RetainedSlot {
                        region: *region,
                        _backing: Arc::clone(backing),
                    },
                ))
            })
            .collect::<Result<_, TrapError>>()?;
        slots.retained = Some(Arc::new(retained));
        slots.retained_seq = slots.retained_seq.saturating_add(1);
        slots.dirty = false;
        Ok(())
    }

    fn sync_extents(&self) -> Result<ExtentEpoch, TrapError> {
        let _sync_guard = self
            .sync_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let (retained, seq, retired_bases, to_install, next_published) = {
            let slots = self.slots();
            let retained = slots
                .retained
                .clone()
                .ok_or_else(|| fail("soft slots changed without retained backing publication"))?;
            let seq = slots.retained_seq;
            if seq <= slots.published_seq {
                return Ok(self.with_extents(ExtentTable::epoch));
            }
            let mut retired = Vec::new();
            let mut kept_bases = BTreeSet::new();
            for (index, slot) in retained.iter() {
                if slots.published_extents.get(index) == Some(&slot.region) {
                    kept_bases.insert(slot.region.guest_phys_addr);
                }
            }
            for (index, old_region) in &slots.published_extents {
                if retained.get(index).map(|s| &s.region) != Some(old_region)
                    && !kept_bases.contains(&old_region.guest_phys_addr)
                {
                    retired.push(FrameGpa::new(old_region.guest_phys_addr));
                }
            }
            let mut install = Vec::new();
            for (index, slot) in retained.iter() {
                if slots.published_extents.get(index) != Some(&slot.region) {
                    install.push(slot.region);
                }
            }
            let published: BTreeMap<u32, CarrierMemoryRegion> = retained
                .iter()
                .map(|(&idx, slot)| (idx, slot.region))
                .collect();
            (retained, seq, retired, install, published)
        };

        let changed = !retired_bases.is_empty() || !to_install.is_empty();
        if !changed {
            self.slots().published_seq = seq;
            return Ok(self.with_extents(ExtentTable::epoch));
        }

        for base in retired_bases {
            let retirement = {
                let mut extents = self.extents.write().unwrap_or_else(PoisonError::into_inner);
                extents
                    .remove(base, None)
                    .map_err(|error| fail(format!("soft slot retirement {base:?}: {error:?}")))?
            };
            if let Some(retirement) = retirement {
                let completion =
                    SpinYield.until_ready(retirement.pending, |pending| pending.try_complete());
                let mut extents = self.extents.write().unwrap_or_else(PoisonError::into_inner);
                extents.reclaim(&completion);
            }
        }

        let next_placement = Arc::new(PublishedPlacement {
            placement: SoftCarrierMemory::placement_for(&retained)?,
            _retained: retained,
        });
        let epoch = {
            let mut extents = self.extents.write().unwrap_or_else(PoisonError::into_inner);
            for region in &to_install {
                SoftCarrierMemory::install_extent(&mut extents, region)?;
            }
            *self
                .placement
                .write()
                .unwrap_or_else(PoisonError::into_inner) = Some(next_placement);
            extents.epoch()
        };

        let mut slots = self.slots();
        slots.published_extents = next_published;
        slots.published_seq = seq;
        Ok(epoch)
    }
}

/// Publish installed backings from production custody after servicing a
/// physical doorbell. A vCPU never enters the guest with unpublished slots.
pub fn publish_worker_backings(
    factory: &ProductionCpuFactory<SoftCpuIo, SoftVm>,
) -> Result<(), TrapError> {
    factory.with_retained_slots(SoftVm::publish_backings)
}

impl CarrierMemoryIo for SoftVm {
    /// A soft carrier has no hardware memslot table (#3751): a registration
    /// is one host-heap row here and one [`LinearPlacement`] segment, neither
    /// of which has a fixed capacity. The slot-id domain is the whole
    /// namespace; host memory is the only bound on how many are live.
    fn carrier_slot_limit(&self) -> Result<u32, OsError> {
        Ok(u32::MAX)
    }

    unsafe fn set_user_memory_region(&self, region: CarrierMemoryRegion) -> Result<(), OsError> {
        let mut slots = self.slots();
        if region.memory_size == 0 {
            slots.regions.remove(&region.slot);
        } else {
            slots.regions.insert(region.slot, region);
        }
        slots.dirty = true;
        Ok(())
    }

    fn signal_msi(&self, address_lo: u32, data: u32) -> Result<(), OsError> {
        let dest_apic_id = ((address_lo >> 12) & 0xff) as u8;
        let vector = (data & 0xff) as u8;
        if self.cluster.send_ipi_physical(dest_apic_id, vector) {
            Ok(())
        } else {
            Err(OsError::new("soft MSI target APIC missing or refused"))
        }
    }

    fn host_wrote_ram(&self, start: FrameGpa, len: usize) {
        let Some(last) = len
            .checked_sub(1)
            .and_then(|offset| start.raw().checked_add(offset as u64))
        else {
            return;
        };
        let mask = !(PAGE_SIZE_4K - 1);
        let pages = ((start.raw() & mask)..=(last & mask)).step_by(PAGE_SIZE_4K as usize);
        let mut slots = self.slots();
        slots.host_write_seq = slots.host_write_seq.saturating_add(1);
        let seq = slots.host_write_seq;
        for page in pages {
            slots.host_writes.insert(FrameGpa::new(page), seq);
        }
    }

    fn needs_retained_slot_publication() -> bool {
        true
    }

    /// Publish the retained slots and place them in the shared extent table
    /// and placement now, so every view reaches a slot once the custody's
    /// install returns, whichever vCPU is still running (#4242). The views
    /// still observe the epoch at their own stopped refresh.
    fn publish_retained_slots(slots: RetainedCarrierSlots<'_, Self>) -> Result<(), TrapError> {
        let vm = slots.vm().clone();
        Self::publish_backings(slots)?;
        vm.sync_extents().map(|_| ())
    }
}

/// The soft CPU's view of the registered slots. Each view reads [`SoftVm`]'s
/// currently published placement live through
/// [`SoftMmuMemory::with_placement`] while sharing the VM's [`ExtentTable`]
/// invalidation domain and advancing its own [`ExtentViewCursor`] at its
/// next stopped [`Self::refresh`].
pub struct SoftCarrierMemory {
    vm: SoftVm,
    extent_cursor: ExtentViewCursor,
    last_host_write_seq: u64,
}

impl SoftCarrierMemory {
    pub(crate) fn tsc_clock(&self) -> Arc<MonotonicTscClock> {
        self.vm.tsc_clock()
    }

    pub fn new(vm: &SoftVm, root: u64) -> Result<Self, TrapError> {
        let epoch = vm.sync_extents()?;
        let last_host_write_seq = vm.slots().host_write_seq;
        let mut memory = Self {
            vm: vm.clone(),
            extent_cursor: ExtentViewCursor::at(epoch),
            last_host_write_seq,
        };
        memory.admit_root(root)?;
        Ok(memory)
    }

    fn placement_for(slots: &RetainedSlots) -> Result<LinearPlacement, TrapError> {
        let segments = slots
            .values()
            .map(|slot| {
                let region = &slot.region;
                Ok(PlacementSegment::new(
                    region.guest_phys_addr,
                    region.memory_size,
                    usize::try_from(region.userspace_addr)
                        .map_err(|_| fail("soft slot host address width"))?,
                ))
            })
            .collect::<Result<Vec<_>, TrapError>>()?;
        // SAFETY: publication matches every registration to the exact
        // retained allocation (host base, GPA and length). The caller
        // stores that snapshot with the placement.
        unsafe { LinearPlacement::with_segments(&segments, MmioHoles::x86_default()) }
            .map_err(|error| fail(format!("soft placement: {error:?}")))
    }

    fn install_extent(
        extents: &mut ExtentTable,
        region: &CarrierMemoryRegion,
    ) -> Result<(), TrapError> {
        let record = ExtentRecord::new(
            FrameGpa::new(region.guest_phys_addr),
            region.memory_size,
            BOOT_GENERATION,
        );
        if extents.install(record) {
            Ok(())
        } else {
            Err(fail(format!(
                "soft extent {:#x}+{:#x} refused",
                region.guest_phys_addr, region.memory_size
            )))
        }
    }

    /// Refresh the published slot snapshot while the vCPU is stopped and
    /// advance this view's independent [`ExtentViewCursor`]. Keep the same
    /// shared invalidation domain and frame code generations across reuse.
    pub fn refresh(&mut self) -> Result<ExtentRefresh, TrapError> {
        let epoch = self.vm.sync_extents()?;
        self.extent_cursor
            .observe(epoch)
            .map_err(|error| fail(format!("soft extent cursor: {error:?}")))
    }

    /// Invalidate every host-written page recorded after this view's cursor.
    /// Does not clear `SoftVm`'s log so sibling views also observe the write.
    pub fn invalidate_host_writes(&mut self) -> Result<(), TrapError> {
        let (pages, max_seq) = {
            let slots = self.vm.slots();
            if slots.host_write_seq <= self.last_host_write_seq {
                return Ok(());
            }
            let pages: Vec<FrameGpa> = slots
                .host_writes
                .iter()
                .filter_map(|(&page, &seq)| (seq > self.last_host_write_seq).then_some(page))
                .collect();
            (pages, slots.host_write_seq)
        };
        if !pages.is_empty() {
            self.vm.with_extents_mut(|extents| {
                for page in pages {
                    match extents.invalidate_host_written_page(page, BOOT_GENERATION) {
                        // Custody recorded the write while the slot existed. A
                        // subsequent retirement already deactivated its code pages.
                        Ok(()) | Err(HostWriteError::Owner) => {}
                        Err(error) => {
                            return Err(fail(format!("soft host write {page:?}: {error:?}")));
                        }
                    }
                }
                Ok(())
            })?;
        }
        self.last_host_write_seq = max_seq;
        Ok(())
    }

    /// Authenticate `root` (a page-table root inside a registered slot) for
    /// walks; an already-admitted root is accepted unchanged.
    pub fn admit_root(&mut self, root: u64) -> Result<(), TrapError> {
        let root = RootGpa::page_aligned(FrameGpa::new(root))
            .ok_or_else(|| fail("soft root alignment"))?;
        let ok = self.vm.with_extents_mut(|extents| {
            extents
                .lookup_span(root.address().raw(), PAGE_SIZE_4K)
                .is_some_and(|extent| extent.generation == BOOT_GENERATION)
                && (extents.expected_generation(root) == Some(BOOT_GENERATION)
                    || extents.set_root_generation(root, BOOT_GENERATION))
        });
        if ok {
            Ok(())
        } else {
            Err(fail(format!(
                "soft root {:#x} refused",
                root.address().raw()
            )))
        }
    }
}

// SAFETY: each `PublishedPlacement` retains the `Arc<RetainedSlots>` snapshot
// whose allocations its `LinearPlacement` references, and `with_placement`
// reads that placement live under `self.vm.placement`'s read lock.
// `SoftVm::sync_extents` (called by `publish_retained_slots`,
// `SoftCarrierMemory::new`, and `SoftCarrierMemory::refresh`) completes
// removals and reclamations in the shared `ExtentTable` invalidation domain
// and installs new extents before replacing `self.vm.placement` (releasing
// the previous `PublishedPlacement`).
unsafe impl SoftMmuMemory for SoftCarrierMemory {
    fn acquire_split_lock(&self) {
        SpinYield.until_ready((), |()| {
            self.vm
                .split_lock
                .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
                .map(|_| ())
                .map_err(|_| ())
        });
    }

    fn release_split_lock(&self) {
        self.vm.split_lock.store(false, Ordering::Release);
    }

    fn with_placement<R>(&self, f: impl FnOnce(&LinearPlacement) -> R) -> R {
        let guard = self
            .vm
            .placement
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        #[allow(clippy::expect_used)]
        let published = guard
            .as_ref()
            .expect("soft placement published before memory access");
        f(&published.placement)
    }
    fn with_extents<R>(&self, f: impl FnOnce(&ExtentTable) -> R) -> R {
        self.vm.with_extents(f)
    }
    fn with_extents_mut<R>(&mut self, f: impl FnOnce(&mut ExtentTable) -> R) -> R {
        self.vm.with_extents_mut(f)
    }
    fn is_seat_member(&self, seat: &carrick_softmmu::SoftVcpuSeat) -> bool {
        self.vm.is_seat_member(seat)
    }
}

#[cfg(test)]
mod tests {
    //! Production `SoftCarrierMemory::refresh` retirement witnesses (#2546
    //! review P0): skipping the extent removal or its reclaim in `refresh`
    //! must fail a test, not leave the suite green.
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

    use super::*;

    /// A page-aligned 4 KiB host page standing in for a registered backing.
    #[repr(C, align(4096))]
    struct HostPages<const N: usize>([[u8; 4096]; N]);

    const ROOT_GPA: u64 = 0x10_0000;
    const CHILD_GPA: u64 = 0x20_0000;

    fn slot<const N: usize>(
        index: u32,
        gpa: u64,
        host: &mut Box<HostPages<N>>,
        backing: &Arc<BackingExtent>,
    ) -> RetainedSlot {
        RetainedSlot {
            region: CarrierMemoryRegion {
                slot: index,
                flags: 0,
                guest_phys_addr: gpa,
                memory_size: (N * 4096) as u64,
                userspace_addr: host.0.as_mut_ptr() as u64,
            },
            _backing: Arc::clone(backing),
        }
    }

    fn publish(vm: &SoftVm, slots: impl IntoIterator<Item = (u32, RetainedSlot)>) {
        let mut table = vm.slots();
        table.retained = Some(Arc::new(slots.into_iter().collect()));
        table.retained_seq = table.retained_seq.saturating_add(1);
    }

    /// #4242: a slot the shared custody installs is placed and authenticated
    /// for every soft vCPU when the install returns, as a hardware carrier's
    /// memslot registration is. The host installs a COW arena chunk and
    /// publishes a grant in it while it serves one vCPU's doorbell; a
    /// sibling still running the same MM claims that grant and writes it
    /// through the copy window before the served vCPU reenters, so no view's
    /// later refresh may be what makes the frame reachable.
    #[test]
    fn a_slot_is_reachable_from_a_running_peer_view_when_its_install_returns() {
        use carrick_x86_cpl0_host::carrier_memory::{
            BackingIdentity, CarrierMemory, PreparedBacking,
        };
        let backing = |gpa: u64, len: usize, tag: u64| {
            let tag = core::num::NonZeroU64::new(tag).expect("tag");
            PreparedBacking {
                extent: Arc::new(BackingExtent::private(FrameGpa::new(gpa), len).expect("backing")),
                identity: BackingIdentity {
                    frame_id: tag,
                    mapping_id: tag,
                    owner_generation: tag,
                    inventory_revision: tag,
                },
            }
        };
        let vm = SoftVm::new();
        let mut custody = CarrierMemory::new(vm.clone()).expect("custody");
        custody
            .install(&[backing(ROOT_GPA, 2 * 4096, 1)])
            .expect("root slot");
        // The peer entered once, publishing and placing what was installed.
        SoftVm::publish_backings(RetainedCarrierSlots::new(&custody).expect("slots"))
            .expect("entry publication");
        let mut peer = SoftCarrierMemory::new(&vm, ROOT_GPA).expect("peer view");
        // The other vCPU's doorbell service installs a fresh chunk. Neither
        // vCPU stops or reenters before the peer writes the chunk's frame.
        custody
            .install(&[backing(CHILD_GPA, 4096, 2)])
            .expect("chunk slot");
        let probe = [0xa5_u8; 8];
        peer.write_host_bytes(FrameGpa::new(CHILD_GPA), BOOT_GENERATION, &probe)
            .expect("#4242: the installed chunk is unreachable until some vCPU reenters");
        let written = custody
            .retained_backings()
            .find(|extent| extent.base == FrameGpa::new(CHILD_GPA))
            .and_then(|extent| extent.read_unpublished(CHILD_GPA, probe.len()).ok())
            .expect("chunk host bytes");
        assert_eq!(written, probe, "the write lands in the chunk's own backing");
    }

    /// #3751: the soft carrier's slot limit is not a table it invented, and
    /// the placement refresh serves every slot the shared custody installs:
    /// far more than the old 64-segment table, with slot ids high in the
    /// namespace, each read and written through its own backing.
    #[test]
    fn refresh_places_every_registered_slot_past_any_fixed_table() {
        const SLOTS: u32 = 4096;
        assert_eq!(
            SoftVm::new().carrier_slot_limit().expect("soft slot limit"),
            u32::MAX,
            "a soft carrier has no hardware memslot table"
        );
        let vm = SoftVm::new();
        let mut hosts: Vec<Box<HostPages<1>>> = (0..SLOTS)
            .map(|_| Box::new(HostPages::<1>([[0; 4096]; 1])))
            .collect();
        let backings: Vec<Arc<BackingExtent>> = (0..SLOTS)
            .map(|index| {
                Arc::new(
                    BackingExtent::private(FrameGpa::new(ROOT_GPA + u64::from(index) * 4096), 4096)
                        .expect("page backing"),
                )
            })
            .collect();
        // Slot ids run down from the top of the namespace while GPAs run
        // up, so the placement must order its segments itself.
        let top = u32::MAX - 1;
        let retained = hosts
            .iter_mut()
            .zip(&backings)
            .enumerate()
            .map(|(index, (host, backing))| {
                let index = index as u32;
                let gpa = ROOT_GPA + u64::from(index) * 4096;
                (top - index, slot(top - index, gpa, host, backing))
            })
            .collect::<Vec<_>>();
        publish(&vm, retained);
        let mut memory = SoftCarrierMemory::new(&vm, ROOT_GPA).expect("soft memory");
        for index in [0, 63, 64, 65, SLOTS / 2, SLOTS - 1] {
            let gpa = ROOT_GPA + u64::from(index) * 4096;
            let probe = (u64::from(index) | 0xa5c3_0000_0000_0000).to_le_bytes();
            memory
                .write_host_bytes(FrameGpa::new(gpa), BOOT_GENERATION, &probe)
                .expect("every registered slot accepts an authenticated write");
            assert_eq!(hosts[index as usize].0[0][..8], probe, "slot {index}");
        }
        assert!(
            memory
                .write_host_bytes(
                    FrameGpa::new(ROOT_GPA + u64::from(SLOTS) * 4096),
                    BOOT_GENERATION,
                    &[1],
                )
                .is_err(),
            "a GPA past the last registered slot stays unplaced"
        );
        let unchanged = memory.refresh().expect("an unchanged refresh");
        assert!(!unchanged.placement_changed());
        assert!(!unchanged.invalidated_existing());
    }

    #[test]
    fn refresh_retires_a_slot_and_installs_a_replacement_at_the_same_gpa() {
        let vm = SoftVm::new();
        let mut root_host = Box::new(HostPages::<2>([[0; 4096]; 2]));
        let mut child_host = Box::new(HostPages::<1>([[0; 4096]; 1]));
        let mut replacement_host = Box::new(HostPages::<1>([[0; 4096]; 1]));
        let root_backing = Arc::new(
            BackingExtent::private(FrameGpa::new(ROOT_GPA), 2 * 4096).expect("root backing"),
        );
        let child_backing = Arc::new(
            BackingExtent::private(FrameGpa::new(CHILD_GPA), 4096).expect("child backing"),
        );
        let replacement_backing = Arc::new(
            BackingExtent::private(FrameGpa::new(CHILD_GPA), 4096).expect("replacement backing"),
        );
        publish(
            &vm,
            [
                (0, slot(0, ROOT_GPA, &mut root_host, &root_backing)),
                (1, slot(1, CHILD_GPA, &mut child_host, &child_backing)),
            ],
        );
        let mut memory = SoftCarrierMemory::new(&vm, ROOT_GPA).expect("soft memory");
        assert!(memory.with_extents(|e| e.lookup_span(CHILD_GPA, 4096).is_some()));
        let probe = [0x5a_u8; 8];
        memory
            .write_host_bytes(FrameGpa::new(CHILD_GPA), BOOT_GENERATION, &probe)
            .expect("the live slot accepts an authenticated write");
        assert_eq!(child_host.0[0][..8], probe);

        // Retire the child slot: the root slot stays registered unchanged.
        publish(&vm, [(0, slot(0, ROOT_GPA, &mut root_host, &root_backing))]);
        let retired = memory.refresh().expect("refresh retires the slot");
        assert!(retired.placement_changed());
        assert!(retired.invalidated_existing());
        assert!(
            memory.with_extents(|e| e.lookup_span(CHILD_GPA, 4096).is_none()),
            "the retired slot's extent must be removed"
        );
        assert_eq!(
            memory.with_extents(|e| e.pending_identities()),
            0,
            "the retirement must be reclaimed in the CPU's own domain"
        );
        assert!(
            memory
                .write_host_bytes(FrameGpa::new(CHILD_GPA), BOOT_GENERATION, &probe)
                .is_err(),
            "an access to the retired GPA must fault"
        );
        assert!(
            memory.with_extents(|e| e.lookup_span(ROOT_GPA, 4096).is_some()),
            "an unrelated slot survives the retirement"
        );

        // A replacement registered at the same GPA installs and reads back.
        publish(
            &vm,
            [
                (0, slot(0, ROOT_GPA, &mut root_host, &root_backing)),
                (
                    1,
                    slot(1, CHILD_GPA, &mut replacement_host, &replacement_backing),
                ),
            ],
        );
        let installed = memory.refresh().expect("refresh installs the replacement");
        assert!(installed.placement_changed());
        assert!(!installed.invalidated_existing());
        assert!(memory.with_extents(|e| e.lookup_span(CHILD_GPA, 4096).is_some()));
        let fresh = [0xc3_u8; 8];
        memory
            .write_host_bytes(FrameGpa::new(CHILD_GPA), BOOT_GENERATION, &fresh)
            .expect("the replacement accepts an authenticated write");
        assert_eq!(
            replacement_host.0[0][..8],
            fresh,
            "the replacement backing is read and written through the new placement"
        );
        assert_eq!(
            child_host.0[0][..8],
            probe,
            "the retired backing is untouched"
        );
    }

    #[test]
    fn code_page_publication_marks_peer_view_and_retirement_waits_for_running_peer_ack() {
        use carrick_softmmu::{SoftTlb, X86HostPage4K};
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;

        let vm = SoftVm::new();
        let mut root_host = Box::new(HostPages::<2>([[0; 4096]; 2]));
        let mut child_host = Box::new(HostPages::<1>([[0; 4096]; 1]));
        let root_backing = Arc::new(
            BackingExtent::private(FrameGpa::new(ROOT_GPA), 2 * 4096).expect("root backing"),
        );
        let child_backing = Arc::new(
            BackingExtent::private(FrameGpa::new(CHILD_GPA), 4096).expect("child backing"),
        );
        publish(
            &vm,
            [
                (0, slot(0, ROOT_GPA, &mut root_host, &root_backing)),
                (1, slot(1, CHILD_GPA, &mut child_host, &child_backing)),
            ],
        );
        let mut view0 = SoftCarrierMemory::new(&vm, ROOT_GPA).expect("view0");
        let view1 = SoftCarrierMemory::new(&vm, ROOT_GPA).expect("view1");
        let mut tlb0 = SoftTlb::default();
        let mut tlb1 = SoftTlb::default();
        let mut seat0 =
            unsafe { vm.with_extents(|e| e.register_vcpu_unguarded(&mut tlb0)) }.expect("seat0");
        let mut seat1 =
            unsafe { vm.with_extents(|e| e.register_vcpu_unguarded(&mut tlb1)) }.expect("seat1");

        // Code-page publication in view0 is immediately visible in peer view1.
        let auth_gpa = view0
            .with_extents(|e| e.authenticate_frame(FrameGpa::new(CHILD_GPA), BOOT_GENERATION))
            .expect("authenticate child gpa");
        view0.mark_code_page(auth_gpa, &mut [&mut tlb0]);
        assert!(view1.with_extents(|e| e.is_code_page(auth_gpa)));

        // Put peer seat1 into running state, then retire CHILD_GPA from view0.
        unsafe { seat1.block_entry_unguarded(&mut tlb1) }.expect("seat1 enter");
        publish(&vm, [(0, slot(0, ROOT_GPA, &mut root_host, &root_backing))]);

        let refresh_done = Arc::new(AtomicBool::new(false));
        let refresh_done_bg = Arc::clone(&refresh_done);
        let handle = std::thread::spawn(move || {
            let refresh = view0.refresh().expect("refresh retires child");
            assert!(refresh.placement_changed());
            assert!(refresh.invalidated_existing());
            refresh_done_bg.store(true, Ordering::Release);
            view0
        });

        // Wait for the retirement to request a safe point on running seat1.
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while !seat1.exit_requested() && std::time::Instant::now() < deadline {
            std::thread::yield_now();
        }
        assert!(
            seat1.exit_requested(),
            "retirement should request safe point on running peer"
        );
        std::thread::sleep(Duration::from_millis(20));
        assert!(
            !refresh_done.load(Ordering::Acquire),
            "retirement must wait for running peer acknowledgement before reclaim"
        );

        // Peer reaches a safe point and acknowledges; retirement completes.
        let owed = unsafe { seat1.block_entry_unguarded(&mut tlb1) }.expect("seat1 ack");
        assert!(owed, "running peer should owe retirement invalidation");
        seat1.park();
        seat0.park();

        let mut view0 = handle.join().expect("refresh thread");
        assert!(refresh_done.load(Ordering::Acquire));
        assert!(view0.with_extents(|e| e.lookup_span(CHILD_GPA, 4096).is_none()));

        // Install a replacement backing at CHILD_GPA and verify peer view1
        // reads the new backing through the unified placement/extents publication.
        let mut replacement_host = Box::new(HostPages::<1>([[0x42; 4096]; 1]));
        let replacement_backing = Arc::new(
            BackingExtent::private(FrameGpa::new(CHILD_GPA), 4096).expect("replacement backing"),
        );
        publish(
            &vm,
            [
                (0, slot(0, ROOT_GPA, &mut root_host, &root_backing)),
                (
                    1,
                    slot(1, CHILD_GPA, &mut replacement_host, &replacement_backing),
                ),
            ],
        );
        let installed = view0.refresh().expect("refresh installs replacement");
        assert!(installed.placement_changed());
        assert!(!installed.invalidated_existing());
        let auth = view1
            .with_extents(|e| e.authenticate_frame(FrameGpa::new(CHILD_GPA), BOOT_GENERATION))
            .expect("authenticate replacement gpa");
        let host_page = view1
            .with_placement(|p| p.host(auth))
            .expect("peer view1 resolves replacement placement");
        assert_eq!(
            host_page.page_base(),
            replacement_host.0[0].as_ptr() as usize
        );

        // Code-page activation while peer seat1 is running must wait for
        // write-plane revocation before mark_code_page_for returns.
        unsafe { seat1.block_entry_unguarded(&mut tlb1) }.expect("seat1 reenter");
        let mark_done = Arc::new(AtomicBool::new(false));
        let mark_done_bg = Arc::clone(&mark_done);
        let vm_bg = vm.clone();
        let mark_handle = std::thread::spawn(move || {
            let mut tlb0_bg = SoftTlb::default();
            let mut seat0_bg =
                unsafe { vm_bg.with_extents(|e| e.register_vcpu_unguarded(&mut tlb0_bg)) }
                    .expect("seat0_bg");
            let req = unsafe {
                carrick_softmmu::SoftRequester::new_unguarded(&mut seat0_bg, &mut tlb0_bg)
            };
            let gen_num = view0.mark_code_page_for(auth, Some(req), &mut []);
            assert_ne!(gen_num, 0);
            mark_done_bg.store(true, Ordering::Release);
            seat0_bg.park();
            view0
        });
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while !seat1.exit_requested() && std::time::Instant::now() < deadline {
            std::thread::yield_now();
        }
        assert!(
            seat1.exit_requested(),
            "code-page activation should request safe point on running peer"
        );
        assert!(
            !mark_done.load(Ordering::Acquire),
            "mark_code_page_for must wait for running peer write revocation"
        );
        let revoke_owed = unsafe { seat1.block_entry_unguarded(&mut tlb1) }.expect("seat1 revoke");
        assert!(revoke_owed, "running peer should owe write revocation");
        seat1.park();
        let mut view0 = mark_handle.join().expect("mark thread");
        assert!(mark_done.load(Ordering::Acquire));

        // Per-view host-write cursors are independent.
        let mut view1_mut = view1;
        let gen_before_host = view0.with_extents(|e| e.code_generation(auth));
        vm.host_wrote_ram(FrameGpa::new(CHILD_GPA), 4);
        view0
            .invalidate_host_writes()
            .expect("view0 drains host write");
        let gen_after_v0 = view0.with_extents(|e| e.code_generation(auth));
        assert!(gen_after_v0 > gen_before_host);
        view1_mut
            .invalidate_host_writes()
            .expect("view1 keeps own host-write cursor");
        let gen_after_v1 = view1_mut.with_extents(|e| e.code_generation(auth));
        assert!(gen_after_v1 > gen_after_v0);
    }

    /// #4117 red-first deterministic interleaving witness on the production
    /// `SoftRunner::refresh_memory` entry:
    /// 1. Pure disjoint slot additions must never depend on sibling refresh
    ///    order and must not spuriously flush live `SoftTlb` entries.
    /// 2. Slot retirement must flush EVERY sibling's `SoftTlb` inside
    ///    `refresh_memory`, even when another sibling ran `refresh_memory`
    ///    first (and even when a pure disjoint addition happened in between).
    #[test]
    fn soft_runner_refresh_memory_is_order_independent_across_siblings() {
        use crate::carrier::{SoftRunner, soft_cpuid_for};
        use carrick_softcpu_x86::{SoftAccessKind, SoftMachine, translate_va};

        const EXTRA_A_GPA: u64 = 0x30_0000;
        const EXTRA_B_GPA: u64 = 0x31_0000;
        const EXTRA_C_GPA: u64 = 0x32_0000;
        const CR0_PE_PG: u64 = (1 << 0) | (1 << 31);
        const EFER_LME_LMA: u64 = (1 << 8) | (1 << 10);
        const PTE_RW: u64 = 0b111;

        let vm = SoftVm::new();
        let mut root_host = Box::new(HostPages::<4>([[0; 4096]; 4]));
        let mut child_host = Box::new(HostPages::<1>([[0xaa; 4096]; 1]));
        let mut extra_a_host = Box::new(HostPages::<1>([[0xbb; 4096]; 1]));
        let mut extra_b_host = Box::new(HostPages::<1>([[0xcc; 4096]; 1]));
        let mut extra_c_host = Box::new(HostPages::<1>([[0xdd; 4096]; 1]));

        // Identity 4-level page table inside `root_host` mapping CHILD_GPA.
        let pml4 = ROOT_GPA;
        let pdpt = ROOT_GPA + 0x1000;
        let pd = ROOT_GPA + 0x2000;
        let pt = ROOT_GPA + 0x3000;
        let write_entry = |page: &mut [u8; 4096], idx: usize, val: u64| {
            page[idx * 8..(idx + 1) * 8].copy_from_slice(&val.to_le_bytes());
        };
        write_entry(&mut root_host.0[0], 0, pdpt | PTE_RW);
        write_entry(&mut root_host.0[1], 0, pd | PTE_RW);
        // CHILD_GPA = 0x20_0000 => PD index 1, PT index 0.
        write_entry(&mut root_host.0[2], 1, pt | PTE_RW);
        write_entry(&mut root_host.0[3], 0, CHILD_GPA | PTE_RW);

        let root_backing = Arc::new(
            BackingExtent::private(FrameGpa::new(ROOT_GPA), 4 * 4096).expect("root backing"),
        );
        let child_backing = Arc::new(
            BackingExtent::private(FrameGpa::new(CHILD_GPA), 4096).expect("child backing"),
        );
        let extra_a_backing = Arc::new(
            BackingExtent::private(FrameGpa::new(EXTRA_A_GPA), 4096).expect("extra_a backing"),
        );
        let extra_b_backing = Arc::new(
            BackingExtent::private(FrameGpa::new(EXTRA_B_GPA), 4096).expect("extra_b backing"),
        );
        let extra_c_backing = Arc::new(
            BackingExtent::private(FrameGpa::new(EXTRA_C_GPA), 4096).expect("extra_c backing"),
        );

        publish(
            &vm,
            [
                (0, slot(0, ROOT_GPA, &mut root_host, &root_backing)),
                (1, slot(1, CHILD_GPA, &mut child_host, &child_backing)),
            ],
        );

        let make_runner = |apic_id: u8| {
            use carrick_x86::{X86Reg, X86Vcpu as _};
            let view = SoftCarrierMemory::new(&vm, pml4).expect("soft view");
            let cpuid = soft_cpuid_for(apic_id);
            let mut machine = SoftMachine::new(view, Box::new(cpuid)).expect("soft machine");
            {
                let mut boot = crate::cpu::SoftBootVcpu::new(machine.context_mut(), &cpuid);
                boot.set_gpr(X86Reg::Cr3, pml4).expect("cr3");
                boot.set_gpr(X86Reg::Efer, EFER_LME_LMA).expect("efer");
                boot.set_gpr(X86Reg::Cr0, CR0_PE_PG).expect("cr0");
            }
            SoftRunner::new(machine, 1_000)
        };

        let mut runner0 = make_runner(0);
        let mut runner1 = make_runner(1);

        // Warm both vCPUs' SoftTlb on CHILD_GPA.
        for runner in [&mut runner0, &mut runner1] {
            let (cpu, mem) = runner.machine_mut().parts_mut();
            let ptr = translate_va(cpu.context_mut(), mem, CHILD_GPA, SoftAccessKind::Read)
                .expect("initial translate CHILD_GPA");
            assert_eq!(ptr as usize, child_host.0[0].as_ptr() as usize);
        }

        // 1. Pure disjoint addition — Order 1: runner0 refreshes first, then runner1.
        let gen0_before = runner0.machine().context().tlb_flush_generation();
        let gen1_before = runner1.machine().context().tlb_flush_generation();
        publish(
            &vm,
            [
                (0, slot(0, ROOT_GPA, &mut root_host, &root_backing)),
                (1, slot(1, CHILD_GPA, &mut child_host, &child_backing)),
                (2, slot(2, EXTRA_A_GPA, &mut extra_a_host, &extra_a_backing)),
            ],
        );
        runner0.refresh_memory().expect("runner0 refresh add A");
        runner1.refresh_memory().expect("runner1 refresh add A");
        let delta0_first = runner0.machine().context().tlb_flush_generation() - gen0_before;
        let delta1_first = runner1.machine().context().tlb_flush_generation() - gen1_before;

        // 2. Pure disjoint addition — Order 2: sibling runner1 refreshes first, then runner0.
        let gen0_mid = runner0.machine().context().tlb_flush_generation();
        let gen1_mid = runner1.machine().context().tlb_flush_generation();
        publish(
            &vm,
            [
                (0, slot(0, ROOT_GPA, &mut root_host, &root_backing)),
                (1, slot(1, CHILD_GPA, &mut child_host, &child_backing)),
                (2, slot(2, EXTRA_A_GPA, &mut extra_a_host, &extra_a_backing)),
                (3, slot(3, EXTRA_B_GPA, &mut extra_b_host, &extra_b_backing)),
            ],
        );
        runner1.refresh_memory().expect("runner1 refresh add B");
        runner0.refresh_memory().expect("runner0 refresh add B");
        let delta0_second = runner0.machine().context().tlb_flush_generation() - gen0_mid;
        let delta1_second = runner1.machine().context().tlb_flush_generation() - gen1_mid;

        assert_eq!(
            delta0_first, delta0_second,
            "vCPU 0 TLB flush count must not depend on whether sibling vCPU 1 refreshed first"
        );
        assert_eq!(
            delta1_first, delta1_second,
            "vCPU 1 TLB flush count must not depend on whether sibling vCPU 0 refreshed first"
        );
        assert_eq!(
            delta0_first, 0,
            "pure disjoint slot addition must not spuriously flush vCPU 0 SoftTlb"
        );
        assert_eq!(
            delta1_second, 0,
            "pure disjoint slot addition must not spuriously flush vCPU 1 SoftTlb"
        );
        // Existing live translation for CHILD_GPA must still hit in runner0's SoftTlb.
        {
            let (cpu, mem) = runner0.machine_mut().parts_mut();
            let hits_before = cpu.context().tlb_stats().hits;
            let misses_before = cpu.context().tlb_stats().misses;
            let ptr = translate_va(cpu.context_mut(), mem, CHILD_GPA, SoftAccessKind::Read)
                .expect("CHILD_GPA stays cached after pure disjoint add");
            assert_eq!(ptr as usize, child_host.0[0].as_ptr() as usize);
            assert_eq!(
                cpu.context().tlb_stats().hits,
                hits_before + 1,
                "pure disjoint add must preserve cached SoftTlb hit"
            );
            assert_eq!(cpu.context().tlb_stats().misses, misses_before);
        }

        // 3. Slot retirement — sibling runner1 refreshes FIRST, then runner0 refreshes SECOND.
        // Both siblings must flush their local SoftTlb on retirement.
        let gen0_retire = runner0.machine().context().tlb_flush_generation();
        let gen1_retire = runner1.machine().context().tlb_flush_generation();
        publish(
            &vm,
            [
                (0, slot(0, ROOT_GPA, &mut root_host, &root_backing)),
                (2, slot(2, EXTRA_A_GPA, &mut extra_a_host, &extra_a_backing)),
                (3, slot(3, EXTRA_B_GPA, &mut extra_b_host, &extra_b_backing)),
            ],
        );
        runner1.refresh_memory().expect("runner1 refresh retire");
        runner0.refresh_memory().expect("runner0 refresh retire");
        assert!(
            runner1.machine().context().tlb_flush_generation() > gen1_retire,
            "runner1 must flush SoftTlb when retiring CHILD_GPA"
        );
        assert!(
            runner0.machine().context().tlb_flush_generation() > gen0_retire,
            "runner0 must ALSO flush SoftTlb on retirement even after sibling runner1 refreshed first"
        );
        // After retirement, runner0 must NOT hit a stale SoftTlb entry for CHILD_GPA.
        {
            let (cpu, mem) = runner0.machine_mut().parts_mut();
            let res = translate_va(cpu.context_mut(), mem, CHILD_GPA, SoftAccessKind::Read);
            assert!(
                res.is_err(),
                "retired CHILD_GPA must not hit stale SoftTlb in runner0: {res:?}"
            );
        }

        // 3b. In-place slot replacement at CHILD_GPA (one publish swaps backing host):
        // first re-install child_host so both vCPUs cache it, then swap to replacement_host
        // in one publish, with sibling runner1 refreshing FIRST.
        let mut replacement_host = Box::new(HostPages::<1>([[0xee; 4096]; 1]));
        let replacement_backing = Arc::new(
            BackingExtent::private(FrameGpa::new(CHILD_GPA), 4096).expect("replacement backing"),
        );
        publish(
            &vm,
            [
                (0, slot(0, ROOT_GPA, &mut root_host, &root_backing)),
                (1, slot(1, CHILD_GPA, &mut child_host, &child_backing)),
                (2, slot(2, EXTRA_A_GPA, &mut extra_a_host, &extra_a_backing)),
                (3, slot(3, EXTRA_B_GPA, &mut extra_b_host, &extra_b_backing)),
            ],
        );
        runner0.refresh_memory().expect("runner0 reinstall child");
        runner1.refresh_memory().expect("runner1 reinstall child");
        for runner in [&mut runner0, &mut runner1] {
            let (cpu, mem) = runner.machine_mut().parts_mut();
            let ptr = translate_va(cpu.context_mut(), mem, CHILD_GPA, SoftAccessKind::Read)
                .expect("re-warm CHILD_GPA");
            assert_eq!(ptr as usize, child_host.0[0].as_ptr() as usize);
        }
        let gen0_swap = runner0.machine().context().tlb_flush_generation();
        let gen1_swap = runner1.machine().context().tlb_flush_generation();
        publish(
            &vm,
            [
                (0, slot(0, ROOT_GPA, &mut root_host, &root_backing)),
                (
                    1,
                    slot(1, CHILD_GPA, &mut replacement_host, &replacement_backing),
                ),
                (2, slot(2, EXTRA_A_GPA, &mut extra_a_host, &extra_a_backing)),
                (3, slot(3, EXTRA_B_GPA, &mut extra_b_host, &extra_b_backing)),
            ],
        );
        runner1.refresh_memory().expect("runner1 swap first");
        runner0.refresh_memory().expect("runner0 swap second");
        assert!(runner1.machine().context().tlb_flush_generation() > gen1_swap);
        assert!(
            runner0.machine().context().tlb_flush_generation() > gen0_swap,
            "in-place slot replacement must flush runner0 SoftTlb even after runner1 refreshed first"
        );
        {
            let (cpu, mem) = runner0.machine_mut().parts_mut();
            let ptr = translate_va(cpu.context_mut(), mem, CHILD_GPA, SoftAccessKind::Read)
                .expect("runner0 resolves replacement backing");
            assert_eq!(
                ptr as usize,
                replacement_host.0[0].as_ptr() as usize,
                "runner0 must resolve replacement host backing, never stale child_host"
            );
        }

        // 4. Retirement followed by a pure disjoint addition before runner0 refreshes:
        // the later addition must NOT mask the unseen retirement from runner0.
        let gen0_masked = runner0.machine().context().tlb_flush_generation();
        publish(
            &vm,
            [
                (0, slot(0, ROOT_GPA, &mut root_host, &root_backing)),
                (3, slot(3, EXTRA_B_GPA, &mut extra_b_host, &extra_b_backing)),
            ],
        );
        runner1.refresh_memory().expect("runner1 retires EXTRA_A");
        publish(
            &vm,
            [
                (0, slot(0, ROOT_GPA, &mut root_host, &root_backing)),
                (3, slot(3, EXTRA_B_GPA, &mut extra_b_host, &extra_b_backing)),
                (4, slot(4, EXTRA_C_GPA, &mut extra_c_host, &extra_c_backing)),
            ],
        );
        runner1.refresh_memory().expect("runner1 adds EXTRA_C");
        runner0
            .refresh_memory()
            .expect("runner0 sees earlier retirement across later add");
        assert!(
            runner0.machine().context().tlb_flush_generation() > gen0_masked,
            "later disjoint addition must not mask an unseen earlier retirement from runner0"
        );
    }
}

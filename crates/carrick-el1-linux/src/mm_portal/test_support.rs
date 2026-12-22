//! VM-free fixtures of the real reservation, descriptor, scheduler and transfer owners.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use super::*;
use carrick_el1::fault::{NoopCowResolver, NoopPreparedResolver};
use carrick_el1::memory::reservations::{Layout, ResolvedReservationNodes, SharedReservations};
use carrick_el1_abi::{
    FrameGrantResidencyTable, MetadataExtent, MetadataExtentResolver, MetadataResolutionError,
    PinnedMetadataExtent, ReservationProtection, ReservationRange,
};
use carrick_mmu_core::aarch64::descriptor_txn::{CallerInvalidatesAsid, PrimaryTableWords};
use carrick_sched_core::AddressSpaces;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicU64, Ordering};

pub const VA: u64 = 0x4000_0000;
pub const IPA: u64 = 0x9000_0000;
pub const ROOT: u64 = 0x8000_0000;
pub const RW: u64 = 3 | (1 << 6) | (1 << 10) | (1 << 54);

/// The IPA the live tables give `va` now.
pub fn fork_translate<W: carrick_mmu_core::aarch64::descriptor_txn::LiveDescriptorWords>(
    words: &W,
    root: u64,
    va: u64,
) -> u64 {
    let mut table = root;
    for (level, shift) in [39, 30, 21, 12].into_iter().enumerate() {
        let descriptor = words.load(table + ((va >> shift) & 511) * 8).unwrap();
        if level == 3 || descriptor & 3 != 3 {
            let span = 1u64 << shift;
            return (descriptor & 0x0000_ffff_ffff_f000 & !(span - 1)) + (va & (span - 1));
        }
        table = descriptor & 0x0000_ffff_ffff_f000;
    }
    unreachable!()
}

pub struct Region {
    pub ptr: NonNull<u8>,
    pub bank: Option<std::sync::Arc<Bank>>,
    /// Lazily committed: a fixture pays only for the region pages it touches.
    _pages: carrick_zeroed_pages::ZeroedPages,
}
impl Default for Region {
    fn default() -> Self {
        Self::new()
    }
}
impl Region {
    /// The host alias of this fixture region's bootstrap metadata arena,
    /// which both ISAs' fixtures carve at the EL1 region's offset.
    pub fn bootstrap(&self) -> NonNull<u8> {
        // SAFETY: the region spans the whole EL1 region, arena included.
        unsafe {
            self.ptr
                .add(carrick_el1_abi::EL1_BOOTSTRAP_METADATA_OFFSET as usize)
        }
    }
    pub fn new() -> Self {
        // The exact carrier region size, zeroed and page-aligned.
        let pages =
            carrick_zeroed_pages::ZeroedPages::new(carrick_el1_abi::EL1_REGION_SIZE as usize);
        Self {
            ptr: pages.as_non_null(),
            bank: None,
            _pages: pages,
        }
    }
    pub fn portal_slots(&self) -> &carrick_el1_abi::MmPortalSlots {
        // SAFETY: exact zero-initialized retained carrier region and ABI offset.
        unsafe {
            &*self
                .ptr
                .as_ptr()
                .add(carrick_el1_abi::EL1_MM_PORTAL_OFFSET as usize)
                .cast()
        }
    }
    pub fn zone(&self) -> &carrick_el1_abi::ZoneTables {
        unsafe {
            &*self
                .ptr
                .as_ptr()
                .add(carrick_el1_abi::EL1_ZONE_OFFSET as usize)
                .cast()
        }
    }
    pub fn table(&self) -> &SharedReservations {
        // SAFETY: zero-initialized production table in its real region offset;
        // the retained region outlives every borrowed view.
        unsafe {
            &*self
                .ptr
                .as_ptr()
                .add(carrick_el1_abi::EL1_RESERVATIONS_OFFSET as usize)
                .cast()
        }
    }
}
impl Drop for Region {
    fn drop(&mut self) {
        let leftover =
            crate::aarch64_process::drain_and_clear_retired_scope(self.zone(), self.table());
        // `_pages` unmaps the region after this body.
        if !std::thread::panicking() {
            assert_eq!(
                leftover, 0,
                "Region dropped with {leftover} unretired space(s) still queued in RETIRED_SPACES"
            );
        }
    }
}
pub struct Bank {
    pub ptr: NonNull<u8>,
    pub layout: std::alloc::Layout,
}
// SAFETY: node accesses use production per-MM locks; the allocation is stable.
unsafe impl Send for Bank {}
unsafe impl Sync for Bank {}
impl Drop for Bank {
    fn drop(&mut self) {
        unsafe {
            std::alloc::dealloc(self.ptr.as_ptr(), self.layout);
        }
    }
}
pub struct NoPin(std::sync::Arc<Bank>);
impl carrick_el1::memory::reservations::HostBankGrant for NoPin {
    type Pin = NoPin;
    fn pin(&self) -> Result<NoPin, carrick_el1::memory::reservations::Refusal> {
        Ok(NoPin(self.0.clone()))
    }
}
// SAFETY: the retained bank allocation cannot move or be freed before this pin.
unsafe impl PinnedMetadataExtent for NoPin {
    fn extent(&self) -> MetadataExtent {
        MetadataExtent::new(self.0.ptr.as_ptr() as u64, self.0.layout.size() as u64, 91).unwrap()
    }
    fn host_base(&self) -> NonNull<u8> {
        self.0.ptr
    }
}
pub struct NoResolver<'a>(&'a Region);
impl Region {
    /// The resolver of this fixture's host-installed metadata bank.
    pub fn resolver(&self) -> NoResolver<'_> {
        NoResolver(self)
    }
}
impl MetadataExtentResolver for NoResolver<'_> {
    type Pin = NoPin;
    fn pin(&self, extent: MetadataExtent) -> Result<NoPin, MetadataResolutionError> {
        let pin = NoPin(
            self.0
                .bank
                .as_ref()
                .ok_or(MetadataResolutionError::StaleOwner)?
                .clone(),
        );
        if pin.extent() != extent {
            return Err(MetadataResolutionError::StaleOwner);
        }
        Ok(pin)
    }
}
impl Region {
    pub fn add_bank(&mut self) {
        let layout = std::alloc::Layout::from_size_align(4 * 1024 * 1024, 64).unwrap();
        let bank = std::sync::Arc::new(Bank {
            ptr: NonNull::new(unsafe { std::alloc::alloc_zeroed(layout) }).unwrap(),
            layout,
        });
        assert_eq!(
            self.table()
                .install_host_bank(
                    self.table().node_capacity(),
                    || Ok(Some(NoPin(bank.clone()))),
                    &carrick_core_abi::NO_METADATA_WAITERS,
                )
                .answer,
            Ok(carrick_el1::memory::reservations::HostBankInstall::Published)
        );
        self.bank = Some(bank);
    }
}
pub struct CountWords<'a, W> {
    pub words: &'a W,
    pub loads: core::cell::Cell<usize>,
}
impl<W: carrick_mmu_core::aarch64::descriptor_txn::LiveDescriptorWords>
    carrick_mmu_core::aarch64::descriptor_txn::LiveDescriptorWords for CountWords<'_, W>
{
    fn load(
        &self,
        pa: u64,
    ) -> Result<u64, carrick_mmu_core::aarch64::descriptor_txn::DescriptorRefusal> {
        self.loads.set(self.loads.get() + 1);
        self.words.load(pa)
    }
    fn compare_exchange(
        &self,
        pa: u64,
        current: u64,
        new: u64,
    ) -> Result<bool, carrick_mmu_core::aarch64::descriptor_txn::DescriptorRefusal> {
        self.words.compare_exchange(pa, current, new)
    }
    fn store_unlinked(
        &self,
        pa: u64,
        value: u64,
    ) -> Result<(), carrick_mmu_core::aarch64::descriptor_txn::DescriptorRefusal> {
        self.words.store_unlinked(pa, value)
    }
    fn publish_barrier(&self) {
        self.words.publish_barrier()
    }
    fn invalidate_range(&self, va: u64, len: u64) {
        self.words.invalidate_range(va, len)
    }
}
pub struct Tables {
    pub base: u64,
    pub words: Box<[AtomicU64]>,
}
impl Tables {
    pub fn new(base: u64, ipa: u64, pages: usize) -> Self {
        let words = (0..32 * 512)
            .map(|_| AtomicU64::new(0))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        words[0].store((base + 4096) | 3, Ordering::Relaxed);
        words[512 + 1].store((base + 8192) | 3, Ordering::Relaxed);
        words[1024].store((base + 12288) | 3, Ordering::Relaxed);
        for page in 0..pages {
            words[1536 + page].store((ipa + page as u64 * 4096) | RW, Ordering::Relaxed);
        }
        Self { base, words }
    }
    pub fn live<'a>(
        &'a self,
        maintenance: &'a CallerInvalidatesAsid,
    ) -> PrimaryTableWords<'a, CallerInvalidatesAsid> {
        // SAFETY: this is the production primary-table venue over a retained,
        // aligned atomic arena. Every mutation holds this MM's editor.
        unsafe {
            PrimaryTableWords::new(
                self.words.as_ptr().cast_mut(),
                self.base,
                self.words.len() * 8,
                maintenance,
            )
        }
        .unwrap()
    }
}
pub fn admit(
    region: &Region,
    spaces: &AddressSpaces,
    mm: u64,
    root: u64,
    pages: usize,
    unrelated: usize,
) -> ReservationMm {
    admit_kind(region, spaces, mm, root, pages, unrelated, true)
}
pub fn admit_kind(
    region: &Region,
    spaces: &AddressSpaces,
    mm: u64,
    root: u64,
    pages: usize,
    unrelated: usize,
    anonymous: bool,
) -> ReservationMm {
    admit_access(
        region,
        carrick_sched_core::spaces::notification::SpaceAccess::source_free_with_context(spaces),
        mm,
        root,
        pages,
        unrelated,
        anonymous,
    )
}
pub fn admit_notified(
    region: &Region,
    mm: u64,
    root: u64,
    pages: usize,
    unrelated: usize,
) -> ReservationMm {
    admit_access(
        region,
        crate::sched::object_wait::space_access(region.zone(), carrick_sched_core::SlotId::new(0)),
        mm,
        root,
        pages,
        unrelated,
        true,
    )
}

/// The compact CPL0 reservation owner and zone, published in this retained
/// region at their real ABI offsets. Both records share one base, which is
/// what `RootReleaseVenue::new` authenticates.
pub fn x86_roots(region: &Region) -> &carrick_el1::memory::reservations::X86Cpl0Reservations {
    // SAFETY: the retained region is zeroed and owns both records at their
    // production CPL0 offsets for its whole lifetime.
    unsafe {
        &*region
            .ptr
            .as_ptr()
            .add(carrick_core_abi::X86_CPL0_RESERVATIONS_OFFSET as usize)
            .cast()
    }
}
pub fn x86_zone(region: &Region) -> &carrick_el1::memory::reservations::X86Cpl0Zone {
    // SAFETY: as above; the zone record is 64-byte aligned at its offset.
    unsafe {
        &*region
            .ptr
            .as_ptr()
            .add(carrick_core_abi::X86_CPL0_ZONE_OFFSET as usize)
            .cast()
    }
}
pub fn x86_nodes(
    region: &Region,
) -> carrick_core::mm::reservation::ResolvedReservationNodes<
    NoPin,
    carrick_personality_linux::mm::LinuxReservationPolicy,
    carrick_el1::memory::reservations::X86Cpl0ReservationGeometry,
> {
    let mut nodes = carrick_core::mm::reservation::ResolvedReservationNodes::default();
    // SAFETY: the pins authenticate this retained region's metadata banks.
    unsafe { nodes.refresh(x86_roots(region), &NoResolver(region), region.bootstrap()) }.unwrap();
    nodes
}
/// A production-admitted CPL0 root with live `Reservations` notifications.
pub fn admit_notified_x86(
    region: &Region,
    mm: u64,
    root: u64,
    pages: usize,
    unrelated: usize,
) -> ReservationMm {
    let zone = x86_zone(region);
    admit_with(
        x86_roots(region),
        || x86_nodes(region),
        carrick_core::wait::space_access(zone, carrick_sched_core::SlotId::new(0), deliver_x86),
        Admission {
            mm,
            root,
            pages,
            unrelated,
            anonymous: true,
        },
    )
}
pub fn deliver_x86(
    _: &carrick_el1::memory::reservations::X86Cpl0Zone,
    _: carrick_sched_core::Waker,
    effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
        '_,
        carrick_sched_core::ParkedContextWords,
    >,
) {
    // The carrier boundary owns reschedule delivery; the VM-free fixture only
    // retains the completed record for `take_completion_handbacks`.
    let _ = effects.defer_handbacks();
}
fn admit_access(
    region: &Region,
    spaces: carrick_sched_core::spaces::notification::SpaceAccess<
        '_,
        carrick_el1_abi::Aarch64ParkedContext,
    >,
    mm: u64,
    root: u64,
    pages: usize,
    unrelated: usize,
    anonymous: bool,
) -> ReservationMm {
    admit_with(
        region.table(),
        || nodes(region),
        spaces,
        Admission {
            mm,
            root,
            pages,
            unrelated,
            anonymous,
        },
    )
}
/// One root admission's shape: identity, roots and mapping population.
struct Admission {
    mm: u64,
    root: u64,
    pages: usize,
    unrelated: usize,
    anonymous: bool,
}
fn admit_with<
    'a,
    Policy: carrick_core::mm::reservation::ReservationPolicy,
    Geometry: carrick_core::mm::reservation::ReservationGeometry,
    C: carrick_core_abi::EntryContext,
>(
    table: &'a carrick_core::mm::reservation::SharedReservations<Policy, Geometry>,
    resolve_nodes: impl FnOnce() -> carrick_core::mm::reservation::ResolvedReservationNodes<
        NoPin,
        Policy,
        Geometry,
    >,
    spaces: carrick_sched_core::spaces::notification::SpaceAccess<'a, C>,
    admission: Admission,
) -> ReservationMm {
    let Admission {
        mm,
        root,
        pages,
        unrelated,
        anonymous,
    } = admission;
    let index = spaces.publish_closed(mm, root, root).unwrap();
    let mm = ReservationMm::new(mm).unwrap();
    table
        .publish(
            index.index(),
            mm,
            Layout {
                heap: ReservationRange::new(4096, VA).unwrap(),
                arena: ReservationRange::new(VA, VA + 0x1000_0000).unwrap(),
                brk: 4096,
                address_limit: u64::MAX,
                data_limit: u64::MAX,
                external_address_bytes: 0,
                external_data_bytes: 0,
            },
        )
        .unwrap();
    // Node banks are resolved only after the table publication above; a
    // pre-publication view is `Stale`.
    let view = resolve_nodes();
    let mut owner = if let Some(venue) = spaces.venue() {
        carrick_core::mm::reservation::RootReleaseVenue::<Policy, Geometry, C>::new(table, venue)
            .unwrap()
            .lock_el1_resolved(index.index(), mm, &view, 0)
            .unwrap()
    } else {
        table
            .lock_el1_resolved_with_context(index.index(), mm, &view, 0)
            .unwrap()
    };
    owner
        .import(
            ReservationRange::new(VA, VA + pages as u64 * 4096).unwrap(),
            ReservationProtection::READ_WRITE,
            anonymous,
        )
        .unwrap();
    for n in 0..unrelated {
        let va = VA + 0x0100_0000 + n as u64 * 8192;
        owner
            .import(
                ReservationRange::new(va, va + 4096).unwrap(),
                ReservationProtection::READ_WRITE,
                true,
            )
            .unwrap();
    }
    owner.finish_import().unwrap();
    drop(owner);
    spaces.open(index);
    mm
}
pub fn nodes(region: &Region) -> ResolvedReservationNodes<NoPin> {
    let mut nodes = ResolvedReservationNodes::default();
    unsafe { nodes.refresh(region.table(), &NoResolver(region), region.bootstrap()) }.unwrap();
    nodes
}
pub fn residency() -> Box<FrameGrantResidencyTable> {
    let layout = std::alloc::Layout::new::<FrameGrantResidencyTable>();
    let ptr = unsafe { std::alloc::alloc_zeroed(layout) }.cast::<FrameGrantResidencyTable>();
    assert!(!ptr.is_null());
    unsafe { Box::from_raw(ptr) }
}
pub fn select(
    portal: &MmPortal<'_, NoPin>,
    continuation: &TransferContinuation,
    tables: &Tables,
) -> TransferStep {
    let maintenance = CallerInvalidatesAsid;
    portal
        .select(
            continuation,
            &tables.live(&maintenance),
            carrick_core::mm::transaction::SelectionVenues {
                prepared: &mut NoopPreparedResolver,
                cow: &mut NoopCowResolver,
                residency: &residency(),
                slot: 0,
            },
        )
        .unwrap()
}
pub fn selected(step: TransferStep) -> SelectedChunk {
    match step {
        TransferStep::Selected(chunk) => chunk,
        _ => panic!("expected selected data"),
    }
}

/// A physical fixture drives the unchanged production selection/service path.
/// Its implementation must assert one actual pin per copy and none on release.
pub trait PhysicalTransferFixture {
    fn carrier(&self) -> NonZeroU64;
    fn provision(&mut self, ipa: u64, len: usize);
    fn retain(
        &mut self,
        selected: carrick_el1_abi::PortalSelectedData,
        len: usize,
        intent: TransferIntent,
    ) -> carrick_el1_abi::PortalRetainedData;
    fn copy(
        &mut self,
        authorization: carrick_el1_abi::PortalCopyRequest<'_>,
        bytes: &mut [u8],
    ) -> bool;
    fn release(&mut self);
}

pub fn native_owner_matrix(mut make: impl FnMut() -> Box<dyn PhysicalTransferFixture>) {
    for pages in [16, 64, 256] {
        for unrelated in [16, 512] {
            let mut physical = make();
            physical.provision(IPA, pages * 4096);
            physical.provision(IPA + 0x100_000, pages * 4096);
            let mut region = Region::new();
            region.add_bank();
            let zone = region.zone();
            let spaces =
                crate::sched::object_wait::space_access(zone, carrick_sched_core::SlotId::new(0));
            let a = admit_notified(&region, 77, ROOT, pages, unrelated);
            // Both live MMs retain the original unrelated mapping population.
            let b = admit_notified(&region, 78, ROOT + 0x100_000, pages, unrelated);
            let identity = |tid| carrick_sched_core::ThreadIdentity {
                tid,
                serial: 1,
                mm: a.raw(),
                file_table: 1,
                generation: 1,
                affinity_source: carrick_sched_core::AffinitySource::UNBOUND,
                affinity: 0,
                lifecycle_page: 0,
                control_slot: 0,
            };
            let target = zone.alloc_record(identity(1000)).unwrap();
            zone.publish_park(target, zone.next_seq(target));
            let gate = spaces.gate(spaces.find(a.raw()).unwrap());
            let mut waiting = Vec::new();
            for n in 0..carrick_sched_core::ZONE_SLOTS {
                let record = zone.alloc_host_runnable(identity(n as u64 + 1)).unwrap();
                let slot = carrick_sched_core::SlotId::from_index(n).unwrap();
                let driver = n as u64 + 1;
                zone.publish_slot(slot, 1, None, 0, &carrick_sched_core::OwedPasses::new());
                zone.drive(slot, driver, &carrick_sched_core::OwedPasses::new());
                assert!(zone.step_away(
                    slot,
                    driver,
                    &mut |_| panic!("unexpected take"),
                    &mut |_| panic!("unexpected place"),
                    &carrick_sched_core::OwedPasses::new()
                ));
                assert!(
                    zone.requeue_on(slot, record, &carrick_sched_core::OwedPasses::new())
                        .is_some()
                );
                waiting.push((slot, record, driver));
            }
            let view = nodes(&region);
            let portal = MmPortal::new(physical.carrier(), region.table(), &spaces, &view)
                .with_zone(zone)
                .unwrap();
            for (mm, root, ipa, intent) in [
                (a, ROOT, IPA, TransferIntent::UserWrite),
                (
                    b,
                    ROOT + 0x100_000,
                    IPA + 0x100_000,
                    TransferIntent::UserWrite,
                ),
                (a, ROOT, IPA, TransferIntent::UserRead),
                (
                    b,
                    ROOT + 0x100_000,
                    IPA + 0x100_000,
                    TransferIntent::UserRead,
                ),
            ] {
                let tables = Tables::new(root, ipa, pages);
                let handle = portal.admitted_handle(mm, 0).unwrap();
                let mut transfer = portal
                    .begin(handle, GuestVa::new(VA), pages as u64 * 4096, intent, 0)
                    .unwrap();
                let maintenance = CallerInvalidatesAsid;
                let words = tables.live(&maintenance);
                let mut chunks = 0;
                let source = vec![if mm == a { 0x31 } else { 0x72 }; pages * 4096];
                let mut copied = if intent == TransferIntent::UserWrite {
                    source.clone()
                } else {
                    vec![0; source.len()]
                };
                let visits_before = portal.vma_visits.load(Ordering::Relaxed);
                let counted = CountWords {
                    words: &words,
                    loads: core::cell::Cell::new(0),
                };
                while !transfer.is_complete() {
                    let chunk = selected(
                        portal
                            .select(
                                &transfer,
                                &counted,
                                carrick_core::mm::transaction::SelectionVenues {
                                    prepared: &mut NoopPreparedResolver,
                                    cow: &mut NoopCowResolver,
                                    residency: &residency(),
                                    slot: 0,
                                },
                            )
                            .unwrap(),
                    );
                    assert_eq!(chunk.ipa, ipa + transfer.offset());
                    assert!(region.table().el1_slot_holding(0).is_none());
                    let identity = physical.retain(
                        carrick_el1_abi::PortalSelectedData {
                            ipa: chunk.ipa,
                            executable: chunk.executable,
                            root_generation: NonZeroU64::new(chunk.generation()).unwrap(),
                            offset: transfer.offset(),
                        },
                        chunk.len as usize,
                        intent,
                    );
                    let request = chunk.request(intent, identity).unwrap();
                    let slot = carrick_el1_abi::PortalTransferSlot::new();
                    let mut ticket = slot.submit(request).unwrap();
                    serve_transfer(&portal, slot.claim().unwrap(), &counted, 0, || {
                        assert!(region.table().el1_slot_holding(0).is_none());
                        // COMMIT retains exact range admission, not the MM
                        // editor: unrelated edits must remain possible.
                        let editor = spaces
                            .try_begin_edit(
                                spaces.find(mm.raw()).unwrap(),
                                mm.raw(),
                                carrick_sched_core::EditorHolder::from_worker(1).unwrap(),
                            )
                            .expect("prepared COMMIT must not hold the MM editor");
                        let mut root = portal.root(mm, 1).unwrap();
                        assert!(
                            root.prepared_overlaps(
                                ReservationRange::new(chunk.va.raw(), chunk.va.raw() + chunk.len)
                                    .unwrap()
                            )
                        );
                        drop(root);
                        drop(editor);
                        assert!(ticket.copy_requested(|authorization| {
                            let selected = authorization.request().selected;
                            let start = (selected.ipa - ipa) as usize;
                            physical.copy(authorization, &mut copied[start..start + 4096])
                        }));
                    })
                    .unwrap();
                    transfer
                        .settle(request, ticket.take_completion().unwrap())
                        .unwrap();
                    physical.release();
                    chunks += 1;
                }
                for &(slot, record, driver) in &waiting {
                    assert!(!zone.slot(slot).is_live());
                    assert_eq!(zone.slot(slot).driver(), Some(driver));
                    assert_eq!(zone.slot(slot).queued(), 1);
                    assert!(zone.record(record).needs_host());
                    assert!(
                        matches!(zone.record(record).claim(),carrick_sched_core::Claim::Queued{slot:queued,..} if queued==slot)
                    );
                }
                assert!(matches!(
                    zone.record(target).claim(),
                    carrick_sched_core::Claim::Parked { .. }
                ));
                assert_eq!(spaces.gate(spaces.find(a.raw()).unwrap()), gate);
                assert!(spaces.is_open(a.raw()));
                assert_eq!(copied, source);
                assert_eq!(chunks, pages);
                assert!(
                    counted.loads.get() <= pages * 8,
                    "two bounded live walks per copied page"
                );
                assert!(
                    portal.vma_visits.load(Ordering::Relaxed) - visits_before
                        <= pages * (unrelated + 1).ilog2() as usize * 4
                );
            }
            let a_tables = Tables::new(ROOT, IPA, pages);
            let b_tables = Tables::new(ROOT + 0x100_000, IPA + 0x100_000, pages);
            for protection in [
                Some(ReservationProtection::from_bits(1).unwrap()),
                Some(ReservationProtection::from_bits(0).unwrap()),
                None,
            ] {
                change_policy(&region, spaces, a, &a_tables, protection);
                let read = copy_one(
                    &mut *physical,
                    &portal,
                    a,
                    &a_tables,
                    TransferIntent::UserRead,
                );
                if protection.is_some_and(|p| p.bits() == 1) {
                    assert_eq!(read.unwrap(), [0x31; 4]);
                } else {
                    assert_eq!(read.unwrap_err().errno(), 14);
                }
                assert_eq!(
                    copy_one(
                        &mut *physical,
                        &portal,
                        a,
                        &a_tables,
                        TransferIntent::UserWrite
                    )
                    .unwrap_err()
                    .errno(),
                    14
                );
                assert_eq!(
                    copy_one(
                        &mut *physical,
                        &portal,
                        b,
                        &b_tables,
                        TransferIntent::UserRead
                    )
                    .unwrap(),
                    [0x72; 4]
                );
            }
        }
    }
}

/// Complete a real reservation decision and its core descriptor edit while
/// retaining that MM's editor. The fixture has no host policy mirror.
pub fn change_policy(
    region: &Region,
    spaces: carrick_sched_core::spaces::notification::SpaceAccess<
        '_,
        carrick_el1_abi::Aarch64ParkedContext,
    >,
    mm: ReservationMm,
    tables: &Tables,
    protection: Option<ReservationProtection>,
) {
    use carrick_el1::memory::reservations::Decision;
    use carrick_mmu_core::aarch64::descriptor_txn::{
        DescriptorOp, DescriptorOutcome, InlineJournal, PageSpan, TableGrants, TerminalEdit,
        execute_descriptor_op,
    };
    use carrick_mmu_core::aarch64::{PtOp, SubstrateGpa, TerminalRule, UntouchedTag};
    let index = spaces.find(mm.raw()).unwrap();
    let _editor = spaces
        .try_begin_edit(
            index,
            mm.raw(),
            carrick_sched_core::EditorHolder::from_worker(1).unwrap(),
        )
        .unwrap();
    let view = nodes(region);
    let request = {
        let mut root = match spaces.venue() {
            Some(venue) => {
                carrick_el1::memory::reservations::RootReleaseVenue::new(region.table(), venue)
                    .unwrap()
                    .lock_el1_resolved(index.index(), mm, &view, 0)
                    .unwrap()
            }
            None => region
                .table()
                .lock_el1_resolved_with_context(index.index(), mm, &view, 0)
                .unwrap(),
        };
        let range = ReservationRange::new(VA, VA + 4096).unwrap();
        let decision = match protection {
            Some(protection) => root.mprotect(range, protection).unwrap(),
            None => root.munmap(range).unwrap(),
        };
        let Decision::Work(request) = decision else {
            panic!("missing owner work")
        };
        request
    };
    let operation = match protection {
        None => DescriptorOp::Retire(PageSpan::new(VA, 4096)),
        Some(protection) => DescriptorOp::Terminal {
            span: PageSpan::new(VA, 4096),
            edit: TerminalEdit {
                rule: TerminalRule::Pt {
                    op: Some(if protection.bits() == 0 {
                        PtOp::Invalidate
                    } else {
                        PtOp::ReadOnly { exec: false }
                    }),
                    reset_retired: false,
                    deny_host_buffers: protection.bits() == 0,
                    fork_arm: false,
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
    let outcome = execute_descriptor_op(
        &tables.live(&CallerInvalidatesAsid),
        SubstrateGpa(tables.base),
        operation,
        &TableGrants::NONE,
        &mut InlineJournal::new(),
    );
    assert!(
        matches!(outcome, DescriptorOutcome::Applied(_)),
        "{operation:?}: {outcome:?}"
    );
    let receipt = unsafe {
        carrick_el1_abi::ReservationCompletion::after_descriptor_and_backing_commit(
            request,
            carrick_el1_abi::ReservationBackingReceipt {
                receipt: request.sequence.raw(),
                granted_bytes: 0,
                returned_bytes: 0,
            },
        )
    }
    .unwrap();
    (match spaces.venue() {
        Some(venue) => {
            carrick_el1::memory::reservations::RootReleaseVenue::new(region.table(), venue)
                .unwrap()
                .lock_el1_resolved(index.index(), mm, &view, 0)
                .unwrap()
        }
        None => region
            .table()
            .lock_el1_resolved_with_context(index.index(), mm, &view, 0)
            .unwrap(),
    })
    .complete(receipt)
    .unwrap();
}

fn copy_one(
    physical: &mut dyn PhysicalTransferFixture,
    portal: &MmPortal<'_, NoPin>,
    mm: ReservationMm,
    tables: &Tables,
    intent: TransferIntent,
) -> Result<[u8; 4], MmError> {
    let mut transfer = portal.begin(
        portal.admitted_handle(mm, 0)?,
        GuestVa::new(VA),
        4,
        intent,
        0,
    )?;
    let words = tables.live(&CallerInvalidatesAsid);
    let chunk = selected(portal.select(
        &transfer,
        &words,
        carrick_core::mm::transaction::SelectionVenues {
            prepared: &mut NoopPreparedResolver,
            cow: &mut NoopCowResolver,
            residency: &residency(),
            slot: 0,
        },
    )?);
    let identity = physical.retain(
        carrick_el1_abi::PortalSelectedData {
            ipa: chunk.ipa,
            executable: chunk.executable,
            root_generation: NonZeroU64::new(chunk.generation()).unwrap(),
            offset: 0,
        },
        4,
        intent,
    );
    let request = chunk.request(intent, identity)?;
    let slot = carrick_el1_abi::PortalTransferSlot::new();
    let mut ticket = slot.submit(request).unwrap();
    let mut bytes = [0; 4];
    serve_transfer(portal, slot.claim().unwrap(), &words, 0, || {
        assert!(ticket.copy_requested(|authorization| physical.copy(authorization, &mut bytes)));
    })?;
    transfer.settle(request, ticket.take_completion().unwrap())?;
    physical.release();
    assert!(transfer.is_complete());
    Ok(bytes)
}

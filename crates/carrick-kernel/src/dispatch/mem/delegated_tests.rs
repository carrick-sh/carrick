//! S1b: an MM whose shared EL1 reservation root is admitted has ONE owner for
//! anonymous-private placement and VMA facts: the root. Host-forwarded
//! `mmap`/`munmap`/`mprotect` and a guest-venue edit applied to the root are
//! the same authority; file, shared and attributed mappings are opaque root
//! nodes (placement obstacles) whose rows the host keeps.

use super::tests::{CountingMmapMemory, install_host_file_fd, returned};
use super::*;
use crate::dispatch::mem::el1_reservations::{
    El1Admission, El1AdmissionOrigin, HostReservationProvider, PreparedHostReservations,
};
use crate::linux_abi::LINUX_PAGE_SIZE;
use crate::memory::LINUX_MMAP_BASE;
use carrick_el1::memory::reservations::{
    Decision, Layout, Placement, Refusal, Reservations, SharedReservations,
};
use carrick_el1_abi::{
    ReservationBackingReceipt, ReservationCompletion, ReservationMm, ReservationNodeFlags,
    ReservationProtection, ReservationRange,
};

const SYS_BRK: u64 = 214;
const SYS_MUNMAP: u64 = 215;
const SYS_MMAP: u64 = 222;
const SYS_MPROTECT: u64 = 226;
const PAGE: u64 = LINUX_PAGE_SIZE;
const FILE_FD: i32 = 40;

/// The carrier's reservation table and its published roots, slot by slot
/// (the zone's `AddressSpaces` index of each MM key).
type BusyHook = Arc<std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>>;
type BeforeLockHook = Arc<std::sync::Mutex<Option<(usize, Box<dyn FnOnce() + Send>)>>>;

#[derive(Clone)]
struct Carrier {
    table: Arc<CarrierRegion>,
    slots: Arc<std::sync::Mutex<Vec<(ReservationMm, usize)>>>,
    busy_hook: BusyHook,
    before_lock: BeforeLockHook,
}

impl Carrier {
    fn new() -> Self {
        let table = Arc::new(CarrierRegion(carrick_test_support::TestEl1Region::zeroed()));
        assert!(table.portal().bind_carrier(table.identity()));
        Self {
            table,
            slots: Arc::default(),
            busy_hook: Arc::default(),
            before_lock: Arc::default(),
        }
    }

    fn slot(&self, mm: ReservationMm) -> Result<usize, Refusal> {
        self.slots
            .lock()
            .unwrap()
            .iter()
            .find_map(|(published, index)| (*published == mm).then_some(*index))
            .ok_or(Refusal::Stale)
    }

    /// Publish `dispatcher`'s MM root as the carrier does at address-space
    /// publication (`mm_occupancy::publish_in_with_layout`).
    fn publish(&self, dispatcher: &SyscallDispatcher) -> ReservationMm {
        let mm = ReservationMm::new(dispatcher.mm_authority().mm_id.raw()).unwrap();
        let layout = dispatcher.mem().lock().layout;
        let index = self
            .table
            .zone()
            .spaces
            .publish_closed(mm.raw(), 0x30000, 0x30000)
            .unwrap()
            .index();
        self.slots.lock().unwrap().push((mm, index));
        self.table
            .publish(
                index,
                mm,
                Layout {
                    heap: ReservationRange::new(
                        layout.heap_base,
                        layout.heap_base + layout.heap_size,
                    )
                    .unwrap(),
                    arena: ReservationRange::new(
                        layout.mmap_base,
                        layout.mmap_base + layout.mmap_size,
                    )
                    .unwrap(),
                    brk: layout.heap_base,
                    address_limit: u64::MAX,
                    data_limit: u64::MAX,
                    external_address_bytes: 0,
                    external_data_bytes: 0,
                },
            )
            .unwrap();
        mm
    }
}

pub(in crate::dispatch) struct Root {
    carrier: Carrier,
    pub(in crate::dispatch) mm: ReservationMm,
}

struct CarrierRegion(carrick_test_support::ZeroedBox<carrick_test_support::TestEl1Region>);
impl std::ops::Deref for CarrierRegion {
    type Target = SharedReservations;
    fn deref(&self) -> &Self::Target {
        // SAFETY: the aligned allocation retains the exact ABI region.
        unsafe {
            &*self
                .0
                .as_ptr()
                .add(carrick_el1_abi::EL1_RESERVATIONS_OFFSET as usize)
                .cast()
        }
    }
}
impl CarrierRegion {
    fn identity(&self) -> std::num::NonZeroU64 {
        std::num::NonZeroU64::new(self.0.as_ptr() as u64).unwrap()
    }
    fn portal(&self) -> &carrick_el1_abi::MmPortalSlots {
        // SAFETY: the retained aligned ABI region includes these slots.
        unsafe {
            &*self
                .0
                .as_ptr()
                .add(carrick_el1_abi::EL1_MM_PORTAL_OFFSET as usize)
                .cast()
        }
    }

    fn zone(&self) -> &carrick_el1_abi::ZoneTables {
        // SAFETY: this table is co-located with the retained reservation owner.
        unsafe {
            &*self
                .0
                .as_ptr()
                .add(carrick_el1_abi::EL1_ZONE_OFFSET as usize)
                .cast()
        }
    }
    fn venue(&self) -> carrick_el1::memory::reservations::RootReleaseVenue<'_> {
        carrick_el1::memory::reservations::RootReleaseVenue::new(self, self.release()).unwrap()
    }
    /// The carrier's host release venue, as production's: it wakes this
    /// zone's waiters, the Metadata cause of every space included.
    fn release(
        &self,
    ) -> carrick_sched_core::spaces::notification::SpaceReleaseVenue<
        '_,
        carrick_el1_abi::Aarch64ParkedContext,
    > {
        fn deliver(
            zone: &carrick_el1_abi::ZoneTables,
            _: carrick_sched_core::Waker,
            effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
                '_,
                carrick_el1_abi::Aarch64ParkedContext,
            >,
        ) {
            carrick_sched_core::LockWait::complete_object_wake(
                &crate::el1_zone::HostLockWait,
                zone,
                effects,
            );
        }
        carrick_sched_core::spaces::notification::SpaceReleaseVenue {
            zone: self.zone(),
            waker: carrick_sched_core::Waker::Host,
            deliver: carrick_sched_core::spaces::notification::SpaceWakeDelivery::Function(deliver),
        }
    }
    fn lock_el1(
        &self,
        index: usize,
        mm: ReservationMm,
        slot: u32,
    ) -> Result<Reservations<'_>, Refusal> {
        self.venue().lock_el1(index, mm, slot)
    }
}
// SAFETY: every view retains this exact allocation, whose shared tables use
// their normal atomic/root-lock protocol. The fixture never relocates it.
unsafe impl crate::kernel::mm_occupancy::AddressSpaceBacking for CarrierRegion {
    fn region(&self) -> Option<crate::kernel::mm_occupancy::AddressSpaceRegion<'_>> {
        Some(crate::kernel::mm_occupancy::AddressSpaceRegion {
            carrier: self.identity(),
            zone: self.zone(),
            reservations: self,
        })
    }
    fn settlement(&self) -> Option<Arc<dyn carrick_el1_abi::CowGrantSettlement>> {
        None
    }
}

struct View(Carrier);
impl PreparedHostReservations for View {
    fn lock(
        &self,
        mm: ReservationMm,
        wait: &dyn carrick_el1::memory::reservations::RootWait,
    ) -> Result<Reservations<'_>, Refusal> {
        let hook = {
            let mut before = self.0.before_lock.lock().unwrap();
            match before.as_mut() {
                Some((0, _)) => before.take().map(|(_, hook)| hook),
                Some((remaining, _)) => {
                    *remaining -= 1;
                    None
                }
                None => None,
            }
        };
        if let Some(hook) = hook {
            hook();
        }
        let result = self.0.table.venue().lock(self.0.slot(mm)?, mm, wait);
        if matches!(result, Err(Refusal::Busy)) {
            let hook = self.0.busy_hook.lock().unwrap().take();
            if let Some(hook) = hook {
                hook();
            }
        }
        result
    }
}
/// The reference carrier provider, answering the private file venue its
/// test names.
struct Provider(Carrier, carrick_guest_mem::PrivateFileVenue);
/// Carrier backing unavailable, rather than a Linux map-count limit.
struct UnavailableProvider {
    carrier: Carrier,
    requests: Arc<std::sync::atomic::AtomicUsize>,
}
impl HostReservationProvider for UnavailableProvider {
    fn private_file_venue(&self) -> carrick_guest_mem::PrivateFileVenue {
        carrick_guest_mem::PrivateFileVenue::OwnerGrant
    }
    fn address_space_backing(
        &self,
    ) -> Option<Arc<dyn crate::kernel::mm_occupancy::AddressSpaceBacking>> {
        Some(self.carrier.table.clone())
    }
    fn prepare(&self) -> Result<Box<dyn PreparedHostReservations>, Refusal> {
        Ok(Box::new(View(self.carrier.clone())))
    }
    fn provision_metadata(
        &self,
        _mm: ReservationMm,
        _wait: &dyn carrick_el1::memory::reservations::RootWait,
    ) -> Result<carrick_el1::memory::reservations::HostBankInstall, Refusal> {
        self.requests
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Err(Refusal::MetadataRequired)
    }
}
impl HostReservationProvider for Provider {
    fn private_file_venue(&self) -> carrick_guest_mem::PrivateFileVenue {
        self.1
    }
    fn address_space_backing(
        &self,
    ) -> Option<Arc<dyn crate::kernel::mm_occupancy::AddressSpaceBacking>> {
        Some(self.0.table.clone())
    }
    fn prepare(&self) -> Result<Box<dyn PreparedHostReservations>, Refusal> {
        Ok(Box::new(View(self.0.clone())))
    }
    fn provision_metadata(
        &self,
        _mm: ReservationMm,
        _wait: &dyn carrick_el1::memory::reservations::RootWait,
    ) -> Result<carrick_el1::memory::reservations::HostBankInstall, Refusal> {
        // This deliberately finite reference substrate models a configured
        // map-count resource limit. Unlike production carrier capacity, that
        // Linux limit has an ENOMEM answer and no elastic backing service.
        Err(Refusal::Limit)
    }
}

/// `dispatcher`'s production admission under its own MM permit.
fn admit(
    dispatcher: &SyscallDispatcher,
    origin: El1AdmissionOrigin<'_, '_>,
    enabled: bool,
) -> Result<El1Admission, Refusal> {
    crate::dispatch::mm_mutation::test_support::with_permit(
        dispatcher.mm_mutation_coordinator(),
        |permit| {
            dispatcher
                .mem_view()
                .admit_el1_reservations(permit, origin, enabled)
        },
    )
}

/// Mock substrate: this VM-free fixture has no descriptors or frames.
fn commit(root: &mut Reservations<'_>, decision: Decision) -> u64 {
    match decision {
        Decision::Complete(value) => value,
        Decision::Policy(change) => root.commit_policy(change).unwrap(),
        Decision::Work(request) => {
            let completion = unsafe {
                ReservationCompletion::after_descriptor_and_backing_commit(
                    request,
                    ReservationBackingReceipt {
                        receipt: 1,
                        granted_bytes: 0,
                        returned_bytes: 0,
                    },
                )
            }
            .unwrap();
            root.complete(completion).unwrap()
        }
    }
}

impl Root {
    /// Keep a real peer root holder live throughout publication classification
    /// and accounting. The calling thread keeps all of its borrowed guards.
    fn with_held_root<T>(&self, work: impl FnOnce() -> T) -> T {
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
        struct Release(Option<std::sync::mpsc::SyncSender<()>>);
        impl Drop for Release {
            fn drop(&mut self) {
                if let Some(sender) = self.0.take() {
                    let _ = sender.send(());
                }
            }
        }
        std::thread::scope(|scope| {
            scope.spawn(move || {
                let held = self.lock();
                ready_tx.send(()).unwrap();
                release_rx
                    .recv_timeout(std::time::Duration::from_secs(5))
                    .unwrap();
                drop(held);
            });
            ready_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
            let release = Release(Some(release_tx));
            let result = work();
            drop(release);
            result
        })
    }

    /// Refuse a host probe while a peer owns the real root, releasing before
    /// that refusal reaches the caller. No timeout drives the root release.
    pub(in crate::dispatch) fn with_held_root_refusal<T>(&self, work: impl FnOnce() -> T) -> T {
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
        let (attempted_tx, attempted_rx) = std::sync::mpsc::sync_channel(1);
        let (released_tx, released_rx) = std::sync::mpsc::sync_channel(1);
        *self.carrier.busy_hook.lock().unwrap() = Some(Box::new(move || {
            attempted_tx.send(()).unwrap();
            released_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
        }));
        std::thread::scope(|scope| {
            scope.spawn(move || {
                let held = self.lock();
                ready_tx.send(()).unwrap();
                attempted_rx
                    .recv_timeout(std::time::Duration::from_secs(5))
                    .unwrap();
                drop(held);
                released_tx.send(()).unwrap();
            });
            ready_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
            work()
        })
    }
    /// Publish this dispatcher MM's root, install the carrier provider and
    /// admit it (the production bind admission).
    pub(in crate::dispatch) fn admit(dispatcher: &SyscallDispatcher) -> Self {
        let root = Self::publish(dispatcher);
        assert_eq!(
            admit(dispatcher, El1AdmissionOrigin::Bind, true),
            Ok(El1Admission::Delegated)
        );
        root
    }

    /// [`Self::admit`] under a carrier whose provider answers `venue`.
    pub(in crate::dispatch) fn admit_with_venue(
        dispatcher: &SyscallDispatcher,
        venue: carrick_guest_mem::PrivateFileVenue,
    ) -> Self {
        let root = Self::publish_with_venue(dispatcher, venue);
        assert_eq!(
            admit(dispatcher, El1AdmissionOrigin::Bind, true),
            Ok(El1Admission::Delegated)
        );
        root
    }

    /// Publish this dispatcher MM's root and install the carrier provider,
    /// leaving the MM in host setup.
    fn publish(dispatcher: &SyscallDispatcher) -> Self {
        Self::publish_with_venue(dispatcher, carrick_guest_mem::PrivateFileVenue::OwnerGrant)
    }

    fn publish_with_venue(
        dispatcher: &SyscallDispatcher,
        venue: carrick_guest_mem::PrivateFileVenue,
    ) -> Self {
        let carrier = Carrier::new();
        let mm = carrier.publish(dispatcher);
        dispatcher
            .install_reservation_provider(Arc::new(Provider(carrier.clone(), venue)))
            .unwrap();
        Self { carrier, mm }
    }

    /// Publish a fork child's root in this carrier (its provider is the
    /// parent's, inherited by the fork).
    pub(in crate::dispatch) fn publish_child(&self, child: &SyscallDispatcher) -> Self {
        Self {
            carrier: self.carrier.clone(),
            mm: self.carrier.publish(child),
        }
    }

    /// The carrier zone and MM portal a host owner wait on this root enrols on.
    pub(in crate::dispatch) fn owner_wait_venue(
        &self,
    ) -> crate::dispatch::carrier_loop::OwnerWaitVenue<'_> {
        crate::dispatch::carrier_loop::OwnerWaitVenue::new(
            self.carrier.table.zone(),
            self.carrier.table.portal(),
        )
    }

    /// Hold this MM's root as guest EL1 `slot` does.
    pub(in crate::dispatch) fn lock_el1_slot(&self, slot: u32) -> Reservations<'_> {
        self.carrier
            .table
            .lock_el1(self.carrier.slot(self.mm).unwrap(), self.mm, slot)
            .unwrap()
    }

    pub(in crate::dispatch) fn lock(&self) -> Reservations<'_> {
        let slot = self.carrier.slot(self.mm).unwrap();
        self.carrier
            .table
            .venue()
            .lock(
                slot,
                self.mm,
                &carrick_el1::memory::reservations::NoRootWait,
            )
            .unwrap()
    }

    /// What guest EL1 does for `brk` on its own venue.
    pub(in crate::dispatch) fn guest_brk(&self, requested: u64) -> u64 {
        let mut root = self.lock();
        let decision = root.brk(requested).unwrap();
        commit(&mut root, decision)
    }

    /// What guest EL1 does for an anonymous private `mmap` on its own venue.
    fn guest_mmap(
        &self,
        placement: Placement,
        len: u64,
        prot: ReservationProtection,
    ) -> Result<u64, Refusal> {
        let mut root = self.lock();
        let decision = root.mmap(placement, len, prot)?;
        Ok(commit(&mut root, decision))
    }

    /// What guest EL1 does for `mprotect` of anonymous memory on its own venue.
    fn guest_mprotect(&self, start: u64, len: u64, prot: ReservationProtection) {
        let mut root = self.lock();
        let decision = root
            .mprotect(ReservationRange::new(start, start + len).unwrap(), prot)
            .unwrap();
        commit(&mut root, decision);
    }
}

fn call(
    dispatcher: &mut SyscallDispatcher,
    memory: &mut impl carrick_guest_mem::CurrentMmMemory,
    number: u64,
    args: [u64; 6],
) -> DispatchOutcome {
    dispatcher
        .dispatch(
            &dispatcher.capture_one_task_context().unwrap(),
            SyscallRequest::new(number, SyscallArgs(args)),
            memory,
            &CompatReporter::default(),
        )
        .expect("memory syscall dispatch")
}

fn host_mmap(
    dispatcher: &mut SyscallDispatcher,
    memory: &mut impl carrick_guest_mem::CurrentMmMemory,
    address: u64,
    len: u64,
    prot: u64,
    flags: u64,
    fd: i32,
) -> DispatchOutcome {
    call(
        dispatcher,
        memory,
        SYS_MMAP,
        [address, len, prot, flags, fd as i64 as u64, 0],
    )
}

fn arena_memory() -> CountingMmapMemory {
    CountingMmapMemory::new(LINUX_MMAP_BASE, (32 * PAGE) as usize)
}

const READ: ReservationProtection = match ReservationProtection::from_bits(1) {
    Some(prot) => prot,
    None => panic!(),
};

/// The /proc/<pid>/maps rows the dispatcher projects for this MM.
fn proc_rows(dispatcher: &SyscallDispatcher) -> Vec<ProcMapsEntry> {
    let context = dispatcher.capture_one_task_context().unwrap();
    let mut rows = dispatcher
        .synthetic_proc_context(&context)
        .unwrap()
        .address_space_regions
        .unwrap_or_default();
    rows.sort_by_key(|row| row.start);
    rows
}

fn proc_row_at(dispatcher: &SyscallDispatcher, address: u64) -> Option<ProcMapsEntry> {
    proc_rows(dispatcher)
        .into_iter()
        .find(|row| row.start <= address && address < row.end)
}

#[test]
fn delegated_el1_mmap_then_host_file_mmap_anywhere_never_overlap() {
    let mut dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    install_host_file_fd(&dispatcher, FILE_FD, &[0x5a; PAGE as usize]);
    let mut memory = arena_memory();

    let guest = root
        .guest_mmap(
            Placement::Anywhere,
            2 * PAGE,
            ReservationProtection::READ_WRITE,
        )
        .unwrap();
    let file = returned(host_mmap(
        &mut dispatcher,
        &mut memory,
        0,
        PAGE,
        LINUX_PROT_READ,
        LINUX_MAP_PRIVATE,
        FILE_FD,
    )) as u64;
    assert!(
        file + PAGE <= guest || guest + 2 * PAGE <= file,
        "host file mapping {file:#x} overlaps the EL1 reservation {guest:#x}+2 pages"
    );
    let obstacle = root
        .lock()
        .mapping(file)
        .expect("the host file mapping is a root placement obstacle");
    assert!(!obstacle.anonymous);
    // The guest venue now places around it as well.
    let next = root
        .guest_mmap(Placement::Anywhere, PAGE, ReservationProtection::READ_WRITE)
        .unwrap();
    assert!(next + PAGE <= file || file + PAGE <= next);
}

#[test]
fn delegated_host_map_fixed_over_an_el1_reservation_replaces_it() {
    let mut dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    let mut memory = arena_memory();

    let guest = root
        .guest_mmap(
            Placement::Anywhere,
            3 * PAGE,
            ReservationProtection::READ_WRITE,
        )
        .unwrap();
    // mmap(2) MAP_FIXED: "any overlapped part of the existing mapping(s)
    // will be discarded"; the new mapping has the new protection.
    let fixed = returned(host_mmap(
        &mut dispatcher,
        &mut memory,
        guest + PAGE,
        PAGE,
        LINUX_PROT_READ,
        LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS | LINUX_MAP_FIXED,
        -1,
    )) as u64;
    assert_eq!(fixed, guest + PAGE);
    let mut view = root.lock();
    let middle = view.mapping(guest + PAGE).expect("replacement mapping");
    assert_eq!(middle.protection, READ);
    assert_eq!(
        middle.range,
        ReservationRange::new(guest + PAGE, guest + 2 * PAGE).unwrap()
    );
    for outer in [guest, guest + 2 * PAGE] {
        let kept = view.mapping(outer).expect("untouched neighbour");
        assert_eq!(kept.protection, ReservationProtection::READ_WRITE);
        assert!(kept.anonymous);
    }
    drop(view);
    // No second owner: the host holds no anonymous row for the range.
    assert!(
        !dispatcher
            .mem()
            .lock()
            .semantic_vmas
            .iter()
            .any(|vma| vma.start < guest + 3 * PAGE
                && guest < vma.end
                && vma.provenance.is_private_anonymous()),
        "the root, not MemState, owns the anonymous rows"
    );
}

#[test]
fn delegated_munmap_of_mixed_opaque_and_anonymous_retires_both() {
    let mut dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    install_host_file_fd(&dispatcher, FILE_FD, &[0x5a; PAGE as usize]);
    let mut memory = arena_memory();

    let guest = root
        .guest_mmap(
            Placement::Anywhere,
            2 * PAGE,
            ReservationProtection::READ_WRITE,
        )
        .unwrap();
    let file = returned(host_mmap(
        &mut dispatcher,
        &mut memory,
        guest + 2 * PAGE,
        PAGE,
        LINUX_PROT_READ,
        LINUX_MAP_PRIVATE | LINUX_MAP_FIXED,
        FILE_FD,
    )) as u64;
    assert_eq!(file, guest + 2 * PAGE);
    assert!(root.lock().mapping(file).is_some_and(|m| !m.anonymous));

    assert_eq!(
        returned(call(
            &mut dispatcher,
            &mut memory,
            SYS_MUNMAP,
            [guest, 3 * PAGE, 0, 0, 0, 0],
        )),
        0
    );
    let mut view = root.lock();
    for page in 0..3 {
        assert!(
            view.mapping(guest + page * PAGE).is_none(),
            "page {page} of the mixed munmap survived in the root"
        );
    }
    drop(view);
    assert!(
        proc_rows(&dispatcher)
            .iter()
            .all(|row| row.end <= guest || guest + 3 * PAGE <= row.start),
        "no /proc row may survive the munmap: {:?}",
        proc_rows(&dispatcher)
    );
    // The retired range is placeable again by the guest venue.
    assert_eq!(
        root.guest_mmap(
            Placement::Fixed(guest),
            3 * PAGE,
            ReservationProtection::READ_WRITE
        ),
        Ok(guest)
    );
}

#[test]
fn delegated_mprotect_is_visible_to_proc_maps_from_the_root() {
    let mut dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    let mut memory = arena_memory();

    let guest = root
        .guest_mmap(
            Placement::Anywhere,
            3 * PAGE,
            ReservationProtection::READ_WRITE,
        )
        .unwrap();
    let row = proc_row_at(&dispatcher, guest).expect("the EL1 mapping is a /proc row");
    assert!(row.read && row.write && !row.execute);

    // Host-forwarded mprotect edits the root.
    assert_eq!(
        returned(call(
            &mut dispatcher,
            &mut memory,
            SYS_MPROTECT,
            [guest, PAGE, LINUX_PROT_READ, 0, 0, 0],
        )),
        0
    );
    assert_eq!(root.lock().mapping(guest).unwrap().protection, READ);
    let row = proc_row_at(&dispatcher, guest).unwrap();
    assert!(row.read && !row.write, "host mprotect is visible: {row:?}");
    assert_eq!((row.start, row.end), (guest, guest + PAGE));

    // An EL1-served mprotect (guest venue) is visible from the same
    // authority, with no MemState update at all.
    root.guest_mprotect(guest + 2 * PAGE, PAGE, ReservationProtection::NONE);
    let row = proc_row_at(&dispatcher, guest + 2 * PAGE).unwrap();
    assert!(!row.read && !row.write && !row.execute, "{row:?}");
    let middle = proc_row_at(&dispatcher, guest + PAGE).unwrap();
    assert!(middle.read && middle.write);
}

#[test]
fn admitted_private_file_retains_owner_backing_before_fork() {
    let mut dispatcher = SyscallDispatcher::new();
    install_host_file_fd(&dispatcher, FILE_FD, &[0x5a; 2 * PAGE as usize]);
    let mut memory = arena_memory();
    let file = returned(host_mmap(
        &mut dispatcher,
        &mut memory,
        0,
        2 * PAGE,
        LINUX_PROT_READ | LINUX_PROT_WRITE,
        LINUX_MAP_PRIVATE,
        FILE_FD,
    )) as u64;
    let root = Root::admit(&dispatcher);
    let mapping = root.lock().mapping(file).unwrap();
    assert!(
        mapping.host_backing.is_some(),
        "admitted private file has no owner backing identity; fork still needs the host private_file_maps projection"
    );
    let identity = mapping.host_backing.unwrap();
    assert_eq!(
        dispatcher
            .mem_view()
            .read_host_backing(identity, PAGE as usize)
            .unwrap(),
        vec![0x5a; PAGE as usize]
    );
    let stale = carrick_el1_abi::HostBackingIdentity::new(
        identity.handle(),
        core::num::NonZeroU64::new(identity.generation().get() + 1).unwrap(),
        identity.offset(),
    );
    assert!(
        dispatcher
            .mem_view()
            .read_host_backing(stale, PAGE as usize)
            .is_err()
    );
}

/// Loaded-image source handles survive exec publication and are not frame IDs.
#[test]
fn post_exec_native_fork_reserves_loaded_image_source_custody() {
    use carrick_el1_abi::{
        El1MmHandle, EntryMmKey, EntryTaskKey, EntryThreadGeneration, ExecutionBinding,
        ForkLifecycleLoan, ForkStockExchange, ForkStockRefusal, ForkStockRequest,
        ForkStockSettlement, HostBackingIdentity, PortalForkCompletion, PortalForkCustody,
        PortalOperation, ReservationGeneration, SnapshotGeneration,
    };
    use carrick_guest_arch::{
        AddressContext, ContextGeneration, CpuId, FrameGpa, KernelVa, MmGeneration, RootGpa,
    };
    use carrick_hal::fork_stock::{
        ForkHostBackingCustody, ForkStock, GrantExecution, HostBackingRetention, NoTableLedger,
    };
    use std::num::NonZeroU64;

    let nz = |value| NonZeroU64::new(value).unwrap();
    let publish_image =
        |dispatcher: &SyscallDispatcher, mm_raw: u64, value: u8, previous: Option<&Root>| {
            // Publish the replacement through the same dispatcher generation commit
            // used by successful exec, including its retained canonical ELF bytes.
            let replacement = crate::kernel::MmId::from_registry_allocation(nz(mm_raw));
            let start = 0x400000;
            dispatcher
                .publish_exec_image_state(
                    replacement,
                    vec![ProcMapsEntry {
                        start,
                        end: start + PAGE,
                        read: true,
                        write: false,
                        execute: true,
                        sharing: carrick_vfs::ProcMapSharing::Private,
                        path: "/tmp/elf-exec-errno".to_owned(),
                    }],
                    Vec::new(),
                    vec![crate::core_dump::FileMapping {
                        start,
                        end: start + PAGE,
                        file_page_offset: 0,
                        path: "/tmp/elf-exec-errno".to_owned(),
                    }],
                    vec![PrivateFileMapEntry {
                        start,
                        end: start + PAGE,
                        offset: 0,
                        backing: PrivateFileBacking::LoadedImage {
                            initialized_offset: 0,
                            bytes: Arc::new(vec![value; PAGE as usize]),
                        },
                    }],
                )
                .commit();
            let root = if let Some(previous) = previous {
                // Exec keeps the carrier provider and publishes a new MM slot.
                let root = previous.publish_child(dispatcher);
                assert_eq!(
                    admit(dispatcher, El1AdmissionOrigin::Bind, true),
                    Ok(El1Admission::Delegated)
                );
                root
            } else {
                Root::admit(dispatcher)
            };
            let source = root.lock().mapping(start).unwrap().host_backing.unwrap();
            assert!(
                dispatcher
                    .mem_view()
                    .retains_host_backing(source.handle(), source.generation())
            );
            assert_eq!(
                dispatcher.mem_view().read_host_backing(source, 1).unwrap(),
                [value]
            );
            (root, source)
        };
    let dispatcher = SyscallDispatcher::new();
    let (old_root, predecessor_source) = publish_image(&dispatcher, 901, 0x33, None);
    let (root, source) = publish_image(&dispatcher, 902, 0x5a, Some(&old_root));
    let replacement = dispatcher.mm_authority().mm_id;
    let peer = SyscallDispatcher::new();
    let (_peer_root, peer_source) = publish_image(&peer, 905, 0x77, None);
    let owns_source = |identity: HostBackingIdentity| {
        dispatcher
            .mem_view()
            .retains_host_backing(identity.handle(), identity.generation())
    };
    assert!(
        !owns_source(predecessor_source),
        "exec retired its old byte source"
    );
    assert!(
        peer.mem_view()
            .retains_host_backing(peer_source.handle(), peer_source.generation())
    );
    for refused in [
        predecessor_source,
        peer_source,
        HostBackingIdentity::new(source.handle(), nz(source.generation().get() + 1), 0),
    ] {
        assert!(
            ForkHostBackingCustody::default()
                .retain(refused, || {
                    dispatcher
                        .mem_view()
                        .retain_host_backing(refused.handle(), refused.generation())
                })
                .is_none()
        );
    }
    let parent = AddressContext {
        root: RootGpa::page_aligned(FrameGpa::new(0x1000)).unwrap(),
        mm: MmGeneration::new(nz(replacement.raw())),
        generation: ContextGeneration::new(NonZeroU64::MIN),
    };
    let execution = GrantExecution::new(
        CpuId::new(0),
        ExecutionBinding {
            task: EntryTaskKey::from_raw(41),
            generation: SnapshotGeneration::INITIAL,
            mm: EntryMmKey::from_raw(replacement.raw()),
            thread_generation: EntryThreadGeneration::from_raw(101),
        },
        parent,
    );
    let pages: Vec<_> = (0..8)
        .map(|index| RootGpa::page_aligned(FrameGpa::new(0x200000 + index * PAGE)).unwrap())
        .collect();
    // Owned bytes back the finite table and lifecycle capacity. No VMM or
    // substitute backend runs; the shared production stock owner services it.
    let storage = carrick_test_support::TestEl1Region::zeroed();
    // SAFETY: the retained aligned region owns at least 0x8000 initialized bytes.
    let bytes = unsafe { std::slice::from_raw_parts(storage.as_ptr(), 0x8000) };
    let resolve = |selected: &[RootGpa]| selected.iter().all(|page| pages.contains(page));
    let clean = |selected: &[RootGpa]| {
        selected.iter().all(|page| {
            pages
                .iter()
                .position(|candidate| candidate == page)
                .is_some_and(|index| {
                    bytes[index * PAGE as usize..(index + 1) * PAGE as usize]
                        .iter()
                        .all(|byte| *byte == 0)
                })
        })
    };
    let mut stock = ForkStock::<_, Vec<Arc<dyn HostBackingRetention>>>::new(
        nz(7),
        None,
        carrick_hal::asid::AsidAllocator::new(),
    );
    let descendant_lifecycle = ForkLifecycleLoan::new(
        KernelVa::new(ForkLifecycleLoan::ARM_DEFAULT.page.raw() + 0x4000),
        KernelVa::new(ForkLifecycleLoan::ARM_DEFAULT.controls.raw() + 0x4000),
    )
    .unwrap();
    stock
        .install(
            pages.clone(),
            carrick_hal::fork_stock::TableReserve::EMPTY,
            vec![descendant_lifecycle, ForkLifecycleLoan::ARM_DEFAULT],
        )
        .unwrap();
    stock.provide_arm_control_capacity(0x50000000).unwrap();
    let request = ForkStockRequest {
        binding: execution.binding,
        context: parent,
        operation: PortalOperation {
            carrier: nz(7),
            mm: root.mm,
            incarnation: NonZeroU64::MIN,
            sequence: nz(2),
        },
        parent_generation: ReservationGeneration::INITIAL,
        child_mm: ReservationMm::new(903).unwrap(),
        child_bytes: PAGE * 2,
        parent_bytes: PAGE,
    };
    let mut exchange = ForkStockExchange::new(request).unwrap();
    let loan = stock
        .loan(&mut NoTableLedger, execution, &mut exchange, |life| {
            life == ForkLifecycleLoan::ARM_DEFAULT
                && bytes[0x4000..0x8000].iter().all(|byte| *byte == 0)
        })
        .unwrap();
    assert_eq!(
        stock.counters().loans,
        1,
        "stock was provisioned and loaned"
    );
    let completion = PortalForkCompletion {
        request: loan.request,
        // SAFETY: this receipt names the exact production stock loan below.
        child: unsafe {
            El1MmHandle::from_admitted_owner(nz(7), request.child_mm, NonZeroU64::MIN)
        },
        parent_generation: ReservationGeneration::new(2).unwrap(),
        child_tables_used: PAGE,
        parent_tables_used: PAGE,
    };
    let rows = [PortalForkCustody::HostBacking {
        handle: source.handle(),
        generation: source.generation(),
    }
    .words()];
    let mut reserve = ForkStockSettlement::reserve(
        loan,
        completion,
        KernelVa::new(rows.as_ptr() as u64),
        rows.len() as u64,
    )
    .unwrap();
    let result = stock
        .reserve_custody(
            execution,
            &mut reserve,
            resolve,
            clean,
            |_, address, count| {
                assert_eq!(address.raw(), rows.as_ptr() as u64);
                assert_eq!(count, rows.len() as u64);
                let mut retained = Vec::new();
                for words in rows {
                    let PortalForkCustody::HostBacking { handle, generation } =
                        PortalForkCustody::decode(words).unwrap()
                    else {
                        panic!("source custody row");
                    };
                    let identity = HostBackingIdentity::new(handle, generation, 0);
                    let receipt = ForkHostBackingCustody::default()
                        .retain(identity, || {
                            dispatcher
                                .mem_view()
                                .retain_host_backing(handle, generation)
                        })
                        .ok_or(ForkStockRefusal::Inventory)?;
                    retained.push(receipt);
                }
                Ok(retained)
            },
            &mut carrick_hal::fork_stock::DropReleases::new(stock.carrier()),
        )
        .map(|_| ());
    assert!(
        result.is_ok(),
        "post-exec Reserve refused valid image source: {result:?}"
    );
    assert_eq!(reserve.take(loan), Some(Ok(())));
    let mut commit = ForkStockSettlement::commit_reserved(loan, completion).unwrap();
    stock
        .commit_admitted(&mut NoTableLedger, execution, &mut commit)
        .unwrap();
    assert_eq!(stock.live_children(), 1);
    assert_eq!(stock.counters().inventory_refusals, 0);
    let child_operation = PortalOperation {
        mm: request.child_mm,
        incarnation: completion.child.incarnation(),
        ..request.operation
    };
    let child_root = stock.child_root(request.child_mm).unwrap();
    assert!(
        stock
            .child_custody(
                PortalOperation {
                    incarnation: nz(2),
                    ..child_operation
                },
                child_root
            )
            .is_none()
    );
    assert!(
        stock
            .child_custody(
                PortalOperation {
                    carrier: nz(8),
                    ..child_operation
                },
                child_root
            )
            .is_none()
    );
    assert!(
        stock
            .child_custody(
                PortalOperation {
                    mm: root.mm,
                    ..child_operation
                },
                child_root
            )
            .is_none()
    );
    assert!(stock.child_custody(child_operation, parent.root).is_none());
    let mut inherited = ForkHostBackingCustody::default();
    for receipt in stock.child_custody(child_operation, child_root).unwrap() {
        inherited.inherit(Arc::clone(receipt));
    }
    let byte_custody = Arc::clone(&dispatcher.mem_view().mem().lock().host_backing_custody);
    drop(dispatcher);
    assert!(
        byte_custody.source(source).is_some(),
        "committed child pins original image after parent exit"
    );
    assert!(inherited.retain(peer_source, || None).is_none());
    assert!(inherited.retain(predecessor_source, || None).is_none());
    let child_context = AddressContext {
        root: child_root,
        mm: MmGeneration::new(nz(request.child_mm.raw())),
        ..parent
    };
    let child_binding = ExecutionBinding {
        mm: EntryMmKey::from_raw(request.child_mm.raw()),
        ..execution.binding
    };
    let child_execution = GrantExecution::new(execution.cpu, child_binding, child_context);
    // Both native births use the same carrier stock and distinct table,
    // lifecycle and ASID loans. Only the original parent has a dispatcher.
    stock.provide_arm_control_capacity(0x60000000).unwrap();
    let mut descendant_exchange = ForkStockExchange::new(ForkStockRequest {
        binding: child_binding,
        context: child_context,
        operation: child_operation,
        child_mm: ReservationMm::new(906).unwrap(),
        ..request
    })
    .unwrap();
    let descendant_loan = stock
        .loan(
            &mut NoTableLedger,
            child_execution,
            &mut descendant_exchange,
            |life| life == descendant_lifecycle && bytes.iter().all(|byte| *byte == 0),
        )
        .unwrap();
    let descendant_completion = PortalForkCompletion {
        request: descendant_loan.request,
        // SAFETY: exact descendant loan from the production owner.
        child: unsafe {
            El1MmHandle::from_admitted_owner(
                nz(7),
                descendant_loan.request.child_mm,
                NonZeroU64::MIN,
            )
        },
        ..completion
    };
    let mut descendant_reserve = ForkStockSettlement::reserve(
        descendant_loan,
        descendant_completion,
        KernelVa::new(rows.as_ptr() as u64),
        1,
    )
    .unwrap();
    stock
        .reserve_custody(
            child_execution,
            &mut descendant_reserve,
            resolve,
            |_| bytes.iter().all(|byte| *byte == 0),
            |_, _, _| {
                Ok(vec![
                    inherited
                        .retain(source, || None)
                        .ok_or(ForkStockRefusal::Inventory)?,
                ])
            },
            &mut carrick_hal::fork_stock::DropReleases::new(stock.carrier()),
        )
        .unwrap();
    let mut descendant_commit =
        ForkStockSettlement::commit_reserved(descendant_loan, descendant_completion).unwrap();
    stock
        .commit_admitted(&mut NoTableLedger, child_execution, &mut descendant_commit)
        .unwrap();
    assert_eq!(stock.live_children(), 2);
    assert_eq!(stock.counters().inventory_refusals, 0);
    let mut next = ForkStockExchange::new(ForkStockRequest {
        child_mm: ReservationMm::new(904).unwrap(),
        ..request
    })
    .unwrap();
    assert_eq!(
        stock.loan(&mut NoTableLedger, execution, &mut next, |_| panic!(
            "no lifecycle capacity"
        )),
        Err(ForkStockRefusal::Capacity(
            carrick_el1_abi::ForkCapacityResource::Lifecycle
        ))
    );
    drop(inherited);
    // Retirement keeps physical custody through quarantine, but closes birth admission.
    let mut retire = carrick_el1_abi::NativeChildRetire::new(child_binding, child_context).unwrap();
    stock.retire_child(child_execution, &mut retire).unwrap();
    assert!(stock.child_custody(child_operation, child_root).is_none());
    assert!(byte_custody.source(source).is_some());
    stock
        .reclaim(
            &mut NoTableLedger,
            descendant_loan.request.child_mm,
            |mm| {
                carrick_hal::fork_stock::SlotAbsence::scan(
                    mm,
                    [descendant_loan.request.child_mm.raw()],
                )
            },
            clean,
            |_| bytes.iter().all(|byte| *byte == 0),
            |_| carrick_core_abi::mm::ReleaseOutcome::Done,
            &mut carrick_hal::fork_stock::DropReleases::new(stock.carrier()),
        )
        .unwrap();
    assert!(stock.child_root(request.child_mm).is_none());
    assert!(stock.child_root(descendant_loan.request.child_mm).is_some());
    assert!(
        byte_custody.source(source).is_some(),
        "descendant pins source after parent reclamation"
    );
    drop(stock);
    assert!(
        byte_custody.source(source).is_none(),
        "last child custody releases source"
    );
}

#[test]
fn admitted_file_byte_service_preserves_last_page_and_refuses_beyond_eof() {
    let mut dispatcher = SyscallDispatcher::new();
    install_host_file_fd(&dispatcher, FILE_FD, b"file tail");
    let mut memory = arena_memory();
    let file = returned(host_mmap(
        &mut dispatcher,
        &mut memory,
        0,
        2 * PAGE,
        LINUX_PROT_READ | LINUX_PROT_WRITE,
        LINUX_MAP_PRIVATE,
        FILE_FD,
    )) as u64;
    let root = Root::admit(&dispatcher);
    let source = root.lock().mapping(file).unwrap().host_backing.unwrap();
    use carrick_hal::fork_stock::{HostBackingRead, HostBackingReadError};
    let retained = dispatcher
        .mem_view()
        .retain_host_backing(source.handle(), source.generation())
        .unwrap();
    let readable = retained
        .read(HostBackingRead::new(source, 2 * PAGE as usize).unwrap())
        .unwrap();
    assert_eq!(
        readable.len(),
        PAGE as usize,
        "supply must not expose pages beyond EOF"
    );
    assert_eq!(&readable[..9], b"file tail");
    assert_eq!(
        retained.read(HostBackingRead::new(source.advance(PAGE).unwrap(), PAGE as usize).unwrap()),
        Err(HostBackingReadError::Inaccessible)
    );
    let page = dispatcher
        .mem_view()
        .read_host_backing(source, PAGE as usize)
        .unwrap();
    assert_eq!(&page[..9], b"file tail");
    assert!(page[9..].iter().all(|byte| *byte == 0));
    assert_eq!(
        dispatcher
            .mem_view()
            .read_host_backing(source.advance(PAGE).unwrap(), PAGE as usize),
        Err(LINUX_EFAULT)
    );
}

#[test]
fn guest_protection_journal_preserves_owner_file_source_for_fork() {
    let mut dispatcher = SyscallDispatcher::new();
    install_host_file_fd(&dispatcher, FILE_FD, &[0x5a; 4 * PAGE as usize]);
    let root = Root::admit(&dispatcher);
    let mut memory = arena_memory();
    let file = returned(host_mmap(
        &mut dispatcher,
        &mut memory,
        0,
        4 * PAGE,
        LINUX_PROT_READ | LINUX_PROT_WRITE,
        LINUX_MAP_PRIVATE,
        FILE_FD,
    )) as u64;
    let source = root.lock().mapping(file).unwrap().host_backing.unwrap();
    assert!(
        dispatcher
            .mem()
            .lock()
            .semantic_vmas
            .overlapping(file, file + 4 * PAGE)
            .next()
            .is_none()
    );
    let spaces = Arc::new(carrick_sched_core::AddressSpaces::new());
    let key = root.mm.raw();
    let index = spaces.publish_closed(key, 0x1_0000, 0x1_0000).unwrap();
    spaces.open(index);
    dispatcher
        .mem()
        .mem
        .state
        .bind_test_spaces(key, Arc::clone(&spaces));
    let editor = spaces
        .try_begin_edit(
            index,
            key,
            carrick_sched_core::EditorHolder::from_worker(0).unwrap(),
        )
        .unwrap();
    editor
        .journal_protect(file + PAGE, file + 3 * PAGE, 1)
        .unwrap();
    drop(editor);
    // The first host observation settles the real EL1 permission journal.
    drop(dispatcher.mem().lock());
    for page in 0..4 {
        let mapping = root
            .lock()
            .mapping(file + page * PAGE)
            .expect("settling a permission edit must not retire an owner file page");
        assert_eq!(
            mapping.host_backing,
            source.advance(mapping.range.start() - file)
        );
        assert_eq!(
            mapping.protection.bits(),
            if (1..3).contains(&page) { 1 } else { 3 }
        );
    }
    let child = fork_child(&dispatcher);
    let child_root = root.publish_child(&child);
    assert_eq!(
        fork_commit(&dispatcher, &child),
        Ok(El1Admission::Delegated)
    );
    assert_eq!(
        child_root.lock().mapping(file + PAGE).unwrap().host_backing,
        source.advance(PAGE)
    );
    let rows = child.mem().lock().observed_vmas().as_slice().to_vec();
    assert!(rows.iter().any(|row| row.start <= file + PAGE
        && file + 3 * PAGE <= row.end
        && row.read
        && !row.write));
}

#[test]
fn admitted_private_file_mmap_publishes_owner_backing_before_fork() {
    let mut dispatcher = SyscallDispatcher::new();
    install_host_file_fd(&dispatcher, FILE_FD, &[0x5a; 2 * PAGE as usize]);
    let root = Root::admit(&dispatcher);
    let mut memory = arena_memory();
    let file = returned(host_mmap(
        &mut dispatcher,
        &mut memory,
        0,
        2 * PAGE,
        LINUX_PROT_READ | LINUX_PROT_WRITE,
        LINUX_MAP_PRIVATE,
        FILE_FD,
    )) as u64;
    assert!(
        root.lock().mapping(file).unwrap().host_backing.is_some(),
        "post-admission private mmap loses its retained source in the owner tree"
    );
}

/// Whether `[start, end)` is a host-owned private file row: the host keeps
/// its VMA, and no root node over it holds a retained file source (the
/// root would then own it, and only an owner frame grant could serve it).
fn host_owned_file_row(dispatcher: &SyscallDispatcher, root: &Root, start: u64, end: u64) -> bool {
    let host_row = {
        let authority = dispatcher.mem();
        let mem = authority.lock();
        (start..end).step_by(PAGE as usize).all(|page| {
            mem.semantic_vmas.iter().any(|vma| {
                vma.start <= page
                    && page < vma.end
                    && vma.provenance == super::vma::VmaBackingProvenance::PrivateFile
            })
        })
    };
    let mut retained = false;
    root.lock()
        .observe_mappings(&mut |mapping| {
            if mapping.range.start() < end && start < mapping.range.end() {
                retained |= mapping.host_backing.is_some();
            }
        })
        .unwrap();
    host_row && !retained
}

/// A carrier whose provider answers `HostEager` (the soft carrier, which
/// serves no owner frame grant) keeps every private file row on the host,
/// through admission, mmap and each later edit of the row: `madvise(DONTNEED)`,
/// `mprotect` from `PROT_NONE`, `mremap` growth, `MAP_FIXED` over it and
/// `munmap`. Each step is answered by the host and leaves the row host-owned
/// with the file's bytes; none hands it to the root. One row is imported at
/// admission and one mapped after it, through the production dispatch.
#[test]
fn host_eager_root_keeps_private_file_rows_host_owned_through_their_lifecycle() {
    const MADV_DONTNEED: u64 = 4;
    let mut dispatcher = SyscallDispatcher::new();
    let file: Vec<u8> = (0..4u8)
        .flat_map(|page| std::iter::repeat_n(0x10 + page, PAGE as usize))
        .collect();
    install_host_file_fd(&dispatcher, FILE_FD, &file);
    let mut memory = arena_memory();
    let page_of = |index: u8| vec![0x10 + index; 8];
    let imported = returned(host_mmap(
        &mut dispatcher,
        &mut memory,
        0,
        2 * PAGE,
        RW,
        LINUX_MAP_PRIVATE,
        FILE_FD,
    )) as u64;
    let root = Root::admit_with_venue(&dispatcher, carrick_guest_mem::PrivateFileVenue::HostEager);
    assert!(
        host_owned_file_row(&dispatcher, &root, imported, imported + 2 * PAGE),
        "admission handed a HostEager carrier's private file row to the root"
    );
    let mapped = returned(host_mmap(
        &mut dispatcher,
        &mut memory,
        0,
        2 * PAGE,
        RW,
        LINUX_MAP_PRIVATE,
        FILE_FD,
    )) as u64;
    assert!(
        host_owned_file_row(&dispatcher, &root, mapped, mapped + 2 * PAGE),
        "mmap handed a HostEager carrier's private file row to the root"
    );
    for row in [imported, mapped] {
        assert_eq!(memory.read_bytes(row, 8).unwrap(), page_of(0));
        assert_eq!(memory.read_bytes(row + PAGE, 8).unwrap(), page_of(1));
    }

    // madvise(MADV_DONTNEED) drops a dirtied private page; the next read
    // sees the file's bytes again.
    memory.write_bytes(mapped, b"dirty!!!").unwrap();
    assert_eq!(
        returned(call(
            &mut dispatcher,
            &mut memory,
            SYS_MADVISE,
            [mapped, PAGE, MADV_DONTNEED, 0, 0, 0]
        )),
        0
    );
    assert!(host_owned_file_row(
        &dispatcher,
        &root,
        mapped,
        mapped + 2 * PAGE
    ));
    assert_eq!(memory.read_bytes(mapped, 8).unwrap(), page_of(0));

    // mprotect to PROT_NONE, then back to PROT_READ: the row keeps its bytes.
    for prot in [0, LINUX_PROT_READ] {
        assert_eq!(
            returned(call(
                &mut dispatcher,
                &mut memory,
                SYS_MPROTECT,
                [mapped + PAGE, PAGE, prot, 0, 0, 0]
            )),
            0
        );
        assert!(host_owned_file_row(
            &dispatcher,
            &root,
            mapped,
            mapped + 2 * PAGE
        ));
    }
    let row = proc_row_at(&dispatcher, mapped + PAGE).unwrap();
    assert!(row.read && !row.write, "{row:?}");
    assert_eq!(memory.read_bytes(mapped + PAGE, 8).unwrap(), page_of(1));

    // mremap growth: the grown row stays host-owned with its bytes.
    let grown = returned(mremap(
        &mut dispatcher,
        &mut memory,
        [imported, 2 * PAGE, 3 * PAGE, MREMAP_MAYMOVE, 0],
    )) as u64;
    assert!(host_owned_file_row(
        &dispatcher,
        &root,
        grown,
        grown + 3 * PAGE
    ));
    assert_eq!(memory.read_bytes(grown, 8).unwrap(), page_of(0));
    assert_eq!(memory.read_bytes(grown + PAGE, 8).unwrap(), page_of(1));

    // MAP_FIXED anonymous memory over the middle page replaces only it.
    assert_eq!(
        returned(host_mmap(
            &mut dispatcher,
            &mut memory,
            grown + PAGE,
            PAGE,
            RW,
            ANON | LINUX_MAP_FIXED,
            -1,
        )) as u64,
        grown + PAGE
    );
    assert_eq!(memory.read_bytes(grown + PAGE, 8).unwrap(), vec![0; 8]);
    assert!(host_owned_file_row(&dispatcher, &root, grown, grown + PAGE));
    assert!(host_owned_file_row(
        &dispatcher,
        &root,
        grown + 2 * PAGE,
        grown + 3 * PAGE
    ));
    assert_eq!(memory.read_bytes(grown, 8).unwrap(), page_of(0));

    // munmap retires the rows, with no row left on the host or in the root.
    for (start, len) in [(grown, 3 * PAGE), (mapped, 2 * PAGE)] {
        assert_eq!(
            returned(call(
                &mut dispatcher,
                &mut memory,
                SYS_MUNMAP,
                [start, len, 0, 0, 0, 0]
            )),
            0
        );
        assert_eq!(proc_row_at(&dispatcher, start), None);
        assert_eq!(root.node(start), None);
    }
}

/// A read-only `MAP_SHARED` file mapping the ring serves is held in private
/// byte-source custody, and `/proc/<pid>/maps` still shows it as the shared
/// mapping its caller made (`r--s` with the file's path), beside the private
/// mapping of the same file (`r--p`).
#[test]
fn shared_read_only_file_mapping_renders_as_shared_in_proc_maps() {
    use carrick_el1_abi::FileMapSharing;
    let mut dispatcher = SyscallDispatcher::new();
    install_host_file_fd(&dispatcher, FILE_FD, &[0x5a; PAGE as usize]);
    let root = Root::admit(&dispatcher);
    let mut memory = arena_memory();
    let private = returned(host_mmap(
        &mut dispatcher,
        &mut memory,
        0,
        PAGE,
        LINUX_PROT_READ,
        LINUX_MAP_PRIVATE,
        FILE_FD,
    )) as u64;
    let source = root.lock().mapping(private).unwrap().host_backing.unwrap();
    // What guest EL1 does for the shared mapping, with the retained source.
    let shared = {
        let mut root = root.lock();
        let decision = root
            .mmap_private_file(
                Placement::Anywhere,
                PAGE,
                READ,
                source,
                FileMapSharing::SharedReadOnly,
            )
            .unwrap();
        commit(&mut root, decision)
    };
    assert!(
        root.lock()
            .mapping(shared)
            .unwrap()
            .flags
            .contains(ReservationNodeFlags::SHARED_READ_ONLY)
    );
    let private_row = proc_row_at(&dispatcher, private).expect("the private mapping has a row");
    let shared_row = proc_row_at(&dispatcher, shared).expect("the shared mapping has a row");
    assert_eq!(private_row.sharing, carrick_vfs::ProcMapSharing::Private);
    assert_eq!(shared_row.sharing, carrick_vfs::ProcMapSharing::Shared);
    assert_eq!(
        (shared_row.read, shared_row.write, shared_row.execute),
        (true, false, false)
    );
    assert_eq!(shared_row.path, private_row.path);
    assert!(!shared_row.path.is_empty());
    // A writable shared mapping is never minted through this custody.
    assert_eq!(
        root.lock().mmap_private_file(
            Placement::Anywhere,
            PAGE,
            ReservationProtection::READ_WRITE,
            source,
            FileMapSharing::SharedReadOnly,
        ),
        Err(Refusal::Invalid)
    );
    // A shared file window (#1338) is the file's own pages: a writable node
    // that is FILE without PRIVATE, never SHARED_READ_ONLY.
    let window = {
        let mut root = root.lock();
        let decision = root
            .mmap_private_file(
                Placement::Anywhere,
                PAGE,
                ReservationProtection::READ_WRITE,
                source,
                FileMapSharing::Shared,
            )
            .unwrap();
        commit(&mut root, decision)
    };
    let flags = root.lock().mapping(window).unwrap().flags;
    assert!(flags.contains(ReservationNodeFlags::FILE));
    assert!(!flags.contains(ReservationNodeFlags::PRIVATE));
    assert!(!flags.contains(ReservationNodeFlags::SHARED_READ_ONLY));
    assert!(flags.contains(ReservationNodeFlags::SHARED_WINDOW));
}

/// The proc-executable description must use the same owner source custody as
/// HostFile. An eager copy here asks UserWrite to enter the mutation's own gate.
#[test]
fn admitted_proc_executable_private_mmap_avoids_its_own_gate() {
    use crate::dispatch::executable_authority::ExecSource;
    use carrick_el1_abi::{El1MmHandle, PortalOwnerWait, PortalWaitCause};
    use std::num::NonZeroU64;

    let mut dispatcher = SyscallDispatcher::new();
    let payload = vec![0x5a; PAGE as usize + 37];
    let source = ExecSource::shared(
        Arc::from(payload.clone()),
        carrick_vfs::fs_backend::fresh_file_object_id(),
        "/opt/carrick/el1-sched".into(),
        0o755,
        carrick_abi::NsUid::ROOT,
        carrick_abi::NsGid::ROOT,
    );
    dispatcher.set_executable_identity_with_source(
        "/opt/carrick/el1-sched",
        vec![],
        vec![],
        source,
    );
    let executable = dispatcher.proc.lock().current_executable.clone().unwrap();
    let fd = returned(dispatcher.fs_view().install_proc_executable_source(
        "/proc/self/exe",
        executable,
        0,
        &mut None,
    ));
    let root = Root::admit(&dispatcher);
    let mut memory = arena_memory();
    // SAFETY: the backend models this exact MM's already-held mutation gate.
    let wait = unsafe {
        PortalOwnerWait::from_owner(
            El1MmHandle::from_admitted_owner(
                NonZeroU64::new(1).unwrap(),
                root.mm,
                NonZeroU64::new(1).unwrap(),
            ),
            PortalWaitCause::Gate,
            15,
        )
    };
    memory.write_refusal.set(Some(wait));
    let address = LINUX_MMAP_BASE + 14 * PAGE;
    assert_eq!(
        host_mmap(
            &mut dispatcher,
            &mut memory,
            address,
            2 * PAGE,
            LINUX_PROT_READ | LINUX_PROT_WRITE,
            LINUX_MAP_PRIVATE | LINUX_MAP_FIXED,
            fd as i32,
        ),
        DispatchOutcome::Returned {
            value: address as i64
        }
    );
    assert_eq!(
        memory.write_calls.get(),
        0,
        "no owner copy under the closed gate"
    );
    // A mapping retains the selected object after the numeric fd closes.
    dispatcher
        .captured_file_table()
        .write_open_files(None)
        .remove(&(fd as i32));
    let mapping = root.lock().mapping(address).unwrap();
    let backing = mapping
        .host_backing
        .expect("proc executable has owner source");
    assert_eq!(
        dispatcher
            .mem_view()
            .read_host_backing(backing, PAGE as usize)
            .unwrap(),
        payload[..PAGE as usize]
    );
    let tail = dispatcher
        .mem_view()
        .read_host_backing(backing.advance(PAGE).unwrap(), PAGE as usize)
        .unwrap();
    assert_eq!(&tail[..37], &payload[PAGE as usize..]);
    assert!(tail[37..].iter().all(|byte| *byte == 0));
}

/// Eager population cannot use lazy owner custody yet. A refusal must keep
/// main's syscall errno rather than ending the carrier (#1133 review).
#[test]
fn admitted_private_host_file_populate_self_held_gate_is_not_fatal() {
    use carrick_el1_abi::{El1MmHandle, PortalOwnerWait, PortalWaitCause};
    use std::num::NonZeroU64;

    for extra_flags in [LinuxMmapFlags::POPULATE, LinuxMmapFlags::LOCKED] {
        let mut dispatcher = SyscallDispatcher::new();
        install_host_file_fd(&dispatcher, FILE_FD, b"file payload");
        let root = Root::admit(&dispatcher);
        let mut memory = arena_memory();
        let spaces = Box::new(carrick_sched_core::AddressSpaces::new());
        let index = spaces.publish_closed(root.mm.raw(), 0x1000, 0).unwrap();
        let excluded = spaces.raise_and_wait_for_editor(index, || {});
        let held = carrick_hal::el1_editor_exclusion::HeldEl1EditorExclusion::register(&excluded);
        // SAFETY: the scripted backend models this exact locally held gate.
        let wait = unsafe {
            PortalOwnerWait::from_owner(
                El1MmHandle::from_admitted_owner(
                    NonZeroU64::new(1).unwrap(),
                    root.mm,
                    NonZeroU64::new(1).unwrap(),
                ),
                PortalWaitCause::Gate,
                15,
            )
        };
        memory.write_refusal.set(Some(wait));
        let address = LINUX_MMAP_BASE + 14 * PAGE;
        let outcome = host_mmap(
            &mut dispatcher,
            &mut memory,
            address,
            PAGE,
            LINUX_PROT_READ | LINUX_PROT_WRITE,
            LINUX_MAP_PRIVATE | LINUX_MAP_FIXED | extra_flags.bits(),
            FILE_FD,
        );
        assert_eq!(
            outcome,
            DispatchOutcome::Errno {
                errno: LINUX_ENOMEM
            }
        );
        assert_eq!(memory.write_calls.get(), 1);
        assert_eq!(memory.write_bytes_total.get(), 0);
        assert!(dispatcher.mem().lock().dynamic_maps.is_empty());
        drop(held);
        spaces.lower(index);
    }
}

#[test]
fn admitted_private_file_mmap_keeps_partial_last_page_in_owner_root() {
    let mut dispatcher = SyscallDispatcher::new();
    let bytes = vec![0x5a; PAGE as usize + 1103];
    install_host_file_fd(&dispatcher, FILE_FD, &bytes);
    let root = Root::admit(&dispatcher);
    let mut memory = arena_memory();
    let file = returned(host_mmap(
        &mut dispatcher,
        &mut memory,
        0,
        2 * PAGE,
        LINUX_PROT_READ,
        LINUX_MAP_PRIVATE,
        FILE_FD,
    )) as u64;
    let mapping = root.lock().mapping(file + PAGE).unwrap();
    let source = mapping
        .host_backing
        .expect("partial last page lost its owner file source")
        .advance(file + PAGE - mapping.range.start())
        .unwrap();
    let tail = dispatcher
        .mem_view()
        .read_host_backing(source, PAGE as usize)
        .unwrap();
    assert_eq!(&tail[..1103], &bytes[PAGE as usize..]);
    assert!(tail[1103..].iter().all(|byte| *byte == 0));
}

#[test]
fn guest_fixed_anonymous_replacement_retires_stale_file_bus_range() {
    let mut dispatcher = SyscallDispatcher::new();
    install_host_file_fd(&dispatcher, FILE_FD, &[0x5a; PAGE as usize]);
    let root = Root::admit(&dispatcher);
    let mut memory = arena_memory();
    let file = returned(host_mmap(
        &mut dispatcher,
        &mut memory,
        0,
        3 * PAGE,
        LINUX_PROT_READ | LINUX_PROT_WRITE,
        LINUX_MAP_PRIVATE,
        FILE_FD,
    )) as u64;
    let replaced = file + PAGE;
    assert!(dispatcher.mmap_fault_is_sigbus(replaced));
    root.guest_mmap(
        Placement::Fixed(replaced),
        PAGE,
        ReservationProtection::READ_WRITE,
    )
    .unwrap();
    assert!(root.lock().mapping(replaced).unwrap().anonymous);
    assert!(root.owed().is_empty(), "this replacement retired no frame");
    assert!(
        dispatcher
            .with_resident_frame_grant_plan_for_test(replaced, 4 * PAGE, |plan| plan.root_owned())
            .is_some_and(|owned| owned),
        "old host residency must not veto the current owner grant"
    );
    assert!(
        dispatcher
            .with_resident_fault_plan_for_test(replaced, |plan| plan.prot())
            .is_some(),
        "the single-page first-touch path also belongs to the new owner"
    );
    assert!(
        !dispatcher.mmap_fault_is_sigbus(replaced),
        "owner replacement must supersede the host's stale EOF record"
    );
    assert!(
        dispatcher.mmap_fault_is_sigbus(replaced + PAGE),
        "the adjacent file EOF page still signals BUS"
    );
    // The same facts decide a ring fault the owner answered as the host's
    // page and first touch left unresolved: only the EOF page is SIGBUS, and a
    // page replaced since then is the ring's to decide again.
    use crate::dispatch::mem::fault::UnresolvedHostPage;
    assert_eq!(
        [replaced + PAGE, replaced].map(|page| dispatcher.unresolved_host_page(page)),
        [
            UnresolvedHostPage::PastEndOfFile,
            UnresolvedHostPage::Replaced
        ]
    );
}

#[test]
fn fixed_file_overlap_replaces_old_owner_source_offset() {
    let mut dispatcher = SyscallDispatcher::new();
    let bytes: Vec<u8> = (0..4 * PAGE as usize)
        .map(|index| (index / PAGE as usize) as u8 + 1)
        .collect();
    install_host_file_fd(&dispatcher, FILE_FD, &bytes);
    let root = Root::admit(&dispatcher);
    let mut memory = arena_memory();
    let first = returned(host_mmap(
        &mut dispatcher,
        &mut memory,
        0,
        3 * PAGE,
        LINUX_PROT_READ | carrick_abi::LINUX_PROT_EXEC,
        LINUX_MAP_PRIVATE,
        FILE_FD,
    )) as u64;
    let executable = root.lock().mapping(first + PAGE).unwrap();
    assert!(executable.host_backing.is_some());
    assert!(
        executable
            .protection
            .permits(ReservationProtection::from_bits(4).unwrap())
    );
    let replacement = first + 2 * PAGE;
    assert_eq!(
        returned(call(
            &mut dispatcher,
            &mut memory,
            SYS_MMAP,
            [
                replacement,
                2 * PAGE,
                LINUX_PROT_READ,
                LINUX_MAP_PRIVATE | LINUX_MAP_FIXED,
                FILE_FD as u64,
                PAGE,
            ],
        )) as u64,
        replacement,
    );
    let mapping = root.lock().mapping(replacement).unwrap();
    let source = mapping
        .host_backing
        .unwrap()
        .advance(replacement - mapping.range.start())
        .unwrap();
    assert_eq!(source.offset(), PAGE);
    assert_eq!(
        dispatcher
            .mem_view()
            .read_host_backing(source, PAGE as usize)
            .unwrap(),
        vec![2; PAGE as usize],
    );
}

#[test]
fn fixed_executable_file_replaces_owner_anonymous_reservation() {
    let mut dispatcher = SyscallDispatcher::new();
    let file_len = 0x1bd * PAGE + 0xf90;
    install_host_file_fd(&dispatcher, FILE_FD, &vec![0x5a; file_len as usize]);
    let root = Root::admit(&dispatcher);
    let mut memory = CountingMmapMemory::new(LINUX_MMAP_BASE, (file_len + 4 * PAGE) as usize);
    let reserve = returned(call(
        &mut dispatcher,
        &mut memory,
        SYS_MMAP,
        [
            0,
            file_len + 2 * PAGE,
            0,
            LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS,
            u64::MAX,
            0,
        ],
    )) as u64;
    let text = reserve + PAGE;
    assert_eq!(
        returned(host_mmap(
            &mut dispatcher,
            &mut memory,
            text,
            file_len,
            LINUX_PROT_READ | carrick_abi::LINUX_PROT_EXEC,
            LINUX_MAP_PRIVATE | LINUX_MAP_FIXED,
            FILE_FD,
        )) as u64,
        text,
    );
    let mapping = root.lock().mapping(text).unwrap();
    assert!(mapping.host_backing.is_some(), "fixed file lost its source");
    assert!(
        root.lock()
            .mapping(text + 0x9a * PAGE)
            .unwrap()
            .host_backing
            .is_some(),
        "fixed file lost its source in the interior"
    );
    assert_eq!(
        returned(call(
            &mut dispatcher,
            &mut memory,
            SYS_MMAP,
            [
                text + 0x1ad * PAGE,
                5 * PAGE,
                LINUX_PROT_READ | LINUX_PROT_WRITE,
                LINUX_MAP_PRIVATE | LINUX_MAP_FIXED,
                FILE_FD as u64,
                0x19d * PAGE,
            ],
        )) as u64,
        text + 0x1ad * PAGE,
    );
    assert!(
        root.lock()
            .mapping(text + 0x9a * PAGE)
            .unwrap()
            .host_backing
            .is_some(),
        "overlapping data segment retired the untouched text source"
    );
    assert!(
        root.lock()
            .mapping(text + file_len - 2)
            .unwrap()
            .host_backing
            .is_some(),
        "overlapping data segment retired the untouched final source page"
    );
    assert!(
        mapping
            .protection
            .permits(ReservationProtection::from_bits(4).unwrap()),
        "fixed executable file lost execute authority"
    );
}

#[test]
fn admitted_private_file_fork_has_no_host_source_projection() {
    let mut parent = SyscallDispatcher::new();
    install_host_file_fd(&parent, FILE_FD, &[0x5a; 2 * PAGE as usize]);
    let root = Root::admit(&parent);
    let mut memory = arena_memory();
    let file = returned(host_mmap(
        &mut parent,
        &mut memory,
        0,
        2 * PAGE,
        LINUX_PROT_READ | LINUX_PROT_WRITE,
        LINUX_MAP_PRIVATE,
        FILE_FD,
    )) as u64;
    let source = root.lock().mapping(file).unwrap().host_backing.unwrap();
    let mut child = fork_child(&parent);
    assert!(
        child.mem().lock().private_file_maps.is_empty(),
        "admitted fork clones host private_file_maps instead of inheriting owner HostBacking"
    );
    let child_root = root.publish_child(&child);
    assert_eq!(fork_commit(&parent, &child), Ok(El1Admission::Delegated));
    assert_eq!(
        child_root.lock().mapping(file).unwrap().host_backing,
        Some(source)
    );
    assert_eq!(
        child
            .mem_view()
            .read_host_backing(source, PAGE as usize)
            .unwrap(),
        vec![0x5a; PAGE as usize]
    );
    assert_eq!(
        returned(call(
            &mut child,
            &mut memory,
            SYS_MPROTECT,
            [file, PAGE, LINUX_PROT_READ, 0, 0, 0]
        )),
        0
    );
    assert_eq!(
        child_root.lock().mapping(file).unwrap().host_backing,
        Some(source)
    );
    let row = proc_row_at(&child, file).unwrap();
    assert!(row.read && !row.write);
    assert_eq!(
        root.lock().mapping(file).unwrap().protection,
        ReservationProtection::READ_WRITE
    );
    assert_eq!(
        returned(call(
            &mut child,
            &mut memory,
            SYS_MUNMAP,
            [file, 2 * PAGE, 0, 0, 0, 0]
        )),
        0
    );
    assert!(child_root.lock().mapping(file).is_none());
    assert!(proc_row_at(&child, file).is_none());
    assert!(
        !child
            .mem_view()
            .retains_host_backing(source.handle(), source.generation())
    );
    assert!(
        parent
            .mem_view()
            .retains_host_backing(source.handle(), source.generation())
    );
    assert_eq!(
        parent
            .mem_view()
            .read_host_backing(source, PAGE as usize)
            .unwrap(),
        vec![0x5a; PAGE as usize]
    );
}

#[test]
fn delegated_rlimit_as_counts_every_mapping_exactly_once() {
    let mut dispatcher = SyscallDispatcher::new();
    install_host_file_fd(&dispatcher, FILE_FD, &[0x5a; 2 * PAGE as usize]);
    let mut memory = arena_memory();
    // A host-owned file mapping made before admission: an opaque root node.
    let file = returned(host_mmap(
        &mut dispatcher,
        &mut memory,
        0,
        2 * PAGE,
        LINUX_PROT_READ,
        LINUX_MAP_PRIVATE,
        FILE_FD,
    )) as u64;
    let root = Root::admit(&dispatcher);
    assert!(root.lock().mapping(file).is_some_and(|m| !m.anonymous));

    let context = dispatcher.capture_one_task_context().unwrap();
    let committed = committed_va_bytes(&dispatcher.mem().lock());
    context
        .task()
        .replace_rlimit(carrick_abi::LinuxResource::As, |_| {
            Ok::<_, std::convert::Infallible>(carrick_abi::LinuxRlimit::new(
                committed + PAGE,
                LINUX_RLIM_INFINITY,
            ))
        })
        .expect("set RLIMIT_AS");

    let heap = dispatcher.mem().lock().layout.heap_base;
    let mut heap_memory = CountingMmapMemory::new(heap, (4 * PAGE) as usize);
    assert_eq!(
        returned(call(
            &mut dispatcher,
            &mut heap_memory,
            SYS_BRK,
            [heap + PAGE, 0, 0, 0, 0, 0],
        )) as u64,
        heap + PAGE,
        "one page of headroom: the file mapping must not be charged twice"
    );
    assert_eq!(
        root.guest_mmap(Placement::Anywhere, PAGE, ReservationProtection::READ_WRITE),
        Err(Refusal::Limit),
        "the root then has no headroom left"
    );
    assert_eq!(
        host_mmap(
            &mut dispatcher,
            &mut memory,
            0,
            PAGE,
            LINUX_PROT_READ | LINUX_PROT_WRITE,
            LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS,
            -1,
        ),
        DispatchOutcome::errno(LINUX_ENOMEM)
    );
}

/// Fork preparation (before the child's root is published): the child's
/// host-setup twin holds the parent root's rows as its own host facts.
#[test]
fn admitted_fork_pending_child_contains_no_host_projection() {
    let dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    let first = root
        .guest_mmap(
            Placement::Anywhere,
            2 * PAGE,
            ReservationProtection::READ_WRITE,
        )
        .unwrap();
    let child_mm = crate::kernel::MmId::from_registry_allocation(
        std::num::NonZeroU64::new(root.mm.raw() + 1).unwrap(),
    );
    let child = dispatcher.mm_authority().fork_private(child_mm);
    let child_mem = child.lock();
    assert!(child_mem.host_arena().unwrap().fork_seed.is_some());
    assert!(
        child_mem.semantic_vmas.find(first).is_none(),
        "pending fork must inherit owner receipt rather than host projected rows"
    );
    assert!(child_mem.private_file_maps.is_empty());
    assert!(root.lock().mapping(first).is_some());
}

// S1d: every host reader of placement on a delegated MM answers from the
// root, merged with the host's opaque rows. Each test runs one sequence on a
// host-setup MM (every edit a host syscall) and on a delegated MM (the
// root-owned edits made by the guest venue) and compares the reader.

impl Root {
    /// What guest EL1 does for `munmap` of anonymous memory on its own venue.
    fn guest_munmap(&self, start: u64, len: u64) {
        let mut root = self.lock();
        let decision = root
            .munmap(ReservationRange::new(start, start + len).unwrap())
            .unwrap();
        commit(&mut root, decision);
    }
}

fn reservation_prot(prot: u64) -> ReservationProtection {
    ReservationProtection::from_bits(prot).unwrap()
}

/// One sequence, two MMs: `host` is in host setup, `delegated` has an
/// admitted root.
struct Twin {
    host: SyscallDispatcher,
    host_memory: CountingMmapMemory,
    delegated: SyscallDispatcher,
    delegated_memory: CountingMmapMemory,
    root: Root,
}

impl Twin {
    fn new() -> Self {
        let host = SyscallDispatcher::new();
        let delegated = SyscallDispatcher::new();
        let root = Root::admit(&delegated);
        for dispatcher in [&host, &delegated] {
            install_host_file_fd(dispatcher, FILE_FD, &[0x5a; PAGE as usize]);
        }
        Self {
            host,
            host_memory: arena_memory(),
            delegated,
            delegated_memory: arena_memory(),
            root,
        }
    }

    fn both(&mut self, mut step: impl FnMut(&mut SyscallDispatcher, &mut CountingMmapMemory)) {
        step(&mut self.host, &mut self.host_memory);
        step(&mut self.delegated, &mut self.delegated_memory);
    }

    /// Anonymous private memory at `address`: a host `mmap(MAP_FIXED)` on
    /// the host-setup MM, a guest-venue root edit on the delegated MM.
    fn anonymous(&mut self, address: u64, len: u64, prot: u64) {
        assert_eq!(
            returned(host_mmap(
                &mut self.host,
                &mut self.host_memory,
                address,
                len,
                prot,
                LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS | LINUX_MAP_FIXED,
                -1,
            )) as u64,
            address
        );
        assert_eq!(
            self.root
                .guest_mmap(Placement::Fixed(address), len, reservation_prot(prot)),
            Ok(address)
        );
    }

    /// Host-venue anonymous `mmap(MAP_FIXED)` on both MMs.
    fn host_anonymous(&mut self, address: u64, len: u64, prot: u64) {
        self.both(|dispatcher, memory| {
            assert_eq!(
                returned(host_mmap(
                    dispatcher,
                    memory,
                    address,
                    len,
                    prot,
                    LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS | LINUX_MAP_FIXED,
                    -1,
                )) as u64,
                address
            );
        });
    }

    /// A host private file mapping at `address` on both MMs.
    fn file(&mut self, address: u64) {
        self.both(|dispatcher, memory| {
            assert_eq!(
                returned(host_mmap(
                    dispatcher,
                    memory,
                    address,
                    PAGE,
                    LINUX_PROT_READ,
                    LINUX_MAP_PRIVATE | LINUX_MAP_FIXED,
                    FILE_FD,
                )) as u64,
                address
            );
        });
    }

    fn mprotect(&mut self, address: u64, len: u64, prot: u64) {
        assert_eq!(
            returned(call(
                &mut self.host,
                &mut self.host_memory,
                SYS_MPROTECT,
                [address, len, prot, 0, 0, 0],
            )),
            0
        );
        self.root
            .guest_mprotect(address, len, reservation_prot(prot));
    }

    fn host_mprotect(&mut self, address: u64, len: u64, prot: u64) {
        self.both(|dispatcher, memory| {
            assert_eq!(
                returned(call(
                    dispatcher,
                    memory,
                    SYS_MPROTECT,
                    [address, len, prot, 0, 0, 0],
                )),
                0
            );
        });
    }

    fn munmap(&mut self, address: u64, len: u64) {
        assert_eq!(
            returned(call(
                &mut self.host,
                &mut self.host_memory,
                SYS_MUNMAP,
                [address, len, 0, 0, 0, 0],
            )),
            0
        );
        self.root.guest_munmap(address, len);
    }

    /// The first touch of `page` on both MMs, through the host fault path.
    fn touch(&mut self, page: u64) {
        self.both(|dispatcher, _| {
            dispatcher.with_resident_fault_plan_for_test(page, |plan| {
                dispatcher.commit_resident_fault(plan)
            });
        });
    }

    /// Assert `reader` answers the same on both MMs.
    fn same<T: PartialEq + std::fmt::Debug>(
        &self,
        what: &str,
        reader: impl Fn(&SyscallDispatcher, &CountingMmapMemory) -> T,
    ) {
        assert_eq!(
            reader(&self.delegated, &self.delegated_memory),
            reader(&self.host, &self.host_memory),
            "{what}: the delegated MM (left) must answer as the host-setup MM (right)"
        );
    }
}

/// Every fault-planning answer for `pages`: the trap classifier, the
/// first-touch plan and whether a bulk frame grant covers the page, at
/// which protection. The grant's extent is not compared: a root's grant
/// also stocks its holes (`delegated_first_touch_stock_*`).
type FaultAnswer = (bool, Option<u64>, Option<u64>);

fn fault_answers(dispatcher: &SyscallDispatcher, pages: &[u64]) -> Vec<FaultAnswer> {
    pages
        .iter()
        .map(|&page| {
            (
                dispatcher.fault_requires_mm_mutation(page),
                dispatcher.with_resident_fault_plan_for_test(page, |plan| plan.prot()),
                dispatcher.with_resident_frame_grant_plan_for_test(page, 4 * PAGE, |plan| {
                    assert!(plan.start() <= page && page < plan.start() + plan.len());
                    plan.prot()
                }),
            )
        })
        .collect()
}

fn mincore(
    dispatcher: &SyscallDispatcher,
    memory: &CountingMmapMemory,
    address: u64,
    pages: u64,
) -> Option<Vec<u8>> {
    dispatcher.mincore_residency_vector(memory, address, pages, PAGE)
}

const RW: u64 = LINUX_PROT_READ | LINUX_PROT_WRITE;

#[test]
fn delegated_fault_on_a_root_owned_page_is_planned_from_the_root() {
    let mut twin = Twin::new();
    let base = LINUX_MMAP_BASE + 4 * PAGE;
    twin.anonymous(base, 2 * PAGE, RW);
    twin.file(base + 2 * PAGE);
    let pages = [base, base + PAGE, base + 2 * PAGE, base + 3 * PAGE];
    let answers = |twin: &Twin, what: &str| {
        twin.same(what, |dispatcher, _| fault_answers(dispatcher, &pages));
    };
    answers(&twin, "a fresh root-owned mapping beside a file mapping");
    assert!(
        twin.delegated.fault_requires_mm_mutation(base),
        "a root-owned page's first touch is the host's to serve"
    );

    twin.mprotect(base + PAGE, PAGE, LINUX_PROT_READ);
    answers(&twin, "after an mprotect of one root-owned page");

    twin.touch(base + PAGE);
    answers(&twin, "after the first touch of the read-only page");

    twin.munmap(base, PAGE);
    answers(&twin, "after an munmap of a root-owned page");
}

/// A fault classifier runs before editor exclusion. Contention is admission
/// to the mutation route, not a policy answer or a wait on the guest editor.
#[test]
fn delegated_fault_classifier_routes_busy_root_to_mutation_without_waiting() {
    let mut twin = Twin::new();
    let base = LINUX_MMAP_BASE + 4 * PAGE;
    twin.anonymous(base, 2 * PAGE, RW);
    let Twin {
        delegated, root, ..
    } = &twin;
    // EL1 on slot 9 holds the root while its vCPU is in the run loop.
    const SLOT: u32 = 9;
    let slot = root.carrier.slot(root.mm).unwrap();
    let held = root.carrier.table.lock_el1(slot, root.mm, SLOT).unwrap();
    assert!(
        delegated.fault_requires_mm_mutation(base),
        "a busy owner must reach the exact-MM mutation authority"
    );
    let hole = base + 8 * PAGE;
    assert!(delegated.fault_requires_mm_mutation(hole));
    drop(held);
    assert!(delegated.fault_requires_mm_mutation(base));
    assert!(
        !delegated.fault_requires_mm_mutation(hole),
        "contention cannot invent a mapping after exact owner access resumes"
    );
}

#[test]
fn delegated_host_venue_arming_follows_guest_venue_edits() {
    let mut twin = Twin::new();
    let base = LINUX_MMAP_BASE + 4 * PAGE;
    // Host venue: the host armed first touch at read-write.
    twin.host_anonymous(base, 2 * PAGE, RW);
    let pages = [base, base + PAGE, base + 2 * PAGE];
    twin.same("host-venue mapping", |d, _| fault_answers(d, &pages));
    // The guest venue then narrows and retires it without the host.
    twin.mprotect(base, PAGE, LINUX_PROT_READ);
    twin.same("after a guest-venue mprotect", |d, _| {
        fault_answers(d, &pages)
    });
    twin.munmap(base + PAGE, PAGE);
    twin.same("after a guest-venue munmap", |d, _| {
        fault_answers(d, &pages)
    });
}

#[test]
fn delegated_mincore_across_root_and_file_mappings_reads_the_root() {
    let mut twin = Twin::new();
    let base = LINUX_MMAP_BASE + 4 * PAGE;
    twin.anonymous(base, 2 * PAGE, RW);
    twin.file(base + 2 * PAGE);
    twin.same(
        "untouched anonymous pages beside a loaded file page",
        |d, m| mincore(d, m, base, 3),
    );
    assert_eq!(
        mincore(&twin.delegated, &twin.delegated_memory, base, 3),
        Some(vec![0, 0, 1])
    );
    twin.touch(base + PAGE);
    twin.same("after the first touch of one anonymous page", |d, m| {
        mincore(d, m, base, 3)
    });
}

#[test]
fn delegated_remap_after_a_guest_venue_munmap_starts_fresh() {
    let mut twin = Twin::new();
    let base = LINUX_MMAP_BASE + 4 * PAGE;
    twin.host_anonymous(base, 2 * PAGE, RW);
    twin.touch(base);
    twin.same("touched page", |d, m| mincore(d, m, base, 2));
    // The guest venue retires the mapping; the host never saw it go.
    twin.munmap(base, 2 * PAGE);
    // A new (hinted, not MAP_FIXED) mapping at the same address holds none of
    // the old pages.
    twin.both(|dispatcher, memory| {
        assert_eq!(
            returned(host_mmap(
                dispatcher,
                memory,
                base,
                2 * PAGE,
                RW,
                LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS,
                -1,
            )) as u64,
            base
        );
    });
    twin.same("a fresh mapping over retired pages", |d, m| {
        mincore(d, m, base, 2)
    });
    twin.same("its first touch", |d, _| {
        fault_answers(d, &[base, base + PAGE])
    });
}

#[test]
fn delegated_demotion_hands_first_touch_to_the_host() {
    const SYS_MADVISE: u64 = 233;
    const MADV_DONTFORK: u64 = 10;
    let mut twin = Twin::new();
    let base = LINUX_MMAP_BASE + 4 * PAGE;
    twin.anonymous(base, 2 * PAGE, RW);
    twin.touch(base);
    // A policy edit the root cannot express makes the rows host-owned.
    twin.both(|dispatcher, memory| {
        assert_eq!(
            returned(call(
                dispatcher,
                memory,
                SYS_MADVISE,
                [base, 2 * PAGE, MADV_DONTFORK, 0, 0, 0],
            )),
            0
        );
    });
    twin.same("first touch of demoted pages", |d, _| {
        fault_answers(d, &[base, base + PAGE])
    });
    twin.same("mincore of demoted pages", |d, m| mincore(d, m, base, 2));
}

#[test]
fn delegated_host_mprotect_keeps_untouched_root_pages_observable() {
    let mut twin = Twin::new();
    let base = LINUX_MMAP_BASE + 4 * PAGE;
    twin.anonymous(base, 2 * PAGE, RW);
    twin.touch(base);
    twin.both(|_, memory| memory.protect_log.borrow_mut().clear());
    // The owner-aware backend preserves untouched hidden leaves. The legacy
    // backend publishes then re-arms them; both must preserve first touch.
    twin.host_mprotect(base, 2 * PAGE, LINUX_PROT_READ);
    assert_eq!(
        *twin.delegated_memory.owner_protect_log.borrow(),
        vec![(base, (2 * PAGE) as usize, LINUX_PROT_READ)]
    );
    assert!(twin.delegated_memory.protect_log.borrow().is_empty());
    assert!(twin.host_memory.owner_protect_log.borrow().is_empty());
    assert_eq!(
        *twin.host_memory.protect_log.borrow(),
        vec![
            (base, (2 * PAGE) as usize, LINUX_PROT_READ),
            (base + PAGE, PAGE as usize, 0),
        ]
    );
    twin.same("first touch after the mprotect", |d, _| {
        fault_answers(d, &[base, base + PAGE])
    });
}

#[test]
fn delegated_stack_growth_stops_at_a_root_owned_mapping() {
    let mut twin = Twin::new();
    let stack = LINUX_MMAP_BASE + 16 * PAGE;
    twin.both(|dispatcher, memory| {
        assert_eq!(
            returned(host_mmap(
                dispatcher,
                memory,
                stack,
                PAGE,
                RW,
                LINUX_MAP_PRIVATE
                    | LINUX_MAP_ANONYMOUS
                    | LINUX_MAP_FIXED
                    | carrick_abi::LINUX_MAP_GROWSDOWN,
                -1,
            )) as u64,
            stack
        );
    });
    // A root-owned mapping inside the stack's growth window.
    twin.anonymous(stack - 4 * PAGE, PAGE, RW);
    for page in [stack - PAGE, stack - 6 * PAGE] {
        twin.same("the grow-down plan", |d, _| {
            d.with_mmap_growdown_fault_plan_for_test(page, |plan| (plan.start(), plan.len()))
        });
    }
    assert_eq!(
        twin.delegated
            .with_mmap_growdown_fault_plan_for_test(stack - 6 * PAGE, |plan| plan.start()),
        None,
        "the stack cannot grow over a root-owned mapping"
    );
}

#[test]
fn delegated_exec_leaves_no_root_row_in_the_new_image() {
    let mut twin = Twin::new();
    let base = LINUX_MMAP_BASE + 4 * PAGE;
    twin.anonymous(base, 2 * PAGE, RW);
    twin.file(base + 2 * PAGE);
    twin.touch(base);
    for (index, dispatcher) in [&twin.host, &twin.delegated].into_iter().enumerate() {
        let replacement = crate::kernel::MmId::from_registry_allocation(
            std::num::NonZeroU64::new(dispatcher.mm_authority().mm_id.raw() + 100 + index as u64)
                .unwrap(),
        );
        dispatcher
            .publish_exec_image_state(replacement, Vec::new(), Vec::new(), Vec::new(), Vec::new())
            .commit();
        assert!(dispatcher.mem().lock().delegated_root().is_none());
    }
    let pages = [base, base + PAGE, base + 2 * PAGE];
    twin.same("fault planning in the new image", |d, _| {
        fault_answers(d, &pages)
    });
    twin.same("/proc/self/maps of the new image", |d, _| proc_rows(d));
    twin.same("placement in the new image", |d, _| {
        d.mem_view()
            .next_mmap_address(
                0,
                PAGE,
                RW,
                LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS,
                MmapGrantCongruence::Any,
                true,
                UserVaCeiling::for_abi(carrick_abi::LinuxGuestAbi::Aarch64),
            )
            .unwrap()
    });
}

// ---------------------------------------------------------------------------
// S1c: mremap, madvise and mlock of root-owned anonymous memory stay in the
// root; /proc merges the root projection with host rows exactly once.
// ---------------------------------------------------------------------------

const SYS_MREMAP: u64 = 216;
const SYS_MSYNC: u64 = 227;
const SYS_MLOCK: u64 = 228;
const SYS_MUNLOCK: u64 = 229;
const SYS_MLOCKALL: u64 = 230;
const SYS_MUNLOCKALL: u64 = 231;
const SYS_MADVISE: u64 = 233;
const MREMAP_MAYMOVE: u64 = 1;
const MREMAP_FIXED: u64 = 2;
const MREMAP_DONTUNMAP: u64 = 4;
const MCL_CURRENT: u64 = 1;
const MS_INVALIDATE: u64 = 2;
const ANON: u64 = LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS;

impl Root {
    /// The committed Linux mapping at `address` (adjacent nodes of one
    /// mapping, whatever their incarnations): (start, end, anonymous, flags).
    fn node(&self, address: u64) -> Option<(u64, u64, bool, u32)> {
        let mut found = None;
        self.lock()
            .observe_mappings(&mut |mapping| {
                if mapping.range.start() <= address && address < mapping.range.end() {
                    found = Some((
                        mapping.range.start(),
                        mapping.range.end(),
                        mapping.anonymous,
                        mapping.flags.bits(),
                    ));
                }
            })
            .unwrap();
        found
    }
}

fn mremap(
    dispatcher: &mut SyscallDispatcher,
    memory: &mut CountingMmapMemory,
    args: [u64; 5],
) -> DispatchOutcome {
    call(
        dispatcher,
        memory,
        SYS_MREMAP,
        [args[0], args[1], args[2], args[3], args[4], 0],
    )
}

fn anon_mmap(
    dispatcher: &mut SyscallDispatcher,
    memory: &mut CountingMmapMemory,
    address: u64,
    len: u64,
) -> u64 {
    returned(host_mmap(dispatcher, memory, address, len, RW, ANON, -1)) as u64
}

/// No private anonymous row is host-owned for `[start, end)`.
fn host_owns_no_anonymous_row(dispatcher: &SyscallDispatcher, start: u64, end: u64) -> bool {
    let authority = dispatcher.mem();
    let mem = authority.lock();
    !mem.semantic_vmas
        .iter()
        .any(|vma| vma.start < end && start < vma.end && vma.provenance.is_private_anonymous())
        && !mem
            .dynamic_maps
            .iter()
            .any(|row| row.start < end && start < row.end)
}

fn locked_memory(dispatcher: &SyscallDispatcher) -> Vec<(u64, u64)> {
    let context = dispatcher.capture_one_task_context().unwrap();
    dispatcher
        .synthetic_proc_context(&context)
        .unwrap()
        .locked_memory
        .iter()
        .map(|range| (range.start().raw(), range.end().raw()))
        .collect()
}

const ANON_FLAGS: u32 = carrick_el1_abi::ReservationNodeFlags::ANONYMOUS_PRIVATE.bits();
const LOCKED: u32 = carrick_el1_abi::ReservationNodeFlags::LOCKED.bits();
const DONTFORK: u32 = carrick_el1_abi::ReservationNodeFlags::DONTFORK.bits();

#[test]
fn delegated_mremap_shapes_stay_root_owned() {
    let mut dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    let mut memory = arena_memory();
    let a = anon_mmap(&mut dispatcher, &mut memory, 0, 4 * PAGE);
    memory.write_bytes(a, b"root").unwrap();

    // Shrink retires the tail in the root.
    assert_eq!(
        returned(mremap(
            &mut dispatcher,
            &mut memory,
            [a, 4 * PAGE, 2 * PAGE, 0, 0]
        )) as u64,
        a
    );
    assert_eq!(root.node(a), Some((a, a + 2 * PAGE, true, ANON_FLAGS)));
    assert_eq!(root.node(a + 2 * PAGE), None);
    // In-place growth into the freed hole extends the root node.
    assert_eq!(
        returned(mremap(
            &mut dispatcher,
            &mut memory,
            [a, 2 * PAGE, 3 * PAGE, 0, 0]
        )) as u64,
        a
    );
    assert_eq!(root.node(a), Some((a, a + 3 * PAGE, true, ANON_FLAGS)));
    // A MAYMOVE move relocates the root node with its contents. (The
    // blocker is read-only so it stays a separate mapping.)
    let blocker = root
        .guest_mmap(Placement::Fixed(a + 3 * PAGE), PAGE, READ)
        .unwrap();
    assert_eq!(blocker, a + 3 * PAGE);
    let moved = returned(mremap(
        &mut dispatcher,
        &mut memory,
        [a, 3 * PAGE, 5 * PAGE, MREMAP_MAYMOVE, 0],
    )) as u64;
    assert_ne!(moved, a);
    assert_eq!(memory.read_bytes(moved, 4).unwrap(), b"root");
    assert_eq!(root.node(a), None);
    assert_eq!(
        root.node(moved),
        Some((moved, moved + 5 * PAGE, true, ANON_FLAGS))
    );
    // MREMAP_FIXED to a named destination.
    let fixed = returned(mremap(
        &mut dispatcher,
        &mut memory,
        [moved, PAGE, PAGE, MREMAP_MAYMOVE | MREMAP_FIXED, a],
    )) as u64;
    assert_eq!(fixed, a);
    assert_eq!(memory.read_bytes(a, 4).unwrap(), b"root");
    assert_eq!(root.node(a), Some((a, a + PAGE, true, ANON_FLAGS)));
    assert_eq!(root.node(moved), None);
    assert_eq!(
        root.node(moved + PAGE),
        Some((moved + PAGE, moved + 5 * PAGE, true, ANON_FLAGS))
    );
    // MREMAP_DONTUNMAP keeps the source (zeroed) and adds a destination.
    let kept = returned(mremap(
        &mut dispatcher,
        &mut memory,
        [a, PAGE, PAGE, MREMAP_MAYMOVE | MREMAP_DONTUNMAP, 0],
    )) as u64;
    assert_ne!(kept, a);
    assert_eq!(memory.read_bytes(kept, 4).unwrap(), b"root");
    assert_eq!(memory.read_bytes(a, 4).unwrap(), [0; 4]);
    // Both stay root mappings (they may coalesce when placed adjacent).
    assert_eq!(root.node(a).map(|node| (node.0, node.2)), Some((a, true)));
    assert_eq!(root.node(kept).map(|node| node.2), Some(true));
    assert!(
        host_owns_no_anonymous_row(&dispatcher, LINUX_MMAP_BASE, LINUX_MMAP_BASE + 32 * PAGE),
        "mremap demoted root rows into host rows"
    );
}

/// mremap(2) shrinks before it asks for one mapping (#3171, the native
/// oracle on #3165): a shrink whose old range spans mappings of different
/// protections and a hole returns `old_address` and retires the whole tail;
/// a same-size call across them returns `old_address` unchanged; only an
/// unmapped `old_address` is EFAULT, before any effect.
#[test]
fn delegated_mremap_shrink_spans_mappings_and_holes_as_linux() {
    let mut dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    let mut memory = arena_memory();
    let a = anon_mmap(&mut dispatcher, &mut memory, 0, 6 * PAGE);
    memory.write_bytes(a, b"root").unwrap();
    // [a, a+2) RW, [a+2, a+3) R, [a+3, a+4) RW, [a+4, a+5) hole, [a+5, a+6) RW.
    let protect = call(
        &mut dispatcher,
        &mut memory,
        SYS_MPROTECT,
        [a + 2 * PAGE, PAGE, 1, 0, 0, 0],
    );
    assert_eq!(returned(protect), 0);
    let unmap = call(
        &mut dispatcher,
        &mut memory,
        SYS_MUNMAP,
        [a + 4 * PAGE, PAGE, 0, 0, 0, 0],
    );
    assert_eq!(returned(unmap), 0);

    // An unmapped `old_address` is EFAULT and retires nothing.
    assert_eq!(
        mremap(
            &mut dispatcher,
            &mut memory,
            [a + 4 * PAGE, 2 * PAGE, PAGE, 0, 0]
        ),
        DispatchOutcome::errno(LINUX_EFAULT)
    );
    assert_eq!(
        root.node(a + 5 * PAGE),
        Some((a + 5 * PAGE, a + 6 * PAGE, true, ANON_FLAGS))
    );
    // Same size across two mappings: `old_address`, no effect.
    assert_eq!(
        returned(mremap(
            &mut dispatcher,
            &mut memory,
            [a, 4 * PAGE, 4 * PAGE, 0, 0]
        )) as u64,
        a
    );
    assert_eq!(
        root.node(a + 2 * PAGE).map(|node| (node.0, node.1)),
        Some((a + 2 * PAGE, a + 3 * PAGE))
    );
    // Growth across two mappings stays EFAULT.
    assert_eq!(
        mremap(
            &mut dispatcher,
            &mut memory,
            [a, 4 * PAGE, 8 * PAGE, MREMAP_MAYMOVE, 0]
        ),
        DispatchOutcome::errno(LINUX_EFAULT)
    );
    // The shrink retires every mapping and hole in the tail.
    assert_eq!(
        returned(mremap(
            &mut dispatcher,
            &mut memory,
            [a, 6 * PAGE, PAGE, 0, 0]
        )) as u64,
        a
    );
    assert_eq!(root.node(a), Some((a, a + PAGE, true, ANON_FLAGS)));
    for page in 1..6 {
        assert_eq!(root.node(a + page * PAGE), None, "page {page} retired");
    }
    assert_eq!(memory.read_bytes(a, 4).unwrap(), b"root");

    // A host-owned (shared) file mapping in the tail is retired with it,
    // as munmap retires it, and the root keeps its anonymous head.
    install_host_file_fd(&dispatcher, FILE_FD, &[0x5a; PAGE as usize]);
    let b = anon_mmap(&mut dispatcher, &mut memory, 0, 3 * PAGE);
    let unmap = call(
        &mut dispatcher,
        &mut memory,
        SYS_MUNMAP,
        [b + 2 * PAGE, PAGE, 0, 0, 0, 0],
    );
    assert_eq!(returned(unmap), 0);
    let file = returned(host_mmap(
        &mut dispatcher,
        &mut memory,
        b + 2 * PAGE,
        PAGE,
        LINUX_PROT_READ,
        LINUX_MAP_SHARED | LINUX_MAP_FIXED,
        FILE_FD,
    )) as u64;
    assert_eq!(file, b + 2 * PAGE);
    assert!(proc_row_at(&dispatcher, file).is_some());
    assert!(
        root.node(file).is_none_or(|node| !node.2),
        "the shared file row is not the root's anonymous memory"
    );
    assert_eq!(
        returned(mremap(
            &mut dispatcher,
            &mut memory,
            [b, 3 * PAGE, PAGE, 0, 0]
        )) as u64,
        b
    );
    // (The head may coalesce with the first shape's surviving row.)
    assert_eq!(
        root.node(b).map(|node| (node.1, node.2)),
        Some((b + PAGE, true))
    );
    assert_eq!(root.node(b + PAGE), None);
    assert_eq!(root.node(file), None);
    assert!(
        proc_row_at(&dispatcher, file).is_none(),
        "the file mapping is retired"
    );
    assert!(host_owns_no_anonymous_row(&dispatcher, b, b + 3 * PAGE));
}

#[test]
fn delegated_mremap_growth_stops_at_an_adjacent_host_file_mapping() {
    // Two mappings: a root anonymous page and, right after a one-page
    // hole, a host-owned file mapping. mremap(2): growth that would reach
    // the file mapping fails in place (ENOMEM) and moves with MAYMOVE;
    // growth that fits the hole succeeds in place.
    for delegated in [false, true] {
        let mut dispatcher = SyscallDispatcher::new();
        let root = delegated.then(|| Root::admit(&dispatcher));
        install_host_file_fd(&dispatcher, FILE_FD, &[0x5a; PAGE as usize]);
        let mut memory = arena_memory();
        let a = anon_mmap(&mut dispatcher, &mut memory, 0, PAGE);
        let file = returned(host_mmap(
            &mut dispatcher,
            &mut memory,
            a + 2 * PAGE,
            PAGE,
            LINUX_PROT_READ,
            LINUX_MAP_PRIVATE | LINUX_MAP_FIXED,
            FILE_FD,
        )) as u64;
        assert_eq!(file, a + 2 * PAGE);
        assert_eq!(
            mremap(&mut dispatcher, &mut memory, [a, PAGE, 3 * PAGE, 0, 0]),
            DispatchOutcome::errno(LINUX_ENOMEM),
            "delegated={delegated}: the file mapping is in the way"
        );
        let Some(root) = root else {
            // Host setup grows only at its bump cursor, so this hole below
            // the cursor answers ENOMEM there although nothing is in the
            // way: a host-setup divergence from mremap(2), recorded here
            // rather than asserted.
            continue;
        };
        assert_eq!(
            mremap(&mut dispatcher, &mut memory, [a, PAGE, 2 * PAGE, 0, 0]),
            DispatchOutcome::Returned { value: a as i64 },
            "the hole fits exactly"
        );
        let moved = returned(mremap(
            &mut dispatcher,
            &mut memory,
            [a, 2 * PAGE, 3 * PAGE, MREMAP_MAYMOVE, 0],
        )) as u64;
        assert!(
            moved + 3 * PAGE <= file || file + PAGE <= moved,
            "delegated={delegated}: the move must not overlap the file mapping"
        );
        let file_row = proc_row_at(&dispatcher, file).expect("the file mapping survives");
        assert_eq!((file_row.start, file_row.end), (file, file + PAGE));
        assert_eq!(root.node(moved).map(|node| node.2), Some(true));
        assert!(root.node(file).is_some_and(|node| !node.2));
        assert!(host_owns_no_anonymous_row(
            &dispatcher,
            moved,
            moved + 3 * PAGE
        ));
        // MREMAP_FIXED onto the file mapping discards it (like MAP_FIXED):
        // the destination becomes the root's anonymous mapping, once.
        memory.write_bytes(moved, b"move").unwrap();
        assert_eq!(
            mremap(
                &mut dispatcher,
                &mut memory,
                [moved, PAGE, PAGE, MREMAP_MAYMOVE | MREMAP_FIXED, file],
            ),
            DispatchOutcome::Returned { value: file as i64 }
        );
        assert_eq!(memory.read_bytes(file, 4).unwrap(), b"move");
        assert_eq!(root.node(file), Some((file, file + PAGE, true, ANON_FLAGS)));
        let row = proc_row_at(&dispatcher, file).unwrap();
        assert!(row.write && row.path.is_empty(), "{row:?}");
        assert!(host_owns_no_anonymous_row(&dispatcher, file, file + PAGE));
        assert_rows_ordered_and_disjoint(&dispatcher);
    }
}

/// The attributes (r, w, x, path) of the /proc row covering one page.
type ProcPage = Option<(bool, bool, bool, String)>;

/// Every page of the arena window: the attributes of the /proc row covering
/// it, if any.
fn proc_pages(dispatcher: &SyscallDispatcher, base: u64, pages: u64) -> Vec<ProcPage> {
    let rows = proc_rows(dispatcher);
    (0..pages)
        .map(|page| {
            let address = base + page * PAGE;
            rows.iter()
                .find(|row| row.start <= address && address < row.end)
                .map(|row| (row.read, row.write, row.execute, row.path.clone()))
        })
        .collect()
}

fn assert_rows_ordered_and_disjoint(dispatcher: &SyscallDispatcher) {
    let rows = proc_rows(dispatcher);
    for pair in rows.windows(2) {
        assert!(
            pair[0].end <= pair[1].start,
            "overlapping /proc rows {:?} and {:?}",
            pair[0],
            pair[1]
        );
    }
}

#[test]
fn delegated_mremap_madvise_mlock_sequence_matches_a_host_setup_mm() {
    fn run(delegated: bool) -> (Vec<DispatchOutcome>, Vec<ProcPage>) {
        let mut dispatcher = SyscallDispatcher::new();
        let _root = delegated.then(|| Root::admit(&dispatcher));
        install_host_file_fd(&dispatcher, FILE_FD, &[0x5a; PAGE as usize]);
        let mut memory = arena_memory();
        let a = anon_mmap(&mut dispatcher, &mut memory, 0, 4 * PAGE);
        let file = a + 4 * PAGE;
        returned(host_mmap(
            &mut dispatcher,
            &mut memory,
            file,
            PAGE,
            LINUX_PROT_READ,
            LINUX_MAP_PRIVATE | LINUX_MAP_FIXED,
            FILE_FD,
        ));
        memory.write_bytes(a, b"data").unwrap();
        let mut outcomes = vec![
            // mremap validation shapes, in the served path's precedence.
            mremap(&mut dispatcher, &mut memory, [a, PAGE, 0, 0, 0]),
            mremap(&mut dispatcher, &mut memory, [a, PAGE, PAGE, 1 << 20, 0]),
            mremap(&mut dispatcher, &mut memory, [a + 1, PAGE, PAGE, 0, 0]),
            mremap(&mut dispatcher, &mut memory, [a, 0, PAGE, 0, 0]),
            mremap(
                &mut dispatcher,
                &mut memory,
                [a, PAGE, PAGE, MREMAP_FIXED, a + 8 * PAGE],
            ),
            mremap(
                &mut dispatcher,
                &mut memory,
                [a, PAGE, PAGE, MREMAP_DONTUNMAP, 0],
            ),
            mremap(
                &mut dispatcher,
                &mut memory,
                [a, PAGE, 2 * PAGE, MREMAP_MAYMOVE | MREMAP_DONTUNMAP, 0],
            ),
            mremap(
                &mut dispatcher,
                &mut memory,
                [
                    a,
                    PAGE,
                    PAGE,
                    MREMAP_MAYMOVE | MREMAP_FIXED,
                    a + 8 * PAGE + 1,
                ],
            ),
            mremap(
                &mut dispatcher,
                &mut memory,
                [
                    a,
                    2 * PAGE,
                    2 * PAGE,
                    MREMAP_MAYMOVE | MREMAP_FIXED,
                    a + PAGE,
                ],
            ),
            mremap(&mut dispatcher, &mut memory, [a, u64::MAX, PAGE, 0, 0]),
            // Growth of a source spanning the anonymous mapping and the
            // file mapping. (A shrink of it is served: Linux shrinks before
            // it asks for one mapping, #3171.)
            mremap(
                &mut dispatcher,
                &mut memory,
                [a + 3 * PAGE, 2 * PAGE, 3 * PAGE, MREMAP_MAYMOVE, 0],
            ),
            // A source in an unmapped hole.
            mremap(
                &mut dispatcher,
                &mut memory,
                [a + 6 * PAGE, PAGE, PAGE, 0, 0],
            ),
            // Growth into the file mapping without MAYMOVE.
            mremap(&mut dispatcher, &mut memory, [a, 4 * PAGE, 5 * PAGE, 0, 0]),
            // Shrink, then attributes, then locks.
            mremap(&mut dispatcher, &mut memory, [a, 4 * PAGE, 3 * PAGE, 0, 0]),
            call(
                &mut dispatcher,
                &mut memory,
                SYS_MADVISE,
                [a, 4 * PAGE, carrick_abi::LINUX_MADV_DONTFORK, 0, 0, 0],
            ),
            call(
                &mut dispatcher,
                &mut memory,
                SYS_MLOCK,
                [a + PAGE, PAGE, 0, 0, 0, 0],
            ),
            call(
                &mut dispatcher,
                &mut memory,
                SYS_MADVISE,
                [a, 2 * PAGE, carrick_abi::LINUX_MADV_DONTNEED, 0, 0, 0],
            ),
            call(
                &mut dispatcher,
                &mut memory,
                SYS_MSYNC,
                [a, 2 * PAGE, MS_INVALIDATE, 0, 0, 0],
            ),
            call(
                &mut dispatcher,
                &mut memory,
                SYS_MUNLOCK,
                [a, 5 * PAGE, 0, 0, 0, 0],
            ),
            call(
                &mut dispatcher,
                &mut memory,
                SYS_MADVISE,
                [a, 2 * PAGE, carrick_abi::LINUX_MADV_DONTNEED, 0, 0, 0],
            ),
            call(
                &mut dispatcher,
                &mut memory,
                SYS_MPROTECT,
                [a, PAGE, LINUX_PROT_READ, 0, 0, 0],
            ),
        ];
        outcomes.push(DispatchOutcome::Returned {
            value: i64::from(dispatcher.mem_view().vma_dump_omitted_for_test(a, PAGE)),
        });
        if delegated {
            assert!(
                host_owns_no_anonymous_row(&dispatcher, a, file),
                "the sequence demoted root rows into host rows"
            );
        }
        assert_rows_ordered_and_disjoint(&dispatcher);
        (outcomes, proc_pages(&dispatcher, a, 8))
    }
    let (host_outcomes, host_pages) = run(false);
    let (root_outcomes, root_pages) = run(true);
    for (index, (host, root)) in host_outcomes.iter().zip(&root_outcomes).enumerate() {
        assert_eq!(host, root, "outcome {index} differs");
    }
    assert_eq!(host_pages, root_pages, "/proc rows differ page for page");
}

#[test]
fn delegated_madvise_attributes_stay_on_the_root_node() {
    let mut dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    install_host_file_fd(&dispatcher, FILE_FD, &[0x5a; PAGE as usize]);
    let mut memory = arena_memory();
    let a = anon_mmap(&mut dispatcher, &mut memory, 0, 2 * PAGE);
    let file = returned(host_mmap(
        &mut dispatcher,
        &mut memory,
        a + 2 * PAGE,
        PAGE,
        LINUX_PROT_READ,
        LINUX_MAP_PRIVATE | LINUX_MAP_FIXED,
        FILE_FD,
    )) as u64;
    // One madvise over the root anonymous mapping and the file mapping.
    assert_eq!(
        returned(call(
            &mut dispatcher,
            &mut memory,
            SYS_MADVISE,
            [
                a + PAGE,
                2 * PAGE,
                carrick_abi::LINUX_MADV_DONTFORK,
                0,
                0,
                0
            ],
        )),
        0
    );
    assert_eq!(root.node(a), Some((a, a + PAGE, true, ANON_FLAGS)));
    assert_eq!(
        root.node(a + PAGE),
        Some((a + PAGE, a + 2 * PAGE, true, ANON_FLAGS | DONTFORK)),
        "madvise must not demote the root-owned range"
    );
    assert!(host_owns_no_anonymous_row(&dispatcher, a, a + 2 * PAGE));
    assert!(
        root.lock()
            .mapping(file)
            .unwrap()
            .flags
            .contains(carrick_el1_abi::ReservationNodeFlags::DONTFORK),
        "retained file advice belongs to the owner's reservation"
    );
    assert!(dispatcher.mem().lock().semantic_vmas.find(file).is_none());
    // The guest venue still edits the attributed range.
    root.guest_mprotect(a + PAGE, PAGE, ReservationProtection::NONE);
    assert_eq!(
        root.node(a + PAGE).map(|node| node.3),
        Some(ANON_FLAGS | DONTFORK)
    );
    // The fork child omits it (MADV_DONTFORK) and keeps the rest.
    let child = fork_child(&dispatcher);
    let child_root = root.publish_child(&child);
    assert_eq!(
        fork_commit(&dispatcher, &child),
        Ok(El1Admission::Delegated)
    );
    assert!(child_root.node(a).is_some());
    assert!(child_root.node(a + PAGE).is_none());
    assert!(child_root.node(file).is_none());
}

#[test]
fn delegated_mlock_is_a_root_attribute_visible_to_proc_and_lock_readers() {
    let mut dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    install_host_file_fd(&dispatcher, FILE_FD, &[0x5a; PAGE as usize]);
    let mut memory = arena_memory();
    let a = anon_mmap(&mut dispatcher, &mut memory, 0, 2 * PAGE);
    let file = returned(host_mmap(
        &mut dispatcher,
        &mut memory,
        a + 2 * PAGE,
        PAGE,
        LINUX_PROT_READ,
        LINUX_MAP_PRIVATE | LINUX_MAP_FIXED,
        FILE_FD,
    )) as u64;
    // mlock across the root mapping and the file mapping.
    assert_eq!(
        returned(call(
            &mut dispatcher,
            &mut memory,
            SYS_MLOCK,
            [a + PAGE, 2 * PAGE, 0, 0, 0, 0]
        )),
        0
    );
    assert_eq!(
        root.node(a + PAGE),
        Some((a + PAGE, a + 2 * PAGE, true, ANON_FLAGS | LOCKED))
    );
    assert_eq!(locked_memory(&dispatcher), [(a + PAGE, file + PAGE)]);
    assert!(
        dispatcher
            .mem()
            .lock()
            .locked_ranges
            .iter()
            .all(|range| range.start().raw() >= file),
        "the host lock table holds only host-owned ranges"
    );
    assert_eq!(
        call(
            &mut dispatcher,
            &mut memory,
            SYS_MADVISE,
            [a + PAGE, PAGE, carrick_abi::LINUX_MADV_DONTNEED, 0, 0, 0],
        ),
        DispatchOutcome::errno(LINUX_EINVAL)
    );
    // A guest-venue munmap of the locked page retires the lock with it.
    root.guest_munmap(a + PAGE, PAGE);
    assert_eq!(locked_memory(&dispatcher), [(file, file + PAGE)]);
    // munlock of the file, then mlockall(MCL_CURRENT) locks every mapping,
    // root-owned ones included.
    returned(call(
        &mut dispatcher,
        &mut memory,
        SYS_MUNLOCK,
        [file, PAGE, 0, 0, 0, 0],
    ));
    assert!(locked_memory(&dispatcher).is_empty());
    returned(call(
        &mut dispatcher,
        &mut memory,
        SYS_MLOCKALL,
        [MCL_CURRENT, 0, 0, 0, 0, 0],
    ));
    assert_eq!(root.node(a).map(|node| node.3), Some(ANON_FLAGS | LOCKED));
    assert!(
        locked_memory(&dispatcher)
            .iter()
            .any(|(start, end)| *start <= a && a + PAGE <= *end),
        "mlockall(MCL_CURRENT) missed the root mapping"
    );
    returned(call(&mut dispatcher, &mut memory, SYS_MUNLOCKALL, [0; 6]));
    assert!(locked_memory(&dispatcher).is_empty());
    assert_eq!(root.node(a).map(|node| node.3), Some(ANON_FLAGS));
}

#[test]
fn delegated_proc_rows_merge_the_root_heap_with_boot_regions_once() {
    let mut dispatcher = SyscallDispatcher::new();
    let layout = dispatcher.mem().lock().layout;
    let heap_end = layout.heap_base + layout.heap_size;
    let region = |start: u64, end: u64| ProcMapsEntry {
        start,
        end,
        read: true,
        write: true,
        execute: false,
        sharing: carrick_vfs::ProcMapSharing::Private,
        path: String::new(),
    };
    dispatcher.mem().lock().address_space_regions = Some(vec![
        region(layout.heap_base, heap_end),
        region(layout.mmap_base, layout.mmap_base + layout.mmap_size),
    ]);
    let root = Root::admit(&dispatcher);
    let brk = root.guest_brk(layout.heap_base + 2 * PAGE);
    assert_eq!(brk, layout.heap_base + 2 * PAGE);
    let mut memory = arena_memory();
    let a = anon_mmap(&mut dispatcher, &mut memory, 0, PAGE);
    let rows = proc_rows(&dispatcher);
    let covering = |address: u64| {
        rows.iter()
            .filter(|row| row.start <= address && address < row.end)
            .count()
    };
    // The heap and the anonymous mapping are each described once (the
    // hidden arena reservation is carrick's own backing row).
    assert_eq!(covering(layout.heap_base), 1, "{rows:?}");
    assert_eq!(
        covering(brk + PAGE),
        0,
        "no row may describe the heap past the break: {rows:?}"
    );
    assert!(covering(a) >= 1);
    let _ = dispatcher;
}

#[test]
fn delegated_mremap_carries_the_lock_with_the_mapping() {
    let mut dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    let mut memory = arena_memory();
    let a = anon_mmap(&mut dispatcher, &mut memory, 0, PAGE);
    returned(call(
        &mut dispatcher,
        &mut memory,
        SYS_MLOCK,
        [a, PAGE, 0, 0, 0, 0],
    ));
    // In-place growth of a locked mapping extends the locked VMA.
    assert_eq!(
        returned(mremap(
            &mut dispatcher,
            &mut memory,
            [a, PAGE, 2 * PAGE, 0, 0]
        )) as u64,
        a
    );
    assert_eq!(
        root.node(a),
        Some((a, a + 2 * PAGE, true, ANON_FLAGS | LOCKED))
    );
    assert_eq!(locked_memory(&dispatcher), [(a, a + 2 * PAGE)]);
    // A move takes the lock along; the old range holds none.
    let moved = returned(mremap(
        &mut dispatcher,
        &mut memory,
        [
            a,
            2 * PAGE,
            2 * PAGE,
            MREMAP_MAYMOVE | MREMAP_FIXED,
            a + 4 * PAGE,
        ],
    )) as u64;
    assert_eq!(moved, a + 4 * PAGE);
    assert_eq!(locked_memory(&dispatcher), [(moved, moved + 2 * PAGE)]);
    assert!(dispatcher.mem().lock().locked_ranges.is_empty());
}

fn mincore_page(
    dispatcher: &mut SyscallDispatcher,
    memory: &mut CountingMmapMemory,
    address: u64,
) -> u8 {
    let vec = LINUX_MMAP_BASE + 31 * PAGE;
    assert_eq!(
        returned(call(dispatcher, memory, 232, [address, PAGE, vec, 0, 0, 0])),
        0
    );
    memory.read_bytes(vec, 1).unwrap()[0]
}

#[test]
fn delegated_mremap_growth_over_a_guest_unmapped_page_is_not_resident() {
    // The host venue makes a page resident, the guest venue unmaps it
    // without the host, then a host-venue mremap grows back over it: the
    // grown page is fresh memory (mincore(2) 0), exactly as when every step
    // is a host syscall.
    for delegated in [false, true] {
        let mut dispatcher = SyscallDispatcher::new();
        let root = delegated.then(|| Root::admit(&dispatcher));
        let mut memory = arena_memory();
        let a = anon_mmap(&mut dispatcher, &mut memory, 0, 2 * PAGE);
        returned(call(
            &mut dispatcher,
            &mut memory,
            SYS_MLOCK,
            [a + PAGE, PAGE, 0, 0, 0, 0],
        ));
        returned(call(
            &mut dispatcher,
            &mut memory,
            SYS_MUNLOCK,
            [a + PAGE, PAGE, 0, 0, 0, 0],
        ));
        assert_eq!(mincore_page(&mut dispatcher, &mut memory, a + PAGE), 1);
        match &root {
            Some(root) => root.guest_munmap(a + PAGE, PAGE),
            None => {
                returned(call(
                    &mut dispatcher,
                    &mut memory,
                    SYS_MUNMAP,
                    [a + PAGE, PAGE, 0, 0, 0, 0],
                ));
            }
        }
        assert_eq!(
            returned(mremap(
                &mut dispatcher,
                &mut memory,
                [a, PAGE, 2 * PAGE, 0, 0]
            )) as u64,
            a
        );
        assert_eq!(
            mincore_page(&mut dispatcher, &mut memory, a + PAGE),
            0,
            "delegated={delegated}: the grown page is fresh"
        );
    }
}

#[test]
fn delegated_heap_mremap_and_mlockall_match_a_host_setup_mm() {
    // Readers S1d found still reading host rows only: the mremap source
    // metadata (a heap source is host-served) and mlockall(MCL_CURRENT).
    fn run(delegated: bool) -> (Vec<DispatchOutcome>, Vec<(u64, u64)>) {
        let mut dispatcher = SyscallDispatcher::new();
        let _root = delegated.then(|| Root::admit(&dispatcher));
        let heap = dispatcher.mem().lock().layout.heap_base;
        let mut heap_memory = CountingMmapMemory::new(heap, (8 * PAGE) as usize);
        let mut memory = arena_memory();
        let outcomes = vec![
            call(
                &mut dispatcher,
                &mut heap_memory,
                SYS_BRK,
                [heap + 3 * PAGE, 0, 0, 0, 0, 0],
            ),
            mremap(
                &mut dispatcher,
                &mut heap_memory,
                [heap, 3 * PAGE, 2 * PAGE, 0, 0],
            ),
            mremap(
                &mut dispatcher,
                &mut heap_memory,
                [heap + 2 * PAGE, PAGE, PAGE, 0, 0],
            ),
            DispatchOutcome::Returned {
                value: anon_mmap(&mut dispatcher, &mut memory, 0, 2 * PAGE) as i64,
            },
            call(
                &mut dispatcher,
                &mut memory,
                SYS_MLOCKALL,
                [MCL_CURRENT, 0, 0, 0, 0, 0],
            ),
        ];
        (outcomes, locked_memory(&dispatcher))
    }
    let host = run(false);
    let root = run(true);
    assert_eq!(host.0, root.0, "outcomes differ");
    assert_eq!(host.1, root.1, "mlockall locked different memory");
}

// ---------------------------------------------------------------------------
// S2: a host residency fact names the root node incarnation it was observed
// on. A guest-venue munmap/mmap retires that incarnation without the host, so
// the fact is dead by construction; nothing tells the host.
// ---------------------------------------------------------------------------

/// Every residency answer the host gives for `pages`: mincore(2) and the
/// fault-planning answers.
fn residency_answers(
    dispatcher: &SyscallDispatcher,
    memory: &CountingMmapMemory,
    base: u64,
    pages: u64,
) -> (Option<Vec<u8>>, Vec<FaultAnswer>) {
    let list: Vec<u64> = (0..pages).map(|page| base + page * PAGE).collect();
    (
        mincore(dispatcher, memory, base, pages),
        fault_answers(dispatcher, &list),
    )
}

#[test]
fn delegated_guest_venue_munmap_then_mmap_retires_host_residency() {
    // Host-venue first touch, then guest-venue munmap and guest-venue mmap
    // at the same address: the host never sees the guest steps. Linux: the
    // new mapping holds none of the old pages (mincore(2) 0, first touch
    // still pending).
    let mut twin = Twin::new();
    let base = LINUX_MMAP_BASE + 4 * PAGE;
    twin.host_anonymous(base, 2 * PAGE, RW);
    twin.touch(base);
    twin.same("the host-venue touch", |d, m| {
        residency_answers(d, m, base, 2)
    });
    twin.munmap(base, 2 * PAGE);
    twin.anonymous(base, 2 * PAGE, RW);
    twin.same("a guest-venue remap of a host-touched page", |d, m| {
        residency_answers(d, m, base, 2)
    });
    assert_eq!(
        mincore(&twin.delegated, &twin.delegated_memory, base, 2),
        Some(vec![0, 0])
    );
    // The new incarnation's own first touch is observed and reported.
    twin.touch(base + PAGE);
    twin.same("the new incarnation's first touch", |d, m| {
        residency_answers(d, m, base, 2)
    });
}

#[test]
fn delegated_residency_of_two_adjacent_mappings_survives_only_where_unretired() {
    // Adversarial: two adjacent mappings touched by the host; the guest
    // venue retires and recreates only the first, whose new node would
    // coalesce with its untouched-by-the-guest neighbour. The neighbour's
    // fact stays live; the recreated page's fact is dead.
    let mut twin = Twin::new();
    let base = LINUX_MMAP_BASE + 4 * PAGE;
    twin.host_anonymous(base, 2 * PAGE, RW);
    twin.host_anonymous(base + 2 * PAGE, 2 * PAGE, RW);
    twin.touch(base);
    twin.touch(base + 2 * PAGE);
    twin.munmap(base, 2 * PAGE);
    twin.anonymous(base, 2 * PAGE, RW);
    twin.same("a recreated mapping beside a live touched one", |d, m| {
        residency_answers(d, m, base, 4)
    });
    assert_eq!(
        mincore(&twin.delegated, &twin.delegated_memory, base, 4),
        Some(vec![0, 0, 1, 0])
    );
    // A middle hole recreated between two touched pages of one mapping:
    // mprotect splits keep residency, the retired page loses it.
    twin.touch(base + 3 * PAGE);
    twin.mprotect(base + 2 * PAGE, PAGE, LINUX_PROT_READ);
    twin.mprotect(base + 2 * PAGE, PAGE, RW);
    twin.munmap(base + 3 * PAGE, PAGE);
    twin.anonymous(base + 3 * PAGE, PAGE, RW);
    twin.same("split, rejoined and partly recreated", |d, m| {
        residency_answers(d, m, base, 4)
    });
    assert_eq!(
        mincore(&twin.delegated, &twin.delegated_memory, base, 4),
        Some(vec![0, 0, 1, 0])
    );
}

// ---------------------------------------------------------------------------
// S2 cost contract: a delegated reader's root work scales with the range it
// names, never with how many OTHER root nodes the MM holds. The instrument is
// root node reads (`DelegatedRoot::node_reads`), a deterministic
// architectural work unit.
// ---------------------------------------------------------------------------

/// Root node populations the budget compares: a toy process and one holding
/// hundreds of unrelated, non-coalescing anonymous mappings.
const FEW_NODES: u64 = 16;
const MANY_NODES: u64 = 512;

/// One small query's root node reads, on an MM holding `population`
/// unrelated root nodes far from the queried page.
fn delegated_reader_reads(population: u64) -> Vec<(&'static str, usize)> {
    let mut dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    let mut memory = arena_memory();
    // The unrelated population: alternating protection so nothing coalesces.
    let far = LINUX_MMAP_BASE + 64 * PAGE;
    for index in 0..population {
        let prot = if index % 2 == 0 {
            ReservationProtection::READ_WRITE
        } else {
            READ
        };
        root.guest_mmap(Placement::Fixed(far + index * 2 * PAGE), PAGE, prot)
            .unwrap();
    }
    // A finite RLIMIT_AS: every proposal charges the whole MM.
    dispatcher
        .capture_one_task_context()
        .unwrap()
        .task()
        .replace_rlimit(carrick_abi::LinuxResource::As, |_| {
            Ok::<_, std::convert::Infallible>(carrick_abi::LinuxRlimit::new(
                1 << 46,
                LINUX_RLIM_INFINITY,
            ))
        })
        .unwrap();
    let base = LINUX_MMAP_BASE + 4 * PAGE;
    let delegated = dispatcher.mem().lock().delegated_root().cloned().unwrap();
    let mut out = Vec::new();
    let mut measure =
        |name: &'static str,
         dispatcher: &mut SyscallDispatcher,
         memory: &mut CountingMmapMemory,
         query: &mut dyn FnMut(&mut SyscallDispatcher, &mut CountingMmapMemory)| {
            let before = delegated.node_reads();
            query(dispatcher, memory);
            out.push((name, delegated.node_reads() - before));
        };
    measure("mmap", &mut dispatcher, &mut memory, &mut |d, m| {
        assert_eq!(
            returned(host_mmap(
                d,
                m,
                base,
                2 * PAGE,
                RW,
                ANON | LINUX_MAP_FIXED,
                -1
            )) as u64,
            base
        );
    });
    measure("fault plan", &mut dispatcher, &mut memory, &mut |d, _| {
        fault_answers(d, &[base]);
    });
    measure("first touch", &mut dispatcher, &mut memory, &mut |d, _| {
        d.with_resident_fault_plan_for_test(base, |plan| d.commit_resident_fault(plan));
    });
    measure("mincore", &mut dispatcher, &mut memory, &mut |d, m| {
        assert_eq!(mincore(d, m, base, 2), Some(vec![1, 0]));
    });
    measure("mprotect", &mut dispatcher, &mut memory, &mut |d, m| {
        assert_eq!(
            returned(call(
                d,
                m,
                SYS_MPROTECT,
                [base, PAGE, LINUX_PROT_READ, 0, 0, 0]
            )),
            0
        );
    });
    measure(
        "madvise range",
        &mut dispatcher,
        &mut memory,
        &mut |d, _| {
            d.mem_view().madvise_range_meta(base, base + PAGE);
        },
    );
    measure("mlock", &mut dispatcher, &mut memory, &mut |d, m| {
        assert_eq!(returned(call(d, m, SYS_MLOCK, [base, PAGE, 0, 0, 0, 0])), 0);
    });
    measure(
        "arena high water",
        &mut dispatcher,
        &mut memory,
        &mut |d, _| {
            d.mmap_arena_high_water();
        },
    );
    measure("munmap", &mut dispatcher, &mut memory, &mut |d, m| {
        assert_eq!(
            returned(call(d, m, SYS_MUNMAP, [base, 2 * PAGE, 0, 0, 0, 0])),
            0
        );
    });
    out
}

#[test]
fn delegated_readers_cost_the_queried_range_not_the_root_population() {
    let few = delegated_reader_reads(FEW_NODES);
    let many = delegated_reader_reads(MANY_NODES);
    // A balanced root descends in O(log n): 32x the nodes roughly doubles
    // the height (log2 16 + 1 = 5 levels, log2 512 + 1 = 10). A query that
    // makes a fixed number of descents may therefore about double; a query
    // that visits the unrelated population grows with it (32x).
    const GROWTH_BOUND: usize = 3;
    let walked: Vec<_> = few
        .iter()
        .zip(&many)
        .filter(|((_, small), (_, large))| *large > GROWTH_BOUND * small)
        .map(|((name, small), (_, large))| (*name, *small, *large))
        .collect();
    assert!(
        walked.is_empty(),
        "(query, root node reads at {FEW_NODES} nodes, at {MANY_NODES}) for queries that walk \
         the unrelated population: {walked:?}; all: {few:?} vs {many:?}"
    );
}

// ---------------------------------------------------------------------------
// S2 fencing: a root-owned anonymous mmap the runtime installs as a host
// alias (`MapHostAlias`) holds its root proposal until the install commits.
// A failed install leaves the root exactly as it was.
// ---------------------------------------------------------------------------

/// Every committed root mapping, in address order.
fn root_mappings(root: &Root) -> Vec<(u64, u64, u64, u32)> {
    let mut seen = Vec::new();
    root.lock()
        .observe_mappings(&mut |mapping| {
            seen.push((
                mapping.range.start(),
                mapping.range.end(),
                mapping.protection.bits(),
                mapping.flags.bits(),
            ))
        })
        .unwrap();
    seen
}

/// A root-eligible `mmap(MAP_FIXED)` the host serves with a host alias: a
/// heap address above the break has no identity backing.
fn alias_mmap(
    dispatcher: &mut SyscallDispatcher,
    memory: &mut CountingMmapMemory,
    address: u64,
) -> crate::dispatch::HostAliasTransaction {
    match host_mmap(
        dispatcher,
        memory,
        address,
        2 * PAGE,
        RW,
        ANON | LINUX_MAP_FIXED,
        -1,
    ) {
        DispatchOutcome::MapHostAlias {
            transaction, va, ..
        } => {
            assert_eq!(va, GuestVa::new(address));
            transaction
        }
        other => panic!("expected a host-alias install, got {other:?}"),
    }
}

#[test]
fn delegated_failed_alias_install_leaves_the_root_exactly_as_it_was() {
    let mut dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    let mut memory = arena_memory();
    let heap = dispatcher.mem().lock().layout.heap_base;
    let hole = heap + 64 * PAGE;
    let owned = heap + 96 * PAGE;
    // A root-owned mapping the second MAP_FIXED would replace.
    root.guest_mmap(Placement::Fixed(owned), 2 * PAGE, READ)
        .unwrap();
    for address in [hole, owned] {
        let before = (
            root_mappings(&root),
            proc_rows(&dispatcher),
            root.lock().generation(),
        );
        let transaction = alias_mmap(&mut dispatcher, &mut memory, address);
        // The runtime could not install it: the transaction is dropped.
        drop(transaction);
        assert_eq!(
            (
                root_mappings(&root),
                proc_rows(&dispatcher),
                root.lock().generation()
            ),
            before,
            "{address:#x}: an aborted alias install must leave no trace"
        );
        // The range is free to be placed exactly as before.
        let refused = root.guest_mmap(
            Placement::NoReplace(address),
            2 * PAGE,
            ReservationProtection::READ_WRITE,
        );
        assert_eq!(
            refused.is_ok(),
            address == hole,
            "{address:#x}: {refused:?}"
        );
        if address == hole {
            root.guest_munmap(hole, 2 * PAGE);
        }
    }
}

#[test]
fn delegated_committed_alias_install_replaces_the_range_with_its_host_row() {
    let mut dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    let mut memory = arena_memory();
    let heap = dispatcher.mem().lock().layout.heap_base;
    let owned = heap + 96 * PAGE;
    root.guest_mmap(Placement::Fixed(owned), 2 * PAGE, READ)
        .unwrap();
    let transaction = alias_mmap(&mut dispatcher, &mut memory, owned);
    transaction
        .with_claim_for_test(|install| dispatcher.commit_host_alias_install(install))
        .expect("claim")
        .expect("commit");
    let node = root.lock().mapping(owned).unwrap();
    assert!(!node.anonymous, "the alias mapping is host-owned");
    assert_eq!(node.protection, ReservationProtection::READ_WRITE);
    assert_eq!(
        node.range,
        ReservationRange::new(owned, owned + 2 * PAGE).unwrap()
    );
    let row = proc_row_at(&dispatcher, owned).expect("a /proc row");
    assert!(row.read && row.write);
    assert_eq!((row.start, row.end), (owned, owned + 2 * PAGE));
}

#[test]
fn delegated_alias_install_preclaims_residency_before_backend_replacement() {
    let mut dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    let mut memory = arena_memory();
    let heap = dispatcher.mem().lock().layout.heap_base;
    let owned = heap + 96 * PAGE;
    root.guest_mmap(Placement::Fixed(owned), 2 * PAGE, READ)
        .unwrap();

    let residency = Box::leak(Box::new(carrick_el1_abi::FrameGrantResidencyTable::new()));
    let identity = carrick_el1_abi::FrameGrantResidencyIdentity {
        mm_key: dispatcher.mm_authority().mm_id.raw(),
        semantic_base: owned,
        physical_ipa: 0x1234_0000,
        len: 2 * PAGE,
        mapping_id: 1,
        frame_id: 1,
        owner_generation: 1,
        inventory_revision: 1,
    };
    assert!(residency.publish(identity).is_some());
    let page = residency.lookup(identity.mm_key, owned + PAGE).unwrap();
    let transfer = residency.pin_transfer(page).unwrap();

    let refused = alias_mmap(&mut dispatcher, &mut memory, owned)
        .with_claim_and_residency_for_test(residency, |_| {
            panic!("backend install started while replacement residency was pinned")
        });
    assert!(refused.is_none());
    assert!(root.lock().mapping(owned).unwrap().anonymous);
    assert_eq!(residency.lookup(identity.mm_key, owned + PAGE), Some(page));
    drop(transfer);

    let committed = alias_mmap(&mut dispatcher, &mut memory, owned)
        .with_claim_and_residency_for_test(residency, |install| {
            assert!(
                residency.pin_transfer(page).is_none(),
                "install claim must close transfer admission before backend mutation"
            );
            dispatcher.commit_host_alias_install(install)
        })
        .expect("claim after transfer settles");
    committed.expect("commit");
    assert!(residency.lookup(identity.mm_key, owned + PAGE).is_none());
    assert!(!root.lock().mapping(owned).unwrap().anonymous);
}

// ---------------------------------------------------------------------------
// S2 fencing: root node exhaustion is a typed, recoverable outcome. A host
// syscall that may need root metadata after its backend work secures it
// first, or answers ENOMEM (Linux's answer when a mapping edit would exceed
// the map count) before touching anything.
// ---------------------------------------------------------------------------

/// (start, end, protection bits) of one row or node.
type Row = (u64, u64, u64);

/// The root's opaque (host-owned) nodes and the host's rows in
/// `[start, end)`: after every host syscall the first mirrors the second.
fn host_rows_and_mirror(
    dispatcher: &SyscallDispatcher,
    root: &Root,
    start: u64,
    end: u64,
) -> (Vec<Row>, Vec<Row>) {
    let rows = proc_rows(dispatcher)
        .into_iter()
        .filter(|row| row.start < end && row.end > start)
        .map(|row| {
            (
                row.start,
                row.end,
                u64::from(row.read) | (u64::from(row.write) << 1) | (u64::from(row.execute) << 2),
            )
        })
        .collect();
    let mut mirror = Vec::new();
    root.lock()
        .observe_nodes(
            ReservationRange::new(start, end).unwrap(),
            &mut |mapping, _| {
                if !mapping.anonymous {
                    mirror.push((
                        mapping.range.start(),
                        mapping.range.end(),
                        mapping.protection.bits(),
                    ));
                }
            },
        )
        .unwrap();
    (rows, mirror)
}

#[test]
fn delegated_carrier_exhaustion_returns_enomem_without_handback_and_recovers() {
    let mut dispatcher = SyscallDispatcher::new();
    let carrier = Carrier::new();
    let mm = carrier.publish(&dispatcher);
    let requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    dispatcher
        .install_reservation_provider(Arc::new(UnavailableProvider {
            carrier: carrier.clone(),
            requests: requests.clone(),
        }))
        .unwrap();
    assert_eq!(
        admit(&dispatcher, El1AdmissionOrigin::Bind, true),
        Ok(El1Admission::Delegated)
    );
    let root = Root { carrier, mm };
    let far = LINUX_MMAP_BASE + 128 * PAGE;
    let mut count = 0;
    loop {
        match root.guest_mmap(Placement::Fixed(far + count * 2 * PAGE), PAGE, READ) {
            Ok(_) => count += 1,
            Err(Refusal::MetadataRequired) => break,
            Err(other) => panic!("unexpected refusal {other:?}"),
        }
    }
    assert!(count > 1000, "the bootstrap pool was genuinely consumed");
    let mut memory = CountingMmapMemory::new(LINUX_MMAP_BASE, (64 * PAGE) as usize);
    let mut refused = None;
    for index in 0..20 {
        let address = LINUX_MMAP_BASE + (index * 2 + 1) * PAGE;
        let rows = proc_rows(&dispatcher);
        let generation = root.lock().generation();
        let backing_calls = memory.zero_backing_calls.get();
        let protection_calls = memory.protect_calls.get();
        let outcome = host_mmap(
            &mut dispatcher,
            &mut memory,
            address,
            PAGE,
            RW,
            ANON | LINUX_MAP_FIXED,
            -1,
        );
        if outcome == DispatchOutcome::errno(LINUX_ENOMEM) {
            assert_eq!(proc_rows(&dispatcher), rows);
            assert_eq!(root.lock().generation(), generation);
            assert_eq!(memory.zero_backing_calls.get(), backing_calls);
            assert_eq!(memory.protect_calls.get(), protection_calls);
            refused = Some(address);
            break;
        }
        assert_eq!(
            outcome,
            DispatchOutcome::Returned {
                value: address as i64
            }
        );
        assert!(root.node(address).unwrap().2, "placement stays root-owned");
    }
    let refused = refused.expect("unavailable carrier capacity answers Linux ENOMEM");
    assert!(requests.load(std::sync::atomic::Ordering::Relaxed) > 0);
    assert!(
        dispatcher.mem().lock().host_arena().is_none(),
        "no handback"
    );
    assert!(root.lock().is_admitted());
    // Whole-run retirement returns nodes without requesting new capacity.
    // The still-admitted MM then serves the same failed request from the root.
    root.guest_munmap(far, 16 * PAGE);
    assert_eq!(
        host_mmap(
            &mut dispatcher,
            &mut memory,
            refused,
            PAGE,
            RW,
            ANON | LINUX_MAP_FIXED,
            -1
        ),
        DispatchOutcome::Returned {
            value: refused as i64
        }
    );
    assert!(root.node(refused).unwrap().2);
    assert!(dispatcher.mem().lock().host_arena().is_none());
}

#[test]
fn delegated_host_brk_uses_secured_metadata_when_the_shared_pool_is_empty() {
    let mut dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    let mut count = 0;
    loop {
        match root.guest_mmap(
            Placement::Fixed(LINUX_MMAP_BASE + count * 2 * PAGE),
            PAGE,
            READ,
        ) {
            Ok(_) => count += 1,
            Err(Refusal::MetadataRequired) => break,
            Err(other) => panic!("unexpected refusal {other:?}"),
        }
    }
    let heap = dispatcher.mem().lock().layout.heap_base;
    let mut memory = CountingMmapMemory::new(heap, (4 * PAGE) as usize);
    assert_eq!(
        root.lock().host_reserve(),
        carrick_el1::memory::reservations::HOST_RESERVE
    );
    assert_eq!(
        returned(call(&mut dispatcher, &mut memory, SYS_BRK, [0; 6])) as u64,
        heap
    );
    for pages in [1, 2, 1, 0] {
        let wanted = heap + pages * PAGE;
        assert_eq!(
            returned(call(
                &mut dispatcher,
                &mut memory,
                SYS_BRK,
                [wanted, 0, 0, 0, 0, 0]
            )) as u64,
            wanted
        );
        assert_eq!(dispatcher.mem().lock().program_break(), wanted);
        assert!(dispatcher.mem().lock().host_arena().is_none());
    }
}

#[test]
fn delegated_host_mremap_uses_secured_metadata_when_the_shared_pool_is_empty() {
    let mut dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    let address = LINUX_MMAP_BASE;
    root.guest_mmap(
        Placement::Fixed(address),
        2 * PAGE,
        ReservationProtection::READ_WRITE,
    )
    .unwrap();
    let mut count = 0;
    loop {
        match root.guest_mmap(
            Placement::Fixed(address + (128 + count * 2) * PAGE),
            PAGE,
            READ,
        ) {
            Ok(_) => count += 1,
            Err(Refusal::MetadataRequired) => break,
            Err(other) => panic!("unexpected refusal {other:?}"),
        }
    }
    let mut memory = arena_memory();
    memory.write_bytes(address, b"preserved").unwrap();
    assert_eq!(
        root.lock().host_reserve(),
        carrick_el1::memory::reservations::HOST_RESERVE
    );
    assert_eq!(
        returned(mremap(
            &mut dispatcher,
            &mut memory,
            [address, 2 * PAGE, 3 * PAGE, 0, 0]
        )) as u64,
        address
    );
    assert_eq!(memory.read_bytes(address, 9).unwrap(), b"preserved");
    assert_eq!(
        root.node(address),
        Some((address, address + 3 * PAGE, true, ANON_FLAGS))
    );
}

#[test]
fn delegated_brk_capacity_refusal_returns_old_break_and_recovers() {
    let mut dispatcher = SyscallDispatcher::new();
    let carrier = Carrier::new();
    let mm = carrier.publish(&dispatcher);
    let requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    dispatcher
        .install_reservation_provider(Arc::new(UnavailableProvider {
            carrier: carrier.clone(),
            requests: requests.clone(),
        }))
        .unwrap();
    assert_eq!(
        admit(&dispatcher, El1AdmissionOrigin::Bind, true),
        Ok(El1Admission::Delegated)
    );
    let root = Root { carrier, mm };
    let far = LINUX_MMAP_BASE + 128 * PAGE;
    let mut count = 0;
    loop {
        match root.guest_mmap(Placement::Fixed(far + count * 2 * PAGE), PAGE, READ) {
            Ok(_) => count += 1,
            Err(Refusal::MetadataRequired) => break,
            Err(other) => panic!("unexpected refusal {other:?}"),
        }
    }
    // Fault injection: consume the private reserve through mock completed
    // host proposals as well. Every node is a consistent fresh root mapping;
    // this fixture has no descriptors or physical backing to transfer.
    {
        let mut model = root.lock();
        model.begin_host_proposal().unwrap();
        for index in 0..carrick_el1::memory::reservations::HOST_RESERVE {
            let decision = model
                .mmap(
                    Placement::Fixed(far + (count + u64::from(index)) * 2 * PAGE),
                    PAGE,
                    READ,
                )
                .unwrap();
            commit(&mut model, decision);
        }
        assert_eq!(model.host_reserve(), 0);
    }
    let heap = dispatcher.mem().lock().layout.heap_base;
    let mut memory = CountingMmapMemory::new(heap, (2 * PAGE) as usize);
    assert_eq!(
        returned(call(&mut dispatcher, &mut memory, SYS_BRK, [0; 6])) as u64,
        heap
    );
    assert_eq!(
        requests.load(std::sync::atomic::Ordering::Relaxed),
        0,
        "a break query needs no metadata"
    );
    let rows = proc_rows(&dispatcher);
    let generation = root.lock().generation();
    assert_eq!(
        returned(call(
            &mut dispatcher,
            &mut memory,
            SYS_BRK,
            [heap + PAGE, 0, 0, 0, 0, 0]
        )) as u64,
        heap
    );
    assert_eq!(
        requests.load(std::sync::atomic::Ordering::Relaxed),
        1,
        "capacity is tried before refusing growth"
    );
    assert_eq!(root.lock().generation(), generation);
    assert_eq!(proc_rows(&dispatcher), rows);
    assert_eq!(memory.protect_calls.get(), 0);
    assert!(dispatcher.mem().lock().host_arena().is_none());
    root.guest_munmap(far, 8 * PAGE);
    assert_eq!(
        returned(call(
            &mut dispatcher,
            &mut memory,
            SYS_BRK,
            [heap + PAGE, 0, 0, 0, 0, 0]
        )) as u64,
        heap + PAGE
    );
    assert!(root.node(heap).unwrap().2);
    assert!(dispatcher.mem().lock().host_arena().is_none());
}

#[test]
fn delegated_initial_reserve_refusal_leaves_the_mm_unadmitted() {
    let parent = SyscallDispatcher::new();
    let root = Root::admit(&parent);
    let far = LINUX_MMAP_BASE + 128 * PAGE;
    let mut count = 0;
    loop {
        match root.guest_mmap(Placement::Fixed(far + count * 2 * PAGE), PAGE, READ) {
            Ok(_) => count += 1,
            Err(Refusal::MetadataRequired) => break,
            Err(other) => panic!("unexpected refusal {other:?}"),
        }
    }
    // A partial reserve cannot license admission. It must return all four
    // nodes to the already-admitted MM when its import declines.
    root.guest_munmap(far, 8 * PAGE);
    let child = SyscallDispatcher::new();
    let child_mm = root.carrier.publish(&child);
    child
        .install_reservation_provider(Arc::new(Provider(
            root.carrier.clone(),
            carrick_guest_mem::PrivateFileVenue::OwnerGrant,
        )))
        .unwrap();
    let before = proc_rows(&child);
    assert_eq!(
        admit(&child, El1AdmissionOrigin::Bind, true),
        Err(Refusal::MetadataRequired)
    );
    assert!(child.mem().lock().host_arena().is_some());
    assert!(
        !root
            .carrier
            .table
            .lock(root.carrier.slot(child_mm).unwrap(), child_mm)
            .unwrap()
            .is_admitted()
    );
    assert_eq!(proc_rows(&child), before);
    assert_eq!(root.guest_mmap(Placement::Fixed(far), PAGE, READ), Ok(far));
}

#[test]
fn delegated_node_exhaustion_answers_enomem_or_succeeds_never_aborts() {
    let mut dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    let pages = 8u64;
    install_host_file_fd(&dispatcher, FILE_FD, &[0x5a; (8 * PAGE) as usize]);
    let mut memory = arena_memory();
    let file = LINUX_MMAP_BASE + 4 * PAGE;
    assert_eq!(
        returned(host_mmap(
            &mut dispatcher,
            &mut memory,
            file,
            pages * PAGE,
            LINUX_PROT_READ,
            LINUX_MAP_PRIVATE | LINUX_MAP_FIXED,
            FILE_FD,
        )) as u64,
        file
    );
    // Exhaust the shared node pool from the guest venue.
    let far = LINUX_MMAP_BASE + 64 * PAGE;
    let mut index = 0;
    loop {
        let prot = if index % 2 == 0 {
            ReservationProtection::READ_WRITE
        } else {
            READ
        };
        match root.guest_mmap(Placement::Fixed(far + index * 2 * PAGE), PAGE, prot) {
            Ok(_) => index += 1,
            Err(Refusal::MetadataRequired) => break,
            Err(other) => panic!("unexpected refusal {other:?}"),
        }
    }
    // Host-served edits that split host rows need nodes after their
    // backend work: each one succeeds or answers ENOMEM, and the root
    // mirrors the host rows exactly either way.
    let mut answers = Vec::new();
    for page in (1..pages).step_by(2) {
        let outcome = call(
            &mut dispatcher,
            &mut memory,
            SYS_MPROTECT,
            [file + page * PAGE, PAGE, 0, 0, 0, 0],
        );
        assert!(
            outcome == DispatchOutcome::Returned { value: 0 }
                || outcome == DispatchOutcome::errno(LINUX_ENOMEM),
            "{outcome:?}"
        );
        answers.push(outcome);
        let (rows, mirror) = host_rows_and_mirror(&dispatcher, &root, file, file + pages * PAGE);
        assert_eq!(
            rows, mirror,
            "public observations reflect owner protections"
        );
    }
    assert!(
        answers.contains(&DispatchOutcome::errno(LINUX_ENOMEM)),
        "an exhausted pool must eventually refuse: {answers:?}"
    );
    // A root-owned anonymous mmap with no node to propose from: ENOMEM.
    assert_eq!(
        host_mmap(&mut dispatcher, &mut memory, 0, PAGE, RW, ANON, -1),
        DispatchOutcome::errno(LINUX_ENOMEM)
    );
    // Unmapping whole mappings needs no node, so an exhausted process can
    // always recover: the freed nodes refill the host reserve and a
    // splitting edit is admitted again.
    assert_eq!(
        returned(call(
            &mut dispatcher,
            &mut memory,
            SYS_MUNMAP,
            [file, pages * PAGE, 0, 0, 0, 0],
        )),
        0
    );
    let (rows, mirror) = host_rows_and_mirror(&dispatcher, &root, file, file + pages * PAGE);
    assert!(rows.is_empty() && mirror.is_empty(), "{rows:?} {mirror:?}");
    root.guest_munmap(far, 2 * PAGE);
    assert_eq!(
        returned(host_mmap(
            &mut dispatcher,
            &mut memory,
            file,
            3 * PAGE,
            LINUX_PROT_READ,
            LINUX_MAP_PRIVATE | LINUX_MAP_FIXED,
            FILE_FD,
        )) as u64,
        file
    );
    assert_eq!(
        returned(call(
            &mut dispatcher,
            &mut memory,
            SYS_MPROTECT,
            [file + PAGE, PAGE, 0, 0, 0, 0],
        )),
        0
    );
    let (rows, mirror) = host_rows_and_mirror(&dispatcher, &root, file, file + 3 * PAGE);
    assert_eq!(rows, mirror);
    assert_eq!(rows.len(), 3);
}

// ---------------------------------------------------------------------------
// S2: one move backend for root and host mremap relocations. A source the
// backend cannot reclaim fails the move before anything is published: the
// destination is rolled back and the source keeps its contents (mremap(2)
// fails with ENOMEM and changes nothing), never a retry and a carrier abort.
// ---------------------------------------------------------------------------

#[test]
fn mremap_move_with_an_unreclaimable_source_fails_without_a_second_owner() {
    for delegated in [false, true] {
        let mut dispatcher = SyscallDispatcher::new();
        let root = delegated.then(|| Root::admit(&dispatcher));
        let mut memory = arena_memory();
        let a = anon_mmap(&mut dispatcher, &mut memory, 0, 2 * PAGE);
        memory.write_bytes(a, b"keep").unwrap();
        // A read-only neighbour forces a move.
        let blocker = returned(host_mmap(
            &mut dispatcher,
            &mut memory,
            a + 2 * PAGE,
            PAGE,
            LINUX_PROT_READ,
            ANON | LINUX_MAP_FIXED,
            -1,
        )) as u64;
        assert_eq!(blocker, a + 2 * PAGE);
        memory.set_fail_unmap_at(Some(a));
        let before = proc_rows(&dispatcher);
        assert_eq!(
            mremap(
                &mut dispatcher,
                &mut memory,
                [a, 2 * PAGE, 4 * PAGE, MREMAP_MAYMOVE, 0]
            ),
            DispatchOutcome::errno(LINUX_ENOMEM),
            "delegated={delegated}"
        );
        memory.set_fail_unmap_at(None);
        assert_eq!(proc_rows(&dispatcher), before, "delegated={delegated}");
        assert_eq!(memory.read_bytes(a, 4).unwrap(), b"keep");
        if let Some(root) = &root {
            let node = root.node(a).expect("the source stays a root mapping");
            assert_eq!((node.0, node.1, node.2), (a, a + 2 * PAGE, true));
        }
        // The move then succeeds once the source can be reclaimed.
        let moved = returned(mremap(
            &mut dispatcher,
            &mut memory,
            [a, 2 * PAGE, 4 * PAGE, MREMAP_MAYMOVE, 0],
        )) as u64;
        assert_ne!(moved, a);
        assert_eq!(memory.read_bytes(moved, 4).unwrap(), b"keep");
    }
}

/// The fixture `el1_delegated_root_concurrent_vma_ops` in miniature: the
/// pre-fork region, then A (protect the middle, cut its tail), B (punch a
/// hole), with the protect and unmap served by the guest venue. Every step
/// must read back from /proc exactly as on a host-setup MM, which is the
/// Linux answer (adjacent same-flag anonymous VMAs merge).
#[test]
fn delegated_served_mprotect_and_munmap_read_back_as_linux_rows() {
    let arena = |d: &SyscallDispatcher, _: &CountingMmapMemory| {
        proc_rows(d)
            .into_iter()
            .filter(|r| r.start >= LINUX_MMAP_BASE && r.start < LINUX_MMAP_BASE + 64 * PAGE)
            .map(|r| (r.start, r.end, r.read, r.write, r.execute, r.path))
            .collect::<Vec<_>>()
    };
    let mut twin = Twin::new();
    let shared = LINUX_MMAP_BASE + 5 * PAGE;
    let a = shared + 8 * PAGE;
    let b = a + 8 * PAGE;
    twin.host_anonymous(shared, 8 * PAGE, RW);
    for page in 0..8 {
        twin.touch(shared + page * PAGE);
    }
    twin.same("shared", arena);
    // Protect one page of the pre-fork region and restore it.
    twin.mprotect(shared + PAGE, PAGE, LINUX_PROT_READ);
    twin.same("protect shared page", arena);
    twin.mprotect(shared + PAGE, PAGE, RW);
    twin.same("restore shared page", arena);
    assert_eq!(
        arena(&twin.delegated, &twin.delegated_memory)
            .iter()
            .map(|r| (r.0, r.1))
            .collect::<Vec<_>>(),
        vec![(shared, shared + 8 * PAGE)],
        "one merged row after the restore"
    );
    twin.host_anonymous(a, 8 * PAGE, RW);
    twin.same("map A", arena);
    twin.mprotect(a + 3 * PAGE, 2 * PAGE, LINUX_PROT_READ);
    twin.same("protect A middle", arena);
    twin.host_anonymous(b, 4 * PAGE, RW);
    twin.munmap(b + PAGE, 2 * PAGE);
    twin.same("hole in B", arena);
    twin.munmap(a + 7 * PAGE, PAGE);
    twin.same("unmap A tail", arena);
    twin.mprotect(shared + 2 * PAGE, PAGE, LINUX_PROT_READ);
    twin.same("protect shared page again", arena);
    twin.mprotect(shared + 2 * PAGE, PAGE, RW);
    twin.same("restore shared page again", arena);
}

#[test]
fn delegated_proc_maps_omits_hidden_arena_backing() {
    let dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    let layout = dispatcher.mem().lock().layout;
    dispatcher.mem().lock().address_space_regions = Some(vec![ProcMapsEntry {
        start: layout.mmap_base,
        end: layout.mmap_base + layout.mmap_size,
        read: true,
        write: true,
        execute: true,
        sharing: carrick_vfs::ProcMapSharing::Private,
        path: "hidden arena backing".to_owned(),
    }]);
    let start = root
        .guest_mmap(
            Placement::Anywhere,
            2 * PAGE,
            ReservationProtection::READ_WRITE,
        )
        .unwrap();
    let rows = dispatcher
        .mem()
        .lock()
        .proc_memory()
        .unwrap()
        .regions
        .unwrap();
    assert_eq!(rows.len(), 1, "only Linux VMAs belong in proc maps");
    assert_eq!((rows[0].start, rows[0].end), (start, start + 2 * PAGE));
    assert!(rows[0].read && rows[0].write && !rows[0].execute);
    assert!(rows[0].path.is_empty());
}

/// After a fork both MMs see the pre-fork region: an mprotect and restore of
/// one page must leave ONE row in the parent (root rows) and in the child
/// (host-setup rows).
#[test]
fn delegated_fork_then_protect_restore_leaves_one_row_in_both_mms() {
    use carrick_abi::LinuxProtFlags;
    let dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    let shared = root
        .guest_mmap(
            Placement::Anywhere,
            8 * PAGE,
            ReservationProtection::READ_WRITE,
        )
        .unwrap();
    let child = fork_child(&dispatcher);
    let child_root = root.publish_child(&child);
    assert_eq!(
        fork_commit(&dispatcher, &child),
        Ok(El1Admission::Delegated)
    );
    let rows = |regions: Vec<ProcMapsEntry>| {
        regions
            .into_iter()
            .filter(|r| r.start >= shared && r.start < shared + 8 * PAGE)
            .map(|r| (r.start, r.end))
            .collect::<Vec<_>>()
    };
    let whole = vec![(shared, shared + 8 * PAGE)];
    assert_eq!(rows(proc_rows(&child)), whole);
    for prot in [
        LinuxProtFlags::READ,
        LinuxProtFlags::READ | LinuxProtFlags::WRITE,
    ] {
        child_root.guest_mprotect(
            shared + PAGE,
            PAGE,
            ReservationProtection::from_bits(prot.bits()).unwrap(),
        );
    }
    assert_eq!(
        rows(proc_rows(&child)),
        whole,
        "child after protect+restore"
    );
    root.guest_mprotect(shared + PAGE, PAGE, READ);
    root.guest_mprotect(shared + PAGE, PAGE, ReservationProtection::READ_WRITE);
    assert_eq!(
        rows(proc_rows(&dispatcher)),
        whole,
        "parent after protect+restore"
    );
}

// S3 T4: the ONE production admission (`admit_el1_reservations`) at bind
// and at fork commit.

/// A copied-MM fork of `dispatcher` through the production prepare/commit
/// pair: the child dispatcher, its root not yet published.
pub(in crate::dispatch) fn fork_child(dispatcher: &SyscallDispatcher) -> SyscallDispatcher {
    let parent_mm = dispatcher.mm_authority().mm_id;
    let child_mm = crate::kernel::MmId::from_registry_allocation(
        std::num::NonZeroU64::new(parent_mm.raw() + 1).unwrap(),
    );
    let prepared = dispatcher
        .prepare_fork_mm(parent_mm, child_mm, crate::kernel::CloneObjectMode::Copy)
        .unwrap();
    dispatcher
        .fork_clone_with_prepared_mm(parent_mm, child_mm, 100, 101, prepared)
        .ok()
        .unwrap()
}

/// Reservation-only owner effect for these VM-free kernel metadata fixtures.
/// The production descriptor/COW transaction is exercised in carrick-el1's
/// owner matrix; this fixture supplies its exact origin receipt to attachment.
fn fixture_owner_fork(
    parent: &SyscallDispatcher,
    child: &SyscallDispatcher,
) -> Result<
    (
        carrick_el1_abi::PortalForkCompletion,
        Vec<(std::num::NonZeroU64, std::num::NonZeroU64)>,
    ),
    Refusal,
> {
    let parent_authority = parent.mm_authority();
    let child_authority = child.mm_authority();
    let seed = child
        .mem()
        .lock()
        .host_arena()
        .and_then(|arena| arena.fork_seed)
        .ok_or(Refusal::Stale)?;
    let provider = parent_authority
        .reservation_provider_for_publication()
        .ok_or(Refusal::Stale)?;
    let view = provider.prepare()?;
    let mut parent_root = view.lock(
        ReservationMm::new(parent_authority.mm_id.raw()).ok_or(Refusal::Stale)?,
        &carrick_el1::memory::reservations::NoRootWait,
    )?;
    if parent_root.generation() != seed.generation || parent_root.mm() != seed.parent {
        return Err(Refusal::Stale);
    }
    let mut child_root = view.lock(
        ReservationMm::new(child_authority.mm_id.raw()).ok_or(Refusal::Stale)?,
        &carrick_el1::memory::reservations::NoRootWait,
    )?;
    let nz = |value| std::num::NonZeroU64::new(value).unwrap();
    let request = carrick_el1_abi::PortalForkRequest {
        operation: carrick_el1_abi::PortalOperation {
            carrier: nz(1),
            mm: parent_root.mm(),
            incarnation: nz(parent_root.incarnation().raw()),
            sequence: parent_root.next_transfer_sequence()?,
        },
        parent_generation: parent_root.generation(),
        child_mm: child_root.mm(),
        child_tables: carrick_el1_abi::PortalForkTableArena::new(0x800000, 0x200000).unwrap(),
        parent_tables: carrick_el1_abi::PortalForkTableArena::new(0xa00000, 0x200000).unwrap(),
        kernel_control_ipa: 0xc00000,
    };
    let mut sources = Vec::new();
    parent_root.observe_mappings(&mut |mapping| {
        if !mapping.flags.intersects(
            carrick_el1_abi::ReservationNodeFlags::DONTFORK
                .union(carrick_el1_abi::ReservationNodeFlags::WIPEONFORK),
        ) && let Some(source) = mapping.host_backing
        {
            sources.push((source.handle(), source.generation()));
        }
    })?;
    child_root.set_fork_origin(request)?;
    parent_root.clone_into(&mut child_root)?;
    parent_root.begin_fork_publication(request)?;
    child_root.begin_fork_publication(request)?;
    let generation = parent_root.commit_fork_generation()?;
    let child_handle = unsafe {
        carrick_el1_abi::El1MmHandle::from_admitted_owner(
            request.operation.carrier,
            request.child_mm,
            nz(child_root.incarnation().raw()),
        )
    };
    Ok((
        carrick_el1_abi::PortalForkCompletion {
            request,
            child: child_handle,
            parent_generation: generation,
            child_tables_used: 0x4000,
            parent_tables_used: 0,
        },
        sources,
    ))
}
fn fixture_finish_owner_fork(
    parent: &SyscallDispatcher,
    child: &SyscallDispatcher,
    completion: carrick_el1_abi::PortalForkCompletion,
) {
    let provider = parent
        .mm_authority()
        .reservation_provider_for_publication()
        .unwrap();
    let view = provider.prepare().unwrap();
    view.lock(
        completion.request.operation.mm,
        &carrick_el1::memory::reservations::NoRootWait,
    )
    .unwrap()
    .finish_fork_publication(completion.request.operation)
    .unwrap();
    view.lock(
        completion.request.child_mm,
        &carrick_el1::memory::reservations::NoRootWait,
    )
    .unwrap()
    .finish_fork_publication(completion.request.operation)
    .unwrap();
    let _ = child;
}
/// The fork-commit admission of `child`, holding both MM permits and consuming
/// a root the owner already cloned, never a host projection/seed operation.
pub(in crate::dispatch) fn fork_commit(
    parent: &SyscallDispatcher,
    child: &SyscallDispatcher,
) -> Result<El1Admission, Refusal> {
    if child.mem().lock().delegated_root().is_some() {
        return Ok(El1Admission::Delegated);
    }
    let (completion, sources) = fixture_owner_fork(parent, child)?;
    let result = crate::dispatch::mm_mutation::test_support::with_permit(
        parent.mm_mutation_coordinator(),
        |parent_permit| {
            crate::dispatch::mm_mutation::test_support::with_permit(
                child.mm_mutation_coordinator(),
                |permit| {
                    child.mem_view().admit_el1_reservations(
                        permit,
                        El1AdmissionOrigin::OwnerForkCommit {
                            parent,
                            parent_permit,
                            completion: &completion,
                            inherited_sources: &sources,
                        },
                        true,
                    )
                },
            )
        },
    );
    if result.is_ok() {
        fixture_finish_owner_fork(parent, child, completion);
    }
    result
}

/// Every placement, `/proc` and charge answer an MM gives. `/proc` is read
/// per page over the image and the arena: host setup coalesces adjacent
/// rows whose lock or dump attributes differ, where Linux (and the root)
/// keeps separate VMAs, and host setup renders the loader's whole heap
/// backing row where the root renders `[heap]` up to the break (asserted
/// separately).
#[derive(Debug, PartialEq)]
struct MmAnswers {
    proc: Vec<ProcPage>,
    committed: u64,
    data: u64,
    locked: u64,
    brk: u64,
    high_water: u64,
}

const IMAGE: u64 = 0x40_0000;

fn mm_answers(dispatcher: &SyscallDispatcher, a: u64) -> MmAnswers {
    let authority = dispatcher.mem();
    let mem = authority.lock();
    let answers = MmAnswers {
        proc: Vec::new(),
        committed: committed_va_bytes(&mem),
        data: data_va_bytes(&mem),
        locked: mem.locked_bytes(),
        brk: mem.program_break(),
        high_water: mem.arena_high_water(),
    };
    drop(mem);
    let mut proc = proc_pages(dispatcher, IMAGE, 2);
    proc.extend(proc_pages(dispatcher, a, 6));
    MmAnswers { proc, ..answers }
}

const MADV_DONTDUMP: u64 = 16;

/// A mixed host-setup MM: anonymous rows (one mprotected, one locked, one
/// `MADV_DONTDUMP`), a heap, a private file mapping and a boot image region
/// outside the heap/arena layout.
fn populated_host_setup_mm() -> (SyscallDispatcher, CountingMmapMemory, u64) {
    let mut dispatcher = SyscallDispatcher::new();
    install_host_file_fd(&dispatcher, FILE_FD, &[0x5a; PAGE as usize]);
    let layout = dispatcher.mem().lock().layout;
    let region = |start: u64, end: u64, path: &str| ProcMapsEntry {
        start,
        end,
        read: true,
        write: true,
        execute: false,
        sharing: carrick_vfs::ProcMapSharing::Private,
        path: path.to_owned(),
    };
    // The boot image and the heap backing row the loader publishes.
    {
        let authority = dispatcher.mem();
        let mut mem = authority.lock();
        mem.core_file_mappings.push(crate::core_dump::FileMapping {
            start: IMAGE,
            end: IMAGE + 2 * PAGE,
            file_page_offset: 0,
            path: "/bin/image".into(),
        });
        mem.private_file_maps
            .push(super::backing::PrivateFileMapEntry {
                start: IMAGE,
                end: IMAGE + 2 * PAGE,
                offset: 0,
                backing: super::backing::PrivateFileBacking::LoadedImage {
                    initialized_offset: 0,
                    bytes: Arc::new(vec![0; (2 * PAGE) as usize]),
                },
            });
    }
    dispatcher.set_address_space_regions(vec![
        region(IMAGE, IMAGE + 2 * PAGE, "/bin/image"),
        region(layout.heap_base, layout.heap_base + layout.heap_size, ""),
    ]);
    let mut memory = arena_memory();
    let a = anon_mmap(&mut dispatcher, &mut memory, 0, 4 * PAGE);
    returned(host_mmap(
        &mut dispatcher,
        &mut memory,
        a + 4 * PAGE,
        PAGE,
        LINUX_PROT_READ,
        LINUX_MAP_PRIVATE | LINUX_MAP_FIXED,
        FILE_FD,
    ));
    for (number, args) in [
        (SYS_MPROTECT, [a + PAGE, PAGE, LINUX_PROT_READ, 0, 0, 0]),
        (SYS_MLOCK, [a + 2 * PAGE, PAGE, 0, 0, 0, 0]),
        (SYS_MADVISE, [a + 3 * PAGE, PAGE, MADV_DONTDUMP, 0, 0, 0]),
    ] {
        assert_eq!(
            returned(call(&mut dispatcher, &mut memory, number, args)),
            0
        );
    }
    let heap = dispatcher.mem().lock().layout.heap_base;
    let mut heap_memory = CountingMmapMemory::new(heap, (4 * PAGE) as usize);
    assert_eq!(
        returned(call(
            &mut dispatcher,
            &mut heap_memory,
            SYS_BRK,
            [heap + 2 * PAGE, 0, 0, 0, 0, 0],
        )) as u64,
        heap + 2 * PAGE
    );
    (dispatcher, memory, a)
}

#[test]
fn delegated_bind_admission_is_exact_against_its_host_setup_twin() {
    let (twin, twin_memory, a) = populated_host_setup_mm();
    let (live, live_memory, b) = populated_host_setup_mm();
    assert_eq!(a, b);
    let before = mm_answers(&live, a);
    assert_eq!(before, mm_answers(&twin, a));

    let root = Root::admit(&live);
    assert!(live.mem().lock().delegated_root().is_some());
    // The anonymous rows left the host; the root owns them with their
    // protections and attributes.
    assert!(host_owns_no_anonymous_row(&live, a, a + 4 * PAGE));
    assert_eq!(
        root.node(a + PAGE),
        Some((a + PAGE, a + 2 * PAGE, true, ANON_FLAGS))
    );
    assert_eq!(
        root.node(a + 2 * PAGE),
        Some((a + 2 * PAGE, a + 3 * PAGE, true, ANON_FLAGS | LOCKED))
    );
    assert!(
        root.lock()
            .mapping(a + 4 * PAGE)
            .is_some_and(|m| !m.anonymous)
    );
    assert_eq!(
        root.lock().mapping(a + PAGE).map(|m| m.protection),
        Some(READ)
    );
    // Every reader answers as the host-setup twin: rows, /proc, charges.
    assert_eq!(mm_answers(&live, a), before);
    // The root renders the heap as Linux does: `[heap]` up to the break.
    let heap = live.mem().lock().layout.heap_base;
    let rw_heap = Some((true, true, false, "[heap]".to_owned()));
    assert_eq!(
        proc_pages(&live, heap, 4),
        [rw_heap.clone(), rw_heap, None, None]
    );
    assert_eq!(
        mincore(&live, &live_memory, a, 5),
        mincore(&twin, &twin_memory, a, 5)
    );
    let pages: Vec<u64> = (0..5).map(|page| a + page * PAGE).collect();
    assert_eq!(fault_answers(&live, &pages), fault_answers(&twin, &pages));
    // Idempotent for its own root.
    assert_eq!(
        admit(&live, El1AdmissionOrigin::Bind, true),
        Ok(El1Admission::Delegated)
    );
}

#[test]
fn delegated_bind_admission_seals_the_exact_external_charges() {
    let (dispatcher, _memory, a) = populated_host_setup_mm();
    let root = Root::publish(&dispatcher);
    assert_eq!(
        admit(&dispatcher, El1AdmissionOrigin::Bind, true),
        Ok(El1Admission::Delegated)
    );
    // Canonical boot image rows retain their source in the owner as well;
    // no address or data charges remain external to the reservation tree.
    let layout = carrick_personality_linux::mm::LinuxReservationLayout::from(root.lock().layout());
    assert_eq!(
        (layout.external_address_bytes, layout.external_data_bytes),
        (0, 0)
    );
    let charges = root.lock().charges();
    let answers = mm_answers(&dispatcher, a);
    assert_eq!(
        charges.bytes + layout.external_address_bytes,
        answers.committed
    );
    assert_eq!(charges.data + layout.external_data_bytes, answers.data);
}

#[test]
fn delegated_bind_admission_decides_against_a_finite_rlimit_from_its_first_proposal() {
    let (dispatcher, _memory, _) = populated_host_setup_mm();
    let root = Root::publish(&dispatcher);
    let committed = committed_va_bytes(&dispatcher.mem().lock());
    dispatcher
        .capture_one_task_context()
        .unwrap()
        .task()
        .replace_rlimit(carrick_abi::LinuxResource::As, |_| {
            Ok::<_, std::convert::Infallible>(carrick_abi::LinuxRlimit::new(
                committed + PAGE,
                LINUX_RLIM_INFINITY,
            ))
        })
        .expect("set RLIMIT_AS");
    assert_eq!(
        admit(&dispatcher, El1AdmissionOrigin::Bind, true),
        Ok(El1Admission::Delegated)
    );
    // No host step ran since the admission: the guest venue's first
    // decisions see the whole MM's charges.
    assert_eq!(
        root.guest_mmap(
            Placement::Anywhere,
            2 * PAGE,
            ReservationProtection::READ_WRITE
        ),
        Err(Refusal::Limit)
    );
    assert!(
        root.guest_mmap(Placement::Anywhere, PAGE, ReservationProtection::READ_WRITE)
            .is_ok()
    );
}

#[test]
fn delegated_admission_hatch_keeps_the_mm_in_host_setup() {
    let (dispatcher, _memory, a) = populated_host_setup_mm();
    let root = Root::publish(&dispatcher);
    let before = mm_answers(&dispatcher, a);
    // `CARRICK_EL1_RESERVATIONS=0`: the same entry point admits nothing.
    assert_eq!(
        admit(&dispatcher, El1AdmissionOrigin::Bind, false),
        Ok(El1Admission::HostSetup)
    );
    assert!(dispatcher.mem().lock().host_arena().is_some());
    assert!(!root.lock().is_admitted());
    assert!(root.lock().mapping(a).is_none());
    assert_eq!(mm_answers(&dispatcher, a), before);
    // A carrier without a provider is host setup too.
    let (bare, _bare_memory, _) = populated_host_setup_mm();
    assert_eq!(
        admit(&bare, El1AdmissionOrigin::Bind, true),
        Ok(El1Admission::HostSetup)
    );
}

#[test]
fn delegated_fork_commit_seeds_a_delegated_child_root_with_the_parents_rows() {
    let (parent, _memory, a) = populated_host_setup_mm();
    let root = Root::admit(&parent);
    let guest = root
        .guest_mmap(
            Placement::Anywhere,
            2 * PAGE,
            ReservationProtection::READ_WRITE,
        )
        .unwrap();
    let before = mm_answers(&parent, a);

    let child = fork_child(&parent);
    // A fork twin is sealed only by its fork commit, never as a bind.
    let child_root = root.publish_child(&child);
    assert_eq!(
        admit(&child, El1AdmissionOrigin::Bind, true),
        Err(Refusal::Stale)
    );
    assert_eq!(fork_commit(&parent, &child), Ok(El1Admission::Delegated));

    // The child stays delegated, its root seeded with the parent's rows.
    assert!(child.mem().lock().delegated_root().is_some());
    assert!(host_owns_no_anonymous_row(&child, a, a + 4 * PAGE));
    assert!(host_owns_no_anonymous_row(&child, guest, guest + 2 * PAGE));
    for address in [a, a + PAGE, a + 2 * PAGE, a + 3 * PAGE, a + 4 * PAGE, guest] {
        assert_eq!(
            child_root.lock().mapping(address).map(|m| (
                m.range,
                m.protection,
                m.anonymous,
                m.flags
            )),
            root.lock()
                .mapping(address)
                .map(|m| (m.range, m.protection, m.anonymous, m.flags)),
            "child root node at {address:#x}"
        );
    }
    assert_eq!(mm_answers(&child, a), before);
    // Idempotent for its own root.
    assert_eq!(fork_commit(&parent, &child), Ok(El1Admission::Delegated));

    // Two live MMs: each root moves on alone.
    root.guest_munmap(guest, 2 * PAGE);
    assert!(child_root.lock().mapping(guest).is_some());
    child_root.guest_munmap(a, PAGE);
    assert!(root.lock().mapping(a).is_some());
    assert!(proc_row_at(&parent, a).is_some());
    assert!(proc_row_at(&child, a).is_none());
    assert!(proc_row_at(&child, guest).is_some());
}

#[test]
fn delegated_fork_commit_refuses_a_parent_that_moved_on() {
    let (parent, _memory, _) = populated_host_setup_mm();
    let root = Root::admit(&parent);
    let child = fork_child(&parent);
    let child_root = root.publish_child(&child);
    // The parent root's generation moved after the twin was taken.
    root.guest_mmap(Placement::Anywhere, PAGE, ReservationProtection::READ_WRITE)
        .unwrap();
    assert_eq!(fork_commit(&parent, &child), Err(Refusal::Stale));
    assert!(child.mem().lock().host_arena().is_some());
    assert!(!child_root.lock().is_admitted());
}

// S3 T4b: returns guest EL1 deferred are reconciled by the host venue in one
// transaction and acknowledged; a fork commit derives the child's authority
// and admits its root.

impl Root {
    /// What guest EL1 does for `munmap` of RESIDENT anonymous memory: retire
    /// its stage-1 terminals in place and journal the range as a return the
    /// host owes (`complete_deferring_return`), frames still in inventory.
    fn guest_munmap_resident(&self, start: u64, len: u64) {
        let mut root = self.lock();
        let range = ReservationRange::new(start, start + len).unwrap();
        let Decision::Work(request) = root.munmap(range).unwrap() else {
            panic!("a resident munmap carries work");
        };
        let slot = root.reserve_return(range).unwrap();
        let completion = unsafe {
            ReservationCompletion::after_descriptor_and_backing_commit(
                request,
                ReservationBackingReceipt {
                    receipt: request.sequence.raw(),
                    granted_bytes: 0,
                    returned_bytes: 0,
                },
            )
        }
        .unwrap();
        root.complete_deferring_return(completion, slot).unwrap();
    }

    /// The extents this root owes the host.
    fn owed(&self) -> Vec<(u64, u64)> {
        let mut owed = Vec::new();
        self.lock().observe_deferred_returns(&mut |entry| {
            owed.push((entry.range.start(), entry.range.end()));
        });
        owed
    }
}

/// `dispatcher`'s reconciliation at a host boundary, under its own permit.
fn reconcile(
    dispatcher: &SyscallDispatcher,
    memory: &mut CountingMmapMemory,
) -> Result<usize, crate::dispatch::mem::el1_reservations::El1ReturnError> {
    crate::dispatch::mm_mutation::test_support::with_permit(
        dispatcher.mm_mutation_coordinator(),
        |permit| dispatcher.reconcile_el1_deferred_returns(permit, memory),
    )
}

#[test]
fn delegated_el1_resident_munmap_reconciles_at_the_next_host_boundary() {
    let (dispatcher, mut memory, _) = populated_host_setup_mm();
    let root = Root::admit(&dispatcher);
    let first = root
        .guest_mmap(
            Placement::Anywhere,
            2 * PAGE,
            ReservationProtection::READ_WRITE,
        )
        .unwrap();
    let second = root
        .guest_mmap(
            Placement::Anywhere,
            2 * PAGE,
            ReservationProtection::READ_WRITE,
        )
        .unwrap();
    // Two EL1-served resident munmaps: both owed, VA not placeable again.
    root.guest_munmap_resident(first, 2 * PAGE);
    root.guest_munmap_resident(second + PAGE, PAGE);
    let owed = root.owed();
    assert_eq!(owed.len(), 2, "{owed:x?}");
    assert!(dispatcher.el1_returns_owed());
    assert_eq!(
        root.guest_mmap(
            Placement::Fixed(first),
            PAGE,
            ReservationProtection::READ_WRITE
        ),
        Err(Refusal::Busy)
    );

    // The next host boundary: ONE transaction retires every owed extent
    // through the backend (its frames return), then acknowledges.
    memory.unmap_log.borrow_mut().clear();
    assert_eq!(reconcile(&dispatcher, &mut memory).unwrap(), 2);
    let mut retired = memory.unmap_log.borrow().clone();
    retired.sort_unstable();
    let mut expected: Vec<(u64, usize)> = owed
        .iter()
        .map(|&(start, end)| (start, (end - start) as usize))
        .collect();
    expected.sort_unstable();
    assert_eq!(retired, expected, "each owed extent retired exactly once");
    assert!(root.owed().is_empty());
    assert!(!dispatcher.el1_returns_owed());
    // Acknowledged: the VAs are placeable again, by either venue.
    assert_eq!(
        root.guest_mmap(
            Placement::Fixed(first),
            PAGE,
            ReservationProtection::READ_WRITE
        ),
        Ok(first)
    );
    // Idempotent: nothing is owed, nothing retires again.
    memory.unmap_log.borrow_mut().clear();
    assert_eq!(reconcile(&dispatcher, &mut memory).unwrap(), 0);
    assert!(memory.unmap_log.borrow().is_empty());
}

#[test]
fn delegated_failed_return_reconciliation_acknowledges_nothing() {
    let (dispatcher, mut memory, _) = populated_host_setup_mm();
    let root = Root::admit(&dispatcher);
    let first = root
        .guest_mmap(
            Placement::Anywhere,
            2 * PAGE,
            ReservationProtection::READ_WRITE,
        )
        .unwrap();
    root.guest_munmap_resident(first, 2 * PAGE);
    memory.set_fail_unmap_at(Some(first));
    assert!(matches!(
        reconcile(&dispatcher, &mut memory),
        Err(crate::dispatch::mem::el1_reservations::El1ReturnError::Backend { .. })
    ));
    // Still owed: the frames stay unreusable until a retirement succeeds.
    assert_eq!(root.owed(), vec![(first, first + 2 * PAGE)]);
    memory.set_fail_unmap_at(None);
    assert_eq!(reconcile(&dispatcher, &mut memory).unwrap(), 1);
    assert!(root.owed().is_empty());
}

/// #1480: the host venue settles through the neutral transaction's commit
/// order. Every owed extent's backend retirement runs before any extent's
/// host facts are dropped, so a failure at extent 2 of 3 leaves extent 1's
/// facts too. The retry settles all three; extent 1 retires again as a
/// backend no-op.
#[test]
fn delegated_failed_extent_applies_nothing_and_the_retry_settles_all() {
    let (dispatcher, mut memory, _) = populated_host_setup_mm();
    let root = Root::admit(&dispatcher);
    let mapped = root
        .guest_mmap(
            Placement::Anywhere,
            6 * PAGE,
            ReservationProtection::READ_WRITE,
        )
        .unwrap();
    let extents = [mapped, mapped + 2 * PAGE, mapped + 4 * PAGE];
    for start in extents {
        root.guest_munmap_resident(start, PAGE);
    }
    assert_eq!(root.owed().len(), 3);
    memory.unmap_log.borrow_mut().clear();
    memory.set_fail_unmap_at(Some(extents[1]));
    assert!(matches!(
        reconcile(&dispatcher, &mut memory),
        Err(crate::dispatch::mem::el1_reservations::El1ReturnError::Backend { range, .. })
            if range.start() == extents[1]
    ));
    assert_eq!(
        *memory.unmap_log.borrow(),
        vec![(extents[0], PAGE as usize)],
        "extent 1 retired before extent 2 failed"
    );
    assert!(
        memory.root_return_log.borrow().is_empty(),
        "no extent's host facts dropped before every retirement held"
    );
    assert_eq!(root.owed().len(), 3, "nothing acknowledged");

    memory.set_fail_unmap_at(None);
    memory.unmap_log.borrow_mut().clear();
    assert_eq!(reconcile(&dispatcher, &mut memory).unwrap(), 3);
    let expected: Vec<(u64, usize)> = extents.iter().map(|&s| (s, PAGE as usize)).collect();
    let mut retired = memory.unmap_log.borrow().clone();
    retired.sort_unstable();
    assert_eq!(retired, expected);
    let mut returned = memory.root_return_log.borrow().clone();
    returned.sort_unstable();
    assert_eq!(returned, expected, "each extent applied exactly once");
    assert!(root.owed().is_empty());
}

#[test]
fn delegated_host_mmap_over_an_owed_range_reconciles_first() {
    let (mut dispatcher, mut memory, _) = populated_host_setup_mm();
    let root = Root::admit(&dispatcher);
    let first = root
        .guest_mmap(
            Placement::Anywhere,
            2 * PAGE,
            ReservationProtection::READ_WRITE,
        )
        .unwrap();
    root.guest_munmap_resident(first, 2 * PAGE);
    // A host MAP_FIXED over the owed range: the host venue reconciles the
    // owed return before it plans, so the Prepare lands on settled memory.
    memory.unmap_log.borrow_mut().clear();
    assert_eq!(
        returned(host_mmap(
            &mut dispatcher,
            &mut memory,
            first,
            PAGE,
            RW,
            ANON | LINUX_MAP_FIXED,
            -1,
        )) as u64,
        first
    );
    assert!(root.owed().is_empty());
    assert_eq!(
        memory.unmap_log.borrow().first().copied(),
        Some((first, (2 * PAGE) as usize))
    );
    assert!(root.lock().mapping(first).is_some_and(|m| m.anonymous));
}

/// #4182: a host mapping syscall settles the returns its EL1 root owes
/// inside the syscall's captured KernelContext. The settlement drops each
/// extent's host mapping facts (`remove_mapping_metadata`), which reads the
/// MM's io_uring joins through `captured_mm`; before the fix it ran ahead
/// of the scope, and production died with "mm access escaped its captured
/// KernelContext scope at .../mem/backing.rs:1493" (cpython-float on the
/// soft native fork profile, run 50136800679).
#[test]
fn delegated_owed_return_settlement_stays_in_the_syscall_scope() {
    let (mut dispatcher, mut memory, _) = populated_host_setup_mm();
    let root = Root::admit(&dispatcher);
    let first = root
        .guest_mmap(
            Placement::Anywhere,
            2 * PAGE,
            ReservationProtection::READ_WRITE,
        )
        .unwrap();
    root.guest_munmap_resident(first, 2 * PAGE);
    assert!(dispatcher.el1_returns_owed());
    crate::dispatch::test_mm_escapes::drain();

    let mapped = returned(host_mmap(
        &mut dispatcher,
        &mut memory,
        0,
        PAGE,
        RW,
        ANON,
        -1,
    ));
    assert!(mapped > 0, "the host mmap failed: {mapped}");
    assert!(root.owed().is_empty(), "the owed return was not settled");
    assert_eq!(
        crate::dispatch::test_mm_escapes::drain(),
        Vec::<String>::new(),
        "owed-return settlement reached the MM outside the syscall's captured scope"
    );
}

#[test]
fn delegated_final_settlement_drains_owed_returns() {
    let (dispatcher, _memory, _) = populated_host_setup_mm();
    let root = Root::admit(&dispatcher);
    let first = root
        .guest_mmap(
            Placement::Anywhere,
            4 * PAGE,
            ReservationProtection::READ_WRITE,
        )
        .unwrap();
    root.guest_munmap_resident(first, 2 * PAGE);
    root.guest_munmap_resident(first + 3 * PAGE, PAGE);
    assert_eq!(root.owed().len(), 2);
    assert_eq!(root.lock().retire(), Err(Refusal::Busy));
    assert_eq!(root.owed().len(), 2, "ordinary retirement preserves debt");
    let Decision::Work(pending) = root
        .lock()
        .mmap(
            Placement::Fixed(first + 8 * PAGE),
            PAGE,
            ReservationProtection::READ_WRITE,
        )
        .unwrap()
    else {
        panic!("expected pending mapping");
    };
    assert_eq!(root.lock().retire_final(), Err(Refusal::Busy));
    assert_eq!(
        root.owed().len(),
        2,
        "failed final retirement preserves debt"
    );
    root.lock().refuse(pending).unwrap();
    // Final-MM settlement (`mm_occupancy::retire_reservation_root`): owed
    // returns never make the root Busy; both extents stay owed under the
    // retired key until the MM's frames are released.
    assert_eq!(root.lock().retire_final(), Ok(2));
    let slot = root.carrier.slot(root.mm).unwrap();
    assert_eq!(
        root.carrier.table.lock(slot, root.mm).err(),
        Some(Refusal::Stale)
    );
    let other = SyscallDispatcher::new();
    let other_root = Root {
        carrier: root.carrier.clone(),
        mm: root.carrier.publish(&other),
    };
    let model = other_root.lock();
    let mut owed = 0;
    model.observe_deferred_returns(&mut |_| owed += 1);
    assert_eq!(owed, 0, "the retired MM's debt is its own");
    drop(model);
    // The host venue released the MM's frames: its receipt frees exactly
    // the retired root's two slots.
    let venue = Box::new(carrick_sched_core::AddressSpaces::new());
    let absent = venue.unpublished(root.mm.raw()).unwrap();
    let receipt = carrick_el1_abi::MmReleaseReceipt::released(&absent, |_| true).unwrap();
    assert_eq!(
        carrick_el1_abi::RetiredReturns::settle_whole_mm(&**root.carrier.table, receipt),
        Ok(2)
    );
    let receipt = carrick_el1_abi::MmReleaseReceipt::released(&absent, |_| true).unwrap();
    assert_eq!(
        carrick_el1_abi::RetiredReturns::settle_whole_mm(&**root.carrier.table, receipt),
        Ok(0)
    );
}

/// The parent's fork transaction over `child`, as `commit_parent` holds it.
fn with_fork_commit<T>(
    parent: &SyscallDispatcher,
    child: &SyscallDispatcher,
    step: impl FnOnce(
        Result<
            crate::dispatch::mm_mutation::ForkCommit<'_>,
            crate::dispatch::mm_mutation::ForkCommitRefusal,
        >,
    ) -> T,
) -> T {
    crate::dispatch::mm_mutation::test_support::with_guard(
        parent.mm_mutation_coordinator(),
        |guard| {
            let topology = guard.begin_transaction();
            step(guard.fork_commit(&topology, child))
        },
    )
}

#[test]
fn fork_commit_admits_the_published_child_root() {
    let (parent, mut memory, a) = populated_host_setup_mm();
    let root = Root::admit(&parent);
    let guest = root
        .guest_mmap(
            Placement::Anywhere,
            2 * PAGE,
            ReservationProtection::READ_WRITE,
        )
        .unwrap();
    // An owed return before the fork: the fork boundary reconciles first,
    // so the child is seeded from settled memory.
    root.guest_munmap_resident(guest, PAGE);
    assert_eq!(reconcile(&parent, &mut memory).unwrap(), 1);
    let child = fork_child(&parent);
    let admitted = with_fork_commit(&parent, &child, |commit| {
        let commit = commit.expect("a fork commit over the parent's own twin");
        assert_eq!(commit.child_mm(), child.mm_authority().mm_id);
        // The carrier publishes the child's root (production:
        // `publish_child_address_space` from its `Stage1MmLease`).
        let child_root = root.publish_child(&child);
        let (completion, sources) = fixture_owner_fork(&parent, &child).unwrap();
        let admission = commit.admit_owner_child_root(&parent, &completion, &sources);
        if admission.is_ok() {
            fixture_finish_owner_fork(&parent, &child, completion);
        }
        (admission, child_root)
    });
    let (admission, child_root) = admitted;
    assert_eq!(admission, Ok(El1Admission::Delegated));
    assert!(child.mem().lock().delegated_root().is_some());
    assert!(child_root.lock().mapping(a).is_some());
    assert!(child_root.lock().mapping(guest + PAGE).is_some());
    assert!(child_root.lock().mapping(guest).is_none());
}

#[test]
fn fork_commit_cannot_be_forged_outside_a_fork() {
    let (parent, _memory, _) = populated_host_setup_mm();
    let root = Root::admit(&parent);
    let child = fork_child(&parent);
    // The parent itself is no child.
    with_fork_commit(&parent, &parent, |commit| {
        assert_eq!(
            commit.err(),
            Some(crate::dispatch::mm_mutation::ForkCommitRefusal::SharedMm)
        );
    });
    // A transaction another MM's guard minted names no fork of this parent.
    let (stranger, _, _) = populated_host_setup_mm();
    crate::dispatch::mm_mutation::test_support::with_guard(
        parent.mm_mutation_coordinator(),
        |guard| {
            crate::dispatch::mm_mutation::test_support::with_guard(
                stranger.mm_mutation_coordinator(),
                |other| {
                    let foreign = other.begin_transaction();
                    assert_eq!(
                        guard.fork_commit(&foreign, &child).err(),
                        Some(crate::dispatch::mm_mutation::ForkCommitRefusal::ForeignTransaction)
                    );
                },
            );
        },
    );
    // Another parent's fork twin is not this parent's child.
    let stranger_root = Root::admit(&stranger);
    let strangers_child = fork_child(&stranger);
    with_fork_commit(&parent, &strangers_child, |commit| {
        assert_eq!(
            commit.err(),
            Some(crate::dispatch::mm_mutation::ForkCommitRefusal::NotThisParentsChild)
        );
    });
    drop(stranger_root);
    // An MM that published its address space may have run: no commit.
    child.mm_authority().seal_reservation_provider();
    with_fork_commit(&parent, &child, |commit| {
        assert_eq!(
            commit.err(),
            Some(crate::dispatch::mm_mutation::ForkCommitRefusal::ChildPublished)
        );
    });
    drop(root);
}

/// Contract `kernel.el1.anonymous-first-touch`: the bulk frame grant of an
/// untouched root-owned page is published from pristine zero provenance,
/// exactly as on host setup. A guest-venue `mmap` never crosses to the host,
/// so the root's untouched non-resident pages are that provenance; without
/// it every first touch of EL1-placed memory fell back to page-granular
/// host service (signed: ~2 exits per page).
#[test]
fn delegated_frame_grant_span_carries_pristine_provenance() {
    let mut twin = Twin::new();
    // As on HVF: host-setup anonymous mmap is lazy (deferred) backing.
    twin.host_memory.defer_anon = true;
    twin.delegated_memory.defer_anon = true;
    let base = LINUX_MMAP_BASE + 4 * PAGE;
    twin.anonymous(base, 4 * PAGE, RW);
    let grant_is_pristine = |dispatcher: &SyscallDispatcher, page: u64| {
        let (start, len) = dispatcher
            .with_resident_frame_grant_plan_for_test(page, 4 * PAGE, |plan| {
                // What the runtime does right before preparing the backing.
                dispatcher.adopt_frame_grant_provenance(&plan);
                (plan.start(), plan.len())
            })
            .expect("an untouched anonymous page has a bulk grant plan");
        let state = dispatcher
            .deferred_anonymous_state(dispatcher.mm_authority().mm_id)
            .expect("the dispatcher's own deferred state");
        (
            start,
            len,
            state.covers_pristine(carrick_guest_mem::GuestVa::new(start), len as usize),
        )
    };
    twin.same("an untouched mapping's grant span", |d, _| {
        grant_is_pristine(d, base + PAGE)
    });
    assert!(grant_is_pristine(&twin.host, base + PAGE).2);

    // A touched page leaves the run; the rest stays pristine.
    twin.touch(base);
    twin.same("the grant span beside a touched page", |d, _| {
        grant_is_pristine(d, base + 2 * PAGE)
    });
}

/// Contract `kernel.el1.anonymous-first-touch`, fork: the host-setup twin
/// of a delegated parent keeps the pristine provenance of the parent root's
/// untouched pages, so the child's first touch is a bulk frame grant too.
/// A touched page is not pristine in either MM.
#[test]
fn delegated_fork_twin_keeps_pristine_provenance_of_untouched_root_pages() {
    let dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    let base = root
        .guest_mmap(
            Placement::Anywhere,
            4 * PAGE,
            ReservationProtection::READ_WRITE,
        )
        .unwrap();
    // The parent touches one page through the host fault path.
    dispatcher
        .with_resident_fault_plan_for_test(base, |plan| dispatcher.commit_resident_fault(plan));
    let child = fork_child(&dispatcher);
    let child_root = root.publish_child(&child);
    assert_eq!(
        fork_commit(&dispatcher, &child),
        Ok(El1Admission::Delegated)
    );
    assert!(child_root.node(base + PAGE).is_some());
    assert!(
        child
            .mem()
            .lock()
            .deferred_anonymous
            .snapshot()
            .pristine
            .is_empty()
    );
    assert!(child.mem().lock().semantic_vmas.find(base).is_none());
}

const STOCK_WINDOW: u64 = 16 * PAGE;

fn stock_span(dispatcher: &SyscallDispatcher, page: u64) -> Option<(u64, u64, bool)> {
    dispatcher.with_resident_frame_grant_plan_for_test(page, STOCK_WINDOW, |plan| {
        (plan.start(), plan.len(), plan.root_owned())
    })
}

/// Contract `kernel.el1.anonymous-reservations` (first-touch stock): a
/// root-owned first touch grants its whole aligned window, holes included,
/// so later guest-venue mmaps there find backing already prepared. A hole
/// is never itself a fault target.
#[test]
fn delegated_first_touch_stock_covers_the_roots_holes_in_the_window() {
    let dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    let base = LINUX_MMAP_BASE + STOCK_WINDOW;
    root.guest_mmap(
        Placement::Fixed(base + 2 * PAGE),
        PAGE,
        ReservationProtection::READ_WRITE,
    )
    .unwrap();
    // The faulting node and the holes of its half window: never a whole
    // block of stock.
    assert_eq!(
        stock_span(&dispatcher, base + 2 * PAGE),
        Some((base, STOCK_WINDOW / 2, true))
    );
    assert_eq!(stock_span(&dispatcher, base + 5 * PAGE), None);
}

/// A node edit between the owner read and the stock-policy lock must make
/// the adapter decline the stale observation, preserving caller fallback.
#[test]
fn delegated_private_stock_policy_rejects_changed_fault_node() {
    for replace in [false, true] {
        let dispatcher = SyscallDispatcher::new();
        let root = Root::admit(&dispatcher);
        let page = LINUX_MMAP_BASE + STOCK_WINDOW + 2 * PAGE;
        root.guest_mmap(
            Placement::Fixed(page),
            PAGE,
            ReservationProtection::READ_WRITE,
        )
        .unwrap();
        let authority = dispatcher.mem();
        let mem = authority.lock();
        let fault::FirstTouchOwner::Root(mapping, incarnation) =
            mem.try_first_touch_owner(page).unwrap()
        else {
            panic!("expected a root-owned fault node");
        };
        assert!(
            mem.try_root_grant_for_page(&mapping, incarnation, page, STOCK_WINDOW)
                .unwrap()
                .is_some()
        );
        if replace {
            root.guest_mmap(
                Placement::Fixed(page),
                PAGE,
                ReservationProtection::READ_WRITE,
            )
            .unwrap();
            assert_ne!(root.lock().node(page).unwrap().1, incarnation);
        } else {
            root.guest_mprotect(page, PAGE, READ);
            assert_eq!(root.lock().node(page).unwrap().1, incarnation);
        }
        assert!(
            mem.try_root_grant_for_page(&mapping, incarnation, page, STOCK_WINDOW)
                .unwrap()
                .is_none(),
            "stale observation after replacement={replace}"
        );
    }
}

/// The host adapter uses the shared policy without mixing occupancy between
/// two simultaneously admitted roots at identical VAs.
#[test]
fn delegated_private_stock_policy_keeps_two_live_mms_independent() {
    let first = SyscallDispatcher::new();
    let peer = SyscallDispatcher::new();
    let first_root = Root::admit(&first);
    let peer_root = Root::admit(&peer);
    let base = LINUX_MMAP_BASE + STOCK_WINDOW;
    for root in [&first_root, &peer_root] {
        root.guest_mmap(
            Placement::Fixed(base + 2 * PAGE),
            PAGE,
            ReservationProtection::READ_WRITE,
        )
        .unwrap();
    }
    assert_eq!(
        stock_span(&first, base + 2 * PAGE),
        Some((base, STOCK_WINDOW / 2, true))
    );
    first.with_resident_fault_plan_for_test(base + 2 * PAGE, |plan| {
        first.commit_resident_fault(plan)
    });
    assert_eq!(stock_span(&first, base + 2 * PAGE), None);
    assert_eq!(
        stock_span(&peer, base + 2 * PAGE),
        Some((base, STOCK_WINDOW / 2, true))
    );
    peer_root
        .guest_mmap(Placement::Fixed(base + 4 * PAGE), PAGE, READ)
        .unwrap();
    assert_eq!(
        stock_span(&peer, base + 2 * PAGE),
        Some((base, 4 * PAGE, true))
    );
    assert_eq!(
        stock_span(&first, base + 4 * PAGE),
        None,
        "a peer mapping never authorizes a hole"
    );
}

/// First-touch stock never covers another node (other protection), a
/// resident page, or an owed return the host has not reconciled.
#[test]
fn delegated_first_touch_stock_stops_at_nodes_resident_pages_and_owed_returns() {
    let dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    let base = LINUX_MMAP_BASE + STOCK_WINDOW;
    let rw = ReservationProtection::READ_WRITE;
    // An owed return at page 1, the faulting node at pages 4-5 (page 4
    // touched), a read-only node at page 8.
    root.guest_mmap(Placement::Fixed(base + PAGE), PAGE, rw)
        .unwrap();
    root.guest_munmap_resident(base + PAGE, PAGE);
    root.guest_mmap(Placement::Fixed(base + 4 * PAGE), 2 * PAGE, rw)
        .unwrap();
    root.guest_mmap(Placement::Fixed(base + 8 * PAGE), PAGE, READ)
        .unwrap();
    dispatcher.with_resident_fault_plan_for_test(base + 4 * PAGE, |plan| {
        dispatcher.commit_resident_fault(plan)
    });
    assert_eq!(
        stock_span(&dispatcher, base + 5 * PAGE),
        Some((base + 5 * PAGE, 3 * PAGE, true))
    );
    assert_eq!(
        stock_span(&dispatcher, base + 4 * PAGE),
        None,
        "a resident page is never granted again"
    );
}

/// The root's node reads so far (`DelegatedRoot::node_reads`).
fn root_node_reads(dispatcher: &SyscallDispatcher) -> usize {
    dispatcher
        .mem()
        .lock()
        .delegated_root()
        .expect("a delegated MM")
        .node_reads()
}

/// Unused first-touch stock is what a reconciliation returns: the root's
/// holes under the stock-holding grants this MM committed, never a node's
/// backing. A mapping that adopts a stocked hole takes it out of the stock.
#[test]
fn delegated_unused_first_touch_stock_is_the_roots_holes_under_its_grants() {
    let dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    let base = LINUX_MMAP_BASE + STOCK_WINDOW;
    let rw = ReservationProtection::READ_WRITE;
    root.guest_mmap(Placement::Fixed(base + 2 * PAGE), 2 * PAGE, rw)
        .unwrap();
    dispatcher
        .with_resident_frame_grant_plan_for_test(base + 2 * PAGE, STOCK_WINDOW, |plan| {
            assert!(plan.stock);
            dispatcher.commit_resident_frame_grant(plan)
        })
        .unwrap();
    let holes = |stock: Vec<ReservationRange>| -> Vec<(u64, u64)> {
        stock
            .iter()
            .map(|range| (range.start(), range.end()))
            .collect()
    };
    let (spans, stock) = dispatcher.mem_view().take_first_touch_stock();
    assert_eq!(
        holes(stock),
        vec![(base, base + 2 * PAGE), (base + 4 * PAGE, base + 8 * PAGE)]
    );
    // Not yet returned (the reconciliation's backend step owns that):
    // put the spans back, then let a mapping adopt one hole.
    dispatcher.mem_view().restore_first_touch_stock(spans);
    root.guest_mmap(Placement::Fixed(base + 4 * PAGE), 4 * PAGE, rw)
        .unwrap();
    let (_, stock) = dispatcher.mem_view().take_first_touch_stock();
    assert_eq!(holes(stock), vec![(base, base + 2 * PAGE)]);
    // Taken means gone: the next reconciliation has nothing to return.
    assert!(dispatcher.mem_view().take_first_touch_stock().1.is_empty());
}

#[test]
fn delegated_fork_materialized_drops_unconsumed_stock_provenance_only_in_child() {
    use carrick_guest_mem::GuestVa;
    let dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    let base = LINUX_MMAP_BASE + STOCK_WINDOW;
    root.guest_mmap(
        Placement::Fixed(base + 2 * PAGE),
        2 * PAGE,
        ReservationProtection::READ_WRITE,
    )
    .unwrap();
    dispatcher
        .with_resident_frame_grant_plan_for_test(base + 2 * PAGE, STOCK_WINDOW, |plan| {
            assert!(plan.stock);
            dispatcher.adopt_frame_grant_provenance(&plan);
            let state = dispatcher
                .deferred_anonymous_state(dispatcher.mm_authority().mm_id)
                .unwrap();
            state
                .begin_pristine_materialization(GuestVa::new(plan.start()), plan.len() as usize)
                .unwrap()
                .unwrap()
                .commit();
            dispatcher.commit_resident_frame_grant(plan);
        })
        .unwrap();
    let parent = dispatcher.mem();
    let before = parent.lock().deferred_anonymous.snapshot();
    let child = fork_child(&dispatcher);
    let child_root = root.publish_child(&child);
    assert_eq!(
        fork_commit(&dispatcher, &child),
        Ok(El1Admission::Delegated)
    );
    assert!(child.mem().lock().first_touch_stock.is_empty());
    assert!(
        child
            .mem()
            .lock()
            .deferred_anonymous
            .snapshot()
            .pristine
            .is_empty()
    );
    assert!(child_root.node(base + 2 * PAGE).is_some());
    assert!(child_root.node(base).is_none());
    assert_eq!(
        parent.lock().deferred_anonymous.snapshot(),
        before,
        "the parent keeps its stock backing"
    );
    assert!(!parent.lock().first_touch_stock.is_empty());
}

#[test]
fn delegated_fork_owner_refuses_stock_and_owed_returns_before_publication() {
    let dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    let base = LINUX_MMAP_BASE + STOCK_WINDOW;
    let rw = ReservationProtection::READ_WRITE;
    root.guest_mmap(Placement::Fixed(base + 2 * PAGE), 2 * PAGE, rw)
        .unwrap();
    dispatcher
        .with_resident_frame_grant_plan_for_test(base + 2 * PAGE, STOCK_WINDOW, |plan| {
            assert!(plan.stock);
            dispatcher.commit_resident_frame_grant(plan);
        })
        .unwrap();
    let retired = root
        .guest_mmap(Placement::Fixed(base + STOCK_WINDOW), PAGE, rw)
        .unwrap();
    root.guest_munmap_resident(retired, PAGE);
    let parent_mm = dispatcher.mm_authority().mm_id;
    let child_mm = crate::kernel::MmId::from_registry_allocation(
        std::num::NonZeroU64::new(parent_mm.raw() + 1).unwrap(),
    );
    assert!(
        dispatcher
            .prepare_fork_mm(parent_mm, child_mm, crate::kernel::CloneObjectMode::Copy)
            .is_ok(),
        "preparation creates only an unswitchable child identity, not a host snapshot"
    );
    assert!(
        !root.owed().is_empty(),
        "only the owner decides whether its outstanding stock/returns permit publication"
    );
    let mut memory = CountingMmapMemory::new(base, (2 * STOCK_WINDOW) as usize);
    reconcile(&dispatcher, &mut memory).unwrap();
    let mut returned = memory.unmap_log.borrow().clone();
    returned.sort_unstable();
    assert_eq!(
        returned,
        vec![
            (base, (2 * PAGE) as usize),
            (base + 4 * PAGE, (4 * PAGE) as usize),
            (retired, PAGE as usize)
        ]
    );
    assert!(root.owed().is_empty());
    assert!(dispatcher.mem().lock().first_touch_stock.is_empty());
    let child = fork_child(&dispatcher);
    assert!(child.mem().lock().first_touch_stock.is_empty());
    assert!(proc_row_at(&child, base).is_none());
    assert!(proc_row_at(&child, retired).is_none());
    let child_root = root.publish_child(&child);
    assert_eq!(
        fork_commit(&dispatcher, &child),
        Ok(El1Admission::Delegated)
    );
    assert!(proc_row_at(&child, base + 2 * PAGE).is_some());
    for address in [base, retired] {
        child_root
            .guest_mmap(Placement::Fixed(address), PAGE, rw)
            .unwrap();
        assert_eq!(
            child.host_untouched_page_permits(address, carrick_mmu_core::aarch64::LeafAccess::Read),
            Ok(true),
            "the child must observe fresh zero, not a returned parent's frame"
        );
        assert!(
            stock_span(&child, address).is_some(),
            "the child needs its own grant"
        );
    }
}

/// Contract `kernel.el1.anonymous-reservations`: returning first-touch
/// stock costs work proportional to the stock-holding grants, not to the
/// MM's mappings or the carrier's grant table. An MM without stock reads
/// no root node at all; one stock span reads only the nodes inside it.
#[test]
fn delegated_first_touch_stock_return_work_is_proportional_to_stock() {
    let dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    let rw = ReservationProtection::READ_WRITE;
    // Many mappings, none of them stock.
    for index in 0..256 {
        let address = LINUX_MMAP_BASE + 64 * STOCK_WINDOW + index * 2 * PAGE;
        root.guest_mmap(Placement::Fixed(address), PAGE, rw)
            .unwrap();
    }
    let before = root_node_reads(&dispatcher);
    for _ in 0..100 {
        assert!(dispatcher.mem_view().take_first_touch_stock().1.is_empty());
    }
    assert_eq!(
        root_node_reads(&dispatcher),
        before,
        "no stock, no root read"
    );

    // One stock-holding grant: one span, reading only its own nodes.
    let base = LINUX_MMAP_BASE + STOCK_WINDOW;
    root.guest_mmap(Placement::Fixed(base + 2 * PAGE), PAGE, rw)
        .unwrap();
    dispatcher
        .with_resident_frame_grant_plan_for_test(base + 2 * PAGE, STOCK_WINDOW, |plan| {
            dispatcher.commit_resident_frame_grant(plan)
        })
        .unwrap();
    let before = root_node_reads(&dispatcher);
    let (_, stock) = dispatcher.mem_view().take_first_touch_stock();
    assert_eq!(stock.len(), 2);
    let reads = root_node_reads(&dispatcher) - before;
    // A few logarithmic descents of the 257-node tree, never a walk of it.
    let descent = (u64::BITS - 257u64.leading_zeros()) as usize;
    assert!(
        reads <= 4 * descent,
        "one span's holes cost {reads} node reads; budget {}",
        4 * descent
    );
}

/// A VM-free EL1 frame-grant venue: records every call, prepares fresh
/// backing, and publishes on the host lane or as a guest transaction.
#[derive(Default)]
struct CopyoutVenue {
    guest_lane: bool,
    /// The guest lane's EL1 refuses the publication cleanly.
    refuse: bool,
    calls: Vec<String>,
    requests: Vec<carrick_hal::El1FrameGrantRequest>,
}

impl carrick_hal::threaded::El1FrameGrantVenue for CopyoutVenue {
    fn prepare(
        &mut self,
        request: carrick_hal::El1FrameGrantRequest,
    ) -> Result<Option<carrick_hal::threaded::PreparedEl1FrameGrant>, carrick_hal::TrapError> {
        self.calls.push("prepare".to_owned());
        self.requests.push(request);
        Ok(Some(carrick_hal::threaded::PreparedEl1FrameGrant::new(
            carrick_hal::El1FrameGrantReady {
                physical_ipa: 0x8000_0000 + self.requests.len() as u64 * 0x10_0000,
                frame_id: self.requests.len() as u64,
                mapping_id: self.requests.len() as u64,
                owner_generation: 1,
                inventory_revision: 1,
            },
            (),
        )))
    }

    fn publish(
        &mut self,
        grant: carrick_hal::threaded::El1FrameGrantPublication,
    ) -> Result<carrick_hal::threaded::El1FrameGrantPublished, carrick_hal::TrapError> {
        use carrick_mmu_core::aarch64::descriptor_txn::*;
        use carrick_mmu_core::aarch64::{LeafAccess, SubstrateGpa};
        self.calls.push("publish".to_owned());
        if !self.guest_lane {
            return Ok(carrick_hal::threaded::El1FrameGrantPublished::OnHost);
        }
        Ok(carrick_hal::threaded::El1FrameGrantPublished::Submit(
            DescriptorTxn {
                id: DescriptorTxnId {
                    mm_key: std::num::NonZeroU64::new(grant.mm_key).unwrap(),
                    generation: std::num::NonZeroU64::new(1).unwrap(),
                },
                root: SubstrateGpa(0x1000),
                op: DescriptorOp::Publish {
                    span: PageSpan::new(grant.fault_va, PAGE),
                    expected_ipa: SubstrateGpa(grant.ready.physical_ipa),
                    access: LeafAccess::Write,
                },
                tables: TableGrants::NONE,
            },
        ))
    }

    fn apply_guest_publication(
        &mut self,
        txn: carrick_mmu_core::aarch64::descriptor_txn::DescriptorTxn,
    ) -> Result<
        carrick_mmu_core::aarch64::descriptor_txn::VerifiedDescriptorReceipt,
        carrick_hal::TrapError,
    > {
        use carrick_mmu_core::aarch64::descriptor_txn::*;
        self.calls.push("apply".to_owned());
        if self.refuse {
            return Err(carrick_hal::TrapError::Hypervisor("refused".to_owned()));
        }
        let DescriptorOp::Publish { span, .. } = txn.op else {
            panic!("a copyout grant publishes");
        };
        Ok(txn
            .verify_receipt(&DescriptorReceipt {
                id: txn.id,
                digest: txn.digest(),
                outcome: DescriptorOutcome::Applied(DescriptorApplied {
                    pages: 1,
                    resident: span,
                    tables_linked: 0,
                    reclaimed: ReclaimedTables::NONE,
                    live_stores: 1,
                    flush_required: true,
                }),
            })
            .unwrap())
    }

    fn complete(
        &mut self,
        _grant: carrick_hal::threaded::El1FrameGrantRollback,
    ) -> Result<(), carrick_hal::TrapError> {
        self.calls.push("complete".to_owned());
        Ok(())
    }

    fn roll_back(
        &mut self,
        _grant: carrick_hal::threaded::El1FrameGrantRollback,
    ) -> Result<bool, carrick_hal::TrapError> {
        self.calls.push("roll_back".to_owned());
        Ok(true)
    }
}

/// Serve a host copyout of `[address, address + len)` through `venue`
/// under this MM's host-write mutation authority, as the runtime does.
fn copyout_grant(
    dispatcher: &SyscallDispatcher,
    address: u64,
    len: u64,
    venue: &mut CopyoutVenue,
) -> Result<bool, HostFirstTouchError> {
    let context = dispatcher.capture_one_task_context().unwrap();
    let mut guard = crate::dispatch::mm_quiesce::acquire_host_write_mutation_quiesce(
        &dispatcher.pt_quiesce(),
        context.shared().mm().id(),
        dispatcher.mm_mutation_coordinator(),
        crate::thread::ThreadId::synthetic_for_tests(context.thread().key().tid.raw()),
        crate::dispatch::mm_quiesce::PtPauseBudget::DEFAULT,
    )
    .unwrap();
    dispatcher.grant_for_host_copyout(&mut guard, address, len, venue)
}

/// Contract `kernel.el1.anonymous-reservations` (host copyout): a host
/// write into a never-touched page of a delegated reservation is served by
/// the same root-planned EL1 frame grant an EL0 first touch would get, one
/// grant per contiguous run, never more than the run's power-of-two window,
/// and a resident page is never granted again.
#[test]
fn delegated_host_copyout_is_one_root_grant_per_run() {
    let dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    let base = LINUX_MMAP_BASE + STOCK_WINDOW;
    root.guest_mmap(
        Placement::Fixed(base),
        8 * PAGE,
        ReservationProtection::READ_WRITE,
    )
    .unwrap();
    assert_eq!(
        dispatcher.host_untouched_page_permits(base, carrick_mmu_core::aarch64::LeafAccess::Read),
        Ok(true)
    );
    assert_eq!(
        dispatcher.host_untouched_page_permits(base, carrick_mmu_core::aarch64::LeafAccess::Write),
        Ok(true)
    );
    let read_only = base + STOCK_WINDOW;
    root.guest_mmap(Placement::Fixed(read_only), PAGE, READ)
        .unwrap();
    assert_eq!(
        dispatcher
            .host_untouched_page_permits(read_only, carrick_mmu_core::aarch64::LeafAccess::Read),
        Ok(true)
    );
    assert_eq!(
        dispatcher
            .host_untouched_page_permits(read_only, carrick_mmu_core::aarch64::LeafAccess::Write),
        Ok(false)
    );
    assert_eq!(
        dispatcher.host_untouched_page_permits(
            read_only + PAGE,
            carrick_mmu_core::aarch64::LeafAccess::Write
        ),
        Ok(false)
    );

    let mut venue = CopyoutVenue::default();
    assert_eq!(copyout_grant(&dispatcher, base, PAGE, &mut venue), Ok(true));
    assert_eq!(venue.calls, ["prepare", "publish", "complete"]);
    assert_eq!(
        (venue.requests[0].semantic_base, venue.requests[0].len),
        (base, PAGE),
        "a one-page copyout backs one page"
    );
    assert_eq!(
        dispatcher.host_untouched_page_permits(base, carrick_mmu_core::aarch64::LeafAccess::Read),
        Ok(false),
        "the granted page is resident"
    );
    assert_eq!(
        dispatcher.host_untouched_page_permits(base, carrick_mmu_core::aarch64::LeafAccess::Write),
        Ok(false)
    );
    assert!(
        stock_span(&dispatcher, base).is_none(),
        "an EL0 first touch after the copyout plans nothing"
    );

    // A three-page run at page 4: its aligned pieces, exactly the run.
    let mut venue = CopyoutVenue::default();
    assert_eq!(
        copyout_grant(&dispatcher, base + 4 * PAGE, 3 * PAGE, &mut venue),
        Ok(true)
    );
    let backed: Vec<(u64, u64)> = venue
        .requests
        .iter()
        .map(|request| (request.semantic_base, request.len))
        .collect();
    assert_eq!(
        backed,
        [(base + 4 * PAGE, 2 * PAGE), (base + 6 * PAGE, PAGE)],
        "the run's aligned pieces, never a page outside it"
    );

    // Already resident: no grant, no backend call.
    let mut venue = CopyoutVenue::default();
    assert_eq!(
        copyout_grant(&dispatcher, base, PAGE, &mut venue),
        Ok(false)
    );
    assert!(venue.calls.is_empty());
}

/// An EL0 first touch that committed the page first leaves the copyout
/// nothing to grant: exactly one frame backs the page in either order.
#[test]
fn delegated_host_copyout_after_an_el0_first_touch_grants_nothing() {
    let dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    let base = LINUX_MMAP_BASE + STOCK_WINDOW;
    root.guest_mmap(
        Placement::Fixed(base),
        PAGE,
        ReservationProtection::READ_WRITE,
    )
    .unwrap();
    dispatcher
        .with_resident_frame_grant_plan_for_test(base, PAGE, |plan| {
            dispatcher.commit_resident_frame_grant(plan)
        })
        .unwrap();
    let mut venue = CopyoutVenue {
        guest_lane: true,
        ..CopyoutVenue::default()
    };
    assert_eq!(
        copyout_grant(&dispatcher, base, PAGE, &mut venue),
        Ok(false)
    );
    assert!(venue.calls.is_empty());
}

/// Guest lane: the copyout applies EL1's publication on its own vCPU and
/// commits residency only after the verified receipt and the backend's
/// completion. A clean refusal rolls the backing back and commits nothing.
#[test]
fn delegated_host_copyout_on_the_guest_lane_commits_after_the_receipt() {
    let dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    let base = LINUX_MMAP_BASE + STOCK_WINDOW;
    root.guest_mmap(
        Placement::Fixed(base),
        2 * PAGE,
        ReservationProtection::READ_WRITE,
    )
    .unwrap();

    let mut refused = CopyoutVenue {
        guest_lane: true,
        refuse: true,
        ..CopyoutVenue::default()
    };
    assert_eq!(
        copyout_grant(&dispatcher, base, PAGE, &mut refused),
        Ok(false)
    );
    assert_eq!(refused.calls, ["prepare", "publish", "apply", "roll_back"]);
    assert_eq!(
        dispatcher.host_untouched_page_permits(base, carrick_mmu_core::aarch64::LeafAccess::Read),
        Ok(true),
        "a refused grant commits nothing"
    );

    let mut venue = CopyoutVenue {
        guest_lane: true,
        ..CopyoutVenue::default()
    };
    assert_eq!(copyout_grant(&dispatcher, base, PAGE, &mut venue), Ok(true));
    assert_eq!(venue.calls, ["prepare", "publish", "apply", "complete"]);
    assert_eq!(
        dispatcher.host_untouched_page_permits(base, carrick_mmu_core::aarch64::LeafAccess::Read),
        Ok(false)
    );
}

/// A host read of a never-touched page sees zero without any grant; a
/// write-only-denied (read-only) page still reads zero, an unmapped page
/// never does.
#[test]
fn delegated_host_read_of_an_untouched_page_is_fresh_zero() {
    let dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    let base = LINUX_MMAP_BASE + STOCK_WINDOW;
    root.guest_mmap(Placement::Fixed(base), PAGE, READ).unwrap();
    assert_eq!(
        dispatcher.host_untouched_page_permits(base, carrick_mmu_core::aarch64::LeafAccess::Read),
        Ok(true)
    );
    assert_eq!(
        dispatcher.host_untouched_page_permits(
            base + 4 * PAGE,
            carrick_mmu_core::aarch64::LeafAccess::Read
        ),
        Ok(false)
    );
    // A read-only page is no copyout target.
    let mut venue = CopyoutVenue::default();
    assert_eq!(
        copyout_grant(&dispatcher, base, PAGE, &mut venue),
        Ok(false)
    );
    assert!(venue.calls.is_empty());
}

#[test]
fn host_owned_mincore_exact_page_permits_read_until_disarmed() {
    use carrick_hal::ArmedFirstTouchAccess;
    use carrick_mmu_core::aarch64::LeafAccess;
    let dispatcher = SyscallDispatcher::new();
    let base = LINUX_MMAP_BASE;
    let rw = LinuxProtFlags::READ | LinuxProtFlags::WRITE;
    dispatcher.seed_resident_fault_for_test(base, rw.bits());
    // Must NOT widen absent-leaf fresh_zero_chunk authority.
    assert_eq!(
        dispatcher.host_untouched_page_permits(base, LeafAccess::Read),
        Ok(false)
    );
    assert_eq!(
        dispatcher.host_untouched_page_permits(base, LeafAccess::Write),
        Ok(false)
    );
    // Private anonymous armed page reads as fresh zero (never touches leftover PA)
    // and authorizes host copyout write (which commits host first touch).
    assert_eq!(
        dispatcher.host_armed_first_touch_access(base, LeafAccess::Read),
        Ok(ArmedFirstTouchAccess::PrivateZero)
    );
    assert_eq!(
        dispatcher.host_armed_first_touch_access(base, LeafAccess::Write),
        Ok(ArmedFirstTouchAccess::LiveBacking)
    );
    // SingleCarrierFirstTouchAuthority commits host-owned RW pages on copyout.
    let authority = dispatcher.single_carrier_first_touch_authority();
    let mut protected = None;
    assert!(
        authority
            .commit_host_first_touch(base, &mut |page, prot| {
                protected = Some((page, prot));
                Ok(())
            })
            .unwrap()
    );
    assert_eq!(protected, Some((base, rw.bits())));
    assert_eq!(
        dispatcher.host_armed_first_touch_access(base, LeafAccess::Read),
        Ok(ArmedFirstTouchAccess::Denied)
    );
    // PROT_READ armed page permits zero read, denies copyout write and commit.
    let ro_page = base + PAGE;
    dispatcher.seed_resident_fault_for_test(ro_page, LinuxProtFlags::READ.bits());
    assert_eq!(
        dispatcher.host_armed_first_touch_access(ro_page, LeafAccess::Read),
        Ok(ArmedFirstTouchAccess::PrivateZero)
    );
    assert_eq!(
        dispatcher.host_armed_first_touch_access(ro_page, LeafAccess::Write),
        Ok(ArmedFirstTouchAccess::Denied)
    );
    assert!(
        !authority
            .commit_host_first_touch(ro_page, &mut |_, _| panic!("must not commit PROT_READ"))
            .unwrap()
    );
    // Shared armed page reads from live backing, never PrivateZero.
    let shared_page = base + 2 * PAGE;
    dispatcher.mem().lock().dynamic_maps.push(ProcMapsEntry {
        start: shared_page,
        end: shared_page + PAGE,
        read: true,
        write: true,
        execute: false,
        sharing: carrick_vfs::ProcMapSharing::Shared,
        path: String::new(),
    });
    dispatcher.seed_resident_fault_for_test(shared_page, rw.bits());
    assert_eq!(
        dispatcher.host_armed_first_touch_access(shared_page, LeafAccess::Read),
        Ok(ArmedFirstTouchAccess::LiveBacking)
    );
    // Deferred private file-backed armed page never returns PrivateZero.
    let file_page = base + 3 * PAGE;
    let dummy_file = std::fs::OpenOptions::new()
        .read(true)
        .open("/dev/null")
        .unwrap();
    use std::os::fd::AsFd as _;
    dispatcher
        .mem()
        .lock()
        .deferred_anonymous
        .reserve_private_file(
            GuestVa::new(file_page),
            PAGE as usize,
            dummy_file.as_fd(),
            0,
            carrick_guest_mem::PrivateFileSource::Mutable,
        )
        .unwrap();
    dispatcher.seed_resident_fault_for_test(file_page, rw.bits());
    assert_eq!(
        dispatcher.host_armed_first_touch_access(file_page, LeafAccess::Read),
        Ok(ArmedFirstTouchAccess::LiveBacking)
    );
    // bus_fault denies both read and write.
    dispatcher
        .mem()
        .lock()
        .bus_fault_ranges
        .push((shared_page, PAGE));
    assert_eq!(
        dispatcher.host_armed_first_touch_access(shared_page, LeafAccess::Read),
        Ok(ArmedFirstTouchAccess::Denied)
    );
    assert_eq!(
        dispatcher.host_armed_first_touch_access(shared_page, LeafAccess::Write),
        Ok(ArmedFirstTouchAccess::Denied)
    );
    // Disarming denies access.
    dispatcher.mem().lock().resident_fault_ranges.disarm(
        carrick_vfs::GuestMemoryRange::new(GuestVa::new(ro_page), GuestVa::new(ro_page + PAGE))
            .unwrap(),
    );
    assert_eq!(
        dispatcher.host_armed_first_touch_access(ro_page, LeafAccess::Read),
        Ok(ArmedFirstTouchAccess::Denied)
    );
}

#[test]
fn delegated_root_mincore_exact_page_authorizes_zero_read_and_copyout_write() {
    use carrick_hal::ArmedFirstTouchAccess;
    use carrick_mmu_core::aarch64::LeafAccess;
    let dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    let base = LINUX_MMAP_BASE + STOCK_WINDOW;
    let ro_page = base + 2 * PAGE;
    let bus_page = base + 4 * PAGE;
    let rw = ReservationProtection::from_bits(3).unwrap();
    root.guest_mmap(Placement::Fixed(base), PAGE, rw).unwrap();
    root.guest_mmap(Placement::Fixed(ro_page), PAGE, READ)
        .unwrap();
    root.guest_mmap(Placement::Fixed(bus_page), PAGE, rw)
        .unwrap();
    dispatcher
        .mem()
        .lock()
        .bus_fault_ranges
        .push((bus_page, PAGE));

    // Untouched delegated-root private anonymous page (soft-a64 CARRICK_MINCORE_EXACT):
    // reads return PrivateZero (never touching leftover PA) and RW writes return LiveBacking.
    assert_eq!(
        dispatcher.host_armed_first_touch_access(base, LeafAccess::Read),
        Ok(ArmedFirstTouchAccess::PrivateZero)
    );
    assert_eq!(
        dispatcher.host_armed_first_touch_access(base, LeafAccess::Write),
        Ok(ArmedFirstTouchAccess::LiveBacking)
    );
    // PROT_READ allows PrivateZero reads, denies copyout writes.
    assert_eq!(
        dispatcher.host_armed_first_touch_access(ro_page, LeafAccess::Read),
        Ok(ArmedFirstTouchAccess::PrivateZero)
    );
    assert_eq!(
        dispatcher.host_armed_first_touch_access(ro_page, LeafAccess::Write),
        Ok(ArmedFirstTouchAccess::Denied)
    );
    // bus_fault denies both read and write even on a delegated-root RW mapping.
    assert_eq!(
        dispatcher.host_armed_first_touch_access(bus_page, LeafAccess::Read),
        Ok(ArmedFirstTouchAccess::Denied)
    );
    assert_eq!(
        dispatcher.host_armed_first_touch_access(bus_page, LeafAccess::Write),
        Ok(ArmedFirstTouchAccess::Denied)
    );
    let authority = dispatcher.single_carrier_first_touch_authority();
    assert!(
        !authority
            .commit_host_first_touch(bus_page, &mut |_, _| panic!("must not commit bus_fault"))
            .unwrap()
    );
    // Committing host first touch on RW publishes residency and disarms subsequent reads.
    let mut protected = None;
    assert!(
        authority
            .commit_host_first_touch(base, &mut |page, prot| {
                protected = Some((page, prot));
                Ok(())
            })
            .unwrap()
    );
    assert_eq!(
        protected,
        Some((base, (LinuxProtFlags::READ | LinuxProtFlags::WRITE).bits()))
    );
    assert_eq!(
        dispatcher.host_armed_first_touch_access(base, LeafAccess::Read),
        Ok(ArmedFirstTouchAccess::Denied)
    );
}

#[test]
fn delegated_armed_and_untouched_busy_once_then_success() {
    use carrick_hal::ArmedFirstTouchAccess;
    use carrick_mmu_core::aarch64::LeafAccess;
    use carrick_sched_core::spaces::notification::SpaceWaitCause;
    let dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    let base = LINUX_MMAP_BASE + STOCK_WINDOW;
    let rw = ReservationProtection::from_bits(3).unwrap();
    root.guest_mmap(Placement::Fixed(base), PAGE, rw).unwrap();
    let source = root
        .carrier
        .table
        .zone()
        .space_entry(std::num::NonZeroU64::new(root.mm.raw()).unwrap())
        .unwrap()
        .live_notifications()
        .unwrap();

    // Busy once on armed read: must carry exact Err(ReservationBusy), then succeed.
    let read_busy = root.with_held_root_refusal(|| {
        dispatcher.host_armed_first_touch_access(base, LeafAccess::Read)
    });
    let Err(busy) = read_busy else {
        panic!("expected Err(ReservationBusy) on armed read, got {read_busy:?}");
    };
    let wait = busy.wait;
    assert_eq!(wait.handle().mm(), root.mm);
    assert_eq!(wait.cause(), carrick_el1_abi::PortalWaitCause::Reservations);
    assert!(wait.revision() < source.observe(SpaceWaitCause::Reservations).revision());
    assert_eq!(
        dispatcher.host_armed_first_touch_access(base, LeafAccess::Read),
        Ok(ArmedFirstTouchAccess::PrivateZero)
    );

    // Busy once on armed write: must carry exact Err(ReservationBusy), then succeed.
    let write_busy = root.with_held_root_refusal(|| {
        dispatcher.host_armed_first_touch_access(base, LeafAccess::Write)
    });
    let Err(busy) = write_busy else {
        panic!("expected Err(ReservationBusy) on armed write, got {write_busy:?}");
    };
    let wait = busy.wait;
    assert_eq!(wait.handle().mm(), root.mm);
    assert_eq!(wait.cause(), carrick_el1_abi::PortalWaitCause::Reservations);
    assert!(wait.revision() < source.observe(SpaceWaitCause::Reservations).revision());
    assert_eq!(
        dispatcher.host_armed_first_touch_access(base, LeafAccess::Write),
        Ok(ArmedFirstTouchAccess::LiveBacking)
    );

    // Busy once on untouched read/write: must carry exact Err(ReservationBusy), then Ok(true).
    let untouched_read_busy = root
        .with_held_root_refusal(|| dispatcher.host_untouched_page_permits(base, LeafAccess::Read));
    let Err(busy) = untouched_read_busy else {
        panic!("expected Err(ReservationBusy) on untouched read, got {untouched_read_busy:?}");
    };
    let wait = busy.wait;
    assert_eq!(wait.handle().mm(), root.mm);
    assert_eq!(wait.cause(), carrick_el1_abi::PortalWaitCause::Reservations);
    assert_eq!(
        dispatcher.host_untouched_page_permits(base, LeafAccess::Read),
        Ok(true)
    );
    let untouched_write_busy = root
        .with_held_root_refusal(|| dispatcher.host_untouched_page_permits(base, LeafAccess::Write));
    let Err(busy) = untouched_write_busy else {
        panic!("expected Err(ReservationBusy) on untouched write, got {untouched_write_busy:?}");
    };
    let wait = busy.wait;
    assert_eq!(wait.handle().mm(), root.mm);
    assert_eq!(wait.cause(), carrick_el1_abi::PortalWaitCause::Reservations);
    assert_eq!(
        dispatcher.host_untouched_page_permits(base, LeafAccess::Write),
        Ok(true)
    );

    // Busy once on SingleCarrierFirstTouchAuthority::commit_host_first_touch:
    // must return MemoryError::OwnerWait(wait), then commit on retry.
    let authority = dispatcher.single_carrier_first_touch_authority();
    let commit_err = root
        .with_held_root_refusal(|| {
            authority.commit_host_first_touch(base, &mut |_, _| {
                panic!("must not protect while root is Busy")
            })
        })
        .unwrap_err();
    let Some(carrick_guest_mem::MemoryError::OwnerWait(wait)) =
        commit_err.downcast_ref::<carrick_guest_mem::MemoryError>()
    else {
        panic!(
            "commit_host_first_touch Busy must return MemoryError::OwnerWait, got {commit_err:?}"
        );
    };
    assert_eq!(wait.handle().mm(), root.mm);
    assert_eq!(wait.cause(), carrick_el1_abi::PortalWaitCause::Reservations);
    assert!(
        authority
            .commit_host_first_touch(base, &mut |_, _| Ok(()))
            .unwrap()
    );
}

/// Budget: a copyout run of `n` pages at any offset costs at most two
/// grants per power-of-two size class (its aligned pieces) and backs
/// exactly the run. Adversarial rows: unaligned starts, odd lengths, a run
/// crossing a large alignment boundary.
#[test]
fn delegated_host_copyout_grants_are_logarithmic_and_exact() {
    for (offset, pages) in [
        (0, 1),
        (1, 1),
        (3, 3),
        (5, 7),
        (7, 13),
        (1, 64),
        (63, 2),
        (1, 255),
    ] {
        let dispatcher = SyscallDispatcher::new();
        let root = Root::admit(&dispatcher);
        let base = LINUX_MMAP_BASE + 64 * STOCK_WINDOW;
        root.guest_mmap(
            Placement::Fixed(base),
            512 * PAGE,
            ReservationProtection::READ_WRITE,
        )
        .unwrap();
        let start = base + offset * PAGE;
        let mut venue = CopyoutVenue::default();
        assert_eq!(
            copyout_grant(&dispatcher, start, pages * PAGE, &mut venue),
            Ok(true)
        );
        let mut cursor = start;
        for request in &venue.requests {
            assert_eq!(request.semantic_base, cursor, "row ({offset}, {pages})");
            assert!(request.len.is_power_of_two() && request.semantic_base % request.len == 0);
            cursor += request.len;
        }
        assert_eq!(
            cursor,
            start + pages * PAGE,
            "row ({offset}, {pages}) backs the run exactly"
        );
        let classes = u64::from(u64::BITS - pages.leading_zeros());
        assert!(
            venue.requests.len() as u64 <= 2 * classes,
            "row ({offset}, {pages}): {} grants, budget {}",
            venue.requests.len(),
            2 * classes
        );
    }
}

/// Contract `kernel.el1.anonymous-reservations.host-copyout`: reconciling a
/// deferred return hands the VA back to the root for placement, so it must
/// not leave a host protection fact there. A host `unmapped` mark outlived
/// the acknowledgement: EL1 placed a fresh mapping on the VA without the
/// host, and every host copyout into it (`recvfrom` into a new buffer,
/// `write` from one) answered EFAULT from the stale mark.
#[test]
fn delegated_returned_va_carries_no_host_protection_fact_into_its_next_mapping() {
    let dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    let mut memory =
        super::tests::ProtectionTrackingMemory::new(LINUX_MMAP_BASE, (64 * PAGE) as usize);
    let first = root
        .guest_mmap(
            Placement::Anywhere,
            2 * PAGE,
            ReservationProtection::READ_WRITE,
        )
        .unwrap();
    root.guest_munmap_resident(first, 2 * PAGE);
    assert_eq!(
        crate::dispatch::mm_mutation::test_support::with_permit(
            dispatcher.mm_mutation_coordinator(),
            |permit| dispatcher.reconcile_el1_deferred_returns(permit, &mut memory),
        )
        .unwrap(),
        1
    );
    // The root places the VA again, on its own venue.
    assert_eq!(
        root.guest_mmap(
            Placement::Fixed(first),
            2 * PAGE,
            ReservationProtection::READ_WRITE
        ),
        Ok(first)
    );
    let protections = carrick_guest_mem::GuestMemory::protections(&memory).unwrap();
    assert!(
        !protections.range_no_access(first, (2 * PAGE) as usize),
        "a stale host mark denies host copyout into the root's new mapping"
    );
    assert!(!protections.range_no_write(first, (2 * PAGE) as usize));
}

/// A host-venue `munmap` of root-owned memory hands the hole back to the
/// root: no host `unmapped` mark may outlive it, because the root may place
/// a new mapping there on the guest venue, which the host registry never
/// hears of. Signed, cpython's `fork(2)` returned EFAULT reading its
/// `child_tid` from a TLS page EL1 had mapped over such a hole.
#[test]
fn delegated_host_venue_munmap_leaves_no_host_mark_for_the_roots_next_mapping() {
    let mut dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    let mut memory =
        super::tests::ProtectionTrackingMemory::new(LINUX_MMAP_BASE, (64 * PAGE) as usize);
    let first = root
        .guest_mmap(
            Placement::Anywhere,
            2 * PAGE,
            ReservationProtection::READ_WRITE,
        )
        .unwrap();
    // The munmap reaches the host venue (EL1 forwarded it).
    let outcome = dispatcher
        .dispatch(
            &dispatcher.capture_one_task_context().unwrap(),
            SyscallRequest::new(SYS_MUNMAP, SyscallArgs([first, 2 * PAGE, 0, 0, 0, 0])),
            &mut memory,
            &CompatReporter::default(),
        )
        .expect("munmap dispatch");
    assert_eq!(returned(outcome), 0);
    // The root places the VA again, on its own venue.
    assert_eq!(
        root.guest_mmap(
            Placement::Fixed(first),
            2 * PAGE,
            ReservationProtection::READ_WRITE
        ),
        Ok(first)
    );
    let protections = carrick_guest_mem::GuestMemory::protections(&memory).unwrap();
    assert!(
        !protections.range_no_access(first, (2 * PAGE) as usize),
        "a stale host mark denies host reads of the root's new mapping"
    );
    assert!(!protections.range_no_write(first, (2 * PAGE) as usize));
}

/// At admission the root takes over its holes: a host mark there (the
/// engine seeds the heap past the break `unmapped`) would refuse host reads
/// of every page EL1 later maps or grows the break over.
#[test]
fn delegated_admission_releases_host_marks_over_the_roots_holes() {
    let dispatcher = SyscallDispatcher::new();
    let _root = Root::admit(&dispatcher);
    let mut memory =
        super::tests::ProtectionTrackingMemory::new(LINUX_MMAP_BASE, (64 * PAGE) as usize);
    let layout = dispatcher.mem().lock().layout;
    carrick_guest_mem::GuestMemory::set_unmapped(
        &mut memory,
        layout.heap_base,
        (16 * PAGE) as usize,
        true,
    );
    carrick_guest_mem::GuestMemory::set_unmapped(
        &mut memory,
        layout.mmap_base,
        (16 * PAGE) as usize,
        true,
    );
    dispatcher.mem_view().release_root_territory(&mut memory);
    let protections = carrick_guest_mem::GuestMemory::protections(&memory).unwrap();
    assert!(!protections.range_no_access(layout.heap_base, (16 * PAGE) as usize));
    assert!(!protections.range_no_access(layout.mmap_base, (16 * PAGE) as usize));
}

#[test]
fn delegated_published_grant_settles_after_backing_leaves_pristine() {
    published_grant_settlement(None, true, false);
}

/// A guest-lane fault still owns its first-touch plan when its verified
/// descriptor receipt arrives. Run the production classifier on a holder
/// thread so re-acquiring its alias exclusion fails on a bounded deadline.
#[test]
fn delegated_guest_grant_reuses_fault_plan_alias_exclusion() {
    let (finished_tx, finished_rx) = std::sync::mpsc::channel();
    let holder = std::thread::spawn(move || {
        use carrick_guest_mem::PhysicalMemoryWait;
        use carrick_mmu_core::aarch64::descriptor_txn::{
            BackingIdentity, DescriptorApplied, DescriptorOp, DescriptorOutcome, DescriptorReceipt,
            DescriptorTxn, DescriptorTxnId, PageSpan, ReclaimedTables, TableGrants,
        };
        use carrick_mmu_core::aarch64::{GuestLeafPublication, SubstrateGpa};
        let dispatcher = SyscallDispatcher::new();
        let root = Root::admit(&dispatcher);
        let fault = LINUX_MMAP_BASE + STOCK_WINDOW + 2 * PAGE;
        root.guest_mmap(
            Placement::Fixed(fault),
            2 * PAGE,
            ReservationProtection::READ_WRITE,
        )
        .unwrap();
        let (wait, enrollment, wake_rx, wake_count) =
            crate::dispatch::mm_mutation::test_support::with_permit(
                dispatcher.mm_mutation_coordinator(),
                |permit| {
                    let completion = carrick_thread::physical_grant::PhysicalGrantCompletion::new();
                    let wait = completion.wait_weak().upgrade().unwrap();
                    let (wake_tx, wake_rx) = std::sync::mpsc::channel();
                    let wake_count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
                    let count = wake_count.clone();
                    let (enrollment, already_ready) = wait.enroll(std::sync::Arc::new(move || {
                        count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        wake_tx.send(()).unwrap();
                    }));
                    assert!(!already_ready, "waiter enrolled before first touch");
                    let plan = dispatcher
                        .resident_frame_grant_plan(permit, fault, STOCK_WINDOW)
                        .expect("uncontended root")
                        .expect("root first-touch plan");
                    let nz = |value| std::num::NonZeroU64::new(value).unwrap();
                    let grant = carrick_el1_abi::FrameGrantResidencyIdentity {
                        mm_key: dispatcher.mm_authority().mm_id.raw(),
                        semantic_base: plan.start(),
                        physical_ipa: 0x1234_0000,
                        len: plan.len(),
                        mapping_id: 1,
                        frame_id: 1,
                        owner_generation: 1,
                        inventory_revision: 1,
                    };
                    let txn = DescriptorTxn {
                        id: DescriptorTxnId {
                            mm_key: nz(grant.mm_key),
                            generation: nz(1),
                        },
                        root: SubstrateGpa(0x8800_0000_0000),
                        op: DescriptorOp::Prepare {
                            publication: GuestLeafPublication {
                                va: grant.semantic_base,
                                ipa: grant.physical_ipa,
                                len: grant.len,
                                writable: true,
                                executable: false,
                            },
                            resident: PageSpan::new(fault, PAGE),
                            backing: BackingIdentity {
                                frame_id: nz(1),
                                mapping_id: nz(1),
                                owner_generation: nz(1),
                                inventory_revision: nz(1),
                            },
                        },
                        tables: TableGrants::NONE,
                    };
                    let receipt = txn
                        .verify_receipt(&DescriptorReceipt {
                            id: txn.id,
                            digest: txn.digest(),
                            outcome: DescriptorOutcome::Applied(DescriptorApplied {
                                pages: grant.len / PAGE,
                                live_stores: 1,
                                flush_required: true,
                                resident: PageSpan::new(fault, PAGE),
                                tables_linked: 0,
                                reclaimed: ReclaimedTables::NONE,
                            }),
                        })
                        .unwrap();
                    // The original plan remains live while the production
                    // receipt classifier runs, as it does in the fault resolver.
                    let publication = dispatcher
                        .published_frame_grant_plan(
                            permit,
                            plan,
                            grant,
                            LinuxProtFlags::READ | LinuxProtFlags::WRITE,
                            &receipt,
                        )
                        .unwrap();
                    assert!(
                        !wait.is_ready(),
                        "descriptor verification alone is insufficient"
                    );
                    let publication = dispatcher
                        .mem_view()
                        .commit_published_frame_grant(Ok(publication));
                    let table = carrick_el1_abi::FrameGrantResidencyTable::new();
                    publication.publish(&table, grant);
                    assert!(table.is_guest_committed(grant.mm_key, fault));
                    assert!(!wait.is_ready(), "custody survives residency publication");
                    // The completion is dropped as this bounded first-touch
                    // scope returns; no further holder action is needed.
                    (wait, enrollment, wake_rx, wake_count)
                },
            );
        wake_rx
            .recv_timeout(std::time::Duration::from_secs(1))
            .expect("subscribed waiter wakes after fault return");
        assert!(wait.is_ready());
        assert_eq!(wake_count.load(std::sync::atomic::Ordering::SeqCst), 1);
        drop(enrollment);
        finished_tx.send(()).unwrap();
    });
    match finished_rx.recv_timeout(std::time::Duration::from_secs(5)) {
        Ok(()) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            holder.join().unwrap();
        }
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            panic!("guest first touch deadlocked on its own alias exclusion");
        }
    }
}

#[test]
fn delegated_published_grant_settles_after_guest_retirement_without_reviving_residency() {
    published_grant_settlement(Some(0), true, false);
}

#[test]
fn delegated_published_grant_does_not_republish_stock_retired_beside_the_fault() {
    published_grant_settlement(Some(1), true, false);
}

#[test]
fn delegated_partial_retirement_settlement_preserves_the_unretired_fault() {
    published_grant_settlement(Some(1), false, false);
}

fn published_grant_settlement(retired_page: Option<u64>, precommit: bool, contended: bool) {
    use carrick_guest_mem::GuestVa;
    let dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    let base = LINUX_MMAP_BASE + STOCK_WINDOW;
    let fault = base + 2 * PAGE;
    root.guest_mmap(
        Placement::Fixed(fault),
        2 * PAGE,
        ReservationProtection::READ_WRITE,
    )
    .unwrap();
    let ((start, len), _prepared) = dispatcher
        .with_resident_frame_grant_plan_for_test(fault, STOCK_WINDOW, |plan| {
            let prepared = dispatcher.adopt_frame_grant_provenance(&plan);
            let state = dispatcher
                .deferred_anonymous_state(dispatcher.mm_authority().mm_id)
                .unwrap();
            state
                .begin_pristine_materialization(GuestVa::new(plan.start()), plan.len() as usize)
                .unwrap()
                .unwrap()
                .commit();
            ((plan.start(), plan.len()), prepared)
        })
        .unwrap();
    assert!(
        dispatcher
            .with_resident_frame_grant_plan_for_test(fault, STOCK_WINDOW, |_| ())
            .is_none(),
        "prepared publication must not authorize a second fresh grant"
    );
    let grant = carrick_el1_abi::FrameGrantResidencyIdentity {
        mm_key: dispatcher.mm_authority().mm_id.raw(),
        semantic_base: start,
        physical_ipa: 0x1234_0000,
        len,
        mapping_id: 1,
        frame_id: 1,
        owner_generation: 1,
        inventory_revision: 1,
    };
    use carrick_mmu_core::aarch64::GuestLeafPublication;
    use carrick_mmu_core::aarch64::SubstrateGpa;
    use carrick_mmu_core::aarch64::descriptor_txn::{
        BackingIdentity, DescriptorApplied, DescriptorOp, DescriptorOutcome, DescriptorReceipt,
        DescriptorTxn, DescriptorTxnId, PageSpan, ReclaimedTables, TableGrants,
    };
    let nz = |value| std::num::NonZeroU64::new(value).unwrap();
    let txn = DescriptorTxn {
        id: DescriptorTxnId {
            mm_key: nz(grant.mm_key),
            generation: nz(1),
        },
        root: SubstrateGpa(0x8800_0000_0000),
        op: DescriptorOp::Prepare {
            publication: GuestLeafPublication {
                va: start,
                ipa: grant.physical_ipa,
                len,
                writable: true,
                executable: false,
            },
            resident: PageSpan::new(fault, PAGE),
            backing: BackingIdentity {
                frame_id: nz(grant.frame_id),
                mapping_id: nz(grant.mapping_id),
                owner_generation: nz(grant.owner_generation),
                inventory_revision: nz(grant.inventory_revision),
            },
        },
        tables: TableGrants::NONE,
    };
    let receipt = txn
        .verify_receipt(&DescriptorReceipt {
            id: txn.id,
            digest: txn.digest(),
            outcome: DescriptorOutcome::Applied(DescriptorApplied {
                pages: len / PAGE,
                live_stores: 1,
                flush_required: true,
                resident: PageSpan::new(fault, PAGE),
                tables_linked: 0,
                reclaimed: ReclaimedTables::NONE,
            }),
        })
        .unwrap();
    crate::dispatch::mm_mutation::test_support::with_permit(
        dispatcher.mm_mutation_coordinator(),
        |permit| {
            let mut wrong_owner = grant;
            wrong_owner.owner_generation += 1;
            assert!(
                dispatcher
                    .reprotected_frame_grant_plan(
                        permit,
                        dispatcher
                            .frame_grant_publication_snapshot(permit, grant, GuestVa::new(fault))
                            .expect("pre-publication snapshot"),
                        wrong_owner,
                        LinuxProtFlags::READ | LinuxProtFlags::WRITE,
                        &receipt,
                        LinuxProtFlags::READ | LinuxProtFlags::WRITE,
                    )
                    .is_err()
            );
            let mut wrong_mm = grant;
            wrong_mm.mm_key += 1;
            assert!(
                dispatcher
                    .reprotected_frame_grant_plan(
                        permit,
                        dispatcher
                            .frame_grant_publication_snapshot(permit, grant, GuestVa::new(fault))
                            .expect("pre-publication snapshot"),
                        wrong_mm,
                        LinuxProtFlags::READ | LinuxProtFlags::WRITE,
                        &receipt,
                        LinuxProtFlags::READ | LinuxProtFlags::WRITE,
                    )
                    .is_err()
            );
        },
    );
    root.guest_mprotect(fault, PAGE, ReservationProtection::from_bits(1).unwrap());
    crate::dispatch::mm_mutation::test_support::with_permit(
        dispatcher.mm_mutation_coordinator(),
        |permit| {
            assert!(
                dispatcher
                    .reprotected_frame_grant_plan(
                        permit,
                        dispatcher
                            .frame_grant_publication_snapshot(permit, grant, GuestVa::new(fault))
                            .expect("pre-publication snapshot"),
                        grant,
                        LinuxProtFlags::READ | LinuxProtFlags::WRITE,
                        &receipt,
                        LinuxProtFlags::READ | LinuxProtFlags::WRITE,
                    )
                    .is_err(),
                "a reprotected page cannot settle its old publication"
            );
            assert!(
                dispatcher
                    .mem_view()
                    .reprotected_frame_grant_plan(
                        permit,
                        dispatcher
                            .frame_grant_publication_snapshot(permit, grant, GuestVa::new(fault))
                            .expect("pre-publication snapshot"),
                        grant,
                        LinuxProtFlags::READ | LinuxProtFlags::WRITE,
                        &receipt,
                        LinuxProtFlags::READ | LinuxProtFlags::WRITE,
                    )
                    .is_err(),
                "a stale writable live leaf cannot be reclassified as read-only"
            );
            let plan = dispatcher
                .mem_view()
                .reprotected_frame_grant_plan(
                    permit,
                    dispatcher
                        .frame_grant_publication_snapshot(permit, grant, GuestVa::new(fault))
                        .expect("pre-publication snapshot"),
                    grant,
                    LinuxProtFlags::READ | LinuxProtFlags::WRITE,
                    &receipt,
                    LinuxProtFlags::READ,
                )
                .expect("retained backing settles under authenticated current protection");
            let PublishedFrameGrantPlan::Resident(ref resident) = plan else {
                panic!("mprotect does not retire backing")
            };
            assert_eq!(resident.prot(), LINUX_PROT_READ);
            assert_eq!(root.lock().mapping(fault).unwrap().protection, READ);
        },
    );
    root.guest_mprotect(fault, PAGE, ReservationProtection::READ_WRITE);
    if precommit {
        dispatcher
            .with_resident_fault_plan_for_test(fault, |plan| dispatcher.commit_resident_fault(plan))
            .expect("EL1's live-page reconciliation can precede receipt settlement");
    }
    if let Some(page) = retired_page {
        let retired = fault + page * PAGE;
        let range = ReservationRange::new(retired, retired + PAGE).unwrap();
        let mut model = root.lock();
        let Decision::Work(request) = model.munmap(range).unwrap() else {
            panic!("a guest retirement needs a descriptor step")
        };
        let slot = model.reserve_return(range).unwrap();
        let completion = unsafe {
            ReservationCompletion::after_descriptor_and_backing_commit(
                request,
                ReservationBackingReceipt {
                    receipt: request.sequence.raw(),
                    granted_bytes: 0,
                    returned_bytes: 0,
                },
            )
        }
        .unwrap();
        model.complete_deferring_return(completion, slot).unwrap();
        assert!(model.mapping(retired).is_none());
    }
    crate::dispatch::mm_mutation::test_support::with_permit(
        dispatcher.mm_mutation_coordinator(),
        |permit| {
            let snapshot = dispatcher
                .frame_grant_publication_snapshot(permit, grant, GuestVa::new(fault))
                .expect("snapshot before descriptor publication/settlement");
            let settle = || {
                let plan = dispatcher.reprotected_frame_grant_plan(permit, snapshot, grant, LinuxProtFlags::READ | LinuxProtFlags::WRITE, &receipt, LinuxProtFlags::READ | LinuxProtFlags::WRITE)
                .expect("a verified publication settles after physical preparation and residency reconciliation");
                assert_eq!(
                    matches!(plan, PublishedFrameGrantPlan::Retired(_)),
                    retired_page.is_some()
                );
                if let PublishedFrameGrantPlan::Resident(ref resident) = plan {
                    assert_eq!((resident.start(), resident.len()), (start, len));
                }
                let residency_before = dispatcher.mem().lock().resident.ranges();
                let publication = dispatcher.mem_view().commit_published_frame_grant(Ok(plan));
                let table = Box::new(carrick_el1_abi::FrameGrantResidencyTable::new());
                publication.publish(&table, grant);
                assert_eq!(
                    table.is_guest_committed(grant.mm_key, fault),
                    retired_page != Some(0),
                    "the exact authenticated resident page must retain its commit evidence"
                );
                for page in (start..start + len).step_by(PAGE as usize) {
                    if retired_page.is_some_and(|retired| page == fault + retired * PAGE) {
                        assert!(
                            table.lookup(grant.mm_key, page).is_none(),
                            "retired page regained authority"
                        );
                    } else {
                        let retained = table
                            .lookup(grant.mm_key, page)
                            .expect("surviving prepared page lost authority");
                        assert_eq!(retained.expected_ipa, grant.physical_ipa + page - start);
                        assert_eq!(retained.identity.owner_generation, grant.owner_generation);
                    }
                }
                if let Some(page) = retired_page {
                    if precommit || page == 0 {
                        assert_eq!(
                            dispatcher.mem().lock().resident.ranges(),
                            residency_before,
                            "receipt settlement must not revive retired residency"
                        );
                    }
                    assert!(root.lock().mapping(fault + page * PAGE).is_none());
                    let mut returns = Vec::new();
                    root.lock()
                        .observe_deferred_returns(&mut |owed| returns.push(owed));
                    assert_eq!(
                        returns.len(),
                        1,
                        "the return remains owed until the backend receipt"
                    );
                }
            };
            if contended {
                assert!(
                    retired_page.is_none(),
                    "held-root fixture keeps its post-settlement root assertions outside the held interval"
                );
                root.with_held_root(settle);
            } else {
                settle();
            }
        },
    );
    assert!(
        dispatcher
            .with_resident_fault_plan_for_test(fault, |_| ())
            .is_none()
    );
    assert_eq!(
        dispatcher
            .with_resident_fault_plan_for_test(fault + PAGE, |_| ())
            .is_some(),
        retired_page != Some(1)
    );
    assert!(!dispatcher.mem().lock().first_touch_stock.is_empty());
}

#[test]
fn delegated_replacement_with_owed_backing_cannot_revalidate_old_output() {
    let dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    let base = LINUX_MMAP_BASE + STOCK_WINDOW;
    let range = ReservationRange::new(base, base + 32 * PAGE).unwrap();
    let rw = ReservationProtection::READ_WRITE;
    root.guest_mmap(Placement::Fixed(base), range.len(), rw)
        .unwrap();
    {
        let mut model = root.lock();
        let Decision::Work(request) = model.mmap(Placement::Fixed(base), range.len(), rw).unwrap()
        else {
            panic!("replacement requires a substrate step")
        };
        let slot = model.reserve_return(range).unwrap();
        let completion = unsafe {
            ReservationCompletion::after_descriptor_and_backing_commit(
                request,
                ReservationBackingReceipt {
                    receipt: request.sequence.raw(),
                    granted_bytes: 0,
                    returned_bytes: 0,
                },
            )
        }
        .unwrap();
        model.complete_deferring_return(completion, slot).unwrap();
    }
    assert!(dispatcher.el1_returns_owed());
    assert!(
        dispatcher
            .with_resident_frame_grant_plan_for_test(base + 16 * PAGE, STOCK_WINDOW, |_| ())
            .is_none()
    );
    assert!(
        dispatcher
            .with_resident_fault_plan_for_test(base + 16 * PAGE, |_| ())
            .is_none(),
        "owed predecessor output must not be revalidated for a fresh replacement"
    );
    let mut memory = CountingMmapMemory::new(base, (32 * PAGE) as usize);
    reconcile(&dispatcher, &mut memory).unwrap();
    assert!(
        dispatcher
            .with_resident_frame_grant_plan_for_test(base + 16 * PAGE, STOCK_WINDOW, |_| ())
            .is_some(),
        "after return, first touch can allocate fresh zero backing"
    );
}

/// A first-touch observation during a held root (e.g. peer holding Root.locked
/// or concurrent EL1 critical section) retains the producer wait rather than
/// letting the mutating fault deliver SIGSEGV for a missing plan.
#[test]
fn delegated_first_touch_observation_under_held_root_retains_owner_wait() {
    let dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    let base = LINUX_MMAP_BASE + STOCK_WINDOW;
    root.guest_mmap(
        Placement::Fixed(base),
        PAGE,
        ReservationProtection::READ_WRITE,
    )
    .unwrap();

    // Verify that prior to locking, observations succeed:
    assert!(
        dispatcher
            .with_resident_fault_plan_for_test(base, |_| ())
            .is_some(),
        "resident fault plan succeeds when root is free"
    );
    assert!(
        dispatcher
            .with_resident_frame_grant_plan_for_test(base, PAGE, |_| ())
            .is_some(),
        "resident frame grant plan succeeds when root is free"
    );
    assert_eq!(
        dispatcher.host_untouched_page_permits(base, carrick_mmu_core::aarch64::LeafAccess::Read),
        Ok(true),
        "host untouched page permits read when root is free"
    );

    // Lock the root to simulate concurrent contention / peer hold:
    let held = root.lock();

    super::super::mm_mutation::test_support::with_permit(
        dispatcher.mm_mutation_coordinator(),
        |permit| {
            assert!(
                dispatcher.resident_fault_plan(permit, base).is_err(),
                "mutating fault lost the held root instead of retaining its owner wait"
            );
            assert!(
                dispatcher
                    .resident_frame_grant_plan(permit, base, PAGE)
                    .is_err(),
                "frame grant lost the held root instead of retaining its owner wait"
            );
        },
    );
    assert!(
        dispatcher.first_touch_is_root_owned(base),
        "first-touch under held root must still be recognized as root-owned"
    );
    assert!(
        matches!(
            dispatcher.host_untouched_page_permits(base, carrick_mmu_core::aarch64::LeafAccess::Read),
            Err(busy)
                if busy.wait.handle().mm() == root.mm
                    && busy.wait.cause() == carrick_el1_abi::PortalWaitCause::Reservations
        ),
        "first-touch read permit under held root must return Err(ReservationBusy) with the holder's wait receipt"
    );
    let memory = CountingMmapMemory::new(base, PAGE as usize);
    let contended_residency = dispatcher
        .mincore_residency_vector(&memory, base, 1, PAGE)
        .expect("mincore residency vector under contention");

    drop(held);

    let uncontended_residency = dispatcher
        .mincore_residency_vector(&memory, base, 1, PAGE)
        .expect("mincore residency vector uncontended");
    assert_eq!(
        contended_residency, uncontended_residency,
        "exact mincore vector under contention must equal uncontended answer"
    );
    assert_eq!(contended_residency, vec![0u8]);

    // Once the root is released, observations succeed again:
    assert!(
        dispatcher
            .with_resident_frame_grant_plan_for_test(base, PAGE, |_| ())
            .is_some(),
        "resident frame grant plan succeeds once root is released"
    );

    // Now test a resident page: mark it resident, and verify exact equality under contention
    dispatcher.mark_range_resident(base, PAGE);
    let held = root.lock();
    let contended_touched = dispatcher
        .mincore_residency_vector(&memory, base, 1, PAGE)
        .expect("mincore residency vector under contention for touched page");
    drop(held);
    let uncontended_touched = dispatcher
        .mincore_residency_vector(&memory, base, 1, PAGE)
        .expect("mincore residency vector uncontended for touched page");
    assert_eq!(
        contended_touched, uncontended_touched,
        "touched mincore vector under contention must equal uncontended answer"
    );
    assert_eq!(contended_touched, vec![1u8]);
}

/// The production AddressSpace is deliberately sparse, as in HVPatch. No VMM
/// double or simulated ENOMEM participates: inspect actual initialized bytes
/// and the production reservation root's retained file source.
#[test]
fn libpython_fixed_file_segments_use_owner_source_without_eager_copy() {
    use carrick_abi::LINUX_PROT_EXEC;
    use carrick_mem::elf::SegmentPerms;
    use carrick_mem::memory::{AddressSpace, AddressSpaceMetadata, MemoryRegionMetadata};
    const RESERVE: u64 = 0x65ee48;
    const TEXT: u64 = 0x64ee48;
    const DATA: u64 = 0x47a000;
    const LENGTH: u64 = 0x1d4000;
    const END: u64 = 0x65f000;
    for (offset, anonymous_reservation) in [
        (DATA, false),
        (DATA - PAGE, false),
        (DATA, true),
        (DATA - PAGE, true),
    ] {
        let mut dispatcher = SyscallDispatcher::new();
        dispatcher
            .try_set_credentials(carrick_abi::NsUid::new(1000), carrick_abi::NsGid::new(1000))
            .unwrap();
        let contents: Vec<_> = (0..END)
            .map(|i| ((i / PAGE * 17 + i % PAGE) % 251) as u8)
            .collect();
        install_host_file_fd(&dispatcher, FILE_FD, &contents);
        let root = Root::admit(&dispatcher);
        let mut memory = AddressSpace::from_metadata(AddressSpaceMetadata {
            entry: GuestVa::new(LINUX_MMAP_BASE),
            initial_stack_pointer: GuestVa::new(LINUX_MMAP_BASE),
            linux_auxv_image: Vec::new(),
            regions: vec![MemoryRegionMetadata {
                start: GuestVa::new(LINUX_MMAP_BASE),
                end: GuestVa::new(LINUX_MMAP_BASE + END + 0x10000),
                perms: SegmentPerms {
                    read: true,
                    write: true,
                    execute: false,
                },
                shared: false,
            }],
            ro_spans: Vec::new(),
        })
        .unwrap();
        let context = dispatcher.capture_one_task_context().unwrap();
        // The trace's earlier 8 KiB anonymous mapping explains the reservation
        // return at 0x6000002000 and aligned text at 0x6000010000.
        assert_eq!(
            returned(
                dispatcher
                    .dispatch(
                        &context,
                        SyscallRequest::new(
                            SYS_MMAP,
                            SyscallArgs([
                                0,
                                2 * PAGE,
                                LINUX_PROT_READ | LINUX_PROT_WRITE,
                                LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS,
                                u64::MAX,
                                0
                            ])
                        ),
                        &mut memory,
                        &CompatReporter::default()
                    )
                    .unwrap()
            ),
            LINUX_MMAP_BASE as i64
        );
        let initialized_before_file = memory.regions()[0].shared_initialized_bytes().1.len();
        let mut syscall = |number, args| {
            returned(
                dispatcher
                    .dispatch(
                        &context,
                        SyscallRequest::new(number, SyscallArgs(args)),
                        &mut memory,
                        &CompatReporter::default(),
                    )
                    .unwrap(),
            )
        };
        let flags = LINUX_MAP_PRIVATE | carrick_abi::LINUX_MAP_DENYWRITE;
        let reservation_flags = flags
            | if anonymous_reservation {
                LINUX_MAP_ANONYMOUS
            } else {
                0
            };
        let reservation = syscall(
            SYS_MMAP,
            [0, RESERVE, 0, reservation_flags, FILE_FD as u64, 0],
        ) as u64;
        let base = (reservation + 0xffff) & !0xffff;
        assert_eq!(base, 0x6000010000);
        assert_eq!(
            syscall(
                SYS_MMAP,
                [
                    base,
                    TEXT,
                    LINUX_PROT_READ | LINUX_PROT_EXEC,
                    flags | LINUX_MAP_FIXED,
                    FILE_FD as u64,
                    0
                ]
            ),
            base as i64
        );
        let reservation_end = reservation + 0x65f000;
        let text_end = base + 0x64f000;
        assert_eq!(
            syscall(SYS_MUNMAP, [reservation, base - reservation, 0, 0, 0, 0]),
            0
        );
        assert_eq!(
            syscall(
                SYS_MUNMAP,
                [text_end, reservation_end - text_end, 0, 0, 0, 0]
            ),
            0
        );
        assert_eq!(syscall(SYS_MPROTECT, [base + DATA, LENGTH, 0, 0, 0, 0]), 0);
        assert_eq!(
            syscall(
                SYS_MMAP,
                [
                    base + DATA,
                    LENGTH,
                    LINUX_PROT_READ | LINUX_PROT_WRITE,
                    flags | LINUX_MAP_FIXED,
                    FILE_FD as u64,
                    offset
                ]
            ),
            (base + DATA) as i64
        );
        let mapping = root.lock().mapping(base + DATA).unwrap();
        assert_eq!(mapping.protection, ReservationProtection::READ_WRITE);
        let source = mapping.host_backing.unwrap();
        assert_eq!(source.offset(), offset);
        for delta in [0, LENGTH / 2, LENGTH - PAGE] {
            let page = dispatcher
                .mem_view()
                .read_host_backing(source.advance(delta).unwrap(), PAGE as usize)
                .unwrap();
            assert_eq!(
                page,
                contents[(offset + delta) as usize..(offset + delta + PAGE) as usize]
            );
        }
        // A real guest resource refusal occurs after placement, but before
        // backing installation. It must not replace the prior root with NONE.
        context
            .task()
            .replace_rlimit(carrick_abi::LinuxResource::Memlock, |_| {
                Ok::<_, std::convert::Infallible>(carrick_abi::LinuxRlimit::new(PAGE, PAGE))
            })
            .unwrap();
        let refused = dispatcher.dispatch(
            &context,
            SyscallRequest::new(
                SYS_MMAP,
                SyscallArgs([
                    base + DATA,
                    LENGTH,
                    LINUX_PROT_READ | LINUX_PROT_WRITE,
                    flags | LINUX_MAP_FIXED | carrick_abi::LINUX_MAP_LOCKED,
                    FILE_FD as u64,
                    offset + PAGE,
                ]),
            ),
            &mut memory,
            &CompatReporter::default(),
        );
        assert!(
            matches!(refused,
                Ok(DispatchOutcome::Errno { errno }) | Err(DispatchError::Errno(errno))
                    if errno == LINUX_ENOMEM
            ),
            "real memlock exhaustion must return errno 12: {refused:?}"
        );
        let retained = root.lock().mapping(base + DATA).unwrap();
        assert_eq!(
            retained.host_backing, mapping.host_backing,
            "failed fixed replacement retired the predecessor file source"
        );
        assert_eq!(retained.protection, mapping.protection);
        assert!(
            memory.regions()[0].shared_initialized_bytes().1.len() == initialized_before_file,
            "owner-backed file mapping eagerly copied into the compatibility image; large owner PREPARE is bounded to 4096 bytes"
        );
    }
}

/// Production components from the old ARM path, without an emulated backend:
/// the text recipe collides with fixed data; fallback then exceeds PREPARE.
#[test]
fn libpython_old_deferred_recipe_and_owner_copy_refusals() {
    use carrick_guest_mem::{
        DeferredAnonymousError, DeferredAnonymousState, GuestWriteRange, PreparedStreamRanges,
        PreparedWriteLimit, PrivateFileSource,
    };
    use std::os::fd::AsFd;
    const RESERVATION: u64 = 0x6000002000;
    const TEXT: u64 = 0x6000010000;
    const DATA: u64 = 0x600048a000;
    const LENGTH: usize = 0x1d4000;
    let file = tempfile::tempfile().unwrap();
    file.set_len(0x65f000).unwrap();
    let recipes = DeferredAnonymousState::new();
    // Trace flags 0x822 are PRIVATE|ANONYMOUS|DENYWRITE. The reservation
    // therefore installs no file recipe; the RX text is the first file view.
    recipes
        .reserve_fresh(GuestVa::new(RESERVATION), 0x65f000)
        .unwrap();
    recipes
        .reserve_private_file(
            GuestVa::new(TEXT),
            0x64f000,
            file.as_fd(),
            0,
            PrivateFileSource::ImmutableLower,
        )
        .unwrap();
    // The trace omits munmap arguments; these are the alignment-trim ranges
    // derived from the recorded reservation and aligned text bounds.
    recipes.retire(GuestVa::new(RESERVATION), 0xe000).unwrap();
    recipes
        .retire(GuestVa::new(TEXT + 0x64f000), 0x2000)
        .unwrap();
    // Protection changes do not remove retained byte recipes. Both offsets
    // are legal Linux file offsets, but the overlap check declines them.
    for offset in [0x47a000, 0x479000] {
        assert_eq!(
            recipes.reserve_private_file(
                GuestVa::new(DATA),
                LENGTH,
                file.as_fd(),
                offset,
                PrivateFileSource::ImmutableLower
            ),
            Err(DeferredAnonymousError::InvalidRange)
        );
        let range = GuestWriteRange::new(GuestVa::new(DATA), LENGTH).unwrap();
        assert!(matches!(
            PreparedStreamRanges::new(&[range]),
            Err(PreparedWriteLimit::ByteCount)
        ));
    }
    assert_eq!(recipes.snapshot().private_file.len(), 1);
}

#[test]
fn remap_file_pages_on_shared_mapping_wait_for_owner_refused_copyout_leaving_private_file_mappings_intact()
 {
    use crate::dispatch::copyout::owner_fixture::OwnerRefusingMemory;
    use carrick_abi::syscall::nr;

    const BASE: u64 = 0x4000_0000;
    const FILL: u8 = 0xa5;

    let mut dispatcher = SyscallDispatcher::new();
    install_host_file_fd(&dispatcher, FILE_FD, &[0x42; 2 * PAGE as usize]);
    let mut arena = arena_memory();
    let private_file = returned(host_mmap(
        &mut dispatcher,
        &mut arena,
        0,
        2 * PAGE,
        LINUX_PROT_READ,
        LINUX_MAP_PRIVATE,
        FILE_FD,
    )) as u64;
    let fixed_rw = returned(host_mmap(
        &mut dispatcher,
        &mut arena,
        private_file + PAGE,
        PAGE,
        LINUX_PROT_READ | LINUX_PROT_WRITE,
        LINUX_MAP_PRIVATE | LINUX_MAP_FIXED,
        FILE_FD,
    )) as u64;
    assert_eq!(fixed_rw, private_file + PAGE);
    let private_before = dispatcher.mem().lock().private_file_maps.len();
    assert!(private_before >= 1);

    dispatcher.record_dynamic_mapping(
        BASE,
        2 * PAGE,
        LinuxProtFlags::READ | LinuxProtFlags::WRITE,
        carrick_vfs::ProcMapSharing::Shared,
        "/shared-window".to_owned(),
    );
    let context = dispatcher.capture_one_task_context().unwrap();
    let reporter = CompatReporter::default();
    let mut memory = OwnerRefusingMemory::new(BASE, (2 * PAGE) as usize, FILL);
    memory.seed(BASE, b"slot-0");
    memory.seed(BASE + PAGE, b"slot-1");

    let wait = memory.refuse_next();
    assert_eq!(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(
                    nr::REMAP_FILE_PAGES.raw(),
                    SyscallArgs([BASE, PAGE, 0, 1, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::OwnerMemoryWait { wait, committed: 0 },
    );
    assert!(dispatcher.mem().lock().remap_snapshots.is_empty());
    assert_eq!(
        dispatcher.mem().lock().private_file_maps.len(),
        private_before
    );
    assert_eq!(memory.read_bytes(BASE, 6).unwrap(), b"slot-0");

    assert_eq!(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(
                    nr::REMAP_FILE_PAGES.raw(),
                    SyscallArgs([BASE, PAGE, 0, 1, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 0 },
    );
    assert_eq!(memory.read_bytes(BASE, 6).unwrap(), b"slot-1");
}

/// Extraction must retain the host adapter's pre-#1039 answer even when
/// unrelated nodes in the same window exceed the native snapshot budget.
#[test]
fn delegated_host_stock_keeps_fragmented_window_first_touch() {
    let dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    let window = 512 * PAGE;
    let base = LINUX_MMAP_BASE + window;
    for index in 0..300 {
        root.guest_mmap(
            Placement::Fixed(base + index * PAGE),
            PAGE,
            if index % 2 == 0 {
                ReservationProtection::READ_WRITE
            } else {
                ReservationProtection::READ
            },
        )
        .unwrap();
    }
    for index in [0, 128, 298] {
        let fault = base + index * PAGE;
        let answer = dispatcher.with_resident_frame_grant_plan_for_test(fault, window, |plan| {
            (plan.start(), plan.len(), plan.root_owned())
        });
        assert_eq!(
            answer,
            Some((fault, PAGE, true)),
            "fragmentation must not disable an otherwise valid mapping-bound host grant"
        );
    }
}

/// A stale host residency row is not descriptor authority. The runtime clips
/// this semantic plan against the live stage-1 image before preparing backing.
fn production_grant_ignores_stale_host_residency(access: u64) {
    let dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    let base = LINUX_MMAP_BASE + STOCK_WINDOW;
    root.guest_mmap(
        Placement::Fixed(base),
        8 * PAGE,
        ReservationProtection::READ_WRITE,
    )
    .unwrap();
    dispatcher.mem().lock().resident.insert(
        carrick_vfs::GuestMemoryRange::new(
            GuestVa::new(base + 3 * PAGE),
            GuestVa::new(base + 4 * PAGE),
        )
        .unwrap(),
        ResidencyOwner::Host,
    );

    let fault = if access == 1 {
        base + 2 * PAGE
    } else {
        base + 4 * PAGE
    };
    let request = super::super::mm_mutation::test_support::with_permit(
        dispatcher.mm_mutation_coordinator(),
        |permit| {
            let plan = dispatcher
                .resident_frame_grant_plan(permit, fault, STOCK_WINDOW)
                .expect("production selector must acquire the delegated root")
                .expect("stale host residency must not suppress the semantic plan");
            SyscallDispatcher::el1_frame_grant_request(
                &plan,
                dispatcher.mm_authority().mm_id.raw(),
                fault,
                access,
            )
        },
    );
    assert_eq!(request.fault_va, fault);
    assert_eq!(request.access, access);
    assert!((request.semantic_base..request.semantic_base + request.len).contains(&fault));
    assert!(
        (request.semantic_base..request.semantic_base + request.len).contains(&(base + 3 * PAGE)),
        "access={access}: a residency row incorrectly acted as descriptor authority"
    );
}

#[test]
fn arm_read_plan_ignores_in_node_stale_host_residency() {
    production_grant_ignores_stale_host_residency(1);
}

#[test]
fn x86_write_plan_ignores_in_node_stale_host_residency() {
    production_grant_ignores_stale_host_residency(2);
}

/// The descriptor-selected span is the semantic plan that provenance,
/// publication, residency and stock must all consume.
#[test]
fn selected_backing_plan_narrows_the_committed_host_grant() {
    let dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    let base = LINUX_MMAP_BASE + 2 * STOCK_WINDOW;
    root.guest_mmap(
        Placement::Fixed(base),
        8 * PAGE,
        ReservationProtection::READ_WRITE,
    )
    .unwrap();
    let fault = base + 4 * PAGE;

    dispatcher
        .with_resident_frame_grant_plan_for_test(fault, STOCK_WINDOW, |plan| {
            let admitted =
                carrick_core_abi::ReservationRange::new(plan.start(), plan.start() + plan.len())
                    .expect("production plan has a valid admitted range");
            let selected = carrick_core_abi::ReservationRange::new(fault, fault + PAGE)
                .expect("one selected page is a valid range");
            let selected =
                carrick_core::mm::frames::SelectedBackingPlan::new(admitted, selected, fault)
                    .expect("the selected fault page is contained by the admitted plan");
            let plan = plan
                .narrow_to(selected)
                .expect("one descriptor-selected page narrows the semantic plan");
            assert_eq!((plan.start(), plan.len()), (fault, PAGE));
        })
        .expect("production planner admits the owner-backed mapping");
}

/// Drive the shared decline policy from the private delegated-root fixture's
/// production grant selector.  The access code is the ISA entry's read/write
/// identity, not a synthetic policy-only input.
fn production_publication_policy_is_bounded(access: u64) {
    use carrick_core::mm::frames::{
        PublicationCompletion, PublicationDecline, PublicationNextAction, PublicationNotNow,
        PublicationTerminal, SelectedBackingPlan, publication_next_action,
    };
    use carrick_mmu_core::descriptor_refusal::DescriptorRefusal;

    let dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    let base = LINUX_MMAP_BASE + 3 * STOCK_WINDOW;
    root.guest_mmap(
        Placement::Fixed(base),
        8 * PAGE,
        ReservationProtection::READ_WRITE,
    )
    .unwrap();
    let fault = if access == 1 {
        base + 2 * PAGE
    } else {
        base + 5 * PAGE
    };

    super::super::mm_mutation::test_support::with_permit(
        dispatcher.mm_mutation_coordinator(),
        |permit| {
            let plan = dispatcher
                .resident_frame_grant_plan(permit, fault, STOCK_WINDOW)
                .expect("production selector must acquire the delegated root")
                .expect("production selector must admit the mapped fault");
            let request = SyscallDispatcher::el1_frame_grant_request(
                &plan,
                dispatcher.mm_authority().mm_id.raw(),
                fault,
                access,
            );
            let admitted = carrick_core_abi::ReservationRange::new(
                request.semantic_base,
                request.semantic_base + request.len,
            )
            .unwrap();
            let selected = SelectedBackingPlan::new(admitted, admitted, fault).unwrap();

            assert_eq!(
                publication_next_action(
                    PublicationCompletion::Declined(Some(PublicationDecline::NotNow(
                        PublicationNotNow::MmRelease,
                    ))),
                    selected,
                    request.mm_key,
                ),
                PublicationNextAction::ParkOnMmRelease {
                    mm_key: request.mm_key,
                },
            );
            assert_eq!(
                publication_next_action(PublicationCompletion::Published, selected, request.mm_key,),
                PublicationNextAction::Published,
                "one MM-release wake must let the same owned request finish",
            );

            let fallback = match publication_next_action(
                PublicationCompletion::Declined(Some(PublicationDecline::NotNow(
                    PublicationNotNow::Capacity(DescriptorRefusal::TablesExhausted),
                ))),
                selected,
                request.mm_key,
            ) {
                PublicationNextAction::RerunWith(fallback) => fallback,
                other => panic!("capacity must make bounded progress, got {other:?}"),
            };
            assert_eq!(fallback.range().len(), PAGE);
            assert_eq!(fallback.fault_page(), fault);
            assert_eq!(
                publication_next_action(PublicationCompletion::Published, fallback, request.mm_key,),
                PublicationNextAction::Published,
            );
            assert_eq!(
                publication_next_action(
                    PublicationCompletion::Declined(Some(PublicationDecline::InheritedPrepared)),
                    selected,
                    request.mm_key,
                ),
                PublicationNextAction::ReplanInheritedPrepared,
            );
            assert_eq!(
                publication_next_action(
                    PublicationCompletion::Declined(Some(PublicationDecline::Terminal(
                        PublicationTerminal::Descriptor(DescriptorRefusal::StaleRoot),
                    ))),
                    selected,
                    request.mm_key,
                ),
                PublicationNextAction::TerminalRefusal(PublicationTerminal::Descriptor(
                    DescriptorRefusal::StaleRoot,
                )),
            );
        },
    );
}

#[test]
fn arm_read_production_publication_decline_then_success_is_bounded() {
    production_publication_policy_is_bounded(1);
}

#[test]
fn x86_write_production_publication_decline_then_success_is_bounded() {
    production_publication_policy_is_bounded(2);
}

/// The ARM host lane `resolve_mutating_fault` drives for one EL1 frame-grant
/// request: the dispatcher's production planner under an MM permit, the
/// exact mailbox claim, and the production descriptor executor over a live
/// stage-1 image of the same window, with an EL1-sized fixed journal. A
/// declined attempt reaches `settle_declined_frame_grant`, the step the HVF
/// fault handler takes once it has rolled back the attempt's backing.
mod arm_host_decline {
    use super::*;
    use crate::dispatch::carrier_loop::{DeclinedFrameGrantStep, settle_declined_frame_grant};
    use carrick_core::mm::frames::{
        PublicationCompletion, PublicationDecline, PublicationTerminal, SelectedBackingPlan,
    };
    use carrick_core_abi::{
        FRAME_GRANT_ERR_DENIED, FRAME_GRANT_MAILBOX_HOST_WORKING, FRAME_GRANT_MAILBOX_IDLE,
        FRAME_GRANT_MAILBOX_RESPONSE, FrameGrantCompletion, FrameGrantMailbox, FrameGrantReady,
        FrameGrantRequest,
    };
    use carrick_mem::memory::{
        AARCH64_LINUX_PAGE_TABLE_LAYOUT, LINUX_HVPATCH_GLOBAL_FRAME_BASE, LINUX_PAGE_TABLES_BASE,
        LINUX_PAGE_TABLES_SIZE, stage1_hvpatch_page_tables,
    };
    use carrick_mmu_core::aarch64::descriptor_txn::{
        BackingIdentity, CallerInvalidatesAsid, DescriptorOp, DescriptorOutcome, DescriptorTxn,
        DescriptorTxnId, DescriptorTxnSlot, JournalEntry, PageSpan, PrimaryTableWords,
        SliceJournal, TableGrants, apply_submitted_descriptor_txn,
    };
    use carrick_mmu_core::aarch64::{GuestLeafPublication, PageTableManager, SubstrateGpa};
    use carrick_mmu_core::descriptor_refusal::DescriptorRefusal;
    use std::num::NonZeroU64;

    /// EL1 executes each grant against a fixed journal; this one holds
    /// fewer live stores than the planned window, as a saturated EL1 one does.
    const JOURNAL_ENTRIES: usize = 4;
    const WINDOW_PAGES: u64 = 8;
    const ACCESS_WRITE: u64 = 2;

    fn nz(value: u64) -> NonZeroU64 {
        NonZeroU64::new(value).unwrap()
    }

    /// A live stage-1 image whose last-level table covers `window`.
    struct LiveImage {
        words: Vec<u64>,
        generation: u64,
    }

    impl LiveImage {
        fn new(window: u64) -> Self {
            let mut manager = PageTableManager::new(
                stage1_hvpatch_page_tables(),
                LINUX_PAGE_TABLES_BASE,
                AARCH64_LINUX_PAGE_TABLE_LAYOUT,
            );
            manager
                .set_prot_none(window, STOCK_WINDOW as usize, None)
                .unwrap();
            let bytes = manager.as_bytes();
            let mut words = vec![0_u64; LINUX_PAGE_TABLES_SIZE as usize / 8];
            for (word, chunk) in words.iter_mut().zip(bytes.chunks_exact(8)) {
                *word = u64::from_le_bytes(chunk.try_into().unwrap());
            }
            // The window's last-level table is live; its leaves are empty,
            // as an anonymous mapping's are before its first touch.
            let mut table = LINUX_PAGE_TABLES_BASE;
            for shift in [39, 30, 21] {
                let descriptor = words
                    [((table - LINUX_PAGE_TABLES_BASE) / 8 + (window >> shift) % 512) as usize];
                assert_eq!(descriptor & 0b11, 0b11, "a table descriptor");
                table = descriptor & 0x0000_ffff_ffff_f000;
            }
            for page in 0..STOCK_WINDOW / PAGE {
                words[((table - LINUX_PAGE_TABLES_BASE) / 8 + (window / PAGE) % 512 + page)
                    as usize] = 0;
            }
            Self {
                words,
                generation: 0,
            }
        }

        /// Run one frame-grant `Prepare` through the descriptor executor, as
        /// EL1's drain does for the transaction the engine submits.
        fn prepare(
            &mut self,
            mm: u64,
            root: u64,
            span: (u64, u64),
            fault: u64,
        ) -> DescriptorOutcome {
            self.generation += 1;
            let txn = DescriptorTxn {
                id: DescriptorTxnId {
                    mm_key: nz(mm),
                    generation: nz(self.generation),
                },
                root: SubstrateGpa(root),
                op: DescriptorOp::Prepare {
                    publication: GuestLeafPublication {
                        va: span.0,
                        ipa: LINUX_HVPATCH_GLOBAL_FRAME_BASE + (span.0 - LINUX_MMAP_BASE),
                        len: span.1,
                        writable: true,
                        executable: false,
                    },
                    resident: PageSpan::new(fault, PAGE),
                    backing: BackingIdentity {
                        frame_id: nz(1),
                        mapping_id: nz(2),
                        owner_generation: nz(3),
                        inventory_revision: nz(self.generation),
                    },
                },
                tables: TableGrants::NONE,
            };
            let slot = DescriptorTxnSlot::new();
            assert!(slot.submit(&txn));
            let maintenance = CallerInvalidatesAsid;
            // SAFETY: the retained word buffer is the whole primary arena.
            let words = unsafe {
                PrimaryTableWords::new(
                    self.words.as_mut_ptr().cast(),
                    LINUX_PAGE_TABLES_BASE,
                    LINUX_PAGE_TABLES_SIZE as usize,
                    &maintenance,
                )
            }
            .unwrap();
            let mut storage = [JournalEntry::default(); JOURNAL_ENTRIES];
            apply_submitted_descriptor_txn(
                &slot,
                mm,
                &words,
                SubstrateGpa(LINUX_PAGE_TABLES_BASE),
                &mut SliceJournal::new(&mut storage),
                || {},
            )
            .expect("the executor answers its own submission")
            .outcome
        }

        /// The live-descriptor replan `select_el1_frame_grant` performs.
        fn select(&mut self, range: ReservationRange, fault: u64) -> SelectedBackingPlan {
            let maintenance = CallerInvalidatesAsid;
            // SAFETY: as in `prepare`.
            let words = unsafe {
                PrimaryTableWords::new(
                    self.words.as_mut_ptr().cast(),
                    LINUX_PAGE_TABLES_BASE,
                    LINUX_PAGE_TABLES_SIZE as usize,
                    &maintenance,
                )
            }
            .unwrap();
            carrick_core::mm::frames::select_backing_plan::<
                carrick_mmu_core::owner_mmu::Aarch64Mmu,
                _,
            >(&words, LINUX_PAGE_TABLES_BASE, range, fault)
            .expect("the live image admits a span containing the fault")
        }
    }

    fn range_of(plan: &ResidentFrameGrantPlan<'_>) -> ReservationRange {
        ReservationRange::new(plan.start(), plan.start() + plan.len()).unwrap()
    }

    fn ready(request: FrameGrantRequest, plan: &ResidentFrameGrantPlan<'_>) -> FrameGrantReady {
        FrameGrantReady {
            mm_key: request.mm_key,
            request_generation: request.request_generation,
            semantic_base: plan.start(),
            physical_ipa: LINUX_HVPATCH_GLOBAL_FRAME_BASE + (plan.start() - LINUX_MMAP_BASE),
            len: plan.len(),
            permissions: plan.prot(),
            frame_id: 1,
            mapping_id: 2,
            owner_generation: 3,
            inventory_revision: 4,
        }
    }

    /// Claim EL1's request for `fault` exactly as the fault handler does.
    fn claim(
        mailbox: &FrameGrantMailbox,
        mm: u64,
        incarnation: carrick_el1_abi::ReservationIncarnation,
        generation: u64,
        fault: u64,
    ) -> FrameGrantRequest {
        assert!(mailbox.try_publish_request(FrameGrantRequest {
            mm_key: mm,
            reservation_incarnation: incarnation,
            request_generation: generation,
            fault_va: fault,
            requested_len: STOCK_WINDOW,
            access: ACCESS_WRITE,
        }));
        mailbox
            .claim_request_for_fault(mm, fault, ACCESS_WRITE)
            .expect("the faulting vCPU claims its own request")
    }

    /// Publish through the mailbox: `applied` is the executor's answer.
    fn complete(
        mailbox: &FrameGrantMailbox,
        request: FrameGrantRequest,
        plan: &ResidentFrameGrantPlan<'_>,
        applied: bool,
    ) -> FrameGrantCompletion {
        mailbox
            .complete_grant_with_outcome(ready(request, plan), |_| Ok::<_, ()>(applied), || {})
            .unwrap()
    }

    fn declined(outcome: DescriptorOutcome) -> PublicationCompletion {
        match outcome {
            DescriptorOutcome::Refused(reason) | DescriptorOutcome::RolledBack(reason) => {
                PublicationCompletion::Declined(Some(PublicationDecline::from_descriptor(reason)))
            }
            other => panic!("the executor must decline this publication, got {other:?}"),
        }
    }

    /// One mapped 8-page window and the write fault in it.
    fn mapped(window_index: u64) -> (SyscallDispatcher, Root, u64, u64) {
        let dispatcher = SyscallDispatcher::new();
        let root = Root::admit(&dispatcher);
        let base = LINUX_MMAP_BASE + 0x80_0000 + window_index * STOCK_WINDOW;
        root.guest_mmap(
            Placement::Fixed(base),
            WINDOW_PAGES * PAGE,
            ReservationProtection::READ_WRITE,
        )
        .unwrap();
        (dispatcher, root, base, base + 2 * PAGE)
    }

    /// Capacity: the executor refuses the planned window for journal
    /// capacity; the carrier reruns under the same claim with the fault page
    /// alone, which the same executor applies, and the mailbox completes.
    #[test]
    fn arm_capacity_decline_reruns_with_the_fault_page_and_publishes() {
        let (dispatcher, root, base, fault) = mapped(8);
        let mut image = LiveImage::new(base);
        let mm = dispatcher.mm_authority().mm_id.raw();
        let frame_grant_arena = Box::new(carrick_el1_abi::FrameGrantMailboxes::new());
        let mailbox = frame_grant_arena.housed(0).unwrap();
        super::super::mm_mutation::test_support::with_permit(
            dispatcher.mm_mutation_coordinator(),
            |permit| {
                let plan = dispatcher
                    .resident_frame_grant_plan(permit, fault, STOCK_WINDOW)
                    .unwrap()
                    .expect("the production planner admits the mapped fault");
                assert_eq!(plan.len(), WINDOW_PAGES * PAGE);
                let request = claim(&mailbox, mm, plan.root_incarnation().unwrap(), 1, fault);
                let selected = image.select(range_of(&plan), fault);
                assert_eq!(selected.range(), range_of(&plan));
                let outcome = image.prepare(
                    mm,
                    LINUX_PAGE_TABLES_BASE,
                    (plan.start(), plan.len()),
                    fault,
                );
                assert_eq!(
                    outcome,
                    DescriptorOutcome::Refused(DescriptorRefusal::JournalCapacity)
                );
                assert_eq!(
                    complete(&mailbox, request, &plan, false),
                    FrameGrantCompletion::PublicationDeclined
                );
                let step = settle_declined_frame_grant(
                    &dispatcher,
                    permit,
                    mailbox,
                    request,
                    declined(outcome),
                    selected,
                    Some(plan),
                );
                let Ok(DeclinedFrameGrantStep::RerunWith { plan, selected }) = step else {
                    panic!("a capacity decline must rerun with a smaller plan");
                };
                assert_eq!((plan.start(), plan.len()), (fault, PAGE));
                assert_eq!(selected.range(), range_of(&plan));
                assert_eq!(
                    mailbox.state.load(std::sync::atomic::Ordering::Acquire),
                    FRAME_GRANT_MAILBOX_HOST_WORKING,
                    "the rerun keeps the exact claim"
                );
                assert!(matches!(
                    image.prepare(
                        mm,
                        LINUX_PAGE_TABLES_BASE,
                        (plan.start(), plan.len()),
                        fault
                    ),
                    DescriptorOutcome::Applied(_)
                ));
                assert_eq!(
                    complete(&mailbox, request, &plan, true),
                    FrameGrantCompletion::Published
                );
                assert_eq!(
                    mailbox.state.load(std::sync::atomic::Ordering::Acquire),
                    FRAME_GRANT_MAILBOX_IDLE
                );
            },
        );
        drop(root);
    }

    /// A prepared output already in the window (what a fork child inherits
    /// from its parent's grant): the executor refuses the planned window as
    /// occupied; the carrier releases the claim, and the rerun fault's fresh
    /// plan, narrowed on the live image, publishes without the inherited
    /// leaves.
    #[test]
    fn arm_inherited_prepared_decline_replans_and_the_replan_publishes() {
        let (dispatcher, root, base, fault) = mapped(9);
        let mut image = LiveImage::new(base);
        let mm = dispatcher.mm_authority().mm_id.raw();
        // The inherited output: two prepared leaves, the second resident.
        assert!(matches!(
            image.prepare(
                mm,
                LINUX_PAGE_TABLES_BASE,
                (base + 4 * PAGE, 2 * PAGE),
                base + 5 * PAGE
            ),
            DescriptorOutcome::Applied(_)
        ));
        let frame_grant_arena = Box::new(carrick_el1_abi::FrameGrantMailboxes::new());
        let mailbox = frame_grant_arena.housed(0).unwrap();
        super::super::mm_mutation::test_support::with_permit(
            dispatcher.mm_mutation_coordinator(),
            |permit| {
                let plan = dispatcher
                    .resident_frame_grant_plan(permit, fault, STOCK_WINDOW)
                    .unwrap()
                    .expect("the production planner admits the mapped fault");
                let incarnation = plan.root_incarnation().unwrap();
                let request = claim(&mailbox, mm, incarnation, 1, fault);
                // The selection raced the inherited output: it still names
                // the whole admitted window.
                let selected =
                    SelectedBackingPlan::new(range_of(&plan), range_of(&plan), fault).unwrap();
                let outcome = image.prepare(
                    mm,
                    LINUX_PAGE_TABLES_BASE,
                    (plan.start(), plan.len()),
                    fault,
                );
                assert!(matches!(
                    outcome,
                    DescriptorOutcome::Refused(
                        DescriptorRefusal::Occupied | DescriptorRefusal::AlreadyValid
                    )
                ));
                assert_eq!(
                    complete(&mailbox, request, &plan, false),
                    FrameGrantCompletion::PublicationDeclined
                );
                let step = settle_declined_frame_grant(
                    &dispatcher,
                    permit,
                    mailbox,
                    request,
                    declined(outcome),
                    selected,
                    Some(plan),
                );
                assert!(
                    matches!(step, Ok(DeclinedFrameGrantStep::Replan)),
                    "an inherited output must replan, not rerun or refuse"
                );
                assert_eq!(
                    mailbox.state.load(std::sync::atomic::Ordering::Acquire),
                    FRAME_GRANT_MAILBOX_IDLE,
                    "the claim is released for the rerun fault's fresh request"
                );

                // The faulting instruction reruns: a fresh request, a fresh
                // plan narrowed on the live image, published once.
                let plan = dispatcher
                    .resident_frame_grant_plan(permit, fault, STOCK_WINDOW)
                    .unwrap()
                    .expect("the replanned fault is still admitted");
                let request = claim(&mailbox, mm, incarnation, 2, fault);
                let selected = image.select(range_of(&plan), fault);
                assert_eq!(
                    selected.range(),
                    ReservationRange::new(base, base + 4 * PAGE).unwrap(),
                    "the replan stops before the inherited leaves"
                );
                let plan = plan.narrow_to(selected).unwrap();
                assert!(matches!(
                    image.prepare(
                        mm,
                        LINUX_PAGE_TABLES_BASE,
                        (plan.start(), plan.len()),
                        fault
                    ),
                    DescriptorOutcome::Applied(_)
                ));
                assert_eq!(
                    complete(&mailbox, request, &plan, true),
                    FrameGrantCompletion::Published
                );
            },
        );
        drop(root);
    }

    /// A deterministic refusal (the executor's live root is not the one the
    /// transaction names) is answered to EL1 as a typed denial: no rerun, no
    /// replan and no carrier fatal.
    #[test]
    fn arm_terminal_decline_publishes_the_typed_denial() {
        let (dispatcher, root, base, fault) = mapped(10);
        let mut image = LiveImage::new(base);
        let mm = dispatcher.mm_authority().mm_id.raw();
        let frame_grant_arena = Box::new(carrick_el1_abi::FrameGrantMailboxes::new());
        let mailbox = frame_grant_arena.housed(0).unwrap();
        super::super::mm_mutation::test_support::with_permit(
            dispatcher.mm_mutation_coordinator(),
            |permit| {
                let plan = dispatcher
                    .resident_frame_grant_plan(permit, fault, STOCK_WINDOW)
                    .unwrap()
                    .expect("the production planner admits the mapped fault");
                let request = claim(&mailbox, mm, plan.root_incarnation().unwrap(), 1, fault);
                let selected = image.select(range_of(&plan), fault);
                let stale_root = LINUX_PAGE_TABLES_BASE + 0x10_0000;
                let outcome = image.prepare(mm, stale_root, (plan.start(), plan.len()), fault);
                assert_eq!(
                    outcome,
                    DescriptorOutcome::Refused(DescriptorRefusal::StaleRoot)
                );
                assert_eq!(
                    complete(&mailbox, request, &plan, false),
                    FrameGrantCompletion::PublicationDeclined
                );
                let step = settle_declined_frame_grant(
                    &dispatcher,
                    permit,
                    mailbox,
                    request,
                    declined(outcome),
                    selected,
                    Some(plan),
                );
                assert!(
                    matches!(
                        step,
                        Ok(DeclinedFrameGrantStep::Refused(
                            PublicationTerminal::Descriptor(DescriptorRefusal::StaleRoot)
                        ))
                    ),
                    "a terminal refusal is typed, never a rerun or a fatal"
                );
                let response = mailbox
                    .response_for_fault(mm, fault, ACCESS_WRITE)
                    .expect("EL1 finds the refusal answering its fault");
                assert_eq!(response.status, FRAME_GRANT_ERR_DENIED);
                assert_eq!(
                    mailbox.state.load(std::sync::atomic::Ordering::Acquire),
                    FRAME_GRANT_MAILBOX_RESPONSE
                );
            },
        );
        drop(root);
    }
}

/// Host alias supply already has host mutation admission; extraction must
/// not add the future native publication freeze to its selection policy.
#[test]
fn delegated_host_stock_keeps_planning_during_fork_pending() {
    let dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    let base = LINUX_MMAP_BASE + STOCK_WINDOW;
    root.guest_mmap(
        Placement::Fixed(base + 2 * PAGE),
        PAGE,
        ReservationProtection::READ_WRITE,
    )
    .unwrap();
    let before = stock_span(&dispatcher, base + 2 * PAGE).unwrap();
    {
        let mut model = root.lock();
        let nz = |value| std::num::NonZeroU64::new(value).unwrap();
        let request = carrick_el1_abi::PortalForkRequest {
            operation: carrick_el1_abi::PortalOperation {
                carrier: nz(1),
                mm: model.mm(),
                incarnation: nz(model.incarnation().raw()),
                sequence: model.next_transfer_sequence().unwrap(),
            },
            parent_generation: model.generation(),
            child_mm: ReservationMm::new(root.mm.raw() + 1).unwrap(),
            child_tables: carrick_el1_abi::PortalForkTableArena::new(0x800000, 0x200000).unwrap(),
            parent_tables: carrick_el1_abi::PortalForkTableArena::new(0xa00000, 0x200000).unwrap(),
            kernel_control_ipa: 0xc00000,
        };
        model.publish_fork_parent(request).unwrap();
        assert!(model.fork_pending());
    }
    assert_eq!(stock_span(&dispatcher, base + 2 * PAGE), Some(before));
}

/// Force a real root refusal, then release before the caller handles Busy.
/// This also covers the release-before-enrollment edge of an owner retry.
#[test]
fn delegated_resident_record_survives_busy_root_without_changing_owner() {
    let mut twin = Twin::new();
    let base = LINUX_MMAP_BASE + 4 * PAGE;
    twin.anonymous(base, 2 * PAGE, RW);
    let (mapping, incarnation) = twin.root.lock().node(base).unwrap();
    let range =
        carrick_vfs::GuestMemoryRange::new(GuestVa::new(base), GuestVa::new(base + PAGE)).unwrap();
    let (attempted_tx, attempted_rx) = std::sync::mpsc::sync_channel(1);
    let (released_tx, released_rx) = std::sync::mpsc::sync_channel(1);
    *twin.root.carrier.busy_hook.lock().unwrap() = Some(Box::new(move || {
        attempted_tx.send(()).unwrap();
        released_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
    }));
    let slot = twin.root.carrier.slot(twin.root.mm).unwrap();
    let held = twin
        .root
        .carrier
        .table
        .lock_el1(slot, twin.root.mm, 9)
        .unwrap();
    std::thread::scope(|scope| {
        let dispatcher = &twin.delegated;
        let actor = scope.spawn(move || dispatcher.mem().lock().record_resident(range));
        attempted_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        drop(held);
        released_tx.send(()).unwrap();
        assert!(matches!(
            actor.join().unwrap(),
            Err(RootAccessRefusal::Busy(_))
        ));
        assert!(
            dispatcher.mem().lock().resident.ranges().is_empty(),
            "Busy cannot publish any residency before retry"
        );
        dispatcher.mem().lock().record_resident(range).unwrap();
    });
    let authority = twin.delegated.mem();
    let mem = authority.lock();
    assert!(
        mem.resident
            .contains(base, ResidencyOwner::Root(incarnation))
    );
    assert!(!mem.resident.contains(base, ResidencyOwner::Host));
    assert!(
        !mem.resident
            .contains(base + PAGE, ResidencyOwner::Root(incarnation))
    );
    assert_eq!(mapping.range.start(), base);
}

#[test]
fn delegated_published_grant_settlement_survives_busy_root() {
    published_grant_settlement(None, true, true);
}

#[test]
fn delegated_live_leaf_reconciliation_survives_busy_root() {
    let dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    let base = LINUX_MMAP_BASE + 4 * PAGE;
    root.guest_mmap(
        Placement::Fixed(base),
        2 * PAGE,
        ReservationProtection::READ_WRITE,
    )
    .unwrap();
    let (_, incarnation) = root.lock().node(base).unwrap();
    let mut executor = dispatcher.enter_mm_executor().unwrap();
    let guard = crate::dispatch::mm_mutation::from_executor(&mut executor).unwrap();
    assert!(matches!(
        root.with_held_root_refusal(|| dispatcher.reconcile_el1_resident_page(&guard, base)),
        Err(RootAccessRefusal::Busy(_))
    ));
    assert!(
        !dispatcher
            .mem()
            .lock()
            .resident
            .contains(base, ResidencyOwner::Root(incarnation))
    );
    assert!(
        dispatcher
            .reconcile_el1_resident_page(&guard, base)
            .unwrap()
    );
    assert!(
        dispatcher
            .mem()
            .lock()
            .resident
            .contains(base, ResidencyOwner::Root(incarnation))
    );
}

/// #2276, the Go telemetry sidecar's stop on #2278: "delegated anonymous
/// root refused a lock observation: Busy". A syscall that renders `/proc`
/// is ordinary: it does not pause this MM's EL1 threads, so one of them can
/// hold the root. Contention is "not now": each production entry commits
/// nothing, returns the holder's owner wait, and reruns to success. Busy
/// once, then success.
#[test]
fn proc_renders_park_on_a_held_root_then_succeed() {
    use carrick_abi::syscall::nr;
    const PATH: u64 = 0x1_0000;
    const STATBUF: u64 = 0x1_1000;
    let mut dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    let mut memory = crate::dispatch::LinearMemory::new(PATH, vec![0; 0x4000]);
    memory.write_bytes(PATH, b"/proc/self/status\0").unwrap();
    let at_fdcwd = carrick_abi::LINUX_AT_FDCWD as u64;
    for (number, args) in [
        (nr::FACCESSAT.raw(), [at_fdcwd, PATH, 0, 0, 0, 0]),
        (nr::NEWFSTATAT.raw(), [at_fdcwd, PATH, STATBUF, 0, 0, 0]),
        (nr::OPENAT.raw(), [at_fdcwd, PATH, 0, 0, 0, 0]),
    ] {
        let busy = root.with_held_root_refusal(|| call(&mut dispatcher, &mut memory, number, args));
        assert!(
            matches!(busy, DispatchOutcome::OwnerMemoryWait { committed: 0, .. }),
            "syscall {number}: a held root parks the call, got {busy:?}"
        );
        let done = call(&mut dispatcher, &mut memory, number, args);
        assert!(
            matches!(done, DispatchOutcome::Returned { value } if value >= 0),
            "syscall {number}: the rerun succeeds, got {done:?}"
        );
    }
}

#[test]
fn busy_root_reports_the_exact_holder_and_preprobe_owner_wait() {
    use carrick_el1::memory::reservations::RootHolder;
    use carrick_sched_core::spaces::notification::SpaceWaitCause;
    let dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    let delegated = dispatcher.mem().lock().delegated_root().cloned().unwrap();
    let slot = root.carrier.slot(root.mm).unwrap();
    let source = root
        .carrier
        .table
        .zone()
        .space_entry(std::num::NonZeroU64::new(root.mm.raw()).unwrap())
        .unwrap()
        .live_notifications()
        .unwrap();
    let held = root.carrier.table.lock_el1(slot, root.mm, 9).unwrap();
    let before = source.observe(SpaceWaitCause::Reservations).revision();
    let RootAccessRefusal::Busy(busy) = delegated.with_root(|_| Ok(())).unwrap_err() else {
        panic!("a held root must retain its wait and actual holder");
    };
    assert_eq!(busy.holder, RootHolder::El1Slot(9));
    assert_eq!(busy.wait.handle().mm(), root.mm);
    assert_eq!(busy.wait.revision(), before);
    assert_eq!(
        busy.wait.cause(),
        carrick_el1_abi::PortalWaitCause::Reservations
    );
    root.carrier
        .table
        .portal()
        .authenticate_wait(root.carrier.table.zone(), busy.wait)
        .unwrap();
    drop(held);
    // The peer releases inside the fixture's provider callback, before the
    // actual Busy reaches its caller. The receipt must keep the OLD revision.
    let RootAccessRefusal::Busy(busy) = root
        .with_held_root_refusal(|| delegated.with_root(|_| Ok(())))
        .unwrap_err()
    else {
        panic!("release before return cannot erase the refused acquisition");
    };
    assert_eq!(busy.holder, RootHolder::Host);
    let after = source.observe(SpaceWaitCause::Reservations).revision();
    assert!(
        busy.wait.revision() < after,
        "release before enrollment must change the sampled revision"
    );
    let enrollment = root
        .carrier
        .table
        .portal()
        .authenticate_wait(root.carrier.table.zone(), busy.wait)
        .unwrap();
    assert_eq!(enrollment.revision(), busy.wait.revision());
    assert!(enrollment.is_live());
    assert!(delegated.with_root(|_| Ok(())).is_ok());
}

#[test]
fn delegated_mutating_fault_wait_names_target_mm_when_peer_el1_slot_holds_root() {
    use carrick_el1::memory::reservations::RootHolder;
    let dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    let peer = fork_child(&dispatcher);
    let peer_mm = root.carrier.publish(&peer);
    let base = LINUX_MMAP_BASE + STOCK_WINDOW;
    root.guest_mmap(
        Placement::Fixed(base),
        PAGE,
        ReservationProtection::READ_WRITE,
    )
    .unwrap();
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
    std::thread::scope(|scope| {
        let root = &root;
        scope.spawn(move || {
            let held = root
                .carrier
                .table
                .lock_el1(root.carrier.slot(root.mm).unwrap(), root.mm, 9)
                .unwrap();
            ready_tx.send(()).unwrap();
            release_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
            drop(held);
        });
        ready_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        super::super::mm_mutation::test_support::with_permit(
            dispatcher.mm_mutation_coordinator(),
            |permit| {
                let fault = dispatcher
                    .resident_fault_plan(permit, base)
                    .err()
                    .expect("fault must retain Busy");
                let stock = dispatcher
                    .resident_frame_grant_plan(permit, base, STOCK_WINDOW)
                    .err()
                    .expect("stock must retain Busy");
                for busy in [fault, stock] {
                    assert_eq!(busy.holder, RootHolder::El1Slot(9));
                    assert_eq!(busy.wait.handle().mm(), root.mm);
                    assert_ne!(busy.wait.handle().mm(), peer_mm);
                }
            },
        );
        release_tx.send(()).unwrap();
    });
    assert!(
        dispatcher
            .with_resident_fault_plan_for_test(base, |_| ())
            .is_some()
    );
    assert!(
        dispatcher
            .with_resident_frame_grant_plan_for_test(base, STOCK_WINDOW, |_| ())
            .is_some()
    );
}

#[test]
fn delegated_frame_grant_stock_probe_retains_busy_instead_of_losing_stock() {
    let dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    let base = LINUX_MMAP_BASE + STOCK_WINDOW;
    root.guest_mmap(
        Placement::Fixed(base),
        PAGE,
        ReservationProtection::READ_WRITE,
    )
    .unwrap();
    let (hold_tx, hold_rx) = std::sync::mpsc::sync_channel(1);
    let (held_tx, held_rx) = std::sync::mpsc::sync_channel(1);
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
    let (released_tx, released_rx) = std::sync::mpsc::sync_channel(1);
    // Owner classification and grant protection succeed; only the third,
    // stock observation encounters the peer's real root guard.
    *root.carrier.before_lock.lock().unwrap() = Some((
        2,
        Box::new(move || {
            hold_tx.send(()).unwrap();
            held_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
        }),
    ));
    *root.carrier.busy_hook.lock().unwrap() = Some(Box::new(move || {
        release_tx.send(()).unwrap();
        released_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
    }));
    std::thread::scope(|scope| {
        let root = &root;
        scope.spawn(move || {
            hold_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
            let held = root.lock();
            held_tx.send(()).unwrap();
            release_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
            drop(held);
            released_tx.send(()).unwrap();
        });
        super::super::mm_mutation::test_support::with_permit(
            dispatcher.mm_mutation_coordinator(),
            |permit| {
                assert!(
                    dispatcher
                        .resident_frame_grant_plan(permit, base, STOCK_WINDOW)
                        .is_err(),
                    "stock contention must retain the owner wait"
                );
            },
        );
    });
    assert!(
        dispatcher
            .with_resident_frame_grant_plan_for_test(base, STOCK_WINDOW, |plan| plan.stock)
            .unwrap()
    );
}

/// V8 commits its complete arena CodeRange, without a preceding page fault.
#[test]
fn delegated_whole_code_range_keeps_owner_protection() {
    const START: u64 = 0x6020000000;
    const LENGTH: u64 = 256 * 1024 * 1024;
    let mut dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    let mut memory = CountingMmapMemory::new(START, PAGE as usize);
    memory.defer_anon = true;
    let mapped = returned(host_mmap(
        &mut dispatcher,
        &mut memory,
        START,
        LENGTH,
        0,
        LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS | carrick_abi::LINUX_MAP_NORESERVE,
        -1,
    )) as u64;
    assert_eq!(mapped, START);
    assert!(root.lock().is_admitted());
    memory.owner_protect_log.borrow_mut().clear();
    memory.protect_log.borrow_mut().clear();
    memory.fail_protect_non_zero.set(true);
    assert_eq!(
        returned(call(
            &mut dispatcher,
            &mut memory,
            SYS_MPROTECT,
            [mapped, LENGTH, 7, 0, 0, 0]
        )),
        0
    );
    assert_eq!(
        *memory.owner_protect_log.borrow(),
        vec![(START, LENGTH as usize, 7)]
    );
    assert!(memory.protect_log.borrow().is_empty());
    assert_eq!(memory.zero_backing_calls.get(), 0);
}

/// A free Linux hint outside the arena must remain an owner reservation,
/// rather than becoming an opaque host alias or moving into the arena.
#[test]
fn delegated_outside_hint_keeps_owner_protection() {
    const HINT: u64 = 0x7000000000;
    const LENGTH: u64 = 256 * 1024 * 1024;
    for hint in [0, HINT] {
        let mut dispatcher = SyscallDispatcher::new();
        let _root = Root::admit(&dispatcher);
        let mut memory = CountingMmapMemory::new(HINT, PAGE as usize);
        memory.defer_anon = true;
        let mapped = returned(host_mmap(
            &mut dispatcher,
            &mut memory,
            hint,
            LENGTH,
            0,
            LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS,
            -1,
        )) as u64;
        if hint != 0 {
            assert_eq!(mapped, hint, "free hint must be honoured");
        }
        memory.owner_protect_log.borrow_mut().clear();
        memory.protect_log.borrow_mut().clear();
        for prot in [1, 3, 7] {
            assert_eq!(
                returned(call(
                    &mut dispatcher,
                    &mut memory,
                    SYS_MPROTECT,
                    [mapped, PAGE, prot, 0, 0, 0]
                )),
                0
            );
        }
        assert_eq!(
            *memory.owner_protect_log.borrow(),
            vec![
                (mapped, PAGE as usize, 1),
                (mapped, PAGE as usize, 3),
                (mapped, PAGE as usize, 7)
            ]
        );
        assert!(
            memory.protect_log.borrow().is_empty(),
            "owner mapping entered legacy protection"
        );
        assert_eq!(memory.zero_backing_calls.get(), 0, "reservation stays lazy");
        assert!(dispatcher.fault_requires_mm_mutation(mapped));
        // A protection split retains external placement authority until retirement.
        assert_eq!(
            returned(call(
                &mut dispatcher,
                &mut memory,
                SYS_MUNMAP,
                [mapped, LENGTH, 0, 0, 0, 0]
            )),
            0
        );
        assert!(!dispatcher.fault_requires_mm_mutation(mapped));
    }
}

#[test]
fn delegated_outside_hint_collision_keeps_existing_owner() {
    const HINT: u64 = 0x7000000000;
    let mut dispatcher = SyscallDispatcher::new();
    let _root = Root::admit(&dispatcher);
    let mut memory = CountingMmapMemory::new(HINT, PAGE as usize);
    memory.defer_anon = true;
    let flags = LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS;
    assert_eq!(
        returned(host_mmap(
            &mut dispatcher,
            &mut memory,
            HINT,
            PAGE,
            0,
            flags,
            -1
        )),
        HINT as i64
    );
    let second = returned(host_mmap(
        &mut dispatcher,
        &mut memory,
        HINT,
        PAGE,
        0,
        flags,
        -1,
    ));
    assert_ne!(second, HINT as i64, "an occupied advisory hint relocates");
    memory.owner_protect_log.borrow_mut().clear();
    memory.protect_log.borrow_mut().clear();
    memory.fail_protect_non_zero.set(true);
    assert_eq!(
        returned(call(
            &mut dispatcher,
            &mut memory,
            SYS_MPROTECT,
            [HINT, PAGE, 3, 0, 0, 0]
        )),
        0
    );
    assert_eq!(
        returned(call(
            &mut dispatcher,
            &mut memory,
            SYS_MPROTECT,
            [second as u64, PAGE, 7, 0, 0, 0]
        )),
        0,
        "relocated mapping from an occupied outside hint must stay owner-admitted"
    );
    assert_eq!(
        *memory.owner_protect_log.borrow(),
        vec![(HINT, PAGE as usize, 3), (second as u64, PAGE as usize, 7)]
    );
    assert!(memory.protect_log.borrow().is_empty());
}

#[test]
fn delegated_outside_hint_avoids_rosetta_window() {
    let mut dispatcher = SyscallDispatcher::new();
    let _root = Root::admit(&dispatcher);
    let hint = crate::memory::LINUX_ROSETTA_VA_BASE;
    let mut memory = arena_memory();
    memory.defer_anon = true;
    let mapped = returned(host_mmap(
        &mut dispatcher,
        &mut memory,
        hint,
        PAGE,
        0,
        LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS,
        -1,
    ));
    assert_ne!(
        mapped, hint as i64,
        "runtime aperture cannot become anonymous owner memory"
    );
    memory.owner_protect_log.borrow_mut().clear();
    memory.protect_log.borrow_mut().clear();
    memory.fail_protect_non_zero.set(true);
    assert_eq!(
        returned(call(
            &mut dispatcher,
            &mut memory,
            SYS_MPROTECT,
            [mapped as u64, PAGE, 7, 0, 0, 0]
        )),
        0,
        "relocated mapping from a reserved runtime aperture must stay owner-admitted"
    );
    assert_eq!(
        *memory.owner_protect_log.borrow(),
        vec![(mapped as u64, PAGE as usize, 7)]
    );
    assert!(memory.protect_log.borrow().is_empty());
}

/// V8 `CodeRange::InitReservation` passes `&FunctionInStaticBinaryForAddressHint`
/// rounded up to the page size — an address inside the PIE `.text` VMA at
/// `LINUX_PIE_DEFAULT_BASE` (`0x88_0000_0000`), after an earlier 512 MiB cage
/// reservation already occupies `0x60_0000_0000..0x60_2000_0000`. Guest in-ring
/// decode forwards the outside-layout hint to the host, which sees the occupied
/// PIE VMA and relocates into the arena at `0x60_2000_0000` (`412853731328`).
/// That relocated 256 MiB reservation must remain owned by the MM root so both
/// in-ring (AArch64 EL1 and x86_64 CPL0) and host-forwarded RWX `mprotect`
/// publish through the owner rather than entering legacy sparse publication.
#[test]
fn delegated_occupied_pie_hint_relocates_to_owner_code_range() {
    use carrick_el1::memory::{
        AnonymousCall, AnonymousCallView, ReservationDisposition, decide_reservation_syscall,
    };
    use carrick_el1_abi::{CurrentTask, TrapFrame};
    use carrick_guest_arch::{GuestIsa, UserVa};
    use carrick_sched_core::SlotId;
    use std::sync::atomic::Ordering;

    const PRIOR_CAGE: u64 = 512 * 1024 * 1024;
    const EXPECTED_CODE_RANGE: u64 = LINUX_MMAP_BASE + PRIOR_CAGE; // 0x60_2000_0000 (412853731328)
    const LENGTH: u64 = 256 * 1024 * 1024;
    let pie_base = crate::elf::LINUX_PIE_DEFAULT_BASE;
    let pie_hint = pie_base + PAGE;

    let mut dispatcher = SyscallDispatcher::new();
    dispatcher.set_address_space_regions(vec![ProcMapsEntry {
        start: pie_base,
        end: pie_base + 4 * 1024 * 1024,
        read: true,
        write: false,
        execute: true,
        sharing: carrick_vfs::ProcMapSharing::Private,
        path: "/usr/local/bin/node".to_owned(),
    }]);
    let root = Root::admit(&dispatcher);
    assert_eq!(
        root.guest_mmap(Placement::Anywhere, PRIOR_CAGE, ReservationProtection::NONE),
        Ok(LINUX_MMAP_BASE)
    );

    let task = CurrentTask::new();
    task.execution.task.store(117, Ordering::Relaxed);
    task.mm.thread_generation.store(11, Ordering::Relaxed);
    task.mm.key.store(root.mm.raw(), Ordering::Relaxed);

    let flags = LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS | carrick_abi::LINUX_MAP_NORESERVE;
    for isa in [GuestIsa::Aarch64, GuestIsa::X86_64] {
        let native = AnonymousCall::new(
            carrick_core::CallOrdinal::from_raw(SYS_MMAP),
            [pie_hint, LENGTH, 0, flags, u64::MAX, 0],
            0,
            SlotId::from_index(0).unwrap(),
            UserVa::new(pie_hint),
        );
        let mut arm = TrapFrame::default();
        arm.x[8] = SYS_MMAP;
        arm.x[..6].copy_from_slice(&[pie_hint, LENGTH, 0, flags, u64::MAX, 0]);
        let call_view: &dyn AnonymousCallView = match isa {
            GuestIsa::Aarch64 => &arm,
            GuestIsa::X86_64 => &native,
        };
        let mut model = root.lock();
        assert!(
            matches!(
                decide_reservation_syscall(call_view, &task, &mut model, None),
                ReservationDisposition::Forward
            ),
            "{isa:?} outside-layout PIE hint must forward to the host VMA check"
        );
    }

    let mut memory = CountingMmapMemory::new(EXPECTED_CODE_RANGE, PAGE as usize);
    memory.defer_anon = true;
    memory.fail_protect_non_zero.set(true);
    let mapped = returned(host_mmap(
        &mut dispatcher,
        &mut memory,
        pie_hint,
        LENGTH,
        0,
        flags,
        -1,
    )) as u64;
    assert_eq!(mapped, EXPECTED_CODE_RANGE);
    assert!(root.lock().is_admitted());

    for advice in [
        carrick_abi::LINUX_MADV_DONTFORK,
        carrick_abi::LINUX_MADV_HUGEPAGE,
    ] {
        assert_eq!(
            returned(call(
                &mut dispatcher,
                &mut memory,
                SYS_MADVISE,
                [mapped, LENGTH, advice, 0, 0, 0]
            )),
            0
        );
    }

    memory.owner_protect_log.borrow_mut().clear();
    memory.protect_log.borrow_mut().clear();
    assert_eq!(
        returned(call(
            &mut dispatcher,
            &mut memory,
            SYS_MPROTECT,
            [mapped, LENGTH, 7, 0, 0, 0]
        )),
        0,
        "relocated 256 MiB code range at {mapped:#x} must publish RWX through the MM owner"
    );
    assert_eq!(
        *memory.owner_protect_log.borrow(),
        vec![(EXPECTED_CODE_RANGE, LENGTH as usize, 7)]
    );
    assert!(
        memory.protect_log.borrow().is_empty(),
        "relocated code range entered legacy sparse protection publication"
    );
    assert_eq!(memory.zero_backing_calls.get(), 0);

    // Both guest ISAs must also recognize the relocated reservation in-ring.
    for isa in [GuestIsa::Aarch64, GuestIsa::X86_64] {
        let native = AnonymousCall::new(
            carrick_core::CallOrdinal::from_raw(SYS_MPROTECT),
            [mapped, LENGTH, 3, 0, 0, 0],
            0,
            SlotId::from_index(0).unwrap(),
            UserVa::new(pie_hint),
        );
        let mut arm = TrapFrame::default();
        arm.x[8] = SYS_MPROTECT;
        arm.x[..6].copy_from_slice(&[mapped, LENGTH, 3, 0, 0, 0]);
        let call_view: &dyn AnonymousCallView = match isa {
            GuestIsa::Aarch64 => &arm,
            GuestIsa::X86_64 => &native,
        };
        let mut model = root.lock();
        match decide_reservation_syscall(call_view, &task, &mut model, None) {
            ReservationDisposition::Work(pending) => {
                pending.cancel(&mut model).unwrap();
            }
            other => panic!(
                "{isa:?} relocated code range lost in-ring owner authority: {:?}",
                matches!(other, ReservationDisposition::Forward)
            ),
        }
    }

    assert_eq!(
        returned(call(
            &mut dispatcher,
            &mut memory,
            SYS_MUNMAP,
            [mapped, LENGTH, 0, 0, 0, 0]
        )),
        0
    );

    // Also cover V8 `AllocateAlignedMemory`'s over-allocated reservation + trim
    // shape when the aligned PIE hint (`0x88_0000_0000`) collides with `.text`.
    let padded = 2 * LENGTH;
    let over_mapped = returned(host_mmap(
        &mut dispatcher,
        &mut memory,
        pie_base,
        padded,
        0,
        flags,
        -1,
    )) as u64;
    assert_eq!(over_mapped, EXPECTED_CODE_RANGE);
    assert_eq!(
        returned(call(
            &mut dispatcher,
            &mut memory,
            SYS_MUNMAP,
            [over_mapped + LENGTH, LENGTH, 0, 0, 0, 0]
        )),
        0
    );
    memory.owner_protect_log.borrow_mut().clear();
    memory.protect_log.borrow_mut().clear();
    assert_eq!(
        returned(call(
            &mut dispatcher,
            &mut memory,
            SYS_MPROTECT,
            [over_mapped, LENGTH, 7, 0, 0, 0]
        )),
        0
    );
    assert_eq!(
        *memory.owner_protect_log.borrow(),
        vec![(EXPECTED_CODE_RANGE, LENGTH as usize, 7)]
    );
    assert!(memory.protect_log.borrow().is_empty());
    assert_eq!(
        returned(call(
            &mut dispatcher,
            &mut memory,
            SYS_MUNMAP,
            [over_mapped, LENGTH, 0, 0, 0, 0]
        )),
        0
    );
}

/// Real native host pages make a missing publication observable as a fault,
/// rather than a recording-backend mismatch. This is a physical test venue,
/// not evidence of VMM translation or signed guest execution.
#[cfg(target_os = "linux")]
#[test]
fn serial_host_delegated_outside_hint_native_store_survives_protection() {
    native_code_reservation(NativeCodeReservationCase::OutsideHintInterior);
}

#[cfg(target_os = "linux")]
#[test]
fn serial_host_delegated_whole_code_range_writes_and_executes() {
    native_code_reservation(NativeCodeReservationCase::ArenaHintWhole);
}

#[cfg(target_os = "linux")]
#[test]
fn serial_host_delegated_occupied_pie_hint_code_range_writes_and_executes() {
    native_code_reservation(NativeCodeReservationCase::OccupiedPieHintRelocatedWhole);
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, PartialEq, Eq)]
enum NativeCodeReservationCase {
    OutsideHintInterior,
    ArenaHintWhole,
    OccupiedPieHintRelocatedWhole,
}

#[cfg(target_os = "linux")]
fn native_code_reservation(case: NativeCodeReservationCase) {
    struct NativePages {
        start: u64,
        len: usize,
        publications: Vec<(u64, usize, u64)>,
    }
    impl NativePages {
        fn reserve(start: u64, len: usize) -> Self {
            // SAFETY: NOREPLACE never overwrites existing process storage.
            let ptr = unsafe {
                libc::mmap(
                    start as *mut libc::c_void,
                    len,
                    libc::PROT_NONE,
                    libc::MAP_PRIVATE
                        | libc::MAP_ANONYMOUS
                        | libc::MAP_NORESERVE
                        | libc::MAP_FIXED_NOREPLACE,
                    -1,
                    0,
                )
            };
            assert_ne!(ptr, libc::MAP_FAILED, "{}", std::io::Error::last_os_error());
            assert_eq!(ptr as u64, start);
            Self {
                start,
                len,
                publications: Vec::new(),
            }
        }
        fn contains(&self, address: u64, len: usize) -> bool {
            address >= self.start
                && address
                    .checked_add(len as u64)
                    .is_some_and(|end| end <= self.start + self.len as u64)
        }
    }
    impl Drop for NativePages {
        fn drop(&mut self) {
            // SAFETY: this fixture exclusively owns the retained host mapping.
            assert_eq!(unsafe { libc::munmap(self.start as *mut _, self.len) }, 0);
        }
    }
    impl GuestMemory for NativePages {
        fn supports_lazy_anonymous_mmap(&self) -> bool {
            true
        }
        fn read_bytes_raw(&self, _: u64, _: usize) -> Result<Vec<u8>, MemoryError> {
            Err(MemoryError::Unsupported)
        }
        fn write_bytes_raw(&mut self, _: u64, _: &[u8]) -> Result<(), MemoryError> {
            Err(MemoryError::Unsupported)
        }
        fn protect_range(
            &mut self,
            address: u64,
            len: usize,
            prot: u64,
        ) -> Result<(), MemoryError> {
            // Permit only the initial inaccessible reservation, so the red
            // witness reaches hint placement rather than failing on setup.
            if prot != 0 {
                return Err(MemoryError::HostMap(
                    "admitted owner MM cannot enter host sparse publication".to_owned(),
                ));
            }
            self.protect_owner_reserved_range(address, len, prot)
        }
        fn protect_owner_reserved_range(
            &mut self,
            address: u64,
            len: usize,
            prot: u64,
        ) -> Result<(), MemoryError> {
            assert!(self.contains(address, len));
            // SAFETY: checked subrange of our live allocation. Linux protection
            // bits R/W/X match this native physical test venue's libc bits.
            assert_eq!(
                unsafe { libc::mprotect(address as *mut _, len, prot as i32) },
                0
            );
            self.publications.push((address, len, prot));
            Ok(())
        }
        fn unmap_range(&mut self, address: u64, len: usize) -> Result<(), MemoryError> {
            self.protect_owner_reserved_range(address, len, 0)
        }
        fn zero_pending_backing(
            &mut self,
            request: carrick_el1_abi::ReservationRequest,
        ) -> Result<(), MemoryError> {
            let range = request.range;
            assert!(self.contains(range.start(), range.len() as usize));
            // SAFETY: discard only our private anonymous physical venue. This
            // restores zero-on-next-touch even after the test's native stores.
            assert_eq!(
                unsafe {
                    libc::madvise(
                        range.start() as *mut _,
                        range.len() as usize,
                        libc::MADV_DONTNEED,
                    )
                },
                0
            );
            Ok(())
        }
    }

    impl carrick_guest_mem::CurrentMmMemory for NativePages {}

    const HINT: u64 = 0x7000000000;
    const PRIOR_CAGE: u64 = 512 * 1024 * 1024;
    const LENGTH: u64 = 256 * 1024 * 1024;
    let whole = case != NativeCodeReservationCase::OutsideHintInterior;
    let pie_base = crate::elf::LINUX_PIE_DEFAULT_BASE;
    let specs: Vec<(u64, u64)> = match case {
        NativeCodeReservationCase::OutsideHintInterior => {
            vec![(0, LINUX_MMAP_BASE), (HINT, HINT)]
        }
        NativeCodeReservationCase::ArenaHintWhole => vec![(0x6020000000, 0x6020000000)],
        NativeCodeReservationCase::OccupiedPieHintRelocatedWhole => {
            vec![(pie_base + PAGE, LINUX_MMAP_BASE + PRIOR_CAGE)]
        }
    };
    for (hint, expected) in specs {
        let mut dispatcher = SyscallDispatcher::new();
        if case == NativeCodeReservationCase::OccupiedPieHintRelocatedWhole {
            dispatcher.set_address_space_regions(vec![ProcMapsEntry {
                start: pie_base,
                end: pie_base + 4 * 1024 * 1024,
                read: true,
                write: false,
                execute: true,
                sharing: carrick_vfs::ProcMapSharing::Private,
                path: "/usr/local/bin/node".to_owned(),
            }]);
        }
        let root = Root::admit(&dispatcher);
        if case == NativeCodeReservationCase::OccupiedPieHintRelocatedWhole {
            assert_eq!(
                root.guest_mmap(Placement::Anywhere, PRIOR_CAGE, ReservationProtection::NONE),
                Ok(LINUX_MMAP_BASE)
            );
        }
        let mut memory = NativePages::reserve(expected, LENGTH as usize);
        let mapped = returned(host_mmap(
            &mut dispatcher,
            &mut memory,
            hint,
            LENGTH,
            0,
            LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS | carrick_abi::LINUX_MAP_NORESERVE,
            -1,
        )) as u64;
        assert_eq!(
            mapped, expected,
            "free hint must be honoured; occupied PIE hint relocates to next arena gap"
        );
        assert!(root.lock().is_admitted());
        if case == NativeCodeReservationCase::OccupiedPieHintRelocatedWhole {
            for advice in [
                carrick_abi::LINUX_MADV_DONTFORK,
                carrick_abi::LINUX_MADV_HUGEPAGE,
            ] {
                assert_eq!(
                    returned(call(
                        &mut dispatcher,
                        &mut memory,
                        SYS_MADVISE,
                        [mapped, LENGTH, advice, 0, 0, 0]
                    )),
                    0
                );
            }
        }
        memory.publications.clear();
        // Preserve the interior-range control; the V8 cases commit every page.
        let writable = if whole { mapped } else { mapped + PAGE };
        let writable_len = if whole { LENGTH } else { LENGTH - 2 * PAGE };
        let protections: &[u64] = if whole { &[7] } else { &[1, 3, 7, 3] };
        for &prot in protections {
            assert_eq!(
                returned(call(
                    &mut dispatcher,
                    &mut memory,
                    SYS_MPROTECT,
                    [writable, writable_len, prot, 0, 0, 0]
                )),
                0
            );
            assert_eq!(
                memory.publications.last(),
                Some(&(writable, writable_len as usize, prot)),
                "mprotect succeeded without publishing the owner protection"
            );
            if prot & 2 != 0 {
                // SAFETY: dispatch must have published RW on this actual native
                // allocation. No byte-copy mock can make these stores succeed.
                unsafe {
                    let first = writable as *mut u8;
                    let last = (writable + writable_len - 1) as *mut u8;
                    first.write_volatile(prot as u8);
                    last.write_volatile(0xa5);
                    assert_eq!(first.read_volatile(), prot as u8);
                    assert_eq!(last.read_volatile(), 0xa5);
                }
            }
        }
        #[cfg(target_arch = "x86_64")]
        if whole {
            // SAFETY: the complete range has just been made RWX by production
            // dispatch. Write `mov eax, 42; ret` and execute in this allocation.
            unsafe {
                let code = [0xb8u8, 42, 0, 0, 0, 0xc3];
                std::ptr::copy_nonoverlapping(code.as_ptr(), writable as *mut u8, code.len());
                let function: unsafe extern "C" fn() -> u32 =
                    std::mem::transmute(writable as usize);
                assert_eq!(function(), 42);
            }
        }
        assert_eq!(
            memory.publications,
            protections
                .iter()
                .map(|&prot| (writable, writable_len as usize, prot))
                .collect::<Vec<_>>()
        );
        assert_eq!(
            returned(call(
                &mut dispatcher,
                &mut memory,
                SYS_MUNMAP,
                [mapped, LENGTH, 0, 0, 0, 0]
            )),
            0
        );
        assert!(!dispatcher.fault_requires_mm_mutation(mapped));
    }
}

/// Go's allocator (`runtime/malloc.go` + `runtime/mem_linux.go`) reserves a
/// 64 MiB `heapArenaBytes` region at an outside-layout hint (`sysReserveOS`:
/// `mmap(hint, 64 MiB, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0)`), then
/// commits sub-ranges inside that reservation with `MAP_FIXED` (`sysMapOS`:
/// `mmap(sub, sub_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0)`),
/// advises/reprotects sub-ranges (`sysUnusedOS` / `sysUsedOS` / `harddecommit`),
/// and frees the arena (`sysFreeOS`).
///
/// On main `7cd7369176`, `Reservations::proposal_with_external_placement`
/// admitted `Protect`, `Retire`, and `Decommit` under `image_cover` for
/// `PLACED_OUTSIDE_LAYOUT` spans, but omitted `ReservationOperation::Prepare`
/// (`MAP_FIXED`). Both in-ring decode and `next_delegated_address` refused the
/// sub-range `MAP_FIXED` with `Refusal::ForeignMapping`, falling through to
/// `MemState::demote_root_rows`, where `Reservations::insert_opaque` ->
/// `insert_backed_node` rejected `ReservationNodeFlags::PLACED_OUTSIDE_LAYOUT`
/// on an admitted root with `Refusal::Invalid` and aborted the carrier.
#[test]
fn delegated_outside_hint_go_arena_fixed_subranges_keep_owner_authority() {
    use carrick_el1::memory::{
        AnonymousCall, AnonymousCallView, ReservationDisposition, decide_reservation_syscall,
    };
    use carrick_el1_abi::{CurrentTask, TrapFrame};
    use carrick_guest_arch::{GuestIsa, UserVa};
    use carrick_sched_core::SlotId;
    use std::sync::atomic::Ordering;

    const ARENA_BYTES: u64 = 64 * 1024 * 1024;
    const SUB_OFFSET: u64 = 16 * PAGE;
    const SUB_LEN: u64 = 32 * PAGE;
    // Go's arm64 `arenaHints` start at `uintptr(i)<<40 | 0x0040<<32`
    // (`0x0140_0000_0000`), alongside lower canonical outside-arena hints.
    for hint in [
        0x0140_0000_0000_u64,
        0x00c0_0000_0000_u64,
        0x70_0000_0000_u64,
    ] {
        let sub = hint + SUB_OFFSET;
        let mut dispatcher = SyscallDispatcher::new();
        let root = Root::admit(&dispatcher);
        let mut memory = CountingMmapMemory::new(sub, SUB_LEN as usize);
        memory.defer_anon = true;
        memory.discard_anon = true;
        memory.fail_protect_non_zero.set(true);

        // 1. Go `sysReserveOS`: 64 MiB `PROT_NONE` reservation at outside hint.
        let reserved = returned(host_mmap(
            &mut dispatcher,
            &mut memory,
            hint,
            ARENA_BYTES,
            0,
            LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS,
            -1,
        )) as u64;
        assert_eq!(
            reserved, hint,
            "outside-layout Go arena hint must be honoured"
        );
        let initial = root.lock().mapping(hint).expect("root owns Go arena");
        assert!(initial.anonymous);
        assert!(
            initial
                .flags
                .contains(ReservationNodeFlags::PLACED_OUTSIDE_LAYOUT)
        );

        let fixed_flags = LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS | LINUX_MAP_FIXED;
        let rw = LINUX_PROT_READ | LINUX_PROT_WRITE;

        // 2. Go `sysMapOS`: `mmap(MAP_FIXED, RW)` on an interior sub-range of
        // the outside-layout reservation. On unpatched main, this call aborts
        // inside `MemState::demote_root_rows` with `Refused(Invalid)`.
        memory.owner_protect_log.borrow_mut().clear();
        memory.protect_log.borrow_mut().clear();
        let committed = returned(host_mmap(
            &mut dispatcher,
            &mut memory,
            sub,
            SUB_LEN,
            rw,
            fixed_flags,
            -1,
        )) as u64;
        assert_eq!(committed, sub);
        assert!(
            memory.protect_log.borrow().is_empty(),
            "Go sysMapOS entered legacy sparse protection publication"
        );
        assert_eq!(memory.zero_backing_calls.get(), 0);

        let sub_node = root
            .lock()
            .mapping(sub)
            .expect("committed sub-range remains in root");
        assert!(
            sub_node.anonymous,
            "Go sysMapOS sub-range must remain root-owned"
        );
        assert_eq!(sub_node.protection, ReservationProtection::READ_WRITE);
        assert!(
            sub_node
                .flags
                .contains(ReservationNodeFlags::PLACED_OUTSIDE_LAYOUT),
            "replacement node must retain PLACED_OUTSIDE_LAYOUT for subsequent edits"
        );

        // Both guest ISAs must also admit in-ring `SYS_MMAP(MAP_FIXED)` inside
        // the `PLACED_OUTSIDE_LAYOUT` reservation (both on untouched suffix
        // bytes and across the already-committed sub-range), while forwarding
        // any `MAP_FIXED` that straddles past the owned reservation.
        let task = CurrentTask::new();
        task.execution.task.store(211, Ordering::Relaxed);
        task.mm.thread_generation.store(17, Ordering::Relaxed);
        task.mm.key.store(root.mm.raw(), Ordering::Relaxed);
        let next_sub = sub + SUB_LEN;
        for isa in [GuestIsa::Aarch64, GuestIsa::X86_64] {
            for target in [sub, next_sub] {
                let native = AnonymousCall::new(
                    carrick_core::CallOrdinal::from_raw(SYS_MMAP),
                    [target, SUB_LEN, rw, fixed_flags, u64::MAX, 0],
                    0,
                    SlotId::from_index(0).unwrap(),
                    UserVa::new(hint),
                );
                let mut arm = TrapFrame::default();
                arm.x[8] = SYS_MMAP;
                arm.x[..6].copy_from_slice(&[target, SUB_LEN, rw, fixed_flags, u64::MAX, 0]);
                let call_view: &dyn AnonymousCallView = match isa {
                    GuestIsa::Aarch64 => &arm,
                    GuestIsa::X86_64 => &native,
                };
                let mut model = root.lock();
                match decide_reservation_syscall(call_view, &task, &mut model, None) {
                    ReservationDisposition::Work(pending) => {
                        pending.cancel(&mut model).unwrap();
                    }
                    other => panic!(
                        "{isa:?} Go sysMapOS MAP_FIXED at {target:#x} refused in-ring owner admission: {:?}",
                        matches!(other, ReservationDisposition::Forward)
                    ),
                }
            }

            let straddle = hint + ARENA_BYTES - PAGE;
            let straddle_native = AnonymousCall::new(
                carrick_core::CallOrdinal::from_raw(SYS_MMAP),
                [straddle, 2 * PAGE, rw, fixed_flags, u64::MAX, 0],
                0,
                SlotId::from_index(0).unwrap(),
                UserVa::new(hint),
            );
            let mut straddle_arm = TrapFrame::default();
            straddle_arm.x[8] = SYS_MMAP;
            straddle_arm.x[..6].copy_from_slice(&[
                straddle,
                2 * PAGE,
                rw,
                fixed_flags,
                u64::MAX,
                0,
            ]);
            let straddle_view: &dyn AnonymousCallView = match isa {
                GuestIsa::Aarch64 => &straddle_arm,
                GuestIsa::X86_64 => &straddle_native,
            };
            let mut model = root.lock();
            assert!(
                matches!(
                    decide_reservation_syscall(straddle_view, &task, &mut model, None),
                    ReservationDisposition::Forward
                ),
                "{isa:?} straddling MAP_FIXED past outside-layout reservation must forward"
            );
        }

        // 3. Go `sysUnusedOS` / `sysUsedOS`: `madvise(MADV_DONTNEED)` and
        // cross-boundary `mprotect` spanning both the `MAP_FIXED` sub-range and
        // adjacent untouched reservation pages.
        assert_eq!(
            returned(call(
                &mut dispatcher,
                &mut memory,
                SYS_MADVISE,
                [sub, 4 * PAGE, carrick_abi::LINUX_MADV_DONTNEED, 0, 0, 0]
            )),
            0
        );
        memory.owner_protect_log.borrow_mut().clear();
        memory.protect_log.borrow_mut().clear();
        let span_start = sub - 2 * PAGE;
        let span_len = SUB_LEN + 4 * PAGE;
        assert_eq!(
            returned(call(
                &mut dispatcher,
                &mut memory,
                SYS_MPROTECT,
                [span_start, span_len, rw, 0, 0, 0]
            )),
            0
        );
        assert_eq!(
            *memory.owner_protect_log.borrow(),
            vec![(span_start, span_len as usize, rw)]
        );
        assert!(memory.protect_log.borrow().is_empty());

        // 4. Go `harddecommit` (`PROT_NONE | MAP_FIXED`) + `sysFreeOS` (`munmap`).
        assert_eq!(
            returned(host_mmap(
                &mut dispatcher,
                &mut memory,
                sub,
                SUB_LEN,
                0,
                fixed_flags,
                -1,
            )) as u64,
            sub
        );
        assert_eq!(
            returned(call(
                &mut dispatcher,
                &mut memory,
                SYS_MUNMAP,
                [hint, ARENA_BYTES, 0, 0, 0, 0]
            )),
            0
        );
        assert!(root.lock().mapping(hint).is_none());
        assert!(root.lock().mapping(sub).is_none());
    }
}

/// #4118 / #3294: a non-sparse backend that materializes outside-layout root
/// reservations on first touch (`supports_lazy_anonymous_mmap() == false`,
/// `supports_lazy_external_anonymous_mmap() == true`, i.e., soft AArch64) must
/// keep outside-layout `MAP_FIXED` RW sub-ranges inside a `PROT_NONE`
/// anonymous reservation as root-owned anonymous nodes — structurally at BOTH
/// high VA (`0x140_0000_0000`) and low outside-layout VA (`0x70_0000_0000`,
/// below `LINUX_HIGH_VA_THRESHOLD`) — rather than demoting them to opaque
/// `MapHostAlias` rows (which made ring user-copy `fork_transfer_fault_plan`
/// return `Refusal::ForeignMapping` -> `-EFAULT` on `getrandom` after
/// `madvise(MADV_DONTNEED)`).
///
/// Negative controls:
/// 1. A backend with neither `supports_lazy_anonymous_mmap` nor
///    `supports_lazy_external_anonymous_mmap` still takes `MapHostAlias`.
/// 2. A `MAP_FIXED` anonymous mapping inside `in_heap` never takes
///    `lazy_fixed_external_owner`.
#[test]
fn delegated_go_arena_map_fixed_retains_root_owner_and_fault_plan_on_high_va_first_touch_backend() {
    const ARENA_BYTES: u64 = 64 * 1024 * 1024;
    const CHUNK_BYTES: u64 = 4 * 1024 * 1024;
    const HIGH_HINT: u64 = 0x0140_0000_0000;
    const LOW_OUTSIDE_HINT: u64 = 0x70_0000_0000;
    const TARGET_PAGE: u64 = HIGH_HINT + 0xf6_000;
    let fixed_flags = LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS | LINUX_MAP_FIXED;
    let rw = LINUX_PROT_READ | LINUX_PROT_WRITE;

    // Positive witness 1 (high VA): soft-AArch64 capability profile.
    let mut dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    let mut memory = CountingMmapMemory::new(TARGET_PAGE, PAGE as usize);
    memory.defer_anon = false;
    memory.lazy_external = true;
    memory.discard_anon = true;
    memory.fail_protect_non_zero.set(true);

    let reserved = returned(host_mmap(
        &mut dispatcher,
        &mut memory,
        HIGH_HINT,
        ARENA_BYTES,
        0,
        LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS,
        -1,
    )) as u64;
    assert_eq!(reserved, HIGH_HINT);

    memory.owner_protect_log.borrow_mut().clear();
    memory.protect_log.borrow_mut().clear();
    let fixed_outcome = host_mmap(
        &mut dispatcher,
        &mut memory,
        HIGH_HINT,
        CHUNK_BYTES,
        rw,
        fixed_flags,
        -1,
    );
    assert!(
        matches!(fixed_outcome, DispatchOutcome::Returned { value } if value as u64 == HIGH_HINT),
        "soft-A64 high-VA Go sysMapOS MAP_FIXED must stay root-owned (Returned), not demote to MapHostAlias: got {fixed_outcome:?}"
    );
    assert_eq!(memory.zero_backing_calls.get(), 0);
    assert!(
        memory.protect_log.borrow().is_empty(),
        "high-VA MAP_FIXED must publish via protect_owner_reserved_range, not eager protect_range"
    );

    let sub_node = root
        .lock()
        .mapping(TARGET_PAGE)
        .expect("Go sysMapOS sub-range stays in root");
    assert!(
        sub_node.anonymous,
        "high-VA MAP_FIXED sub-range must remain anonymous root-owned (not opaque host row)"
    );
    assert_eq!(sub_node.protection, ReservationProtection::READ_WRITE);
    assert!(
        sub_node
            .flags
            .contains(ReservationNodeFlags::PLACED_OUTSIDE_LAYOUT)
    );

    // Ring user-copy (e.g. `begin_entropy_service` -> `MmPortal::select`)
    // must get a valid fault plan rather than `Refusal::ForeignMapping` -> `-EFAULT`.
    assert!(
        root.lock()
            .fork_transfer_fault_plan(TARGET_PAGE + 0x40, PAGE, ReservationProtection::WRITE, None)
            .is_ok(),
        "ring user-copy fault plan on untouched high-VA Go chunk must succeed"
    );

    // After Go `sysUnusedOS` (`madvise(MADV_DONTNEED)`), the page remains
    // root-owned and ring user-copy fault planning + host first-touch plan
    // still succeed.
    assert_eq!(
        returned(call(
            &mut dispatcher,
            &mut memory,
            SYS_MADVISE,
            [TARGET_PAGE, PAGE, carrick_abi::LINUX_MADV_DONTNEED, 0, 0, 0]
        )),
        0
    );
    assert!(
        root.lock()
            .fork_transfer_fault_plan(TARGET_PAGE + 0x40, PAGE, ReservationProtection::WRITE, None)
            .is_ok(),
        "ring user-copy fault plan after MADV_DONTNEED must succeed (no Refusal::ForeignMapping)"
    );
    let has_first_touch_plan = dispatcher
        .with_mm_executor_mutation(|disp, mutation| {
            let permit = mutation.host_alias_permit();
            disp.resident_fault_plan(&permit, TARGET_PAGE + 0x40)
                .expect("resident fault plan uncontended")
                .is_some()
        })
        .expect("mm mutation");
    assert!(
        has_first_touch_plan,
        "host first-touch plan must remain armed for discarded high-VA root page"
    );

    // Negative control 1: backend without lazy high-VA capability still uses MapHostAlias.
    let mut no_lazy_disp = SyscallDispatcher::new();
    let _no_lazy_root = Root::admit(&no_lazy_disp);
    let mut no_lazy_mem = CountingMmapMemory::new(HIGH_HINT, PAGE as usize);
    assert_eq!(
        returned(host_mmap(
            &mut no_lazy_disp,
            &mut no_lazy_mem,
            HIGH_HINT,
            ARENA_BYTES,
            0,
            LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS,
            -1,
        )) as u64,
        HIGH_HINT
    );
    let no_lazy_outcome = host_mmap(
        &mut no_lazy_disp,
        &mut no_lazy_mem,
        HIGH_HINT,
        CHUNK_BYTES,
        rw,
        fixed_flags,
        -1,
    );
    assert!(
        matches!(no_lazy_outcome, DispatchOutcome::MapHostAlias { .. }),
        "backend without lazy high-VA backing must still lower MAP_FIXED to MapHostAlias: got {no_lazy_outcome:?}"
    );

    // Positive witness 2 (#4118 P0 #5): an identical outside-layout root
    // reservation BELOW `LINUX_HIGH_VA_THRESHOLD` must keep the exact same
    // root-owned owner rule (no address carve-out), keeping valid ring
    // user-copy fault planning before and after `MADV_DONTNEED`.
    let mut low_disp = SyscallDispatcher::new();
    let low_root = Root::admit(&low_disp);
    let low_target_page = LOW_OUTSIDE_HINT + 0xf6_000;
    let mut low_mem = CountingMmapMemory::new(low_target_page, PAGE as usize);
    low_mem.defer_anon = false;
    low_mem.lazy_external = true;
    low_mem.discard_anon = true;
    low_mem.fail_protect_non_zero.set(true);
    assert!(
        !crate::memory::is_high_va(LOW_OUTSIDE_HINT),
        "LOW_OUTSIDE_HINT must exercise the below-LINUX_HIGH_VA_THRESHOLD range"
    );
    assert_eq!(
        returned(host_mmap(
            &mut low_disp,
            &mut low_mem,
            LOW_OUTSIDE_HINT,
            ARENA_BYTES,
            0,
            LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS,
            -1,
        )) as u64,
        LOW_OUTSIDE_HINT
    );
    let low_outcome = host_mmap(
        &mut low_disp,
        &mut low_mem,
        LOW_OUTSIDE_HINT,
        CHUNK_BYTES,
        rw,
        fixed_flags,
        -1,
    );
    assert_eq!(
        returned(low_outcome) as u64,
        LOW_OUTSIDE_HINT,
        "below-LINUX_HIGH_VA_THRESHOLD outside-layout MAP_FIXED must retain root owner (no address carve-out)"
    );
    assert!(
        low_root
            .lock()
            .fork_transfer_fault_plan(
                low_target_page + 0x40,
                PAGE,
                ReservationProtection::WRITE,
                None
            )
            .is_ok(),
        "ring user-copy fault plan on untouched low-VA outside-layout chunk must succeed"
    );
    assert_eq!(
        returned(call(
            &mut low_disp,
            &mut low_mem,
            SYS_MADVISE,
            [
                low_target_page,
                PAGE,
                carrick_abi::LINUX_MADV_DONTNEED,
                0,
                0,
                0
            ]
        )),
        0
    );
    assert!(
        low_root
            .lock()
            .fork_transfer_fault_plan(
                low_target_page + 0x40,
                PAGE,
                ReservationProtection::WRITE,
                None
            )
            .is_ok(),
        "ring user-copy fault plan after MADV_DONTNEED on low-VA outside-layout chunk must succeed"
    );
    let low_first_touch = low_disp
        .with_mm_executor_mutation(|disp, mutation| {
            let permit = mutation.host_alias_permit();
            disp.resident_fault_plan(&permit, low_target_page + 0x40)
                .expect("resident fault plan uncontended")
                .is_some()
        })
        .expect("mm mutation");
    assert!(
        low_first_touch,
        "host first-touch plan must remain armed for discarded low-VA outside-layout root page"
    );

    // Negative control 2: MAP_FIXED anonymous inside `in_heap` never takes
    // `lazy_fixed_external_owner` even when `lazy_external` is true.
    let mut heap_disp = SyscallDispatcher::new();
    let _heap_root = Root::admit(&heap_disp);
    let heap_va = heap_disp.mem().lock().layout.heap_base;
    let mut heap_mem = CountingMmapMemory::new(0, 0);
    heap_mem.lazy_external = true;
    let heap_outcome = host_mmap(
        &mut heap_disp,
        &mut heap_mem,
        heap_va,
        PAGE,
        rw,
        fixed_flags,
        -1,
    );
    assert!(
        matches!(heap_outcome, DispatchOutcome::MapHostAlias { .. }),
        "MAP_FIXED inside the brk heap must not take lazy_fixed_external_owner: got {heap_outcome:?}"
    );
}

/// When a genuinely host-served edit (such as `mprotect(PROT_GROWSDOWN)` or
/// `mmap(MAP_PRIVATE | MAP_ANONYMOUS | MAP_DROPPABLE | MAP_FIXED)`) splits an
/// outside-layout root reservation, `MemState::demote_root_rows` converts the
/// clipped span from root-owned anonymous to a host-owned opaque obstacle.
/// Opaque nodes cannot carry root-only outside-layout provenance
/// (`PLACED_OUTSIDE_LAYOUT` / `IMAGE`), which `insert_backed_node` rejects on
/// admitted roots with `Refusal::Invalid`; meanwhile the unclipped prefix and
/// suffix must keep `PLACED_OUTSIDE_LAYOUT` and remain owner-editable.
#[test]
fn delegated_outside_hint_host_demotion_strips_outside_layout_provenance() {
    const HINT: u64 = 0x70_0000_0000;
    const LENGTH: u64 = 16 * PAGE;

    let mut dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    let mut memory = CountingMmapMemory::new(LINUX_MMAP_BASE, PAGE as usize);
    memory.defer_anon = true;

    let mapped = returned(host_mmap(
        &mut dispatcher,
        &mut memory,
        HINT,
        LENGTH,
        0,
        LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS,
        -1,
    )) as u64;
    assert_eq!(mapped, HINT);

    // `MAP_DROPPABLE | MAP_FIXED` is host-served (`!root_eligible`) and
    // enters `next_delegated_address` -> `demote_root_rows` on `[HINT + 4*PAGE, HINT + 8*PAGE)`.
    let demoted_start = HINT + 4 * PAGE;
    let demoted_len = 4 * PAGE;
    let outcome = host_mmap(
        &mut dispatcher,
        &mut memory,
        demoted_start,
        demoted_len,
        LINUX_PROT_READ | LINUX_PROT_WRITE,
        LINUX_MAP_PRIVATE
            | LINUX_MAP_ANONYMOUS
            | LINUX_MAP_FIXED
            | carrick_abi::LINUX_MAP_DROPPABLE,
        -1,
    );
    match outcome {
        DispatchOutcome::MapHostAlias {
            transaction, va, ..
        } => {
            assert_eq!(va, GuestVa::new(demoted_start));
            transaction
                .with_claim_for_test(|install| dispatcher.commit_host_alias_install(install))
                .expect("claim")
                .expect("commit");
        }
        other => panic!("expected host-alias transaction for droppable MAP_FIXED, got {other:?}"),
    }

    let demoted = root
        .lock()
        .mapping(demoted_start)
        .expect("demoted opaque node");
    assert!(
        !demoted.anonymous,
        "demoted sub-range must be host-owned opaque"
    );
    assert!(
        !demoted.flags.intersects(
            ReservationNodeFlags::PLACED_OUTSIDE_LAYOUT.union(ReservationNodeFlags::IMAGE)
        ),
        "opaque node must not carry root-only outside-layout provenance: {:?}",
        demoted.flags
    );

    let prefix = root
        .lock()
        .mapping(HINT)
        .expect("prefix remains root-owned");
    let suffix = root
        .lock()
        .mapping(HINT + 8 * PAGE)
        .expect("suffix remains root-owned");
    for piece in [prefix, suffix] {
        assert!(piece.anonymous);
        assert!(
            piece
                .flags
                .contains(ReservationNodeFlags::PLACED_OUTSIDE_LAYOUT)
        );
    }

    // Both remaining outside-layout pieces stay owner-editable via `SYS_MPROTECT`.
    memory.fail_protect_non_zero.set(true);
    memory.owner_protect_log.borrow_mut().clear();
    memory.protect_log.borrow_mut().clear();
    assert_eq!(
        returned(call(
            &mut dispatcher,
            &mut memory,
            SYS_MPROTECT,
            [
                HINT + 8 * PAGE,
                8 * PAGE,
                LINUX_PROT_READ | LINUX_PROT_WRITE,
                0,
                0,
                0
            ]
        )),
        0
    );
    assert_eq!(
        *memory.owner_protect_log.borrow(),
        vec![(
            HINT + 8 * PAGE,
            (8 * PAGE) as usize,
            LINUX_PROT_READ | LINUX_PROT_WRITE
        )]
    );
    assert!(memory.protect_log.borrow().is_empty());
}

mod private_file_owner {
    //! Private file mappings of an admitted MM (#1103, #1124, #1141).
    //!
    //! The owner portal refuses every transfer on `Gate` while the MM's gate is
    //! raised, and the `mmap`/`madvise`/`mremap` mutation guard raised it. So a
    //! private file mapping must never initialize, restore or move its bytes
    //! through the owner inside the syscall: it keeps retained source custody in
    //! the root node, discard returns pages to that source and relocation moves
    //! the node with its source. These witnesses hold the MM's own gate for the
    //! whole syscall, exactly as the production guard does.

    use super::*;
    use carrick_el1_abi::{El1MmHandle, PortalOwnerWait, PortalWaitCause};
    use std::num::NonZeroU64;

    const MADV_DONTNEED: u64 = carrick_abi::LINUX_MADV_DONTNEED;
    const FIXED_PRIVATE: u64 = LINUX_MAP_PRIVATE | carrick_abi::LINUX_MAP_FIXED;

    /// Refuse every owner transfer as the live portal does while this MM's own
    /// mutation guard holds its gate.
    fn hold_own_gate(memory: &CountingMmapMemory, root: &Root) {
        let nz = |value| NonZeroU64::new(value).unwrap();
        // SAFETY: the scripted backend models this exact MM's held mutation gate.
        let wait = unsafe {
            PortalOwnerWait::from_owner(
                El1MmHandle::from_admitted_owner(nz(1), root.mm, nz(1)),
                PortalWaitCause::Gate,
                15,
            )
        };
        memory.owner_gate.set(Some(wait));
    }

    /// The bytes a first touch of `[address, address+len)` supplies: the root
    /// node's retained source at the matching offset.
    fn source_bytes(
        dispatcher: &SyscallDispatcher,
        root: &Root,
        address: u64,
        len: u64,
    ) -> Vec<u8> {
        let mapping = root
            .lock()
            .mapping(address)
            .unwrap_or_else(|| panic!("no root node at {address:#x}"));
        let backing = mapping
            .host_backing
            .unwrap_or_else(|| panic!("root node at {address:#x} has no retained source"))
            .advance(address - mapping.range.start())
            .unwrap();
        dispatcher
            .mem_view()
            .read_host_backing(backing, len as usize)
            .unwrap()
    }

    fn madvise(
        dispatcher: &mut SyscallDispatcher,
        memory: &mut impl carrick_guest_mem::CurrentMmMemory,
        address: u64,
        len: u64,
    ) -> DispatchOutcome {
        call(
            dispatcher,
            memory,
            SYS_MADVISE,
            [address, len, MADV_DONTNEED, 0, 0, 0],
        )
    }

    fn pages(count: u8) -> Vec<u8> {
        (0..count)
            .flat_map(|page| vec![page + 1; PAGE as usize])
            .collect()
    }

    fn pwrite_host_file(dispatcher: &SyscallDispatcher, fd: i32, offset: u64, byte: u8) {
        let open = dispatcher.open_file(fd).unwrap();
        let guard = crate::kernel::FileDescription::read_for_io(&open.description).unwrap();
        let OpenDescription::HostFile { host_fd, .. } = &*guard else {
            panic!("fixture fd is not a host file");
        };
        // SAFETY: the description guard retains the host fd for this write.
        let written = unsafe {
            libc::pwrite(
                host_fd.raw(),
                std::ptr::from_ref(&byte).cast(),
                1,
                offset as libc::off_t,
            )
        };
        assert_eq!(written, 1);
    }

    /// Every file description a private mapping can name (the in-memory
    /// `/opt/carrick/el1-sched` fixture of #1103's TLB tests, synthetic, overlay
    /// and host files) maps under the MM's own gate without one owner copy.
    /// `MAP_POPULATE` and `MAP_LOCKED` keep main's eager venue (#1141).
    #[test]
    fn admitted_private_file_mmap_of_every_description_never_copies_under_its_own_gate() {
        let payload: Vec<u8> = (0..PAGE as usize + 37)
            .map(|index| (index % 251) as u8 + 1)
            .collect();
        let install = |dispatcher: &SyscallDispatcher, kind: &str| -> i32 {
            let base = || OpenDescriptionBase::new(crate::linux_abi::LINUX_O_RDONLY);
            let description = match kind {
                "in-memory" => OpenDescription::InMemoryFile {
                    base: base(),
                    path: "/opt/carrick/el1-sched".into(),
                    contents: Arc::new(parking_lot::RwLock::new(carrick_vfs::SparseBuffer::from(
                        payload.clone(),
                    ))),
                    offset: 0,
                    writable: false,
                    max_size: payload.len(),
                },
                "synthetic" => OpenDescription::SyntheticFile {
                    base: base(),
                    path: "/proc/synthetic".into(),
                    contents: payload.clone(),
                    offset: 0,
                    origin: carrick_vfs::SyntheticOrigin::Blob,
                },
                "overlay" => OpenDescription::File {
                    base: base(),
                    path: "/overlay/file".into(),
                    metadata: RootFsMetadata {
                        path: "/overlay/file".into(),
                        kind: RootFsEntryKind::File,
                        mode: 0o644,
                        size: payload.len(),
                    },
                    contents: FileContents::dense(payload.clone()),
                    offset: 0,
                    writable: false,
                },
                _ => {
                    install_host_file_fd(dispatcher, FILE_FD, &payload);
                    return FILE_FD;
                }
            };
            returned(dispatcher.fs_view().install_fd(description, 0)) as i32
        };
        for kind in ["in-memory", "synthetic", "overlay", "host"] {
            let mut dispatcher = SyscallDispatcher::new();
            let fd = install(&dispatcher, kind);
            let root = Root::admit(&dispatcher);
            let mut memory = arena_memory();
            hold_own_gate(&memory, &root);
            let address = LINUX_MMAP_BASE + 14 * PAGE;
            assert_eq!(
                host_mmap(
                    &mut dispatcher,
                    &mut memory,
                    address,
                    2 * PAGE,
                    RW,
                    FIXED_PRIVATE,
                    fd,
                ),
                DispatchOutcome::Returned {
                    value: address as i64
                },
                "{kind}: a self-held gate is not ENOMEM"
            );
            assert_eq!(
                memory.write_calls.get(),
                0,
                "{kind}: no owner copy under the closed gate"
            );
            assert_eq!(
                source_bytes(&dispatcher, &root, address, PAGE),
                payload[..PAGE as usize],
                "{kind}"
            );
            let tail = source_bytes(&dispatcher, &root, address + PAGE, PAGE);
            assert_eq!(&tail[..37], &payload[PAGE as usize..], "{kind}");
            assert!(tail[37..].iter().all(|byte| *byte == 0), "{kind}");
        }
    }

    /// `MADV_DONTNEED` returns a dirty private file page to its retained source:
    /// the next touch reads the file again (and sees later file writes) with no
    /// owner write under the MM's own gate, and only the discarded page retires.
    #[test]
    fn admitted_private_file_discard_returns_pages_to_the_retained_source() {
        let mut dispatcher = SyscallDispatcher::new();
        install_host_file_fd(&dispatcher, FILE_FD, &pages(4));
        let root = Root::admit(&dispatcher);
        let mut memory = arena_memory();
        let file = returned(host_mmap(
            &mut dispatcher,
            &mut memory,
            0,
            4 * PAGE,
            RW,
            LINUX_MAP_PRIVATE,
            FILE_FD,
        )) as u64;
        memory.write_bytes(file + PAGE, &[0x52]).unwrap();
        let writes = memory.write_calls.get();
        memory.unmap_log.borrow_mut().clear();
        hold_own_gate(&memory, &root);

        assert_eq!(
            madvise(&mut dispatcher, &mut memory, file + PAGE, PAGE),
            DispatchOutcome::Returned { value: 0 },
            "discard under the MM's own gate is not ENOMEM"
        );
        assert_eq!(memory.write_calls.get(), writes, "no owner restore copy");
        assert_eq!(
            memory.unmap_log.borrow().as_slice(),
            [(file + PAGE, PAGE as usize)],
            "exactly the discarded page leaves its private frame"
        );
        assert_eq!(source_bytes(&dispatcher, &root, file + PAGE, 1), [2]);
        // A clean page reads the live file, so a later write is visible.
        pwrite_host_file(&dispatcher, FILE_FD, PAGE, 0x61);
        assert_eq!(source_bytes(&dispatcher, &root, file + PAGE, 1), [0x61]);
        // The rest of the mapping keeps its node and source.
        assert_eq!(source_bytes(&dispatcher, &root, file, 1), [1]);
        assert_eq!(source_bytes(&dispatcher, &root, file + 3 * PAGE, 1), [4]);
    }

    /// The executable's header page (`AT_PHDR`) is a loaded-image source node
    /// after admission; discarding it restores the image bytes without a copy
    /// (`case_private_file_exec_discard_preserves_header`).
    #[test]
    fn admitted_loaded_image_discard_restores_the_image_without_a_copy() {
        let mut dispatcher = SyscallDispatcher::new();
        let start = 0x40_0000;
        let image: Vec<u8> = (0..PAGE as usize).map(|index| index as u8).collect();
        dispatcher
            .publish_exec_image_state(
                dispatcher.mm_authority().mm_id,
                vec![ProcMapsEntry {
                    start,
                    end: start + PAGE,
                    read: true,
                    write: false,
                    execute: true,
                    sharing: carrick_vfs::ProcMapSharing::Private,
                    path: "/usr/bin/python3".to_owned(),
                }],
                Vec::new(),
                vec![crate::core_dump::FileMapping {
                    start,
                    end: start + PAGE,
                    file_page_offset: 0,
                    path: "/usr/bin/python3".to_owned(),
                }],
                vec![PrivateFileMapEntry {
                    start,
                    end: start + PAGE,
                    offset: 0,
                    backing: PrivateFileBacking::LoadedImage {
                        initialized_offset: 0,
                        bytes: Arc::new(image.clone()),
                    },
                }],
            )
            .commit();
        let root = Root::admit(&dispatcher);
        let mut memory = CountingMmapMemory::new(start, PAGE as usize);
        hold_own_gate(&memory, &root);
        assert_eq!(
            madvise(&mut dispatcher, &mut memory, start, PAGE),
            DispatchOutcome::Returned { value: 0 }
        );
        assert_eq!(memory.write_calls.get(), 0);
        assert_eq!(source_bytes(&dispatcher, &root, start, PAGE), image);
    }

    /// `mremap(MREMAP_MAYMOVE | MREMAP_FIXED)` of a retained private file node
    /// moves the root node with its source offset (Linux keeps the file
    /// association across a move): the destination's later discard reads the
    /// file page that moved there.
    #[test]
    fn admitted_private_file_mremap_moves_the_node_with_its_source() {
        let mut dispatcher = SyscallDispatcher::new();
        install_host_file_fd(&dispatcher, FILE_FD, &pages(4));
        let root = Root::admit(&dispatcher);
        let mut memory = arena_memory();
        let file = returned(host_mmap(
            &mut dispatcher,
            &mut memory,
            0,
            4 * PAGE,
            RW,
            LINUX_MAP_PRIVATE,
            FILE_FD,
        )) as u64;
        memory.write_bytes(file, &[0x51]).unwrap();
        let destination = anon_mmap(&mut dispatcher, &mut memory, 0, 8 * PAGE) + PAGE;

        assert_eq!(
            mremap(
                &mut dispatcher,
                &mut memory,
                [
                    file,
                    4 * PAGE,
                    4 * PAGE,
                    MREMAP_MAYMOVE | MREMAP_FIXED,
                    destination
                ],
            ),
            DispatchOutcome::Returned {
                value: destination as i64
            },
            "a retained private file node moves; it is not EFAULT"
        );
        assert_eq!(root.node(file), None, "the source range is unmapped");
        assert_eq!(memory.read_bytes(destination, 1).unwrap(), [0x51]);
        let moved = root.lock().mapping(destination).unwrap();
        assert_eq!(moved.range.start(), destination);
        assert_eq!(moved.range.end(), destination + 4 * PAGE);
        assert!(!moved.anonymous);
        for page in 0..4 {
            assert_eq!(
                source_bytes(&dispatcher, &root, destination + page * PAGE, 1),
                [page as u8 + 1]
            );
        }
        // Discard at the destination now restores the moved file offset.
        hold_own_gate(&memory, &root);
        assert_eq!(
            madvise(&mut dispatcher, &mut memory, destination + 2 * PAGE, PAGE),
            DispatchOutcome::Returned { value: 0 }
        );
        pwrite_host_file(&dispatcher, FILE_FD, 2 * PAGE, 0x62);
        assert_eq!(
            source_bytes(&dispatcher, &root, destination + 2 * PAGE, 1),
            [0x62]
        );
    }

    /// Two live processes privately map one shared file description (a
    /// fork-inherited fd). One discards and moves its mapping under its own
    /// gate; the other's node, bytes and source custody are untouched, and the
    /// source stays readable for it after the first unmaps everything.
    #[test]
    fn two_processes_private_file_edits_keep_each_owner_and_source() {
        let mut first = SyscallDispatcher::new();
        install_host_file_fd(&first, FILE_FD, &pages(4));
        let mut second = SyscallDispatcher::new();
        let shared = first.open_file(FILE_FD).unwrap();
        second
            .captured_file_table()
            .write_open_files(None)
            .insert(FILE_FD, shared);
        let first_root = Root::admit(&first);
        // A second process of the same carrier: its own MM slot and provider.
        let second_root = first_root.publish_child(&second);
        second
            .install_reservation_provider(Arc::new(Provider(
                first_root.carrier.clone(),
                carrick_guest_mem::PrivateFileVenue::OwnerGrant,
            )))
            .unwrap();
        assert_eq!(
            admit(&second, El1AdmissionOrigin::Bind, true),
            Ok(El1Admission::Delegated)
        );
        let mut first_memory = arena_memory();
        let mut second_memory = arena_memory();
        let map = |dispatcher: &mut SyscallDispatcher, memory: &mut CountingMmapMemory| {
            returned(host_mmap(
                dispatcher,
                memory,
                0,
                4 * PAGE,
                RW,
                LINUX_MAP_PRIVATE,
                FILE_FD,
            )) as u64
        };
        let first_map = map(&mut first, &mut first_memory);
        let second_map = map(&mut second, &mut second_memory);
        first_memory.write_bytes(first_map + PAGE, &[0x71]).unwrap();
        second_memory
            .write_bytes(second_map + PAGE, &[0x72])
            .unwrap();
        let second_node = second_root.lock().mapping(second_map).unwrap();

        hold_own_gate(&first_memory, &first_root);
        assert_eq!(
            madvise(&mut first, &mut first_memory, first_map + PAGE, PAGE),
            DispatchOutcome::Returned { value: 0 }
        );
        first_memory.owner_gate.set(None);
        let destination = anon_mmap(&mut first, &mut first_memory, 0, 8 * PAGE) + PAGE;
        assert_eq!(
            returned(mremap(
                &mut first,
                &mut first_memory,
                [
                    first_map,
                    4 * PAGE,
                    4 * PAGE,
                    MREMAP_MAYMOVE | MREMAP_FIXED,
                    destination
                ],
            )) as u64,
            destination
        );
        assert_eq!(
            second_root.lock().mapping(second_map),
            Some(second_node),
            "the other process's root node is unchanged"
        );
        assert_eq!(
            second_memory.read_bytes(second_map + PAGE, 1).unwrap(),
            [0x72]
        );
        assert_eq!(
            source_bytes(&first, &first_root, destination + PAGE, 1),
            [2],
            "the editing process discarded its own private copy only"
        );
        assert_eq!(
            call(
                &mut first,
                &mut first_memory,
                SYS_MUNMAP,
                [destination, 4 * PAGE, 0, 0, 0, 0]
            ),
            DispatchOutcome::Returned { value: 0 }
        );
        first
            .captured_file_table()
            .write_open_files(None)
            .remove(&FILE_FD);
        assert_eq!(
            source_bytes(&second, &second_root, second_map + 2 * PAGE, 1),
            [3],
            "the other process keeps its retained source"
        );
    }

    /// The ARM engine's publication facts the dispatcher must keep straight
    /// (`carrick-aarch64/src/engine.rs`), over the counting backend:
    /// `set_mapping_protection_and_sharing` arms a new-mapping publication
    /// that the next protection edit of exactly that range consumes, and a
    /// new-mapping edit over a live guest leaf is refused
    /// (`check_vacant_for_new_mapping`, surfaced as a host mapping error). A
    /// host `protect_range` with access installs zero-filled sparse leaves
    /// (`ensure_sparse_mmap_backing`); `protect_owner_reserved_range` does
    /// not. A guest touch leaves a resident leaf, and retirement removes
    /// leaves and marks the range unmapped. Host permission facts live in a
    /// real `MemoryProtections` registry.
    struct EngineModel {
        inner: CountingMmapMemory,
        protections: carrick_guest_mem::protections::MemoryProtections,
        pending_new_mapping: Option<(u64, usize)>,
        leaves: std::collections::BTreeMap<u64, Leaf>,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Leaf {
        /// A guest touch's private frame.
        Resident,
        /// Host sparse backing, zero-filled.
        HostZero,
    }

    impl EngineModel {
        fn new() -> Self {
            Self {
                inner: arena_memory(),
                protections: Default::default(),
                pending_new_mapping: None,
                leaves: Default::default(),
            }
        }

        fn pages(address: u64, len: usize) -> impl Iterator<Item = u64> {
            (address..address + len as u64).step_by(PAGE as usize)
        }

        fn drop_leaves(&mut self, address: u64, len: usize) {
            for page in Self::pages(address, len) {
                self.leaves.remove(&page);
            }
        }

        fn publish(
            &mut self,
            address: u64,
            len: usize,
            prot: u64,
            owner_reserved: bool,
        ) -> Result<(), MemoryError> {
            let new_mapping = self.pending_new_mapping.take() == Some((address, len));
            if new_mapping
                && Self::pages(address, len)
                    .any(|page| self.leaves.get(&page) == Some(&Leaf::Resident))
            {
                return Err(MemoryError::HostMap(format!(
                    "new mapping over a live leaf at {address:#x}+{len:#x}"
                )));
            }
            if !owner_reserved && prot & RWX != 0 {
                for page in Self::pages(address, len) {
                    if let std::collections::btree_map::Entry::Vacant(leaf) =
                        self.leaves.entry(page)
                    {
                        leaf.insert(Leaf::HostZero);
                        self.inner.zero_backing(page, PAGE as usize)?;
                    }
                }
            }
            Ok(())
        }
    }

    const RWX: u64 = LINUX_PROT_READ | LINUX_PROT_WRITE | crate::linux_abi::LINUX_PROT_EXEC;

    impl carrick_guest_mem::GuestMemory for EngineModel {
        fn zero_pending_backing(
            &mut self,
            pending: carrick_el1_abi::ReservationRequest,
        ) -> Result<(), MemoryError> {
            self.inner.zero_pending_backing(pending)
        }

        fn protections(&self) -> Option<carrick_guest_mem::LegacyProtectionRead<'_>> {
            Some(carrick_guest_mem::LegacyProtectionRead::borrowed(
                &self.protections,
            ))
        }

        fn read_bytes_raw(&self, address: u64, length: usize) -> Result<Vec<u8>, MemoryError> {
            self.inner.read_bytes_raw(address, length)
        }

        fn write_bytes_raw(&mut self, address: u64, bytes: &[u8]) -> Result<(), MemoryError> {
            self.inner.write_bytes_raw(address, bytes)
        }

        fn zero_anonymous_reuse(
            &mut self,
            address: u64,
            len: usize,
            sharing: carrick_guest_mem::MappingSharing,
        ) -> Result<(), MemoryError> {
            self.inner.zero_anonymous_reuse(address, len, sharing)
        }

        fn zero_backing(&mut self, address: u64, len: usize) -> Result<(), MemoryError> {
            self.inner.zero_backing(address, len)
        }

        fn unmap_range(&mut self, address: u64, len: usize) -> Result<(), MemoryError> {
            self.inner.unmap_range(address, len)?;
            self.drop_leaves(address, len);
            Ok(())
        }

        fn retire_mapping(
            &mut self,
            address: GuestVa,
            len: usize,
        ) -> Result<(), carrick_guest_mem::MappingRetirementError> {
            self.unmap_range(address.raw(), len)
                .map_err(carrick_guest_mem::MappingRetirementError::Indeterminate)?;
            self.set_unmapped(address.raw(), len, true);
            Ok(())
        }

        fn protect_owner_reserved_range(
            &mut self,
            address: u64,
            len: usize,
            prot: u64,
        ) -> Result<(), MemoryError> {
            self.inner
                .protect_owner_reserved_range(address, len, prot)?;
            self.publish(address, len, prot, true)
        }

        fn protect_range(
            &mut self,
            address: u64,
            len: usize,
            prot: u64,
        ) -> Result<(), MemoryError> {
            self.inner.protect_range(address, len, prot)?;
            self.publish(address, len, prot, false)
        }

        fn set_no_access(&mut self, address: u64, len: usize, no_access: bool) {
            self.protections.set_no_access(address, len, no_access);
        }

        fn set_no_write(&mut self, address: u64, len: usize, no_write: bool) {
            self.protections.set_no_write(address, len, no_write);
        }

        fn set_unmapped(&mut self, address: u64, len: usize, unmapped: bool) {
            self.protections.set_unmapped(address, len, unmapped);
        }

        fn set_mapping_protection(
            &mut self,
            address: u64,
            len: usize,
            no_access: bool,
            no_write: bool,
        ) {
            self.protections
                .set_mapping_protection(address, len, no_access, no_write);
        }

        fn set_mapping_sharing(
            &mut self,
            address: u64,
            len: usize,
            sharing: carrick_guest_mem::MappingSharing,
        ) {
            self.protections.set_mapping_sharing(address, len, sharing);
        }

        fn set_mapping_protection_and_sharing(
            &mut self,
            address: u64,
            len: usize,
            no_access: bool,
            no_write: bool,
            sharing: carrick_guest_mem::MappingSharing,
        ) {
            self.pending_new_mapping = Some((address, len));
            self.protections
                .set_mapping_protection_and_sharing(address, len, no_access, no_write, sharing);
        }
    }

    impl carrick_guest_mem::CurrentMmMemory for EngineModel {}

    /// The byte a guest load of `address` observes: a live leaf's frame, or
    /// (no leaf) a first-touch fault the owner supplies from the root node's
    /// retained source.
    fn guest_read(
        dispatcher: &SyscallDispatcher,
        root: &Root,
        memory: &EngineModel,
        address: u64,
    ) -> u8 {
        if memory.leaves.contains_key(&(address & !(PAGE - 1))) {
            memory.inner.read_bytes_raw(address, 1).unwrap()[0]
        } else {
            source_bytes(dispatcher, root, address, 1)[0]
        }
    }

    /// A guest store to `address`: a first touch copies the page from the
    /// root node's retained source into a private resident frame.
    fn guest_write(
        dispatcher: &SyscallDispatcher,
        root: &Root,
        memory: &mut EngineModel,
        address: u64,
        byte: u8,
    ) {
        let page = address & !(PAGE - 1);
        if !memory.leaves.contains_key(&page) {
            let bytes = source_bytes(dispatcher, root, page, PAGE);
            memory.inner.write_bytes_raw(page, &bytes).unwrap();
        }
        memory.leaves.insert(page, Leaf::Resident);
        memory.inner.write_bytes_raw(address, &[byte]).unwrap();
    }

    fn mprotect(
        dispatcher: &mut SyscallDispatcher,
        memory: &mut impl carrick_guest_mem::CurrentMmMemory,
        address: u64,
        len: u64,
        prot: u64,
    ) -> DispatchOutcome {
        call(
            dispatcher,
            memory,
            SYS_MPROTECT,
            [address, len, prot, 0, 0, 0],
        )
    }

    /// A private file map of an admitted MM publishes no host leaves, so its
    /// `mmap` must not arm a new-mapping publication either: the guest touches
    /// the page, and a later `mprotect` of the whole mapping edits that live
    /// leaf instead of failing the vacancy check with `ENOMEM`.
    #[test]
    fn admitted_private_file_mmap_leaves_no_new_mapping_armed_for_mprotect() {
        let mut dispatcher = SyscallDispatcher::new();
        install_host_file_fd(&dispatcher, FILE_FD, &pages(2));
        let root = Root::admit(&dispatcher);
        let mut memory = EngineModel::new();
        let file = returned(host_mmap(
            &mut dispatcher,
            &mut memory,
            0,
            2 * PAGE,
            RW,
            LINUX_MAP_PRIVATE,
            FILE_FD,
        )) as u64;
        guest_write(&dispatcher, &root, &mut memory, file, 0x41);

        assert_eq!(
            mprotect(
                &mut dispatcher,
                &mut memory,
                file,
                2 * PAGE,
                LINUX_PROT_READ
            ),
            DispatchOutcome::Returned { value: 0 },
            "mprotect of a touched private file map is not ENOMEM"
        );
        assert_eq!(guest_read(&dispatcher, &root, &memory, file), 0x41);
        assert_eq!(guest_read(&dispatcher, &root, &memory, file + PAGE), 2);
    }

    /// `MADV_DONTNEED` of a retained private file page returns it to the root
    /// node and leaves no host fact behind: no new-mapping publication armed
    /// across syscalls (a later `mprotect` of the re-touched page is not
    /// `ENOMEM`) and no host permission fact over a root-decided page (a
    /// `PROT_READ` node keeps no host `no_write` the root never sees change).
    #[test]
    fn admitted_private_file_discard_then_mprotect_then_read() {
        let mut dispatcher = SyscallDispatcher::new();
        install_host_file_fd(&dispatcher, FILE_FD, &pages(4));
        let root = Root::admit(&dispatcher);
        let mut memory = EngineModel::new();
        let file = returned(host_mmap(
            &mut dispatcher,
            &mut memory,
            0,
            2 * PAGE,
            RW,
            LINUX_MAP_PRIVATE,
            FILE_FD,
        )) as u64;
        let read_only = returned(host_mmap(
            &mut dispatcher,
            &mut memory,
            0,
            2 * PAGE,
            LINUX_PROT_READ,
            LINUX_MAP_PRIVATE,
            FILE_FD,
        )) as u64;
        guest_write(&dispatcher, &root, &mut memory, file + PAGE, 0x52);

        hold_own_gate(&memory.inner, &root);
        assert_eq!(
            madvise(&mut dispatcher, &mut memory, file + PAGE, PAGE),
            DispatchOutcome::Returned { value: 0 }
        );
        assert_eq!(
            madvise(&mut dispatcher, &mut memory, read_only, PAGE),
            DispatchOutcome::Returned { value: 0 }
        );
        memory.inner.owner_gate.set(None);
        let facts = &memory.protections;
        assert!(
            !facts.range_no_write(read_only, PAGE as usize)
                && !facts.range_no_access(read_only, PAGE as usize)
                && !facts.range_unmapped(read_only, 2 * PAGE as usize),
            "a discarded root-owned page keeps no host permission fact"
        );
        assert!(!facts.range_unmapped(file, 2 * PAGE as usize));

        // The discarded page faults back in from the file, then is dirtied.
        assert_eq!(guest_read(&dispatcher, &root, &memory, file + PAGE), 2);
        guest_write(&dispatcher, &root, &mut memory, file + PAGE, 0x53);
        assert_eq!(
            mprotect(
                &mut dispatcher,
                &mut memory,
                file + PAGE,
                PAGE,
                LINUX_PROT_READ
            ),
            DispatchOutcome::Returned { value: 0 },
            "mprotect after a discard is not ENOMEM"
        );
        assert_eq!(memory.read_bytes(file + PAGE, 1).unwrap(), [0x53]);
        assert_eq!(guest_read(&dispatcher, &root, &memory, file), 1);
        assert_eq!(guest_read(&dispatcher, &root, &memory, read_only), 1);
    }

    /// In-place `mremap` growth of a retained private file node extends the
    /// node over the next file pages: the guest's first read past the old end
    /// faults to the owner and reads the file, not a zero-filled host leaf.
    #[test]
    fn admitted_private_file_mremap_growth_reads_file_bytes_past_the_old_end() {
        let mut dispatcher = SyscallDispatcher::new();
        install_host_file_fd(&dispatcher, FILE_FD, &pages(4));
        let root = Root::admit(&dispatcher);
        let mut memory = EngineModel::new();
        let file = LINUX_MMAP_BASE + 8 * PAGE;
        assert_eq!(
            host_mmap(
                &mut dispatcher,
                &mut memory,
                file,
                2 * PAGE,
                RW,
                FIXED_PRIVATE,
                FILE_FD,
            ),
            DispatchOutcome::Returned { value: file as i64 }
        );
        guest_write(&dispatcher, &root, &mut memory, file + PAGE, 0x62);
        let writes = memory.inner.write_calls.get();
        hold_own_gate(&memory.inner, &root);

        assert_eq!(
            call(
                &mut dispatcher,
                &mut memory,
                SYS_MREMAP,
                [file, 2 * PAGE, 4 * PAGE, 0, 0, 0]
            ),
            DispatchOutcome::Returned { value: file as i64 },
            "a retained private file node grows in place"
        );
        memory.inner.owner_gate.set(None);
        assert_eq!(memory.inner.write_calls.get(), writes, "no owner write");
        assert_eq!(
            root.node(file).map(|node| (node.0, node.1, node.2)),
            Some((file, file + 4 * PAGE, false))
        );
        for page in 2..4 {
            assert_eq!(
                memory.leaves.get(&(file + page * PAGE)),
                None,
                "grown page {page} publishes no host leaf"
            );
            assert_eq!(
                guest_read(&dispatcher, &root, &memory, file + page * PAGE),
                page as u8 + 1,
                "grown page {page} reads the file"
            );
        }
        assert!(!memory.protections.range_unmapped(file, 4 * PAGE as usize));
        assert_eq!(guest_read(&dispatcher, &root, &memory, file + PAGE), 0x62);
        assert_eq!(guest_read(&dispatcher, &root, &memory, file), 1);
    }

    /// `mremap` shrink of a retained private file node releases exactly the
    /// removed tail (its private frame and its node), keeps the head's source,
    /// and a regrowth reads the file again rather than the old dirty tail.
    #[test]
    fn admitted_private_file_mremap_shrink_releases_exactly_the_tail() {
        let mut dispatcher = SyscallDispatcher::new();
        install_host_file_fd(&dispatcher, FILE_FD, &pages(4));
        let root = Root::admit(&dispatcher);
        let mut memory = EngineModel::new();
        let file = LINUX_MMAP_BASE + 8 * PAGE;
        assert_eq!(
            host_mmap(
                &mut dispatcher,
                &mut memory,
                file,
                4 * PAGE,
                RW,
                FIXED_PRIVATE,
                FILE_FD,
            ),
            DispatchOutcome::Returned { value: file as i64 }
        );
        guest_write(&dispatcher, &root, &mut memory, file + PAGE, 0x71);
        guest_write(&dispatcher, &root, &mut memory, file + 3 * PAGE, 0x73);
        memory.inner.unmap_log.borrow_mut().clear();
        hold_own_gate(&memory.inner, &root);

        assert_eq!(
            call(
                &mut dispatcher,
                &mut memory,
                SYS_MREMAP,
                [file, 4 * PAGE, 2 * PAGE, 0, 0, 0]
            ),
            DispatchOutcome::Returned { value: file as i64 }
        );
        memory.inner.owner_gate.set(None);
        assert_eq!(
            memory.inner.unmap_log.borrow().as_slice(),
            [(file + 2 * PAGE, 2 * PAGE as usize)],
            "exactly the removed tail retires"
        );
        assert_eq!(root.node(file + 2 * PAGE), None);
        assert_eq!(
            root.node(file).map(|node| (node.0, node.1)),
            Some((file, file + 2 * PAGE))
        );
        assert!(!memory.protections.range_unmapped(file, 2 * PAGE as usize));
        assert_eq!(memory.leaves.get(&(file + PAGE)), Some(&Leaf::Resident));
        assert_eq!(memory.leaves.get(&(file + 3 * PAGE)), None);
        assert_eq!(guest_read(&dispatcher, &root, &memory, file + PAGE), 0x71);
        assert_eq!(source_bytes(&dispatcher, &root, file, 1), [1]);

        hold_own_gate(&memory.inner, &root);
        assert_eq!(
            call(
                &mut dispatcher,
                &mut memory,
                SYS_MREMAP,
                [file, 2 * PAGE, 4 * PAGE, 0, 0, 0]
            ),
            DispatchOutcome::Returned { value: file as i64 }
        );
        memory.inner.owner_gate.set(None);
        assert_eq!(
            guest_read(&dispatcher, &root, &memory, file + 3 * PAGE),
            4,
            "the regrown tail reads the file, not the discarded dirty page"
        );
    }

    /// `MAP_LOCKED` private file maps keep main's eager venue: #1141 owns
    /// the lock transfer and eager population under the held exclusion. Under
    /// the MM's own gate main refuses the eager copy with `ENOMEM` (#2133)
    /// and charges no lock, so `munlock`, `MADV_DONTNEED` and `mremap` of the
    /// range meet no mapping and answer as main does.
    #[test]
    fn admitted_private_file_map_locked_keeps_main_lock_accounting() {
        let mut dispatcher = SyscallDispatcher::new();
        install_host_file_fd(&dispatcher, FILE_FD, &pages(4));
        let root = Root::admit(&dispatcher);
        let mut memory = arena_memory();
        let file = LINUX_MMAP_BASE + 8 * PAGE;
        hold_own_gate(&memory, &root);
        let steps = [
            host_mmap(
                &mut dispatcher,
                &mut memory,
                file,
                4 * PAGE,
                RW,
                FIXED_PRIVATE | carrick_abi::LINUX_MAP_LOCKED,
                FILE_FD,
            ),
            call(
                &mut dispatcher,
                &mut memory,
                SYS_MUNLOCK,
                [file, 4 * PAGE, 0, 0, 0, 0],
            ),
            madvise(&mut dispatcher, &mut memory, file, PAGE),
            mremap(
                &mut dispatcher,
                &mut memory,
                [file, 4 * PAGE, 2 * PAGE, 0, 0],
            ),
        ];
        assert_eq!(
            steps,
            [
                DispatchOutcome::errno(LINUX_ENOMEM),
                DispatchOutcome::errno(LINUX_ENOMEM),
                DispatchOutcome::errno(LINUX_ENOMEM),
                DispatchOutcome::errno(LINUX_EFAULT),
            ],
            "mmap, munlock, MADV_DONTNEED and mremap answer as main"
        );
        assert_eq!(locked_memory(&dispatcher), []);
        assert_eq!(root.node(file), None);
        assert_eq!(memory.write_bytes_total.get(), 0);
    }
}

/// One memory syscall through the production host dispatcher, for `abi`.
fn v8_abi_call(
    dispatcher: &mut SyscallDispatcher,
    memory: &mut CountingMmapMemory,
    abi: carrick_abi::LinuxGuestAbi,
    number: u64,
    args: [u64; 6],
) -> i64 {
    match dispatcher
        .dispatch(
            &dispatcher.capture_one_task_context().unwrap(),
            SyscallRequest::new(number, SyscallArgs(args)).with_guest_abi(abi),
            memory,
            &CompatReporter::default(),
        )
        .expect("memory syscall dispatch")
    {
        DispatchOutcome::Returned { value } => value,
        DispatchOutcome::Errno { errno } => errno.guest_retval(),
        other => panic!("expected a syscall result, got {other:?}"),
    }
}

/// V8's `CodeRange::InitReservation` (`kRecommitOnly`, mmap(2) and madvise(2)):
/// reserve a `PROT_NONE | MAP_NORESERVE` range, make all of it RWX, then
/// `MADV_DONTNEED` all of it. The discard is the owner's: an admitted MM's
/// generic `zero_backing` is refused, so a backend without the sparse
/// discard fast path (outside the arena, or KVM/x86) answered ENOMEM and V8
/// aborted with "Failed to reserve virtual memory for CodeRange".
#[test]
fn delegated_v8_code_range_dontneed_retires_through_the_owner() {
    const GIB: u64 = 1024 * 1024 * 1024;
    let flags = LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS | carrick_abi::LINUX_MAP_NORESERVE;
    let abi_call = v8_abi_call;
    for abi in [
        carrick_abi::LinuxGuestAbi::Aarch64,
        carrick_abi::LinuxGuestAbi::X86_64,
    ] {
        // An arena placement, and a free hint outside the arena (V8 asks
        // near its embedded builtins, below the PIE image).
        for (hint, len) in [
            (0, 128 * 1024 * 1024),
            (0, 2 * GIB),
            (0, 4 * GIB),
            (0x70_0000_0000, 2 * GIB),
            (0x70_0000_0000, 4 * GIB),
        ] {
            let case = format!("{abi:?} hint={hint:#x} len={len:#x}");
            let mut dispatcher = SyscallDispatcher::new();
            let root = Root::admit(&dispatcher);
            let base = if hint == 0 { LINUX_MMAP_BASE } else { hint };
            let mut memory = CountingMmapMemory::new(base, PAGE as usize);
            memory.defer_anon = true;
            memory.owner_refuses_zero_backing = true;
            let mapped = abi_call(
                &mut dispatcher,
                &mut memory,
                abi,
                SYS_MMAP,
                [hint, len, 0, flags, u64::MAX, 0],
            );
            assert_eq!(mapped, base as i64, "{case}: reserve-only mmap");
            let mapped = mapped as u64;
            assert_eq!(
                abi_call(
                    &mut dispatcher,
                    &mut memory,
                    abi,
                    SYS_MPROTECT,
                    [mapped, len, 7, 0, 0, 0]
                ),
                0,
                "{case}: whole-range RWX"
            );
            memory.unmap_log.borrow_mut().clear();
            assert_eq!(
                abi_call(
                    &mut dispatcher,
                    &mut memory,
                    abi,
                    SYS_MADVISE,
                    [mapped, len, carrick_abi::LINUX_MADV_DONTNEED, 0, 0, 0]
                ),
                0,
                "{case}: MADV_DONTNEED of the committed reservation"
            );
            assert_eq!(memory.zero_backing_calls.get(), 0, "{case}: no scrub");
            assert_eq!(
                *memory.unmap_log.borrow(),
                vec![(mapped, len as usize)],
                "{case}: the owner retires the frames under its node"
            );
            // The node keeps its permission: the next touch is a fresh zero
            // page from the owner, not a hole.
            let mut rows = Vec::new();
            root.lock()
                .observe_range(
                    ReservationRange::new(mapped, mapped + len).unwrap(),
                    &mut |row| rows.push((row.range.start(), row.range.end(), row.protection)),
                )
                .unwrap();
            assert_eq!(
                rows,
                vec![(
                    mapped,
                    mapped + len,
                    ReservationProtection::READ_WRITE_EXECUTE
                )],
                "{case}"
            );
            assert!(root.lock().is_admitted(), "{case}");
            // V8 then commits sub-ranges and trims its alignment slack.
            assert_eq!(
                abi_call(
                    &mut dispatcher,
                    &mut memory,
                    abi,
                    SYS_MPROTECT,
                    [mapped + 16 * PAGE, 64 * PAGE, 3, 0, 0, 0]
                ),
                0,
                "{case}: sub-range RW"
            );
            for (start, trim) in [(mapped, 16 * PAGE), (mapped + len - 16 * PAGE, 16 * PAGE)] {
                assert_eq!(
                    abi_call(
                        &mut dispatcher,
                        &mut memory,
                        abi,
                        SYS_MUNMAP,
                        [start, trim, 0, 0, 0, 0]
                    ),
                    0,
                    "{case}: trim {start:#x}"
                );
            }
            let mut rows = Vec::new();
            root.lock()
                .observe_range(
                    ReservationRange::new(mapped, mapped + len).unwrap(),
                    &mut |row| rows.push((row.range.start(), row.range.end(), row.protection)),
                )
                .unwrap();
            assert_eq!(
                rows,
                vec![
                    (
                        mapped + 16 * PAGE,
                        mapped + 80 * PAGE,
                        ReservationProtection::READ_WRITE
                    ),
                    (
                        mapped + 80 * PAGE,
                        mapped + len - 16 * PAGE,
                        ReservationProtection::READ_WRITE_EXECUTE
                    ),
                ],
                "{case}"
            );
        }
    }
}

/// The same V8 discard when the backend's own sparse discard fast path
/// (HVF, inside the arena) takes it before the owner path: the guest still
/// reads a zero page on the next touch, with no scrub, no owner retirement,
/// and the RWX node kept.
#[test]
fn delegated_v8_code_range_dontneed_fast_path_reads_zero_on_next_touch() {
    let len = 64 * PAGE;
    let flags = LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS | carrick_abi::LINUX_MAP_NORESERVE;
    for abi in [
        carrick_abi::LinuxGuestAbi::Aarch64,
        carrick_abi::LinuxGuestAbi::X86_64,
    ] {
        let mut dispatcher = SyscallDispatcher::new();
        let root = Root::admit(&dispatcher);
        let mut memory = CountingMmapMemory::new(LINUX_MMAP_BASE, len as usize);
        memory.defer_anon = true;
        memory.discard_anon = true;
        memory.owner_refuses_zero_backing = true;
        let mapped = v8_abi_call(
            &mut dispatcher,
            &mut memory,
            abi,
            SYS_MMAP,
            [0, len, 0, flags, u64::MAX, 0],
        );
        assert_eq!(mapped, LINUX_MMAP_BASE as i64, "{abi:?}: reserve-only mmap");
        let mapped = mapped as u64;
        assert_eq!(
            v8_abi_call(
                &mut dispatcher,
                &mut memory,
                abi,
                SYS_MPROTECT,
                [mapped, len, 7, 0, 0, 0]
            ),
            0,
            "{abi:?}: whole-range RWX"
        );
        // The guest's earlier writes into the committed range.
        memory.bytes.fill(0xa5);
        memory.unmap_log.borrow_mut().clear();
        assert_eq!(
            v8_abi_call(
                &mut dispatcher,
                &mut memory,
                abi,
                SYS_MADVISE,
                [mapped, len, carrick_abi::LINUX_MADV_DONTNEED, 0, 0, 0]
            ),
            0,
            "{abi:?}: MADV_DONTNEED on the fast path"
        );
        assert!(
            memory.bytes.iter().all(|&byte| byte == 0),
            "{abi:?}: the next touch reads a zero page"
        );
        assert_eq!(memory.zero_backing_calls.get(), 0, "{abi:?}: no scrub");
        assert!(
            memory.unmap_log.borrow().is_empty(),
            "{abi:?}: the fast path took the discard, not the owner"
        );
        let mut rows = Vec::new();
        root.lock()
            .observe_range(
                ReservationRange::new(mapped, mapped + len).unwrap(),
                &mut |row| rows.push((row.range.start(), row.range.end(), row.protection)),
            )
            .unwrap();
        assert_eq!(
            rows,
            vec![(
                mapped,
                mapped + len,
                ReservationProtection::READ_WRITE_EXECUTE
            )],
            "{abi:?}: the node keeps its permission"
        );
        assert!(root.lock().is_admitted(), "{abi:?}");
    }
}

/// Host bank grants of a fixture carrier, retained to its end. Guest and
/// host addresses coincide here, as in every VM-free fixture; each grant
/// has its own nonzero token, as a dynamic carrier grant does.
#[derive(Clone, Default)]
struct Grants(Arc<std::sync::Mutex<Vec<Grant>>>);
/// One granted extent and the allocation it names.
type Grant = (carrick_core_abi::MetadataExtent, Box<[u128]>);
impl Grants {
    fn grant(&self) -> carrick_core_abi::MetadataExtent {
        let bytes = SharedReservations::metadata_bank_layout().size();
        let mut backing = vec![0u128; bytes.div_ceil(16)].into_boxed_slice();
        let mut grants = self.0.lock().unwrap();
        let extent = carrick_core_abi::MetadataExtent::new(
            backing.as_mut_ptr() as u64,
            bytes as u64,
            grants.len() as u64 + 1,
        )
        .unwrap();
        grants.push((extent, backing));
        extent
    }
    /// Admit an extent the aperture mapped from the provider's own backing.
    fn register(&self, base: u64, len: usize) -> carrick_core_abi::MetadataExtent {
        let mut grants = self.0.lock().unwrap();
        let extent =
            carrick_core_abi::MetadataExtent::new(base, len as u64, grants.len() as u64 + 1)
                .unwrap();
        grants.push((extent, Box::default()));
        extent
    }
}
struct GrantPin(carrick_core_abi::MetadataExtent);
// SAFETY: `Grants` retains every granted allocation for the fixture's life.
unsafe impl carrick_core_abi::PinnedMetadataExtent for GrantPin {
    fn extent(&self) -> carrick_core_abi::MetadataExtent {
        self.0
    }
    fn host_base(&self) -> std::ptr::NonNull<u8> {
        std::ptr::NonNull::new(self.0.base() as *mut u8).unwrap()
    }
}
impl carrick_core_abi::MetadataExtentResolver for Grants {
    type Pin = GrantPin;
    fn pin(
        &self,
        extent: carrick_core_abi::MetadataExtent,
    ) -> Result<GrantPin, carrick_core_abi::MetadataResolutionError> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .any(|(granted, _)| *granted == extent)
            .then_some(GrantPin(extent))
            .ok_or(carrick_core_abi::MetadataResolutionError::StaleOwner)
    }
}
/// The guest allocator a fork's node bank supply draws from.
// SAFETY: every extent is a fresh, retained, zeroed grant of a full bank.
unsafe impl carrick_core_abi::ReservationMetadataAllocator for Grants {
    fn allocate_with_extent(
        &self,
        layout: core::alloc::Layout,
    ) -> Result<(*mut u8, carrick_core_abi::ExtentGrantReceipt), carrick_core_abi::MetadataMiss>
    {
        assert!(layout.size() <= SharedReservations::metadata_bank_layout().size());
        let extent = self.grant();
        Ok((
            extent.base() as *mut u8,
            carrick_core_abi::ExtentGrantReceipt {
                base_va: extent.base(),
                size: extent.len() as usize,
                token: extent.token(),
            },
        ))
    }
    fn deallocate(&self, _: *mut u8, _: core::alloc::Layout) {}
}

/// A peer's act, run once inside a carrier access call.
type PeerHook = Arc<std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>>;

fn run_hook(hook: &PeerHook) {
    let peer = hook.lock().unwrap().take();
    if let Some(peer) = peer {
        peer();
    }
}

/// The fixture carrier's metadata access, bound by the production
/// `CarrierReservations` exactly as a backend's is: its EL1 region (the
/// fixture's `TestEl1Region`), a dynamic aperture that maps a retained
/// backing (or has no spare slot, `full`), and the pins of the extents it
/// mapped or the guest allocator granted. Guest and host addresses coincide,
/// as in every VM-free fixture. A peer acts inside `on_pin` (a view refresh
/// resolving a published bank, after it read the bank count) or `on_map`
/// (while the provider seeks its grant). A backend can refuse to retire
/// (`refuse_retire`), or find its carrier generation gone as it maps
/// (`stale`).
#[derive(Clone)]
struct Aperture {
    carrier: Carrier,
    grants: Grants,
    full: Arc<std::sync::atomic::AtomicBool>,
    stale: Arc<std::sync::atomic::AtomicBool>,
    refuse_retire: Arc<std::sync::atomic::AtomicBool>,
    on_pin: PeerHook,
    on_map: PeerHook,
    /// Runs as the provider is entered (see [`EnteredProvider`]).
    on_provision: PeerHook,
    maps: Arc<std::sync::atomic::AtomicUsize>,
    retired: Arc<std::sync::atomic::AtomicUsize>,
    /// Extent authorities dropped, retired or not.
    released: Arc<std::sync::atomic::AtomicUsize>,
    /// Carrier custody: every mapped backing stays until the carrier goes,
    /// as a backend's does; an extent's drop releases only its authority.
    custody: Arc<
        std::sync::Mutex<Vec<Arc<dyn carrick_hal::retained_metadata::RetainedMetadataBacking>>>,
    >,
}
struct ApertureExtent {
    extent: carrick_core_abi::MetadataExtent,
    retired: Arc<std::sync::atomic::AtomicUsize>,
    refuse_retire: Arc<std::sync::atomic::AtomicBool>,
    released: Arc<std::sync::atomic::AtomicUsize>,
}
impl Drop for ApertureExtent {
    fn drop(&mut self) {
        self.released
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
    }
}
impl carrick_hal::retained_metadata::RetainedMetadataExtent for ApertureExtent {
    type Pin = GrantPin;
    fn pin(&self) -> Result<GrantPin, carrick_core_abi::MetadataResolutionError> {
        Ok(GrantPin(self.extent))
    }
    fn try_retire(self) -> Result<(), Self> {
        // A refused stage-2 unmap keeps the mapping and its slot.
        if self
            .refuse_retire
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return Err(self);
        }
        self.retired
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        Ok(())
    }
}
impl carrick_hal::retained_metadata::RetainedMetadataMapper for Aperture {
    type Extent = ApertureExtent;
    fn region(&self) -> Result<std::ptr::NonNull<u8>, carrick_core_abi::MetadataResolutionError> {
        Ok(std::ptr::NonNull::new(self.carrier.table.0.as_ptr().cast_mut().cast()).unwrap())
    }
    fn map_retained(
        &self,
        backing: Arc<dyn carrick_hal::retained_metadata::RetainedMetadataBacking>,
    ) -> Result<ApertureExtent, carrick_core_abi::MetadataResolutionError> {
        run_hook(&self.on_map);
        self.maps.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        if self.full.load(std::sync::atomic::Ordering::Acquire) {
            // No spare aperture slot.
            return Err(carrick_core_abi::MetadataResolutionError::Busy);
        }
        if self.stale.load(std::sync::atomic::Ordering::Acquire) {
            // This carrier generation is gone.
            return Err(carrick_core_abi::MetadataResolutionError::StaleOwner);
        }
        let extent = self.grants.register(
            backing.host_base().as_mut_ptr::<u8>() as u64,
            backing.mapped_len(),
        );
        self.custody.lock().unwrap().push(backing);
        Ok(ApertureExtent {
            extent,
            retired: Arc::clone(&self.retired),
            refuse_retire: Arc::clone(&self.refuse_retire),
            released: Arc::clone(&self.released),
        })
    }
}
impl carrick_core_abi::MetadataExtentResolver for Aperture {
    type Pin = GrantPin;
    fn pin(
        &self,
        extent: carrick_core_abi::MetadataExtent,
    ) -> Result<GrantPin, carrick_core_abi::MetadataResolutionError> {
        run_hook(&self.on_pin);
        self.grants.pin(extent)
    }
}
impl super::el1_reservations::CarrierReservationAccess for Aperture {
    fn carrier_identity(&self) -> std::num::NonZeroU64 {
        self.carrier.table.identity()
    }
    fn guest_cow_settlement(&self) -> Option<Arc<dyn carrick_el1_abi::CowGrantSettlement>> {
        None
    }
}

/// The production provider, every call passed through to it, with a peer's
/// act (`on_provision`) as dispatch enters its `provision_metadata`: after
/// the preflight root was refused, before the provider reads its own view.
struct EnteredProvider {
    provider: super::el1_reservations::CarrierReservations<Aperture>,
    on_provision: PeerHook,
}
impl super::el1_reservations::HostReservationProvider for EnteredProvider {
    fn private_file_venue(&self) -> carrick_guest_mem::PrivateFileVenue {
        self.provider.private_file_venue()
    }
    fn address_space_backing(
        &self,
    ) -> Option<Arc<dyn crate::kernel::mm_occupancy::AddressSpaceBacking>> {
        self.provider.address_space_backing()
    }
    fn prepare(
        &self,
    ) -> Result<Box<dyn super::el1_reservations::PreparedHostReservations>, Refusal> {
        self.provider.prepare()
    }
    fn provision_metadata(
        &self,
        mm: carrick_el1_abi::ReservationMm,
        wait: &dyn carrick_el1::memory::reservations::RootWait,
    ) -> Result<carrick_el1::memory::reservations::HostBankInstall, Refusal> {
        run_hook(&self.on_provision);
        self.provider.provision_metadata(mm, wait)
    }
}

/// A second live thread supplies one node bank to the carrier, as a guest
/// fork's (or any guest venue's) supply does, against the pool it reads now.
fn peer_supplies_a_bank(carrier: &Carrier, grants: &Grants) {
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let table: &SharedReservations = &carrier.table;
                table
                    .supply_node_bank(grants, table.node_capacity(), &carrier.table.release())
                    .unwrap();
            })
            .join()
            .unwrap();
    });
}

/// An admitted root on a carrier served by the production
/// `CarrierReservations`, with `banks` dynamic banks published first and
/// its shared pool then exhausted by guest mappings.
fn bank_root(dispatcher: &SyscallDispatcher, banks: u32) -> (Root, Aperture) {
    let carrier = Carrier::new();
    // The production provider reads row 8 from the carrier record: this
    // carrier's owner frame grant serves private file pages.
    assert!(unsafe {
        carrier
            .table
            .zone()
            .carrier_capabilities_slot()
            .publish_carrier_capabilities_unchecked(owner_grant_carrier_capabilities())
    });
    let mm = carrier.publish(dispatcher);
    let aperture = Aperture {
        carrier: carrier.clone(),
        grants: Grants::default(),
        full: Arc::default(),
        stale: Arc::default(),
        refuse_retire: Arc::default(),
        on_pin: PeerHook::default(),
        on_map: PeerHook::default(),
        on_provision: PeerHook::default(),
        maps: Arc::default(),
        retired: Arc::default(),
        released: Arc::default(),
        custody: Arc::default(),
    };
    dispatcher
        .install_reservation_provider(Arc::new(EnteredProvider {
            provider: super::el1_reservations::CarrierReservations::new(aperture.clone()),
            on_provision: aperture.on_provision.clone(),
        }))
        .unwrap();
    assert_eq!(
        admit(dispatcher, El1AdmissionOrigin::Bind, true),
        Ok(El1Admission::Delegated)
    );
    let root = Root { carrier, mm };
    let far = LINUX_MMAP_BASE + 128 * PAGE;
    let mut count = 0;
    loop {
        match root.guest_mmap(Placement::Fixed(far + count * 2 * PAGE), PAGE, READ) {
            Ok(_) => count += 1,
            Err(Refusal::MetadataRequired) => break,
            Err(other) => panic!("unexpected refusal {other:?}"),
        }
    }
    // Consume the private host reserve too, through mock completed host
    // proposals (as `delegated_brk_capacity_refusal_returns_old_break_and_recovers`
    // does), so the next host mapping must ask the carrier for a bank.
    {
        let mut model = root.lock();
        model.begin_host_proposal().unwrap();
        for index in 0..carrick_el1::memory::reservations::HOST_RESERVE {
            let decision = model
                .mmap(
                    Placement::Fixed(far + (count + u64::from(index)) * 2 * PAGE),
                    PAGE,
                    READ,
                )
                .unwrap();
            commit(&mut model, decision);
        }
        assert_eq!(model.host_reserve(), 0);
    }
    count += u64::from(carrick_el1::memory::reservations::HOST_RESERVE);
    // Then the peers' banks, each exhausted in turn through a view of the
    // fixture's own (the provider's cached view stays at admission's, so
    // the host mapping's first view is a fresh refresh).
    for _ in 0..banks {
        peer_supplies_a_bank(&root.carrier, &aperture.grants);
        let mut nodes = carrick_el1::memory::reservations::ResolvedReservationNodes::default();
        // SAFETY: the carrier region retains its bootstrap metadata arena.
        unsafe {
            let bootstrap = std::ptr::NonNull::new(
                root.carrier
                    .table
                    .0
                    .as_ptr()
                    .add(carrick_el1_abi::EL1_BOOTSTRAP_METADATA_OFFSET as usize)
                    .cast_mut(),
            )
            .unwrap();
            nodes
                .refresh(&root.carrier.table, &aperture.grants, bootstrap)
                .unwrap();
        }
        let slot = root.carrier.slot(root.mm).unwrap();
        let mut model = root
            .carrier
            .table
            .venue()
            .lock_resolved(
                slot,
                root.mm,
                &nodes,
                &carrick_el1::memory::reservations::NoRootWait,
            )
            .unwrap();
        loop {
            match model.mmap(Placement::Fixed(far + count * 2 * PAGE), PAGE, READ) {
                Ok(decision) => {
                    commit(&mut model, decision);
                    count += 1;
                }
                Err(Refusal::MetadataRequired) => break,
                Err(other) => panic!("unexpected refusal {other:?}"),
            }
        }
    }
    assert_eq!(root.carrier.table.storage_generation(), banks);
    (root, aperture)
}

/// This MM's Metadata cause revision now.
fn metadata_revision(root: &Root) -> u64 {
    root.carrier
        .table
        .zone()
        .space_entry(std::num::NonZeroU64::new(root.mm.raw()).unwrap())
        .unwrap()
        .live_notifications()
        .unwrap()
        .observe(carrick_sched_core::spaces::notification::SpaceWaitCause::Metadata)
        .revision()
}

fn try_host_mmap(
    dispatcher: &mut SyscallDispatcher,
    memory: &mut impl carrick_guest_mem::CurrentMmMemory,
) -> Result<DispatchOutcome, DispatchError> {
    dispatcher.dispatch(
        &dispatcher.capture_one_task_context().unwrap(),
        SyscallRequest::new(SYS_MMAP, SyscallArgs([0, PAGE, RW, ANON, -1i64 as u64, 0])),
        memory,
        &CompatReporter::default(),
    )
}

/// #3085 P0 B: a guest fork's node bank supply holds the carrier-wide bank
/// append window while a host `mmap` of this MM, on another thread, needs a
/// bank. The production provider maps its grant and the table answers
/// `WindowHeld`: the mmap commits nothing and parks on its Metadata cause
/// (`OwnerMemoryWait`), never a `ReservationAuthority(Busy)` dispatch
/// failure. The fork's own window close wakes it, and its rerun maps.
#[test]
fn delegated_host_mmap_parks_while_a_guest_fork_holds_the_bank_window() {
    let mut dispatcher = SyscallDispatcher::new();
    let (root, aperture) = bank_root(&dispatcher, 0);
    let mut memory = arena_memory();
    let table: &SharedReservations = &root.carrier.table;
    let (held_tx, held_rx) = std::sync::mpsc::sync_channel(0);
    let (close_tx, close_rx) = std::sync::mpsc::sync_channel::<()>(0);
    std::thread::scope(|scope| {
        // Owned here, so a failed assertion drops it and frees the holder.
        let close_tx = close_tx;
        let carrier = &root.carrier;
        let fork = scope.spawn(move || {
            let release = carrier.table.release();
            let window = table.open_bank_window_for_test(&release).unwrap();
            held_tx.send(()).unwrap();
            close_rx.recv().unwrap();
            drop(window);
        });
        held_rx.recv().unwrap();
        let outcome = try_host_mmap(&mut dispatcher, &mut memory);
        let Ok(DispatchOutcome::OwnerMemoryWait { wait, committed: 0 }) = outcome else {
            panic!("a held bank window must park the mmap, never fail it: {outcome:?}")
        };
        assert_eq!(wait.cause(), carrick_el1_abi::PortalWaitCause::Metadata);
        assert_eq!(wait.handle().mm(), root.mm);
        assert_eq!(
            metadata_revision(&root),
            wait.revision(),
            "nothing woke it yet"
        );
        assert_eq!(table.storage_generation(), 0, "the mmap committed nothing");
        assert_eq!(aperture.maps.load(std::sync::atomic::Ordering::Acquire), 1);
        assert_eq!(
            aperture.retired.load(std::sync::atomic::Ordering::Acquire),
            1,
            "the unpublished grant is retired"
        );
        close_tx.send(()).unwrap();
        fork.join().unwrap();
        assert!(
            metadata_revision(&root) > wait.revision(),
            "the fork's window close wakes the parked mmap"
        );
    });
    let outcome = try_host_mmap(&mut dispatcher, &mut memory);
    let Ok(DispatchOutcome::Returned { value }) = outcome else {
        panic!("the rerun maps: {outcome:?}")
    };
    assert_eq!(value as u64 % PAGE, 0);
    assert_eq!(
        table.storage_generation(),
        1,
        "the rerun published its bank"
    );
}

/// #3085 P0 B: a guest fork's node bank lands while the production provider
/// maps its grant, after the root was refused. The grant is redundant and
/// retired; the mmap decides again and maps from the fork's bank, never
/// `Busy`.
#[test]
fn delegated_host_mmap_maps_from_a_bank_a_guest_fork_supplied_meanwhile() {
    let mut dispatcher = SyscallDispatcher::new();
    let (root, aperture) = bank_root(&dispatcher, 0);
    let mut memory = arena_memory();
    let (carrier, grants) = (root.carrier.clone(), aperture.grants.clone());
    *aperture.on_map.lock().unwrap() =
        Some(Box::new(move || peer_supplies_a_bank(&carrier, &grants)));
    let outcome = try_host_mmap(&mut dispatcher, &mut memory);
    let Ok(DispatchOutcome::Returned { value }) = outcome else {
        panic!("a pool a guest fork grew serves the mmap: {outcome:?}")
    };
    assert_eq!(value as u64 % PAGE, 0);
    assert!(
        aperture.on_map.lock().unwrap().is_none(),
        "the fork's supply ran"
    );
    let table: &SharedReservations = &root.carrier.table;
    assert_eq!(
        table.storage_generation(),
        1,
        "only the fork's bank published"
    );
    assert_eq!(aperture.maps.load(std::sync::atomic::Ordering::Acquire), 1);
    assert_eq!(
        aperture.retired.load(std::sync::atomic::Ordering::Acquire),
        1
    );
}

/// Each view refresh's first pin lets a peer publish one bank, `left` times:
/// the bank lands after that view read the bank count, before its lock.
fn arm_stale_views(
    aperture: &Aperture,
    carrier: Carrier,
    left: usize,
    ran: Arc<std::sync::atomic::AtomicUsize>,
) {
    let (grants, next) = (aperture.grants.clone(), aperture.clone());
    *aperture.on_pin.lock().unwrap() = Some(Box::new(move || {
        peer_supplies_a_bank(&carrier, &grants);
        ran.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        if left > 1 {
            arm_stale_views(&next, carrier, left - 1, ran);
        }
    }));
}

/// #3085 P0 C, at the provider: a peer's bank lands after the production
/// provider's view read the bank count, before its root lock. The lock
/// refuses the stale view `MetadataRequired`, and that is the pool having
/// grown: the table decides `Redundant` (decide again) without seeking a
/// grant, never the refusal the host would answer ENOMEM.
#[test]
fn carrier_provider_decides_again_when_a_bank_lands_between_its_view_and_its_lock() {
    let dispatcher = SyscallDispatcher::new();
    let (root, aperture) = bank_root(&dispatcher, 1);
    let provider = dispatcher
        .mm_authority()
        .reservation_provider_for_publication()
        .unwrap();
    let stale = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    arm_stale_views(&aperture, root.carrier.clone(), 1, Arc::clone(&stale));
    assert_eq!(
        provider.provision_metadata(root.mm, &carrick_el1::memory::reservations::NoRootWait),
        Ok(carrick_el1::memory::reservations::HostBankInstall::Redundant)
    );
    assert_eq!(
        stale.load(std::sync::atomic::Ordering::Acquire),
        1,
        "the provider's own view went stale"
    );
    let table: &SharedReservations = &root.carrier.table;
    assert_eq!(
        table.storage_generation(),
        2,
        "only the peer's bank published"
    );
    assert_eq!(
        aperture.maps.load(std::sync::atomic::Ordering::Acquire),
        0,
        "a grown pool needs no host grant"
    );
}

/// #3085 P0 C, end to end: a peer's bank lands after each of the host
/// mapping's views read the bank count, before their locks. Each stale view
/// is the pool having grown: the mmap prepares again and maps, never ENOMEM
/// and never a `MetadataRequired` dispatch failure.
#[test]
fn delegated_host_mmap_maps_when_a_bank_lands_between_the_view_and_its_lock() {
    let mut dispatcher = SyscallDispatcher::new();
    let (root, aperture) = bank_root(&dispatcher, 1);
    let mut memory = arena_memory();
    let stale = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    arm_stale_views(&aperture, root.carrier.clone(), 2, Arc::clone(&stale));
    let outcome = try_host_mmap(&mut dispatcher, &mut memory);
    let Ok(DispatchOutcome::Returned { value }) = outcome else {
        panic!("a bank that landed after the view serves the mmap: {outcome:?}")
    };
    assert_eq!(value as u64 % PAGE, 0);
    assert_eq!(
        stale.load(std::sync::atomic::Ordering::Acquire),
        2,
        "two views went stale"
    );
    let table: &SharedReservations = &root.carrier.table;
    assert_eq!(
        table.storage_generation(),
        3,
        "only the peers' banks published"
    );
    assert_eq!(
        aperture.maps.load(std::sync::atomic::Ordering::Acquire),
        0,
        "a grown pool needs no host grant"
    );
}

/// #3085 P0 D: the carrier's metadata aperture has no spare slot, and a
/// peer's bank lands while the provider sought its grant. The missing slot
/// is no answer by itself: the table's fresh read finds the pool grown, and
/// the mmap decides again and maps, never ENOMEM.
#[test]
fn delegated_host_mmap_maps_from_a_peer_bank_when_the_aperture_is_full() {
    let mut dispatcher = SyscallDispatcher::new();
    let (root, aperture) = bank_root(&dispatcher, 0);
    let mut memory = arena_memory();
    aperture
        .full
        .store(true, std::sync::atomic::Ordering::Release);
    let (carrier, grants) = (root.carrier.clone(), aperture.grants.clone());
    *aperture.on_map.lock().unwrap() =
        Some(Box::new(move || peer_supplies_a_bank(&carrier, &grants)));
    let outcome = try_host_mmap(&mut dispatcher, &mut memory);
    let Ok(DispatchOutcome::Returned { value }) = outcome else {
        panic!("a full aperture with a grown pool still maps: {outcome:?}")
    };
    assert_eq!(value as u64 % PAGE, 0);
    assert_eq!(aperture.maps.load(std::sync::atomic::Ordering::Acquire), 1);
    let table: &SharedReservations = &root.carrier.table;
    assert_eq!(table.storage_generation(), 1);
}

/// #3085 P0 D: the aperture has no spare slot while a guest fork holds the
/// bank window (it may be appending the bank this mmap needs). Not now: the
/// mmap parks on its Metadata cause, and the holder's close wakes it. With
/// the window closed, nothing grown and still no slot, the table refuses:
/// that is the one ENOMEM, given before anything changed.
#[test]
fn delegated_host_mmap_parks_on_a_held_window_when_the_aperture_is_full() {
    let mut dispatcher = SyscallDispatcher::new();
    let (root, aperture) = bank_root(&dispatcher, 0);
    let mut memory = arena_memory();
    aperture
        .full
        .store(true, std::sync::atomic::Ordering::Release);
    let table: &SharedReservations = &root.carrier.table;
    let (held_tx, held_rx) = std::sync::mpsc::sync_channel(0);
    let (close_tx, close_rx) = std::sync::mpsc::sync_channel::<()>(0);
    std::thread::scope(|scope| {
        let close_tx = close_tx;
        let carrier = &root.carrier;
        let fork = scope.spawn(move || {
            let release = carrier.table.release();
            let window = table.open_bank_window_for_test(&release).unwrap();
            held_tx.send(()).unwrap();
            close_rx.recv().unwrap();
            drop(window);
        });
        held_rx.recv().unwrap();
        let outcome = try_host_mmap(&mut dispatcher, &mut memory);
        let Ok(DispatchOutcome::OwnerMemoryWait { wait, committed: 0 }) = outcome else {
            panic!("a full aperture under a held window parks the mmap: {outcome:?}")
        };
        assert_eq!(wait.cause(), carrick_el1_abi::PortalWaitCause::Metadata);
        assert_eq!(metadata_revision(&root), wait.revision());
        close_tx.send(()).unwrap();
        fork.join().unwrap();
        assert!(metadata_revision(&root) > wait.revision());
    });
    let outcome = try_host_mmap(&mut dispatcher, &mut memory);
    assert_eq!(
        outcome.unwrap(),
        DispatchOutcome::errno(LINUX_ENOMEM),
        "no slot, no peer, no window: ENOMEM"
    );
    assert_eq!(table.storage_generation(), 0);
}

/// #3085 P0 C, at the provider's own view, through dispatch: the preflight
/// root, on a fresh view of one bank, is refused. A peer's bank lands as
/// dispatch enters the provider, so the provider prepares a view of its own,
/// and another lands after that view read the bank count, before its lock. The
/// provider's stale lock is the pool having grown: the table decides
/// `Redundant` without a grant, and the mmap maps, never ENOMEM.
#[test]
fn delegated_host_mmap_maps_when_a_bank_lands_between_the_providers_view_and_its_lock() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let mut dispatcher = SyscallDispatcher::new();
    let (root, aperture) = bank_root(&dispatcher, 1);
    let mut memory = arena_memory();
    let (observed, stale) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (peer, carrier) = (aperture.clone(), root.carrier.clone());
    let (observed_in, stale_in) = (Arc::clone(&observed), Arc::clone(&stale));
    *aperture.on_provision.lock().unwrap() = Some(Box::new(move || {
        peer_supplies_a_bank(&carrier, &peer.grants);
        observed_in.fetch_add(1, Ordering::AcqRel);
        arm_stale_views(&peer, carrier, 1, stale_in);
    }));
    let outcome = try_host_mmap(&mut dispatcher, &mut memory);
    let Ok(DispatchOutcome::Returned { value }) = outcome else {
        panic!("a bank that landed after the provider's view serves the mmap: {outcome:?}")
    };
    assert_eq!(value as u64 % PAGE, 0);
    assert_eq!(
        observed.load(Ordering::Acquire),
        1,
        "a bank landed after the preflight root was refused"
    );
    assert_eq!(
        stale.load(Ordering::Acquire),
        1,
        "the provider's own view went stale"
    );
    let table: &SharedReservations = &root.carrier.table;
    assert_eq!(
        table.storage_generation(),
        3,
        "only the peers' banks published"
    );
    assert_eq!(
        aperture.maps.load(Ordering::Acquire),
        0,
        "a grown pool needs no host grant"
    );
}

/// #3085 P0 B, with a production waiter: a host `mmap` meets a guest fork's
/// held bank window, parks, and its carrier thread enrols on the MM's
/// Metadata cause (`wait_for_owner_memory_release`, the KVM and soft
/// carriers' owner wait) before the holder closes. The close wakes that
/// enrolled waiter (`ParkedAndWoken`, never `ProbeOnceReady`), and the rerun
/// maps. Process-global handback publisher: serial.
#[test]
fn serial_host_delegated_host_mmap_enrolled_on_a_held_window_is_woken_by_its_close() {
    use crate::dispatch::carrier_loop::{
        OwnerMemoryWaitStep, SingleCarrierHandbackWait, wait_for_owner_memory_release,
    };
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};
    let mut dispatcher = SyscallDispatcher::new();
    let (root, _aperture) = bank_root(&dispatcher, 0);
    let mut memory = arena_memory();
    let table: &SharedReservations = &root.carrier.table;
    let ctx = dispatcher.capture_one_task_context().unwrap();
    let venue = root.owner_wait_venue();
    let parks = &root.carrier.table.zone().counters.host_parks;
    let wake_slot = Arc::new(SingleCarrierHandbackWait::for_current_thread());
    let slot: &SingleCarrierHandbackWait = &wake_slot;
    let (held_tx, held_rx) = std::sync::mpsc::sync_channel(0);
    let (returned_tx, returned_rx) = std::sync::mpsc::sync_channel(1);
    let (step, missed) =
        crate::el1_zone::with_test_handback_publisher(wake_slot.publisher(), || {
            std::thread::scope(|scope| {
                let carrier = &root.carrier;
                let holder = scope.spawn(move || {
                    let release = carrier.table.release();
                    let window = table.open_bank_window_for_test(&release).unwrap();
                    held_tx.send(()).unwrap();
                    // Close only once the mmap's thread enrolled and parked, so
                    // its wake can only be this close's.
                    let deadline = Instant::now() + Duration::from_secs(10);
                    while parks.load(Ordering::Acquire) == 0 {
                        assert!(Instant::now() < deadline, "the mmap never parked");
                        std::hint::spin_loop();
                    }
                    drop(window);
                    // The watchdog: a close that stops waking its enrolled waiter
                    // fails this witness, and never hangs the partition.
                    returned_rx
                        .recv_timeout(Duration::from_secs(10))
                        .err()
                        .map(|_| slot.release_missed_wake_for_test())
                });
                held_rx.recv().unwrap();
                let outcome = try_host_mmap(&mut dispatcher, &mut memory);
                let Ok(DispatchOutcome::OwnerMemoryWait { wait, committed: 0 }) = outcome else {
                    panic!("a held bank window must park the mmap: {outcome:?}")
                };
                assert_eq!(wait.cause(), carrick_el1_abi::PortalWaitCause::Metadata);
                let step = wait_for_owner_memory_release(venue, &ctx, wait, slot);
                let _ = returned_tx.send(());
                (step, holder.join().unwrap())
            })
        });
    assert_eq!(
        missed, None,
        "the holder's close never woke the enrolled waiter (released by the watchdog)"
    );
    assert_eq!(
        step,
        Ok(OwnerMemoryWaitStep::ParkedAndWoken),
        "the enrolled waiter is woken by the holder's close"
    );
    assert_eq!(parks.load(Ordering::Acquire), 1);
    let outcome = try_host_mmap(&mut dispatcher, &mut memory);
    let Ok(DispatchOutcome::Returned { value }) = outcome else {
        panic!("the rerun maps: {outcome:?}")
    };
    assert_eq!(value as u64 % PAGE, 0);
    assert_eq!(
        table.storage_generation(),
        1,
        "the rerun published its bank"
    );
}

/// #3085 P0 3: a guest fork's bank makes the provider's grant redundant,
/// and the backend refuses to retire it although nothing pins it (a refused
/// stage-2 unmap). That is a broken invariant: the mmap fails
/// `ReservationAuthority(Invalid)`, and the grant is quarantined in the
/// provider, its authority kept with its aperture slot, never dropped.
#[test]
fn delegated_host_mmap_quarantines_a_grant_its_backend_refused_to_retire() {
    use std::sync::atomic::Ordering;
    let mut dispatcher = SyscallDispatcher::new();
    let (root, aperture) = bank_root(&dispatcher, 0);
    let mut memory = arena_memory();
    aperture.refuse_retire.store(true, Ordering::Release);
    let (carrier, grants) = (root.carrier.clone(), aperture.grants.clone());
    *aperture.on_map.lock().unwrap() =
        Some(Box::new(move || peer_supplies_a_bank(&carrier, &grants)));
    let outcome = try_host_mmap(&mut dispatcher, &mut memory);
    assert!(
        matches!(
            outcome,
            Err(DispatchError::ReservationAuthority(Refusal::Invalid))
        ),
        "a refused retirement of an unpinned grant is a broken invariant: {outcome:?}"
    );
    assert_eq!(aperture.maps.load(Ordering::Acquire), 1);
    assert_eq!(aperture.retired.load(Ordering::Acquire), 0);
    assert_eq!(
        aperture.released.load(Ordering::Acquire),
        0,
        "the stranded grant's authority is quarantined, never dropped"
    );
}

/// #3085 P1: the carrier generation is gone as the provider maps its grant.
/// That is `Stale`, a broken invariant and a fatal dispatch, never the
/// missing slot the table would answer `MetadataRequired` (ENOMEM).
#[test]
fn delegated_host_mmap_fails_stale_when_its_carrier_generation_is_gone_at_map() {
    use std::sync::atomic::Ordering;
    let mut dispatcher = SyscallDispatcher::new();
    let (root, aperture) = bank_root(&dispatcher, 0);
    let mut memory = arena_memory();
    aperture.stale.store(true, Ordering::Release);
    let outcome = try_host_mmap(&mut dispatcher, &mut memory);
    assert!(
        matches!(
            outcome,
            Err(DispatchError::ReservationAuthority(Refusal::Stale))
        ),
        "a stale carrier generation is never ENOMEM: {outcome:?}"
    );
    assert_eq!(aperture.maps.load(Ordering::Acquire), 1);
    let table: &SharedReservations = &root.carrier.table;
    assert_eq!(table.storage_generation(), 0);
}

/// A carrier record for a fixture whose owner frame grant serves private
/// file pages (row 8 `OwnerGrant`); the other rows name a served carrier.
fn owner_grant_carrier_capabilities() -> carrick_core_abi::carrier_capabilities::CarrierCapabilities
{
    use carrick_core_abi::carrier_capabilities::{
        CarrierCapabilities, CarrierCapabilitiesInit, CowSupply, CpuCount, ExecVenue, JobControl,
        PrivateFileVenue, ProcessFork, SignalDelivery, ThreadExecutors, TimerDelivery, VcpuBudget,
    };
    unsafe {
        CarrierCapabilities::from_parts_unchecked(CarrierCapabilitiesInit {
            executors: ThreadExecutors::Siblings,
            cpu_count: CpuCount::new(core::num::NonZeroU8::MIN),
            vcpu_budget: VcpuBudget::new(core::num::NonZeroU32::MIN),
            counter_frequency: carrick_guest_arch::CounterFrequency::new(
                core::num::NonZeroU64::MIN,
            ),
            process_fork: ProcessFork::Native,
            exec_venue: ExecVenue::NativeSuccessor,
            signal_delivery: SignalDelivery::Full,
            timer_delivery: TimerDelivery::Full,
            job_control: JobControl::Served,
            cow_supply: CowSupply::HostOnly,
            private_file_venue: PrivateFileVenue::OwnerGrant,
            host_thread_birth: carrick_guest_arch::carrier_capabilities::HostThreadBirth::Refused,
        })
    }
}

/// The dynamic loader's shape (#4182 cpython-hashlib, run 50189684622): a
/// file-backed reservation of the whole object, a file-backed MAP_FIXED of a
/// later segment over it, then an anonymous MAP_FIXED for its bss, through
/// the production dispatch entry. `owed` first leaves an EL1-served munmap
/// owed, so each step also settles a return inside the syscall scope.
fn loader_maps_segments_over_its_reservation(owed: bool) {
    let mut dispatcher = SyscallDispatcher::new();
    let root = Root::admit(&dispatcher);
    install_host_file_fd(&dispatcher, FILE_FD, &[0x5a; 4 * PAGE as usize]);
    let mut memory = arena_memory();
    if owed {
        let guest = root
            .guest_mmap(
                Placement::Anywhere,
                2 * PAGE,
                ReservationProtection::READ_WRITE,
            )
            .unwrap();
        root.guest_munmap_resident(guest, 2 * PAGE);
        assert!(dispatcher.el1_returns_owed());
    }
    crate::dispatch::test_mm_escapes::drain();
    let base = returned(host_mmap(
        &mut dispatcher,
        &mut memory,
        0,
        3 * PAGE,
        LINUX_PROT_READ,
        LINUX_MAP_PRIVATE,
        FILE_FD,
    ));
    assert!(base > 0, "reservation failed: {base}");
    let base = base as u64;
    let segment = call(
        &mut dispatcher,
        &mut memory,
        SYS_MMAP,
        [
            base + PAGE,
            PAGE,
            RW,
            LINUX_MAP_PRIVATE | LINUX_MAP_FIXED,
            FILE_FD as i64 as u64,
            2 * PAGE,
        ],
    );
    let described = format!("{segment:?}");
    assert_eq!(
        returned(segment) as u64,
        base + PAGE,
        "file-backed MAP_FIXED over the reservation failed: {described}"
    );
    let bss = returned(host_mmap(
        &mut dispatcher,
        &mut memory,
        base + 2 * PAGE,
        PAGE,
        RW,
        ANON | LINUX_MAP_FIXED,
        -1,
    ));
    assert_eq!(bss as u64, base + 2 * PAGE, "bss MAP_FIXED failed: {bss}");
    if owed {
        assert!(!dispatcher.el1_returns_owed());
    }
    assert_eq!(
        crate::dispatch::test_mm_escapes::drain(),
        Vec::<String>::new()
    );
}

#[test]
fn delegated_loader_maps_file_segments_over_its_reservation() {
    loader_maps_segments_over_its_reservation(false);
}

#[test]
fn delegated_loader_maps_file_segments_over_its_reservation_with_returns_owed() {
    loader_maps_segments_over_its_reservation(true);
}

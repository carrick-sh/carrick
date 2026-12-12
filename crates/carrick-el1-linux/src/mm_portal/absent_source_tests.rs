//! The shared absent-file-source decision (#3912), driven over the real
//! reservation owner in each ISA's production geometry: the AArch64 EL1
//! table and zone (the HVF native-service venue) and the x86 CPL0 table and
//! zone (the KVM/soft x86 venue), with a sibling thread racing the probe.
use super::test_support::*;
use carrick_core::mm::reservation::{
    ABSENT_SOURCE_LIVE_MAPPING, ABSENT_SOURCE_ROOT, AbsentFileSourceAnswer, Decision, NoRootWait,
    ReservationGeometry, ReservationPolicy, ResolvedReservationNodes, RootReleaseVenue,
    SharedReservations, answer_absent_file_source, verify_absent_file_source,
};
use carrick_core_abi::{
    El1MmHandle, HostBackingIdentity, PortalGrantWindow, PortalOperation, PortalWaitCause,
    ReservationBackingReceipt, ReservationCompletion, ReservationIncarnation, ReservationMm,
    ReservationNodeFlags, ReservationProtection, ReservationRange,
};
use carrick_sched_core::refusal::{Attempt, InvariantKind, ReleaseCause, Settled};
use carrick_sched_core::spaces::notification::SpaceReleaseVenue;
use carrick_sched_core::spaces::notification::SpaceWaitCause;
use core::num::NonZeroU64;
use std::sync::mpsc;

#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Raced,
    Contended(ReleaseCause),
    Fatal(InvariantKind),
}
const RESERVATIONS: Verdict = Verdict::Contended(ReleaseCause::Space(SpaceWaitCause::Reservations));

/// What a parking carrier (HVF's native service) answers.
#[derive(Debug, PartialEq, Eq)]
enum Answer {
    Rerun,
    Wait {
        cause: PortalWaitCause,
        revision: u64,
    },
    Fatal(InvariantKind),
}

/// The faulting page lies inside the admitted four-page mapping at `VA`.
const FAULT: u64 = VA + 0x2000;

/// One ISA's venue: its table, its zone's release venue, its resolved node
/// view and the bootstrap alias the decision refreshes from.
struct Venue<'a, Policy: ReservationPolicy, Geometry: ReservationGeometry, C>
where
    C: Copy + Send + Sync + zerocopy::FromZeros,
{
    table: &'a SharedReservations<Policy, Geometry>,
    release: SpaceReleaseVenue<'a, C>,
    region: &'a Region,
    mm: ReservationMm,
    /// A second admitted MM of the same zone, whose owner handle is valid
    /// but names another MM than the window.
    other: ReservationMm,
}

// SAFETY (Send/Sync): the fixture shares the retained region across the test
// thread and its sibling; every record is atomic or guarded by its root lock.
unsafe impl<Policy: ReservationPolicy, Geometry: ReservationGeometry, C> Send
    for Venue<'_, Policy, Geometry, C>
where
    C: Copy + Send + Sync + zerocopy::FromZeros,
{
}
unsafe impl<Policy: ReservationPolicy, Geometry: ReservationGeometry, C> Sync
    for Venue<'_, Policy, Geometry, C>
where
    C: Copy + Send + Sync + zerocopy::FromZeros,
{
}

impl<'a, Policy: ReservationPolicy, Geometry: ReservationGeometry, C> Venue<'a, Policy, Geometry, C>
where
    C: Copy + Send + Sync + zerocopy::FromZeros,
{
    fn index(&self) -> usize {
        self.release
            .zone
            .spaces
            .find(self.mm.raw())
            .unwrap()
            .index()
    }

    fn nodes(&self) -> ResolvedReservationNodes<NoPin, Policy, Geometry> {
        let mut nodes = ResolvedReservationNodes::default();
        // SAFETY: the pins authenticate this retained region's metadata banks.
        unsafe { nodes.refresh(self.table, &self.region.resolver(), self.region.bootstrap()) }
            .unwrap();
        nodes
    }

    /// The live incarnation of the node holding `FAULT`.
    fn incarnation(&self) -> Option<ReservationIncarnation> {
        let nodes = self.nodes();
        RootReleaseVenue::new(self.table, self.release)
            .unwrap()
            .lock_resolved(self.index(), self.mm, &nodes, &NoRootWait)
            .unwrap()
            .node(FAULT)
            .map(|(_, incarnation)| incarnation)
    }

    fn window(&self, mapping_incarnation: ReservationIncarnation) -> PortalGrantWindow {
        PortalGrantWindow {
            operation: PortalOperation {
                carrier: NonZeroU64::MIN,
                mm: self.mm,
                incarnation: NonZeroU64::MIN,
                sequence: NonZeroU64::new(0x8000_0000_0000_0003).unwrap(),
            },
            mapping_incarnation,
            range: ReservationRange::new(VA, VA + 0x4000).unwrap(),
            protection: ReservationProtection::READ_WRITE,
            fault_page: FAULT,
            // An identity the carrier no longer retains.
            host_backing: Some(HostBackingIdentity::new(
                NonZeroU64::new(0x8000_0000_0000_0011).unwrap(),
                NonZeroU64::new(0x8000_0000_0000_0013).unwrap(),
                0,
            )),
            fork_sequence: None,
        }
    }

    /// The shared decision, reduced to a comparable verdict.
    fn verify(&self, window: PortalGrantWindow) -> Verdict {
        // SAFETY: the bootstrap alias and resolver belong to this retained region.
        match unsafe {
            verify_absent_file_source(
                self.table,
                self.release,
                &self.region.resolver(),
                self.region.bootstrap(),
                window,
            )
        } {
            Ok(_raced) => Verdict::Raced,
            Err(Attempt::Contended(cause)) => Verdict::Contended(cause),
            Err(Attempt::Settled(Settled::Invariant(kind))) => Verdict::Fatal(kind),
            Err(Attempt::Settled(Settled::Guest(never))) => match never {},
        }
    }

    /// The admitted owner handle of this venue's MM, at the incarnation its
    /// reservation root holds.
    fn owner(&self) -> El1MmHandle {
        let nodes = self.nodes();
        let incarnation = RootReleaseVenue::new(self.table, self.release)
            .unwrap()
            .lock_resolved(self.index(), self.mm, &nodes, &NoRootWait)
            .unwrap()
            .incarnation();
        // SAFETY: this fixture admitted `mm` at this root incarnation, under
        // the carrier the window names.
        unsafe {
            El1MmHandle::from_admitted_owner(
                NonZeroU64::MIN,
                self.mm,
                NonZeroU64::new(incarnation.raw()).unwrap(),
            )
        }
    }

    /// The MM's `Reservations` release revision a parked member waits on.
    fn reservations_revision(&self, owner: El1MmHandle) -> u64 {
        self.release
            .zone
            .space_entry(NonZeroU64::new(self.mm.raw()).unwrap())
            .unwrap()
            .notifications(owner.incarnation())
            .unwrap()
            .observe(SpaceWaitCause::Reservations)
            .revision()
    }

    /// The parking adapter's answer for `owner`, reduced to a comparable one.
    fn answer(&self, owner: El1MmHandle, window: PortalGrantWindow) -> Answer {
        // SAFETY: the bootstrap alias, resolver and zone belong to this
        // retained region, and `owner` names its admitted MM.
        match unsafe {
            answer_absent_file_source(
                self.table,
                self.release,
                owner,
                &self.region.resolver(),
                self.region.bootstrap(),
                window,
            )
        } {
            Ok(AbsentFileSourceAnswer::Rerun(_)) => Answer::Rerun,
            Ok(AbsentFileSourceAnswer::Wait(wait)) => {
                assert_eq!(wait.handle(), owner, "the wait parks the faulting owner");
                Answer::Wait {
                    cause: wait.cause(),
                    revision: wait.revision(),
                }
            }
            Err(kind) => Answer::Fatal(kind),
        }
    }

    /// A sibling unmap of the whole mapping, committed under the root.
    fn unmap(root: &mut carrick_core::mm::reservation::Reservations<'_, Policy, Geometry, C>) {
        let Decision::Work(request) = root
            .munmap(ReservationRange::new(VA, VA + 0x4000).unwrap())
            .unwrap()
        else {
            panic!("expected an unmap transaction");
        };
        // SAFETY: the VM-free fixture models completed descriptor retirement.
        let receipt = unsafe {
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
        root.complete(receipt).unwrap();
        assert!(root.node(FAULT).is_none());
    }

    /// Every verdict, with a sibling thread holding the root and then
    /// unmapping while the probing thread asks.
    fn race(&self) {
        let selected = self.incarnation().expect("admitted mapping");
        let window = self.window(selected);

        // 1. The selected incarnation is still live: a missing source is a
        //    broken invariant, never a rerun.
        assert_eq!(
            self.verify(window),
            Verdict::Fatal(ABSENT_SOURCE_LIVE_MAPPING)
        );
        let owner = self.owner();
        assert_eq!(
            self.answer(owner, window),
            Answer::Fatal(ABSENT_SOURCE_LIVE_MAPPING),
            "the parking adapter fails a live selection too"
        );
        assert_eq!(
            self.incarnation(),
            Some(selected),
            "the verdict changed no state"
        );

        // 2. A sibling thread holds the root, then unmaps: the first probe is
        //    "not now", and the rerun after the holder's release is `Raced`.
        std::thread::scope(|scope| {
            // Both channels live inside the scope: a failed assertion drops
            // `go_tx`, so the sibling's `recv` ends instead of hanging the join.
            let (held_tx, held_rx) = mpsc::channel();
            let (go_tx, go_rx) = mpsc::channel::<()>();
            let sibling = scope.spawn(move || {
                let nodes = self.nodes();
                let mut root = RootReleaseVenue::new(self.table, self.release)
                    .unwrap()
                    .lock_resolved(self.index(), self.mm, &nodes, &NoRootWait)
                    .unwrap();
                held_tx.send(()).unwrap();
                if go_rx.recv().is_ok() {
                    Self::unmap(&mut root);
                }
            });
            held_rx.recv().unwrap();
            assert_eq!(self.verify(window), RESERVATIONS);
            // The parking adapter turns the held root into a wait on the
            // MM's `Reservations` release, at the revision observed before
            // its probe: "not now", never an errno or a fatal.
            let observed = self.reservations_revision(owner);
            assert_eq!(
                self.answer(owner, window),
                Answer::Wait {
                    cause: PortalWaitCause::Reservations,
                    revision: observed,
                }
            );
            go_tx.send(()).unwrap();
            sibling.join().unwrap();
            // The holder's release moved the revision the member parked on,
            // so the ring wakes and reruns it once.
            assert!(
                self.reservations_revision(owner) > observed,
                "the root holder's release must wake the parked member"
            );
        });
        assert_eq!(self.verify(window), Verdict::Raced);
        // Busy once, then success: the rerun answers `Rerun`.
        assert_eq!(self.answer(owner, window), Answer::Rerun);

        // 3. A sibling maps a new incarnation over the page: the old
        //    selection still raced.
        let replacement = {
            let nodes = self.nodes();
            let mut root = RootReleaseVenue::new(self.table, self.release)
                .unwrap()
                .lock_resolved(self.index(), self.mm, &nodes, &NoRootWait)
                .unwrap();
            root.insert_opaque(
                ReservationRange::new(VA, VA + 0x4000).unwrap(),
                ReservationProtection::READ_WRITE,
                ReservationNodeFlags::ANONYMOUS_PRIVATE,
            )
            .unwrap();
            root.node(FAULT).unwrap().1
        };
        assert_ne!(replacement, selected);
        assert_eq!(self.verify(window), Verdict::Raced);
        // ...while a selection of the replacement itself is still live.
        assert_eq!(
            self.verify(self.window(replacement)),
            Verdict::Fatal(ABSENT_SOURCE_LIVE_MAPPING)
        );

        // 4. An MM the zone does not know is refused, never `Raced`.
        let mut foreign = self.window(replacement);
        foreign.operation.mm = ReservationMm::new(0x7fff_0000_0000_0077).unwrap();
        assert_eq!(self.verify(foreign), Verdict::Fatal(ABSENT_SOURCE_ROOT));

        // 5. The parking adapter refuses an owner that is not the window's
        //    MM, or a stale incarnation of it, and changes nothing.
        let raced = self.window(selected);
        assert_eq!(
            self.answer(owner, foreign),
            Answer::Fatal(ABSENT_SOURCE_ROOT)
        );
        let peer = Venue {
            table: self.table,
            release: self.release,
            region: self.region,
            mm: self.other,
            other: self.mm,
        }
        .owner();
        assert_eq!(
            self.answer(peer, raced),
            Answer::Fatal(ABSENT_SOURCE_ROOT),
            "an admitted owner of another MM cannot answer this window"
        );
        // SAFETY: deliberately stale identity; the adapter must refuse it.
        let stale = unsafe {
            El1MmHandle::from_admitted_owner(
                owner.carrier(),
                owner.mm(),
                owner.incarnation().checked_add(1).unwrap(),
            )
        };
        assert_eq!(self.answer(stale, raced), Answer::Fatal(ABSENT_SOURCE_ROOT));
        assert_eq!(
            self.incarnation(),
            Some(replacement),
            "refusals change no state"
        );
        assert_eq!(self.answer(owner, raced), Answer::Rerun);
    }
}

/// AArch64: the EL1 table and zone HVF's native-service supply reads.
#[test]
fn arm_absent_file_source_races_a_sibling_unmap_and_fails_while_live() {
    let mut region = Region::new();
    region.add_bank();
    let mm = admit_notified(&region, 77, ROOT, 4, 0);
    let other = admit_notified(&region, 78, ROOT + 0x10_0000, 4, 0);
    let access =
        crate::sched::object_wait::space_access(region.zone(), carrick_sched_core::SlotId::new(0));
    Venue {
        table: region.table(),
        release: access.venue().unwrap(),
        region: &region,
        mm,
        other,
    }
    .race();
}

/// x86 CPL0: the compact table and zone KVM's native-service supply reads.
#[test]
fn x86_absent_file_source_races_a_sibling_unmap_and_fails_while_live() {
    let mut region = Region::new();
    region.add_bank();
    let mm = admit_notified_x86(&region, 77, ROOT, 4, 0);
    let other = admit_notified_x86(&region, 78, ROOT + 0x10_0000, 4, 0);
    let access = carrick_core::wait::space_access(
        x86_zone(&region),
        carrick_sched_core::SlotId::new(0),
        deliver_x86,
    );
    Venue {
        table: x86_roots(&region),
        release: access.venue().unwrap(),
        region: &region,
        mm,
        other,
    }
    .race();
}

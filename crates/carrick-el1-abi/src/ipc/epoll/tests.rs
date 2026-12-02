//! VM-free binding of contract `kernel.el1.epoll-zone` for the shared
//! record: Linux epoll semantics (`man 7 epoll`) of zone items, the
//! one-owner identity of an item, and the structural rule that a member's
//! publication reaches an epoll's host subscribers only through the epoll.
#![allow(clippy::unwrap_used, clippy::panic, clippy::expect_used)]

extern crate std;

use super::super::tests::RegionBacking;
use super::*;
use std::boxed::Box;
use std::vec::Vec;

struct Spin;
impl LockWait for Spin {
    fn wait(&self, _attempt: u32) -> bool {
        core::hint::spin_loop();
        true
    }
}

static IDENTITY: AtomicU64 = AtomicU64::new(0x9_0000);

/// A region over its own backing; views must not outlive it.
struct Region {
    region: &'static IpcRegion<'static>,
    _backing: RegionBacking,
}

fn region() -> Region {
    let backing = RegionBacking::new(1 << 20);
    let identity = IDENTITY.fetch_add(1, Ordering::Relaxed);
    // SAFETY: `Region` owns the backing and drops it after the view.
    let region = unsafe { backing.initialize(identity, IpcLimits::ZONE) };
    Region {
        region: Box::leak(Box::new(region)),
        _backing: backing,
    }
}

/// A backed pipe (ring from a fresh ring-area extent).
fn pipe(r: &IpcRegion<'_>, _offset: u64) -> IpcObjectHandle {
    let object = r.create_pipe(65536, &Spin).unwrap();
    let mut storage = r
        .provision_pipe_storage(16 * IPC_PIPE_PAGE_SIZE as u64, 16, &Spin)
        .unwrap();
    let mut guard = r.lock(object, &Spin).unwrap();
    assert!(guard.provide_pipe_storage(&mut storage).unwrap());
    object
}

fn eventfd_write(r: &IpcRegion<'_>, object: IpcObjectHandle, value: u64) -> IpcWake {
    let mut guard = r.lock(object, &Spin).unwrap();
    let step = guard.eventfd().unwrap().try_write(value);
    step.result.unwrap();
    guard.publish(step.wake)
}

fn eventfd_read(r: &IpcRegion<'_>, object: IpcObjectHandle) -> IpcWake {
    let mut guard = r.lock(object, &Spin).unwrap();
    let step = guard.eventfd().unwrap().try_read();
    step.result.unwrap();
    guard.publish(step.wake)
}

fn pipe_write(r: &IpcRegion<'_>, object: IpcObjectHandle, bytes: &[u8]) -> IpcWake {
    let mut guard = r.lock(object, &Spin).unwrap();
    let step = guard.pipe().unwrap().try_write(bytes);
    step.result.unwrap();
    guard.publish(step.wake)
}

fn pipe_read(r: &IpcRegion<'_>, object: IpcObjectHandle, len: usize) -> IpcWake {
    let mut guard = r.lock(object, &Spin).unwrap();
    let mut buf = std::vec![0u8; len];
    let step = guard.pipe().unwrap().try_read(&mut buf);
    step.result.unwrap();
    guard.publish(step.wake)
}

fn harvest(r: &IpcRegion<'_>, epoll: IpcObjectHandle, max: usize) -> Vec<EpollReport> {
    let mut out = std::vec![EpollReport::default(); max];
    let mut taken = std::vec![EpollItemRef::default(); max];
    let h = r.epoll_harvest(epoll, &mut out, &mut taken, &Spin).unwrap();
    out.truncate(h.reported);
    out
}

fn add(
    r: &IpcRegion<'_>,
    epoll: IpcObjectHandle,
    member: IpcObjectHandle,
    kind: EpollMember,
    fd: i32,
    events: u32,
) -> Option<IpcWake> {
    r.epoll_add(
        epoll,
        member,
        kind,
        fd,
        0x1000 + fd as u64,
        events,
        carrick_syscall_abi::EpollUserData::from_guest(fd as u64),
        &Spin,
    )
    .unwrap()
}

use events::{ERR, ET, HUP, IN, ONESHOT, OUT};

#[test]
fn level_triggered_eventfd_reports_until_drained() {
    let backing = region();
    let r = backing.region;
    let ep = r.create_epoll(&Spin).unwrap();
    let efd = r.create_eventfd(0, EventMode::Counter, &Spin).unwrap();
    assert!(add(r, ep, efd, EpollMember::EventFd, 5, IN).is_none());
    assert!(harvest(r, ep, 4).is_empty());
    let wake = eventfd_write(r, efd, 1);
    assert_eq!(wake.epolls.iter().collect::<Vec<_>>(), std::vec![ep]);
    let first = harvest(r, ep, 4);
    assert_eq!(
        first,
        std::vec![EpollReport {
            events: IN,
            data: carrick_syscall_abi::EpollUserData::from_guest(5),
            set_word: 0
        }]
    );
    assert_eq!(harvest(r, ep, 4), first, "LT stays ready");
    eventfd_read(r, efd);
    assert!(harvest(r, ep, 4).is_empty(), "drained");
}

#[test]
fn edge_triggered_reports_each_arrival_once() {
    let backing = region();
    let r = backing.region;
    let ep = r.create_epoll(&Spin).unwrap();
    let efd = r.create_eventfd(0, EventMode::Counter, &Spin).unwrap();
    add(r, ep, efd, EpollMember::EventFd, 3, IN | ET);
    eventfd_write(r, efd, 1);
    assert_eq!(harvest(r, ep, 4).len(), 1);
    assert!(harvest(r, ep, 4).is_empty(), "no new arrival");
    eventfd_write(r, efd, 1);
    assert_eq!(harvest(r, ep, 4).len(), 1, "a new write is a new edge");
    let read = eventfd_read(r, efd);
    assert!(read.epolls.is_empty(), "a read only changes writability");
    assert!(harvest(r, ep, 4).is_empty());

    let pipe_ep = r.create_epoll(&Spin).unwrap();
    let p = pipe(r, 0);
    add(r, pipe_ep, p, EpollMember::PipeReader, 4, IN | ET);
    pipe_write(r, p, b"ab");
    assert_eq!(harvest(r, pipe_ep, 4).len(), 1);
    pipe_read(r, p, 1);
    assert!(
        harvest(r, pipe_ep, 4).is_empty(),
        "a partial read is no edge"
    );
    pipe_write(r, p, b"c");
    assert_eq!(harvest(r, pipe_ep, 4).len(), 1);
}

#[test]
fn oneshot_disarms_until_modified() {
    let backing = region();
    let r = backing.region;
    let ep = r.create_epoll(&Spin).unwrap();
    let efd = r.create_eventfd(0, EventMode::Counter, &Spin).unwrap();
    add(r, ep, efd, EpollMember::EventFd, 7, IN | ONESHOT);
    eventfd_write(r, efd, 1);
    assert_eq!(harvest(r, ep, 4).len(), 1);
    assert!(harvest(r, ep, 4).is_empty());
    eventfd_write(r, efd, 1);
    assert!(harvest(r, ep, 4).is_empty(), "stays disarmed");
    let wake = r
        .epoll_modify(
            ep,
            7,
            0x1007,
            IN | ONESHOT,
            carrick_syscall_abi::EpollUserData::from_guest(70),
            &Spin,
        )
        .unwrap();
    assert!(wake.is_some(), "a modified ready item is queued and wakes");
    assert_eq!(
        harvest(r, ep, 4),
        std::vec![EpollReport {
            events: IN,
            data: carrick_syscall_abi::EpollUserData::from_guest(70),
            set_word: 0
        }]
    );
    assert!(harvest(r, ep, 4).is_empty());
}

#[test]
fn pipe_close_masks_follow_linux() {
    let backing = region();
    let r = backing.region;
    let ep = r.create_epoll(&Spin).unwrap();
    let p = pipe(r, 0);
    add(r, ep, p, EpollMember::PipeReader, 1, IN | events::RDHUP);
    add(r, ep, p, EpollMember::PipeWriter, 2, OUT);
    pipe_write(r, p, b"xy");
    // Writer releases: reader sees IN|HUP (RDHUP is not a pipe event). The
    // reader item is still queued from the write, so the release pushes
    // nothing new; the harvest reads the level.
    let _wake = {
        let mut guard = r.lock(p, &Spin).unwrap();
        let step = guard.pipe().unwrap().release(End::Writer);
        step.result.unwrap();
        guard.publish(step.wake)
    };
    let reports = harvest(r, ep, 4);
    assert!(reports.contains(&EpollReport {
        events: IN | HUP,
        data: carrick_syscall_abi::EpollUserData::from_guest(1),
        set_word: 0
    }));
}

#[test]
fn harvest_honours_maxevents_order_and_requeues_level_items_after_the_scan() {
    let backing = region();
    let r = backing.region;
    let ep = r.create_epoll(&Spin).unwrap();
    let a = r.create_eventfd(0, EventMode::Counter, &Spin).unwrap();
    let b = r.create_eventfd(0, EventMode::Counter, &Spin).unwrap();
    let c = r.create_eventfd(0, EventMode::Counter, &Spin).unwrap();
    add(r, ep, a, EpollMember::EventFd, 10, IN);
    add(r, ep, b, EpollMember::EventFd, 11, IN);
    add(r, ep, c, EpollMember::EventFd, 12, IN);
    eventfd_write(r, b, 1);
    eventfd_write(r, a, 1);
    eventfd_write(r, c, 1);
    let data = |v: &[EpollReport]| v.iter().map(|e| e.data.raw()).collect::<Vec<_>>();
    // Arrival order, two at a time; the third waits for the next harvest.
    assert_eq!(data(&harvest(r, ep, 2)), std::vec![11, 10]);
    assert_eq!(data(&harvest(r, ep, 2)), std::vec![12, 11]);
    assert_eq!(data(&harvest(r, ep, 8)), std::vec![10, 12, 11]);
}

#[test]
fn items_are_keyed_on_file_and_fd_number() {
    let backing = region();
    let r = backing.region;
    let ep = r.create_epoll(&Spin).unwrap();
    let efd = r.create_eventfd(0, EventMode::Counter, &Spin).unwrap();
    r.epoll_add(
        ep,
        efd,
        EpollMember::EventFd,
        4,
        1,
        IN,
        carrick_syscall_abi::EpollUserData::from_guest(1),
        &Spin,
    )
    .unwrap();
    assert_eq!(
        r.epoll_add(
            ep,
            efd,
            EpollMember::EventFd,
            4,
            1,
            IN,
            carrick_syscall_abi::EpollUserData::from_guest(1),
            &Spin
        ),
        Err(EpollCtlError::Exists)
    );
    // The same number naming another open file is another item.
    let other = r.create_eventfd(0, EventMode::Counter, &Spin).unwrap();
    assert!(
        r.epoll_add(
            ep,
            other,
            EpollMember::EventFd,
            4,
            2,
            IN,
            carrick_syscall_abi::EpollUserData::from_guest(2),
            &Spin
        )
        .is_ok()
    );
    assert_eq!(
        r.epoll_modify(
            ep,
            4,
            3,
            IN,
            carrick_syscall_abi::EpollUserData::from_guest(0),
            &Spin
        ),
        Err(EpollCtlError::NotFound)
    );
    assert_eq!(
        r.epoll_delete(ep, 4, 3, &Spin),
        Err(EpollCtlError::NotFound)
    );
    r.epoll_delete(ep, 4, 1, &Spin).unwrap();
    eventfd_write(r, efd, 1);
    eventfd_write(r, other, 1);
    assert_eq!(
        harvest(r, ep, 4),
        std::vec![EpollReport {
            events: IN,
            data: carrick_syscall_abi::EpollUserData::from_guest(2),
            set_word: 0
        }]
    );
}

#[test]
fn closing_the_last_descriptor_of_a_file_removes_its_items() {
    let backing = region();
    let r = backing.region;
    let ep1 = r.create_epoll(&Spin).unwrap();
    let ep2 = r.create_epoll(&Spin).unwrap();
    let efd = r.create_eventfd(0, EventMode::Counter, &Spin).unwrap();
    r.epoll_add(
        ep1,
        efd,
        EpollMember::EventFd,
        4,
        9,
        IN,
        carrick_syscall_abi::EpollUserData::from_guest(1),
        &Spin,
    )
    .unwrap();
    r.epoll_add(
        ep2,
        efd,
        EpollMember::EventFd,
        6,
        9,
        IN,
        carrick_syscall_abi::EpollUserData::from_guest(2),
        &Spin,
    )
    .unwrap();
    eventfd_write(r, efd, 1);
    assert_eq!(r.epoll_detach_file(efd, 9, &Spin).unwrap(), 2);
    assert!(harvest(r, ep1, 4).is_empty());
    assert!(harvest(r, ep2, 4).is_empty());
    assert!(eventfd_write(r, efd, 1).epolls.is_empty());
    // The fd number is free for a new item.
    assert!(
        r.epoll_add(
            ep1,
            efd,
            EpollMember::EventFd,
            4,
            10,
            IN,
            carrick_syscall_abi::EpollUserData::from_guest(3),
            &Spin
        )
        .is_ok()
    );
}

#[test]
fn destroying_an_epoll_unlinks_members_and_frees_items() {
    let backing = region();
    let r = backing.region;
    let free_before = (0..IPC_EPOLL_ITEMS)
        .filter(|&i| r.epoll_item_at(i).unwrap().live.load(Ordering::Relaxed) == 0)
        .count();
    let ep = r.create_epoll(&Spin).unwrap();
    let efd = r.create_eventfd(0, EventMode::Counter, &Spin).unwrap();
    let p = pipe(r, 0);
    add(r, ep, efd, EpollMember::EventFd, 4, IN);
    add(r, ep, p, EpollMember::PipeReader, 5, IN);
    eventfd_write(r, efd, 1);
    assert!(matches!(
        r.release_backing(IpcBacking::Epoll { object: ep }.encode(), &Spin),
        Ok(IpcReleased::Epoll)
    ));
    assert!(eventfd_write(r, efd, 1).epolls.is_empty());
    assert!(pipe_write(r, p, b"z").epolls.is_empty());
    let free_after = (0..IPC_EPOLL_ITEMS)
        .filter(|&i| r.epoll_item_at(i).unwrap().live.load(Ordering::Relaxed) == 0)
        .count();
    assert_eq!(free_before, free_after);
    assert_eq!(r.lock(ep, &Spin).err(), Some(IpcError::Stale));
}

#[test]
fn freeing_a_member_detaches_items_the_host_did_not() {
    let backing = region();
    let r = backing.region;
    let ep = r.create_epoll(&Spin).unwrap();
    let efd = r.create_eventfd(0, EventMode::Counter, &Spin).unwrap();
    add(r, ep, efd, EpollMember::EventFd, 4, IN);
    eventfd_write(r, efd, 1);
    assert!(matches!(
        r.release_backing(IpcBacking::EventFd { object: efd }.encode(), &Spin),
        Ok(IpcReleased::Object { freed: true, .. })
    ));
    assert!(harvest(r, ep, 4).is_empty());
    assert_eq!(
        r.epoll_delete(ep, 4, 0x1004, &Spin),
        Err(EpollCtlError::NotFound)
    );
}

#[test]
fn a_member_carries_a_bounded_number_of_zone_items() {
    let backing = region();
    let r = backing.region;
    let efd = r.create_eventfd(0, EventMode::Counter, &Spin).unwrap();
    for fd in 0..MAX_MEMBER_ITEMS as i32 {
        let ep = r.create_epoll(&Spin).unwrap();
        add(r, ep, efd, EpollMember::EventFd, fd, IN);
    }
    let ep = r.create_epoll(&Spin).unwrap();
    assert_eq!(
        r.epoll_add(
            ep,
            efd,
            EpollMember::EventFd,
            9,
            9,
            IN,
            carrick_syscall_abi::EpollUserData::from_guest(0),
            &Spin
        ),
        Err(EpollCtlError::HostHalf(HostHalfReason::MemberFanOut))
    );
    assert_eq!(
        r.epoll_add(
            ep,
            efd,
            EpollMember::EventFd,
            9,
            9,
            IN | events::EXCLUSIVE,
            carrick_syscall_abi::EpollUserData::ZERO,
            &Spin
        ),
        Err(EpollCtlError::HostHalf(HostHalfReason::Exclusive))
    );
}

/// Structural: a member's publication owes the host a wake only when the
/// epoll it reaches has a host subscriber (a host-side waiter); a member
/// watched only by a zone epoll owes nothing.
#[test]
fn a_member_owes_the_host_only_through_an_epoll_with_a_host_waiter() {
    let backing = region();
    let r = backing.region;
    let ep = r.create_epoll(&Spin).unwrap();
    let efd = r.create_eventfd(0, EventMode::Counter, &Spin).unwrap();
    add(r, ep, efd, EpollMember::EventFd, 4, IN);
    let wake = eventfd_write(r, efd, 1);
    assert!(!wake.host_owed, "no host waiter anywhere");
    assert!(!r.take_host_wake(ep));
    harvest(r, ep, 4);
    eventfd_read(r, efd);
    harvest(r, ep, 4);
    r.subscribe_host(ep, &Spin).unwrap();
    let wake = eventfd_write(r, efd, 1);
    assert!(wake.host_owed, "the epoll has a host waiter");
    assert!(r.take_host_wake(ep));
    assert!(!r.take_host_wake(efd), "the member itself owes nothing");
    r.unsubscribe_host(ep, &Spin).unwrap();
}

#[test]
fn restore_requeues_and_rearms_an_undelivered_harvest() {
    let backing = region();
    let r = backing.region;
    let ep = r.create_epoll(&Spin).unwrap();
    let efd = r.create_eventfd(0, EventMode::Counter, &Spin).unwrap();
    add(r, ep, efd, EpollMember::EventFd, 4, IN | ONESHOT);
    eventfd_write(r, efd, 1);
    let mut out = [EpollReport::default(); 2];
    let mut taken = [EpollItemRef::default(); 2];
    let h = r.epoll_harvest(ep, &mut out, &mut taken, &Spin).unwrap();
    assert_eq!(h.reported, 1);
    r.epoll_restore(ep, &taken[..1], &Spin).unwrap();
    assert_eq!(harvest(r, ep, 2).len(), 1, "the failed copy is redelivered");
}

#[test]
fn ready_count_requires_shared_zone_only_proof() {
    let backing = region();
    let r = backing.region;
    let ep = r.create_epoll(&Spin).unwrap();
    let efd = r.create_eventfd(0, EventMode::Counter, &Spin).unwrap();
    add(r, ep, efd, EpollMember::EventFd, 4, IN | ONESHOT);
    eventfd_write(r, efd, 1);
    assert_eq!(
        r.epoll_zone_only_ready_count(ep, 4, &Spin)
            .unwrap()
            .unwrap()
            .records(),
        1
    );
    r.epoll_set_host_items(ep, 1, &Spin).unwrap();
    assert!(
        r.epoll_zone_only_ready_count(ep, 4, &Spin)
            .unwrap()
            .is_none()
    );
    assert!(r.epoll_ready_probe(ep, &Spin).unwrap());
    r.epoll_set_host_items(ep, 0, &Spin).unwrap();
    assert_eq!(
        r.epoll_zone_only_ready_count(ep, 4, &Spin)
            .unwrap()
            .unwrap()
            .records(),
        1
    );
    assert_eq!(harvest(r, ep, 4).len(), 1);
}

#[test]
fn bounded_ready_count_preserves_edges_and_oneshots() {
    for mode in [ET, ONESHOT] {
        let backing = region();
        let r = backing.region;
        let ep = r.create_epoll(&Spin).unwrap();
        assert_eq!(r.epoll_ready_count(ep, 32, &Spin).unwrap(), 0);
        for fd in 4..39 {
            let efd = r.create_eventfd(0, EventMode::Counter, &Spin).unwrap();
            add(r, ep, efd, EpollMember::EventFd, fd, IN | mode);
            eventfd_write(r, efd, 1);
        }
        // A stale level stays queued until harvest, but is not reportable.
        let stale = r.create_eventfd(0, EventMode::Counter, &Spin).unwrap();
        add(r, ep, stale, EpollMember::EventFd, 40, IN | mode);
        eventfd_write(r, stale, 1);
        eventfd_read(r, stale);
        assert_eq!(r.epoll_ready_count(ep, 0, &Spin).unwrap(), 0);
        assert_eq!(r.epoll_ready_count(ep, 1, &Spin).unwrap(), 1);
        assert_eq!(r.epoll_ready_count(ep, 33, &Spin).unwrap(), 33);
        assert_eq!(r.epoll_ready_count(ep, usize::MAX, &Spin).unwrap(), 35);
        assert_eq!(r.epoll_ready_count(ep, usize::MAX, &Spin).unwrap(), 35);
        let delivered = harvest(r, ep, 40);
        assert_eq!(
            delivered
                .iter()
                .map(|report| report.data.raw())
                .collect::<Vec<_>>(),
            (4..39).collect::<Vec<_>>()
        );
        assert_eq!(r.epoll_ready_count(ep, 40, &Spin).unwrap(), 0);
        assert!(!r.epoll_ready_probe(ep, &Spin).unwrap());
    }
}

/// A scan releases the epoll lock between batches. Reusing its last item
/// must not replace the cursor's link with the new registration's empty link.
#[test]
fn ready_count_survives_cursor_replacement_between_batches() {
    use std::sync::mpsc;
    use std::time::Duration;

    struct PausedScan {
        entered: mpsc::SyncSender<()>,
        resume: mpsc::Receiver<()>,
        paused: AtomicU32,
    }
    impl LockWait for PausedScan {
        fn wait(&self, _attempt: u32) -> bool {
            if self.paused.swap(1, Ordering::Relaxed) == 0 {
                self.entered.send(()).unwrap();
                self.resume.recv_timeout(Duration::from_secs(5)).unwrap();
            }
            core::hint::spin_loop();
            true
        }
    }

    // Exercise the bounded count and the old boolean probe through the same
    // shared scan. Neither may consume the continuously ready tail edge.
    for probe in [false, true] {
        let backing = region();
        let r = backing.region;
        let ep = r.create_epoll(&Spin).unwrap();
        let mut stale = Vec::new();
        for fd in 1..=32 {
            let member = r.create_eventfd(0, EventMode::Counter, &Spin).unwrap();
            add(r, ep, member, EpollMember::EventFd, fd, IN | ET);
            eventfd_write(r, member, 1);
            eventfd_read(r, member);
            stale.push(member);
        }
        let tail = r.create_eventfd(0, EventMode::Counter, &Spin).unwrap();
        add(r, ep, tail, EpollMember::EventFd, 33, IN | ET);
        eventfd_write(r, tail, 1);
        let cursor = {
            let mut guard = r.lock_epoll(ep, &Spin).unwrap();
            r.item_ref(guard.find_item(32, 0x1020).unwrap()).unwrap()
        };
        let held = r.lock(stale[0], &Spin).unwrap();
        let (entered_tx, entered_rx) = mpsc::sync_channel(1);
        let (resume_tx, resume_rx) = mpsc::sync_channel(1);
        let scan = std::thread::spawn(move || {
            let wait = PausedScan {
                entered: entered_tx,
                resume: resume_rx,
                paused: AtomicU32::new(0),
            };
            if probe {
                usize::from(r.epoll_ready_probe(ep, &wait).unwrap())
            } else {
                r.epoll_ready_count(ep, 33, &wait).unwrap()
            }
        });
        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        r.epoll_delete(ep, 32, 0x1020, &Spin).unwrap();
        add(r, ep, stale[31], EpollMember::EventFd, 32, IN | ET);
        let replacement = {
            let mut guard = r.lock_epoll(ep, &Spin).unwrap();
            r.item_ref(guard.find_item(32, 0x1020).unwrap()).unwrap()
        };
        assert_eq!(cursor.number, replacement.number, "fixture reuses storage");
        assert_ne!(cursor.generation, replacement.generation);
        drop(held);
        resume_tx.send(()).unwrap();
        let count = scan.join().unwrap();
        let reports = harvest(r, ep, 33);
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].data.raw(), 33);
        assert_eq!(count, 1, "the continuously ready tail must be counted");
        assert!(
            harvest(r, ep, 33).is_empty(),
            "the ET edge was delivered once"
        );
    }
}

#[test]
fn ready_probe_does_not_consume() {
    let backing = region();
    let r = backing.region;
    let ep = r.create_epoll(&Spin).unwrap();
    let efd = r.create_eventfd(0, EventMode::Counter, &Spin).unwrap();
    add(r, ep, efd, EpollMember::EventFd, 4, IN | ET);
    assert!(!r.epoll_ready_probe(ep, &Spin).unwrap());
    eventfd_write(r, efd, 1);
    assert!(r.epoll_ready_probe(ep, &Spin).unwrap());
    assert!(r.epoll_ready_probe(ep, &Spin).unwrap());
    assert_eq!(harvest(r, ep, 4).len(), 1);
    assert!(!r.epoll_ready_probe(ep, &Spin).unwrap());
}

#[test]
fn host_half_count_is_reported_by_harvest() {
    let backing = region();
    let r = backing.region;
    let ep = r.create_epoll(&Spin).unwrap();
    r.epoll_set_host_items(ep, 1, &Spin).unwrap();
    assert_eq!(r.epoll_host_items(ep, &Spin).unwrap(), 1);
    let mut out = [EpollReport::default(); 1];
    let mut taken = [EpollItemRef::default(); 1];
    assert_eq!(
        r.epoll_harvest(ep, &mut out, &mut taken, &Spin)
            .unwrap()
            .host_items,
        1
    );
    r.epoll_set_host_items(ep, 0, &Spin).unwrap();
    let _ = (ERR, OUT);
}

/// One harvest reports an item at most once, even when a member
/// publication queues it again in the middle of the scan.
#[test]
fn a_harvest_reports_an_item_once_when_republished_mid_scan() {
    let backing = region();
    let r = backing.region;
    let ep = r.create_epoll(&Spin).unwrap();
    let efd = r.create_eventfd(0, EventMode::Counter, &Spin).unwrap();
    add(r, ep, efd, EpollMember::EventFd, 4, IN | ET);
    eventfd_write(r, efd, 1);
    // Pop it as a harvest would, then let a publication queue it again
    // before the same harvest pops once more.
    let mut out = [EpollReport::default(); 4];
    let mut taken = [EpollItemRef::default(); 4];
    assert_eq!(
        r.epoll_harvest(ep, &mut out[..1], &mut taken[..1], &Spin)
            .unwrap()
            .reported,
        1
    );
    eventfd_write(r, efd, 1);
    // A fresh harvest is a new scan: the new edge is reported once.
    assert_eq!(harvest(r, ep, 4).len(), 1);
    assert!(harvest(r, ep, 4).is_empty());
}

/// Lock order: a harvest never holds the epoll and a member lock together.
/// A member lock the EL1 policy cannot take refuses the harvest with the
/// epoll lock already released, and the popped item is not lost.
#[test]
fn a_refused_member_lock_releases_the_epoll_and_keeps_the_item() {
    let backing = region();
    let r = backing.region;
    let ep = r.create_epoll(&Spin).unwrap();
    let efd = r.create_eventfd(0, EventMode::Counter, &Spin).unwrap();
    add(r, ep, efd, EpollMember::EventFd, 4, IN | ET);
    eventfd_write(r, efd, 1);
    let held = r.lock(efd, &Spin).unwrap();
    let mut out = [EpollReport::default(); 2];
    let mut taken = [EpollItemRef::default(); 2];
    let el1 = carrick_fd_core::BoundedSpin(16);
    assert_eq!(
        r.epoll_harvest(ep, &mut out, &mut taken, &el1),
        Err(IpcError::Contended)
    );
    assert_eq!(r.lock_holder(ep), None, "the epoll lock is free");
    drop(held);
    assert_eq!(harvest(r, ep, 2).len(), 1, "the edge survived the refusal");
}

#[test]
fn epoll_user_data_and_transient_set_word_are_isolated_across_arbitrary_u64_tokens() {
    let mut tokens = std::vec![
        0u64,
        1u64,
        (0x0000_7fff_1234_5678u64 << 16) | 0xbeef,
        0x8000_0000_0000_0001u64,
        u64::MAX,
    ];
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    for _ in 0..32 {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        tokens.push(z ^ (z >> 31));
    }
    let backing = region();
    let r = backing.region;
    let ep = r.create_epoll(&Spin).unwrap();
    let efd = r.create_eventfd(1, EventMode::Counter, &Spin).unwrap();
    for (idx, &token) in tokens.iter().enumerate() {
        let data = carrick_syscall_abi::EpollUserData::from_guest(token);
        if idx == 0 {
            r.epoll_add(ep, efd, EpollMember::EventFd, 4, 0x10, IN, data, &Spin)
                .unwrap();
        } else {
            r.epoll_modify(ep, 4, 0x10, IN, data, &Spin).unwrap();
        }
        let reports = harvest(r, ep, 2);
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].data.raw(), token);
        assert_eq!(reports[0].set_word, 0);
    }

    // Transient readiness-set epoll uses set_word and keeps data == ZERO.
    let transient = r.create_transient_epoll(&Spin).unwrap();
    assert_eq!(
        r.transient_epoll(ep),
        None,
        "guest epoll must not be accepted as transient"
    );
    r.epoll_add_set_item(
        transient,
        efd,
        EpollMember::EventFd,
        5,
        0x11,
        IN,
        0x0001_0000_0005,
        &Spin,
    )
    .unwrap();
    r.epoll_update_data(transient, &Spin, |word| word | (1u64 << 48))
        .unwrap();
    let set_reports = harvest(r, transient.object(), 2);
    assert_eq!(set_reports.len(), 1);
    assert_eq!(
        set_reports[0].data,
        carrick_syscall_abi::EpollUserData::ZERO
    );
    assert_eq!(set_reports[0].set_word, (1u64 << 48) | 0x0001_0000_0005);
}

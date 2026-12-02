//! Emulated Linux event polling backed by Darwin `kqueue` (`epoll_create1`,
//! `epoll_ctl`, `epoll_pwait`, `epoll_pwait2`).
//!
//! Maps Linux edge-triggered and level-triggered events, one-shot
//! disarming, EPOLLEXCLUSIVE, and EPOLLWAKEUP to kqueue filters, and
//! coordinates with the in-memory wake registry for synthetic
//! events.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use carrick_abi::{
    LINUX_EBADF, LINUX_EEXIST, LINUX_EINVAL, LINUX_ENOENT, LINUX_EPERM, LINUX_EPOLL_CLOEXEC,
    LINUX_EPOLL_CTL_ADD, LINUX_EPOLL_CTL_DEL, LINUX_EPOLL_CTL_MOD, LINUX_EPOLLERR, LINUX_EPOLLET,
    LINUX_EPOLLHUP, LINUX_EPOLLIN, LINUX_EPOLLONESHOT, LINUX_EPOLLOUT, LINUX_EPOLLPRI,
    LINUX_EPOLLRDHUP, LinuxEpollEvent, LinuxEpollEvents, LinuxTimespec,
};

use super::support::*;
use super::*;
use crate::dispatch::copyout::{self, PreparedArrayOut};
use crate::dispatch::{
    CurrentMmMemory, DispatchError, DispatchOutcome, Fd, FdWaitCompletion, GuestPtr, HostFd,
    OpenDescription, OpenFile, SyscallCtx, SyscallRequest,
};

mod write_rearm;
pub(in crate::dispatch) use write_rearm::{IoRearm, WriteRearm};

#[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "netbsd"))]
const EPOLL_REBIND_REASON_IO_REARM: u32 = 1;
#[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "netbsd"))]
const EPOLL_REBIND_REASON_CLOSE_DETACH: u32 = 2;

#[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "netbsd"))]
const EPOLL_REBIND_REASON_WAIT_SAMPLE: u32 = 3;
#[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "netbsd"))]
const EPOLL_REBIND_REASON_CTL_DEL: u32 = 4;

/// A new epoll description: its kqueue (host-half readiness and the user
/// wake), its wait queue (parent epolls and poll waiters), and, with an IPC
/// authority, its zone record (contract `kernel.el1.epoll-zone`). The wait
/// queue subscribes the zone record while anyone is enrolled on it, so a
/// zone member's change reaches a host-side watcher, and only then.
fn new_epoll_description(
    wake_registry: crate::dispatch::EpollWakeRegistry,
    owner: Option<Arc<crate::el1_ipc::HostIpc>>,
) -> Result<OpenDescription, carrick_abi::LinuxErrno> {
    // A refusal (the `CARRICK_EL1_EPOLL=0` hatch, no IPC authority, full
    // stores) keeps every item in the host half; EL1 forwards its waits.
    let object = super::epoll_zone::admit(owner);
    epoll_description_with(
        wake_registry,
        object.ok(),
        |owner, object, kqueue, queue| {
            super::epoll_zone::ZoneEpoll::create(owner, object, kqueue, queue).ok()
        },
    )
}

/// The host half of a ring-created epoll (#1671): a description over the
/// record the ring built, holding the ring's OFD through `lifetime`.
fn adopted_epoll_description(
    wake_registry: crate::dispatch::EpollWakeRegistry,
    owner: Arc<crate::el1_ipc::HostIpc>,
    object: carrick_el1_abi::ipc::IpcObjectHandle,
    lifetime: crate::el1_ipc::HostDescription,
) -> Result<OpenDescription, carrick_abi::LinuxErrno> {
    let mut lifetime = Some(lifetime);
    epoll_description_with(
        wake_registry,
        Some((owner, object)),
        |owner, object, kqueue, queue| {
            let lifetime = lifetime.take()?;
            Some(super::epoll_zone::ZoneEpoll::adopt(
                owner, object, lifetime, kqueue, queue,
            ))
        },
    )
}

/// An epoll description over `record` (none: every item in the host half),
/// whose zone half `bind` builds from the description's wake channels.
fn epoll_description_with(
    wake_registry: crate::dispatch::EpollWakeRegistry,
    record: Option<(
        Arc<crate::el1_ipc::HostIpc>,
        carrick_el1_abi::ipc::IpcObjectHandle,
    )>,
    bind: impl FnOnce(
        &Arc<crate::el1_ipc::HostIpc>,
        carrick_el1_abi::ipc::IpcObjectHandle,
        std::sync::Weak<crate::dispatch::EpollKqueue>,
        std::sync::Weak<crate::kernel::WaitQueue>,
    ) -> Option<Arc<super::epoll_zone::ZoneEpoll>>,
) -> Result<OpenDescription, carrick_abi::LinuxErrno> {
    // The readiness backend is an EventMultiplexer: kqueue-backed on macOS,
    // epoll-backed on Linux. The user-wake channel `register_user(0)` is the
    // in-memory wake: `wake_parked` triggers it when an in-memory member's
    // readiness changes or an interest is re-armed, so a thread blocked on
    // this instance's poll_fd re-checks.
    let mut mux =
        crate::event_mux::make_event_multiplexer().map_err(|_| crate::linux_abi::LINUX_EMFILE)?;
    let _ = mux.register_user(0);
    let kqueue = Arc::new(crate::dispatch::EpollKqueue::new(mux, wake_registry));
    let wait_queue = Arc::new(match &record {
        Some((owner, object)) => crate::kernel::WaitQueue::with_subscription(
            super::epoll_zone::ZoneEpoll::queue_subscription(Arc::clone(owner), *object),
        ),
        None => crate::kernel::WaitQueue::new(),
    });
    let zone = record.and_then(|(owner, object)| {
        bind(
            &owner,
            object,
            Arc::downgrade(&kqueue),
            Arc::downgrade(&wait_queue),
        )
    });
    Ok(OpenDescription::Epoll {
        interest: HashMap::new(),
        synthetic_interest_count: 0,
        base: OpenDescriptionBase::new(0),
        pending_ready: VecDeque::new(),
        kqueue,
        wait_queue,
        zone,
    })
}

/// The zone half of one `epoll_pwait`: its reports (arrival order), the
/// items taken (restored if the reports cannot be delivered), and the
/// waiter's host subscription, held while the wait blocks.
#[derive(::core::default::Default)]
struct ZoneTake {
    events: Vec<LinuxEpollEvent>,
    taken: Vec<carrick_el1_abi::ipc::epoll::EpollItemRef>,
    zone: Option<Arc<super::epoll_zone::ZoneEpoll>>,
    /// This call's turn of a mixed set puts the host half first: the host
    /// half gets the whole budget and the zone reports fill what it leaves
    /// (the rest are queued again). Mixed-set calls alternate turns, so a
    /// half that is always ready cannot starve the other.
    host_first: bool,
    /// The call's `maxevents`.
    budget: usize,
}

/// The blocked wait of an epoll with a zone record. The epoll fd itself is
/// the registration: its description wait queue (which subscribes the zone
/// record while anyone is enrolled) is a wake source beside the instance
/// kqueue, and the wait service probes the description's readiness after it
/// enrolls, so a zone member's change between this call's harvest and the
/// enrollment is not lost (probe after enroll). Watched slots force a
/// re-dispatch when a host-half item's slot is replaced, as before.
fn zone_epoll_wait_fds(
    files: &crate::kernel::FileTable,
    epfd: i32,
    kq_fd: i32,
    host_events: carrick_abi::LinuxPollEvents,
    watched_fds: &[i32],
) -> Result<WaitFds, carrick_abi::LinuxErrno> {
    use crate::dispatch::wait_source::{
        HostProxyCoverage, HostWaitTarget, WaitInterest, WaitRegistration, WaitSource, WatchedSlot,
    };
    let number = crate::kernel::FileSlotNumber::for_open_fd(epfd).map_err(|_| LINUX_EBADF)?;
    let slot = files
        .capture_slot_or_stdio_authority(number)
        .ok_or(LINUX_EBADF)?;
    let interest = WaitInterest::new(carrick_abi::LinuxPollEvents::IN).ok_or(LINUX_EINVAL)?;
    let source = WaitSource::Dual {
        host: HostWaitTarget::new(HostFd(kq_fd), host_events),
        interest,
        coverage: HostProxyCoverage::HostPeersOnly,
    };
    let watched = watched_fds
        .iter()
        .filter_map(|fd| crate::kernel::FileSlotNumber::for_open_fd(*fd).ok())
        .filter_map(|number| files.capture_slot_or_stdio_authority(number))
        .map(WatchedSlot::new)
        .collect();
    WaitFds::from_registrations(
        vec![WaitRegistration::new(
            Fd(epfd),
            slot,
            carrick_abi::LinuxPollEvents::IN,
            source,
        )],
        watched,
    )
}

/// Serialize both guest ABI layouts into the already secured destination.
fn write_epoll_events<M: CurrentMmMemory>(
    out: PreparedArrayOut<'_, M>,
    ready: &[LinuxEpollEvent],
    guest_abi: LinuxGuestAbi,
) -> Result<DispatchOutcome, DispatchError> {
    let mut bytes = Vec::new();
    for event in ready {
        match guest_abi {
            LinuxGuestAbi::Aarch64 => bytes.extend_from_slice(&event.encode_aarch64()),
            LinuxGuestAbi::X86_64 => {
                bytes.extend_from_slice(&LinuxX8664EpollEvent::encode_event(*event));
            }
        }
    }
    match out.commit(&bytes) {
        Ok(()) => Ok(DispatchOutcome::returned_len(ready.len())?),
        Err(fault) => Ok(fault.outcome()),
    }
}

/// Write the zone reports, then the host reports, as one `epoll_wait`
/// result. An unwritable buffer reports nothing (`EFAULT`) and queues the
/// zone items again, as Linux re-queues items whose copy failed.
fn deliver_epoll_reports<M: CurrentMmMemory>(
    out: PreparedArrayOut<'_, M>,
    guest_abi: LinuxGuestAbi,
    take: &ZoneTake,
    host: Vec<LinuxEpollEvent>,
) -> Result<DispatchOutcome, DispatchError> {
    let (all, unsent) = if take.host_first {
        // The host half's turn: zone reports fill what it left.
        let room = take
            .budget
            .saturating_sub(host.len())
            .min(take.events.len());
        let mut all = host;
        all.extend_from_slice(&take.events[..room]);
        (all, &take.taken[room..])
    } else {
        let mut all = take.events.clone();
        all.extend(host);
        (all, &take.taken[take.taken.len()..])
    };
    let outcome = write_epoll_events(out, &all, guest_abi)?;
    if let Some(zone) = &take.zone {
        if matches!(outcome, DispatchOutcome::Errno { .. }) {
            zone.restore(&take.taken);
        } else {
            zone.restore(unsent);
        }
    }
    Ok(outcome)
}

fn remove_epoll_interest(
    interest: &mut HashMap<i32, EpollInterest>,
    synthetic_interest_count: &mut usize,
    fd: i32,
) -> Option<EpollInterest> {
    let removed = interest.remove(&fd)?;
    if !removed.host_poll_source {
        *synthetic_interest_count = synthetic_interest_count.saturating_sub(1);
    }
    Some(removed)
}

/// Linux keys an epoll item on the (open file, fd number) pair it was added
/// with (`man 7 epoll`: the item outlives the descriptor and goes away only
/// when the open file description's last reference closes). A slot whose
/// description is not the one `fd` names now belongs to a closed descriptor
/// whose number was reused: MOD and DEL of the new file must not find it.
/// Bare inherited stdio has no table-backed description (`target: None`)
/// and keeps matching by number.
fn epoll_slot_names_current_file(
    slot: &EpollInterest,
    current: &crate::kernel::FileDescription,
) -> bool {
    slot.target
        .as_ref()
        .is_none_or(|target| target.id() == current.id())
}

fn merge_epoll_edge_sample(
    accumulated: &mut (u32, u64),
    edge_bits: u32,
    edge_readiness_count: u64,
) {
    accumulated.0 |= edge_bits;
    // Darwin reports one kqueue record per direction. EVFILT_WRITE's `data`
    // is socket send-buffer capacity (often ~8 MiB), not readable bytes. Do
    // not let that count poison EPOLLET's read-growth baseline when read and
    // write records for one bidirectional socket land in the same batch.
    if edge_bits & LINUX_EPOLLIN != 0 {
        accumulated.1 = accumulated.1.max(edge_readiness_count);
    }
}

/// Linux epoll supplies listener arrival edges, not accept-queue counts.
/// Its host level must not get ahead of the drain and report the same arrival
/// twice. In-zone arrivals retain their own generation-based readiness.
fn listener_level_ready(
    sample: &crate::kernel::objects::ListenerReadinessSample,
    interest: LinuxEpollEvents,
) -> u32 {
    if cfg!(target_os = "linux")
        && interest.contains(LinuxEpollEvents::ET)
        && sample.inzone.is_none_or(|snapshot| snapshot.pending == 0)
    {
        (sample.ready & !LinuxEpollEvents::IN).bits()
    } else {
        sample.ready.bits()
    }
}

#[cfg(any(test, target_os = "macos", target_os = "freebsd", target_os = "netbsd"))]
fn epoll_wait_sample_needs_host_rebind(
    before: u32,
    raw: u32,
    clear_write_backpressure: bool,
) -> bool {
    // BSD edge read filters use native EV_CLEAR, clearing on drain and
    // re-arming in-kernel when new data arrives. Re-adding the filter on read
    // delivery would re-evaluate unread data and spin. Rebind only when the host
    // registration actually changes: write-side ET drops EVFILT_WRITE upon edge
    // delivery (and restores it on cleared backpressure), and terminal edges
    // (HUP/ERR) drop filters.
    let write_edge_delivered = before & LINUX_EPOLLOUT == 0 && raw & LINUX_EPOLLOUT != 0;
    let terminal_edge_delivered = before & (LINUX_EPOLLHUP | LINUX_EPOLLERR) == 0
        && raw & (LINUX_EPOLLHUP | LINUX_EPOLLERR) != 0;
    clear_write_backpressure || write_edge_delivered || terminal_edge_delivered
}

pub(super) fn epoll_io_progress_needs_host_rebind(
    before_ready: u32,
    after_ready: u32,
    before_read_avail: u64,
    after_read_avail: u64,
) -> bool {
    before_ready != after_ready || before_read_avail != after_read_avail
}

fn epoll_ready_sample_is_current(
    sampled_reg_gen: u32,
    sampled_io_gen: u64,
    live_reg_gen: u32,
    live_io_gen: u64,
) -> bool {
    sampled_reg_gen == live_reg_gen && sampled_io_gen == live_io_gen
}

#[cfg(test)]
mod epoll_edge_sample_tests {
    use super::*;

    #[test]
    fn writable_capacity_does_not_poison_read_growth_baseline() {
        let mut accumulated = (LINUX_EPOLLIN, 35);

        merge_epoll_edge_sample(&mut accumulated, LINUX_EPOLLOUT, 8 * 1024 * 1024);

        assert_eq!(accumulated, (LINUX_EPOLLIN | LINUX_EPOLLOUT, 35));
    }

    #[test]
    fn unchanged_masked_edge_stays_disarmed_until_io_progress() {
        // Unchanged read edge: no rebind
        assert!(!epoll_wait_sample_needs_host_rebind(
            LINUX_EPOLLIN,
            LINUX_EPOLLIN,
            false,
        ));
        // Delivered read edge: no rebind (kqueue EV_CLEAR re-arms in-kernel on next edge)
        assert!(!epoll_wait_sample_needs_host_rebind(
            0,
            LINUX_EPOLLIN,
            false,
        ));
        // Delivered write edge: rebinds to drop EVFILT_WRITE
        assert!(epoll_wait_sample_needs_host_rebind(
            0,
            LINUX_EPOLLOUT,
            false,
        ));
        // Unchanged write edge: no rebind
        assert!(!epoll_wait_sample_needs_host_rebind(
            LINUX_EPOLLOUT,
            LINUX_EPOLLOUT,
            false,
        ));
        // Clearing write backpressure: rebinds to restore EVFILT_WRITE
        assert!(epoll_wait_sample_needs_host_rebind(
            LINUX_EPOLLOUT,
            LINUX_EPOLLOUT,
            true,
        ));
        // Terminal HUP edge: rebinds to drop filters
        assert!(epoll_wait_sample_needs_host_rebind(
            0,
            LINUX_EPOLLHUP,
            false,
        ));
        // Terminal ERR edge: rebinds to drop filters
        assert!(epoll_wait_sample_needs_host_rebind(
            0,
            LINUX_EPOLLERR,
            false,
        ));
    }

    #[test]
    fn partial_read_progress_rebinds_the_lower_growth_threshold() {
        assert!(epoll_io_progress_needs_host_rebind(
            LINUX_EPOLLIN,
            LINUX_EPOLLIN,
            8 * 1024 * 1024,
            3 * 1024 * 1024,
        ));
    }

    #[test]
    fn readiness_sample_before_io_cannot_relatch_consumed_edge() {
        assert!(!epoll_ready_sample_is_current(7, 11, 7, 12));
    }
}

struct EpollPwaitWaitArgs {
    open_file: OpenFile,
    epfd: i32,
    events_address: u64,
    guest_abi: LinuxGuestAbi,
    max_events: usize,
    timeout_ms: i32,
    sig_mask: carrick_abi::WaitSigMask,
}

/// One zone-half `epoll_ctl` (contract `kernel.el1.epoll-zone`). `event` is
/// read for ADD and MOD only; `in_host_half` names an ADD whose exact
/// (fd, file) pair the description's host half already holds.
fn zone_epoll_ctl(
    zone: &super::epoll_zone::ZoneEpoll,
    member: &super::epoll_zone::ZoneMember,
    operation: u64,
    fd: i32,
    event: impl FnOnce() -> Result<LinuxEpollEvent, Box<DispatchOutcome>>,
    in_host_half: impl FnOnce() -> bool,
) -> Result<super::epoll_zone::ZoneCtl, Box<DispatchOutcome>> {
    use super::epoll_zone::ZoneCtl;
    Ok(match operation {
        LINUX_EPOLL_CTL_ADD => {
            let event = event()?;
            if in_host_half() {
                ZoneCtl::Exists
            } else {
                zone.add(member, fd, event.events, event.data)
            }
        }
        LINUX_EPOLL_CTL_MOD => {
            let event = event()?;
            zone.modify(fd, member.file_key, event.events, event.data)
        }
        LINUX_EPOLL_CTL_DEL => zone.delete(fd, member.file_key),
        _ => return Err(Box::new(DispatchOutcome::errno(LINUX_EINVAL))),
    })
}

/// The zone record a new epoll description stands on.
enum EpollRecord {
    /// A fresh record from this authority (none: every item in the host half).
    New(Option<Arc<crate::el1_ipc::HostIpc>>),
    /// A ring-created record, held through the ring's own OFD (#1671).
    Adopt {
        owner: Arc<crate::el1_ipc::HostIpc>,
        object: carrick_el1_abi::ipc::IpcObjectHandle,
        lifetime: crate::el1_ipc::HostDescription,
    },
}

impl<'a> NetView<'a> {
    /// An epoll description wired to this file table's in-memory wake
    /// registry, over a new or an adopted zone record.
    fn epoll_description(
        &self,
        record: EpollRecord,
    ) -> Result<OpenDescription, carrick_abi::LinuxErrno> {
        let registry = Arc::clone(self.captured_file_table().epoll_wake_registry());
        match record {
            EpollRecord::New(owner) => new_epoll_description(registry, owner),
            EpollRecord::Adopt {
                owner,
                object,
                lifetime,
            } => adopted_epoll_description(registry, owner, object, lifetime),
        }
    }

    /// The epoll `epfd` names, adopting a ring-created one (#1671).
    ///
    /// A run root's `epoll_create1` is served in ring: its record and OFD
    /// live only in the root's published table, and the host has no
    /// description for the item's host half (`kernel.el1.epoll-zone`). EL1
    /// forwards `epoll_ctl` exactly when a member is host-backed (a socket),
    /// and a wait once the record has host items, so here the host takes
    /// the record: one description over it, holding the ring's OFD.
    ///
    /// Adoption follows the OFD, not the slot. Every copy of the ring epoll
    /// in this table (`dup`, `dup3`, `F_DUPFD`, made in ring before the
    /// first host member) is the same open file description, so the one
    /// host description is installed at each and published as a host-backed
    /// hold: the copies share one host interest map and one wake owner, and
    /// the epoll lives while any of them is open. From then on the root's
    /// calls on any copy (waits, ctl, close, dup) reach that one owner, as
    /// the root's other host-backed fds do (#1410). A copy that still names
    /// the ring OFD (made while an adoption ran) finds the same description
    /// here, by its record.
    ///
    /// A sibling's exact claim on a copy (a host `dup2`/`dup3` onto it, in
    /// flight) is never this call's errno or wait: that claim replaces the
    /// slot itself, so this call orders before it and leaves the slot to
    /// the claim, serving on the record's description.
    fn epoll_open_file(&self, epfd: i32) -> Option<OpenFile> {
        if let Some(open_file) = self.open_file(epfd) {
            return Some(open_file);
        }
        self.captured_file_table()
            .with_epoll_adoption(|adopted| self.adopt_ring_epoll(epfd, adopted))
    }

    /// [`Self::epoll_open_file`]'s adoption, ordered against the table's
    /// other adoptions; `adopted` holds the host descriptions they built.
    fn adopt_ring_epoll(
        &self,
        epfd: i32,
        adopted: &mut Vec<std::sync::Weak<crate::kernel::FileDescription>>,
    ) -> Option<OpenFile> {
        use carrick_el1_abi::ipc::IpcBacking;
        let files = self.captured_file_table();
        // An adoption through another copy installed it here meanwhile.
        if let Some(open_file) = self.open_file(epfd) {
            return Some(open_file);
        }
        let (ring, copies) = files.ipc_ring_epoll_copies(epfd)?;
        let crate::kernel::RingDescription {
            owner,
            held,
            backing: IpcBacking::Epoll { object },
            cloexec,
        } = ring
        else {
            return None;
        };
        let fd_flags = |cloexec: bool| {
            if cloexec {
                crate::linux_abi::LINUX_FD_CLOEXEC
            } else {
                0
            }
        };
        let existing = adopted
            .iter()
            .filter_map(std::sync::Weak::upgrade)
            .find(|description| {
                description
                    .inspect_kind(|open| {
                        matches!(
                            open,
                            OpenDescription::Epoll { zone: Some(zone), .. }
                                if zone.is_record(&owner, object)
                        )
                    })
                    .unwrap_or(false)
            });
        let description = match existing {
            Some(description) => description,
            None => {
                let description = self
                    .epoll_description(EpollRecord::Adopt {
                        owner,
                        object,
                        lifetime: held,
                    })
                    .ok()?;
                let description =
                    crate::dispatch::fd_table::OpenFile::from_open_description_with_common(
                        Arc::new(RwLock::new(description)),
                        Arc::new(crate::kernel::DescriptionCommon::new(0)),
                        fd_flags(cloexec),
                    )
                    .description;
                adopted.push(Arc::downgrade(&description));
                description
            }
        };
        for copy in copies {
            // A refused claim is a sibling's: its commit replaces this slot.
            let Ok(reservation) = files.reserve_exact_target(copy, self.nofile_limit()) else {
                continue;
            };
            // Under the claim, the copy still names this record.
            let Some(ring) = files.ipc_ring_description(copy).filter(|ring| {
                matches!(ring.backing, IpcBacking::Epoll { object: named } if named == object)
            }) else {
                continue;
            };
            // An exact replacement commits the caller's functional reference.
            description.retain_fd_ref();
            let open_file = crate::dispatch::fd_table::OpenFile::new(
                Arc::clone(&description),
                fd_flags(ring.cloexec),
            );
            if reservation.commit(open_file).is_err() {
                description.release_fd_ref();
            }
        }
        self.open_file(epfd).or_else(|| {
            Some(crate::dispatch::fd_table::OpenFile::new(
                description,
                fd_flags(cloexec),
            ))
        })
    }

    /// A ring-created zone member `fd` names in the caller's published
    /// table (a run root's ring pipe end or eventfd, which the host table
    /// does not hold), keyed by its OFD as EL1 keys it (#1671).
    fn ring_zone_member(&self, fd: i32) -> Option<super::epoll_zone::ZoneMember> {
        let ring = self.captured_file_table().ipc_ring_description(fd)?;
        let (object, kind) = carrick_el1_abi::ipc::epoll::EpollMember::of_backing(ring.backing)?;
        let file_key = ring.held.flags().ofd_key()?;
        Some(super::epoll_zone::ZoneMember {
            owner: ring.owner,
            object,
            kind,
            file_key,
        })
    }

    fn fd_is_epollable(&self, fd: i32) -> bool {
        let Some(open_file) = self.open_file(fd) else {
            return false;
        };
        if open_file
            .description
            .concrete_backing::<crate::dispatch::ioring::IoUringBacking>()
            .is_some()
        {
            return true;
        }
        let Some(open) = crate::kernel::FileDescription::inspect(&open_file.description) else {
            return false;
        };
        match &*open {
            OpenDescription::File { .. }
            | OpenDescription::InMemoryFile { .. }
            | OpenDescription::Directory { .. }
            | OpenDescription::SyntheticFile { .. } => false,
            OpenDescription::HostFile { metadata, .. } => {
                matches!(
                    metadata.kind,
                    carrick_vfs::rootfs::RootFsEntryKind::CharDevice
                )
            }
            _ => true,
        }
    }

    pub(super) fn fd_supports_epoll_oob(&self, fd: i32) -> bool {
        let Some(open_file) = self.open_file(fd) else {
            return false;
        };
        match crate::kernel::FileDescription::inspect(&open_file.description).as_deref() {
            Some(OpenDescription::HostSocket { .. }) => true,
            Some(OpenDescription::InMemorySocket { socket, .. }) => {
                (socket.family() == LINUX_AF_INET || socket.family() == LINUX_AF_INET6)
                    && socket.socket_type == carrick_abi::LINUX_SOCK_STREAM
            }
            _ => false,
        }
    }

    pub(super) fn fd_is_listening_socket(&self, fd: i32) -> bool {
        let Some(open_file) = self.open_file(fd) else {
            return false;
        };
        ::std::matches!(
            crate::kernel::FileDescription::inspect(&open_file.description).as_deref(),
            Some(OpenDescription::HostSocket { base, .. } | OpenDescription::InMemorySocket { base, .. }) if base.listening()
        )
    }

    pub(super) fn interest_is_connected_host_socket(&self, slot: &EpollInterest, fd: i32) -> bool {
        let is_host_connected = |desc: &crate::kernel::FileDescription| {
            ::std::matches!(
                crate::kernel::FileDescription::inspect(desc).as_deref(),
                Some(OpenDescription::HostSocket { base, .. }) if !base.listening()
            )
        };
        if let Some(target) = &slot.target {
            is_host_connected(target)
        } else if let Some(open_file) = self.open_file(fd) {
            is_host_connected(&open_file.description)
        } else {
            false
        }
    }

    fn epoll_path_reaches_desc(
        &self,
        current_desc: &Arc<crate::kernel::FileDescription>,
        target_id: crate::kernel::FileDescriptionId,
        depth: usize,
        seen: &mut std::collections::BTreeSet<crate::kernel::FileDescriptionId>,
    ) -> bool {
        if current_desc.id() == target_id || depth >= 5 || !seen.insert(current_desc.id()) {
            return true;
        }
        let Some(children) = current_desc.epoll_targets() else {
            return false;
        };
        // Zone items are leaves one level down, like the host half's
        // non-epoll targets.
        if depth + 1 >= 5 && current_desc.epoll_zone_items() > 0 {
            return true;
        }
        children
            .into_iter()
            .any(|child| self.epoll_path_reaches_desc(&child, target_id, depth + 1, seen))
    }

    fn epoll_add_would_loop_desc(
        &self,
        target_desc: &Arc<crate::kernel::FileDescription>,
        epoll_id: crate::kernel::FileDescriptionId,
    ) -> bool {
        let mut seen = std::collections::BTreeSet::new();
        self.epoll_path_reaches_desc(target_desc, epoll_id, 0, &mut seen)
    }

    pub(in crate::dispatch) fn epoll_effective_interest(
        &self,
        fd: i32,
        events: u32,
        last_ready: u32,
        write_backpressured: bool,
    ) -> carrick_hal::event::Interest {
        let file = self.open_file(fd);
        Self::description_epoll_effective_interest(
            file.as_ref().map(|file| &file.description),
            events,
            last_ready,
            write_backpressured,
        )
    }

    fn description_epoll_effective_interest(
        description: Option<&Arc<crate::kernel::FileDescription>>,
        events: u32,
        last_ready: u32,
        write_backpressured: bool,
    ) -> carrick_hal::event::Interest {
        // Wire→typed seam: the guest event word is a raw u32; epoll ACCEPTS
        // unknown bits, so retain them rather than reject.
        let mut interest = epoll_interest_for(LinuxEpollEvents::from_bits_retain(events));
        // Guest EPOLLET is enforced by the software `last_ready` latch. Once
        // EPOLLOUT or a terminal HUP/ERR edge has been delivered, keeping write
        // interest armed can wake an epoll waiter for host writability that the
        // Linux-facing sampler will keep masking. Drop the write filter until
        // either guest I/O consumes the edge or a write returns EAGAIN and
        // explicitly asks to watch for writability again. Keep read armed:
        // read-side ET uses FIONREAD growth to detect a new edge while data
        // remains buffered.
        if events & LINUX_EPOLLET != 0 {
            if interest.write
                && last_ready & (LINUX_EPOLLOUT | LINUX_EPOLLHUP | LINUX_EPOLLERR) != 0
                && !write_backpressured
            {
                interest.write = false;
            }
            if interest.read && last_ready & (LINUX_EPOLLHUP | LINUX_EPOLLERR) != 0 {
                interest.read = false;
            }
        }
        // A one-way pipe/FIFO read end is never writable under Linux, so it must
        // never carry a write filter. FreeBSD's kqueue arms `EVFILT_WRITE` on a
        // pipe read end and fires it immediately (the read end is reported
        // "writable"); that spurious edge wakes a blocked edge-triggered
        // `epoll_wait` and pollutes the readiness latch with `EPOLLOUT`, masking
        // the real `EPOLLIN|EPOLLHUP` EOF. Suppressing write interest here keeps
        // the host registration faithful to Linux semantics on every host.
        if interest.write && description.is_some_and(Self::description_is_oneway_pipe_read_end) {
            interest.write = false;
            interest.read = true;
        }
        // An in-memory pipe endpoint's host fd is a Carrick readiness beacon,
        // not the pipe itself: a reader's beacon means readable and a writer's
        // beacon means writable. Registering the opposite guest direction on
        // that same readable beacon manufactures a permanent host edge. In
        // particular, EPOLLIN on a pipe write end made epoll_pwait repeatedly
        // drain and reject the beacon while restarting its relative timeout.
        // Keep only the direction the beacon actually represents. Endpoint
        // state changes still pulse the instance user wake through the target's
        // wait-queue callback, so HUP/ERR and later readiness are re-sampled.
        if let Some(endpoint) = description.and_then(|desc| desc.in_memory_pipe_endpoint()) {
            match endpoint {
                InMemoryPipeEndpoint::Reader => interest.write = false,
                InMemoryPipeEndpoint::Writer => interest.read = false,
            }
        }
        let supports_oob = description.is_some_and(|desc| {
            match crate::kernel::FileDescription::inspect(desc).as_deref() {
                Some(OpenDescription::HostSocket { .. }) => true,
                Some(OpenDescription::InMemorySocket { socket, .. }) => {
                    (socket.family() == LINUX_AF_INET || socket.family() == LINUX_AF_INET6)
                        && socket.socket_type == carrick_abi::LINUX_SOCK_STREAM
                }
                _ => false,
            }
        });
        if interest.oob && !supports_oob {
            interest.oob = false;
        }
        // FreeBSD/NetBSD kqueue has no usable OOB filter — `register_io` with an
        // OOB interest returns ENOTSUP and would fail the whole `epoll_ctl(ADD)`.
        // Unlike macOS (whose `poll(2)` never surfaces `POLLPRI`, so the
        // EVFILT_EXCEPT/NOTE_OOB filter is the only OOB signal), FreeBSD/NetBSD
        // native `poll(2)` DOES report `POLLPRI`, so EPOLLPRI readiness is
        // computed by the `libc::poll(POLLPRI)` recompute in `epoll_ready_events`
        // — the kqueue OOB filter is both unsupported and unnecessary here. Drop
        // it from the host registration only; the guest's requested EPOLLPRI
        // interest is unaffected (readiness still keys off `event.events`).
        // (probe `epollpri`.)
        #[cfg(any(target_os = "freebsd", target_os = "netbsd"))]
        {
            interest.oob = false;
        }
        interest
    }

    #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "netbsd"))]
    fn rebind_epoll_host_registration(
        &self,
        kqueue: &Arc<EpollKqueue>,
        interest: &HashMap<i32, EpollInterest>,
        host_fd: HostFd,
        reason: u32,
        excluded_survivor_fd: Option<i32>,
    ) {
        let mut survivor: Option<(i32, u32)> = None;
        let mut union_events = 0u32;
        let mut union_interest = carrick_hal::event::Interest::default();
        let mut any_level = false;
        let mut any_edge = false;
        for (&other, slot) in interest.iter() {
            if self.host_fd_for_poll(other) != Some(host_fd) {
                continue;
            }
            if slot.event.events & LINUX_EPOLLET != 0 {
                any_edge = true;
            } else {
                any_level = true;
            }
            if Some(other) != excluded_survivor_fd {
                survivor.get_or_insert((other, slot.reg_gen));
            }
            union_events |= slot.event.events;
            let effective = self.epoll_effective_interest(
                other,
                slot.event.events,
                slot.last_ready,
                slot.write_backpressured,
            );
            union_interest.read |= effective.read;
            union_interest.write |= effective.write;
            union_interest.oob |= effective.oob;
        }
        union_interest.mode = if any_edge && !any_level {
            carrick_hal::event::TriggerMode::Edge
        } else {
            carrick_hal::event::TriggerMode::Level
        };
        let (survivor_fd, survivor_gen) = survivor.unwrap_or((-1, 0));
        let effective_bits = u32::from(union_interest.read)
            | (u32::from(union_interest.write) << 1)
            | (u32::from(union_interest.oob) << 2);
        crate::probes::epoll_rebind(
            reason,
            host_fd.get(),
            survivor_fd,
            survivor_gen,
            union_events,
            effective_bits,
        );

        kqueue.with_mux(|mux| match survivor {
            Some((sfd, sgen)) => {
                let _ = mux.register_io(
                    host_fd.get(),
                    HostEpollUdata::pack(sfd, sgen).raw(),
                    union_interest,
                    union_interest.mode,
                );
            }
            None => {
                let _ = mux.deregister(host_fd.get());
            }
        });
    }

    pub(super) fn interest_host_fd(&self, slot: &EpollInterest, fd: i32) -> Option<HostFd> {
        if let Some(target) = &slot.target {
            if target.fd_ref_count() == 0 {
                return None;
            }
            Self::description_host_fd_for_poll(target)
        } else {
            self.host_fd_for_poll(fd)
        }
    }

    pub(super) fn epoll_ready_events_for_interest(
        &self,
        slot: &EpollInterest,
        fd: i32,
        requested_events: u32,
    ) -> u32 {
        let interest = carrick_abi::LinuxEpollEvents::from_bits_retain(requested_events);
        if let Some(target) = &slot.target {
            if target.fd_ref_count() == 0 {
                return 0;
            }
            target.readiness(interest, self).bits()
        } else {
            let Some(open_file) = self.open_file(fd) else {
                return 0;
            };
            open_file.description.readiness(interest, self).bits()
        }
    }

    pub(super) fn epoll_ready_events(&self, fd: i32, requested_events: u32) -> u32 {
        let Some(open_file) = self.open_file(fd) else {
            return 0;
        };
        let interest = carrick_abi::LinuxEpollEvents::from_bits_retain(requested_events);
        open_file.description.readiness(interest, self).bits()
    }

    fn description_read_avail_bytes(
        desc: &crate::kernel::FileDescription,
        host_fd: Option<HostFd>,
        staged_splice_bytes: u64,
    ) -> u64 {
        let mut synthetic_bytes = 0u64;
        if let Some(open) = desc.inspect() {
            match &*open {
                OpenDescription::PipeReader { pipe, .. } => return pipe.buffered_bytes() as u64,
                OpenDescription::InMemorySocket { socket, .. } => {
                    return socket.buffered_bytes() as u64;
                }
                OpenDescription::HostSocket { synthetic_recv, .. } => {
                    synthetic_bytes = synthetic_recv
                        .iter()
                        .map(|(payload, _source)| payload.len() as u64)
                        .sum();
                }
                _ => {}
            }
        }
        let Some(host_fd) = host_fd else {
            return synthetic_bytes;
        };
        let mut avail: libc::c_int = 0;
        let rc = unsafe { libc::ioctl(host_fd.get(), libc::FIONREAD, &mut avail) };
        let host = if rc == 0 && avail > 0 {
            avail as u64
        } else {
            0
        };
        host.saturating_add(staged_splice_bytes)
            .saturating_add(synthetic_bytes)
    }

    pub(super) fn host_read_avail_for_interest(&self, slot: &EpollInterest, fd: i32) -> u64 {
        if let Some(target) = &slot.target {
            if target.fd_ref_count() == 0 {
                return 0;
            }
            let host_fd = Self::description_host_fd_for_poll(target);
            let staged = self.staged_splice_description_bytes(target.id()) as u64;
            Self::description_read_avail_bytes(target, host_fd, staged)
        } else if let Some(open_file) = self.open_file(fd) {
            let host_fd = Self::description_host_fd_for_poll(&open_file.description);
            let staged = self.staged_splice_pipe_bytes(fd) as u64;
            Self::description_read_avail_bytes(&open_file.description, host_fd, staged)
        } else {
            0
        }
    }

    /// Reader-wake sequence of a shared IPC object (pipe read end, eventfd)
    /// behind this interest. EL1 serves those reads and writes in-guest, so
    /// the host never dispatches the drain that `epoll_rearm_after_io` would
    /// use to re-arm the ET latch; the object's own sequence, advanced by
    /// every write in either venue, is the arrival edge instead.
    fn description_ipc_read_arrival(desc: &crate::kernel::FileDescription) -> Option<u64> {
        let open = desc.inspect()?;
        match &*open {
            OpenDescription::PipeReader { pipe, .. } => pipe.read_arrival_generation(),
            OpenDescription::EventFd { state, .. } => state.read_arrival_generation(),
            _ => None,
        }
    }

    pub(super) fn ipc_read_arrival_for_interest(
        &self,
        slot: &EpollInterest,
        fd: i32,
    ) -> Option<u64> {
        if let Some(target) = &slot.target {
            if target.fd_ref_count() == 0 {
                return None;
            }
            Self::description_ipc_read_arrival(target)
        } else {
            Self::description_ipc_read_arrival(&self.open_file(fd)?.description)
        }
    }

    pub(super) fn ipc_read_arrival_for_poll(&self, fd: i32) -> Option<u64> {
        Self::description_ipc_read_arrival(&self.open_file(fd)?.description)
    }

    pub(super) fn host_read_avail_for_poll(&self, fd: i32) -> u64 {
        if let Some(open_file) = self.open_file(fd) {
            let host_fd = Self::description_host_fd_for_poll(&open_file.description);
            let staged = self.staged_splice_pipe_bytes(fd) as u64;
            return Self::description_read_avail_bytes(&open_file.description, host_fd, staged);
        }
        let Some(host_fd) = self.host_fd_for_poll(fd) else {
            return 0;
        };
        let mut avail: libc::c_int = 0;
        let rc = unsafe { libc::ioctl(host_fd.get(), libc::FIONREAD, &mut avail) };
        let host = if rc == 0 && avail > 0 {
            avail as u64
        } else {
            0
        };
        host.saturating_add(self.staged_splice_pipe_bytes(fd) as u64)
    }

    fn listening_socket_readiness_sample_for_interest(
        &self,
        slot: &EpollInterest,
        fd: i32,
        requested: u32,
    ) -> Option<crate::kernel::objects::ListenerReadinessSample> {
        let events = carrick_abi::LinuxEpollEvents::from_bits_retain(requested);
        if let Some(target) = &slot.target {
            if target.fd_ref_count() == 0 {
                return None;
            }
            target.listener_readiness(events)
        } else {
            let open_file = self.open_file(fd)?;
            open_file.description.listener_readiness(events)
        }
    }

    fn listening_socket_readiness_sample_for_poll(
        &self,
        fd: i32,
        requested: u32,
    ) -> Option<crate::kernel::objects::ListenerReadinessSample> {
        let open_file = self.open_file(fd)?;
        open_file
            .description
            .listener_readiness(carrick_abi::LinuxEpollEvents::from_bits_retain(requested))
    }

    /// Consumption-based EPOLLET re-arm for the Linux lane's sampled epoll
    /// emulation: after the guest performs a read-family syscall on fd X,
    /// clear the read-side bits of `last_ready` for X in every epoll interest
    /// set watching X (write-side bits for write-family syscalls).
    ///
    /// The Linux-lane ET latch is a readiness DIFF between consecutive
    /// `epoll_pwait` samples (`raw & !last_ready`), so a drain + refill that
    /// both land BETWEEN two samples is indistinguishable from "asserted
    /// since the last delivery": the new edge is masked from delivery AND
    /// (per the ET park-set rule) excluded from the ppoll park — the waiter
    /// parks forever. Captured live in go-os TestSpliceFile/Basic-TCP: the
    /// writer's `write(1025)+close` lands between the reader's splice EAGAIN
    /// (drain) and its `epoll_pwait` re-park; the sample sees IN still
    /// asserted, masks it, and the netpoller M never wakes. macOS doesn't
    /// need this: kqueue's `EV_CLEAR` re-arms in-kernel on consumption.
    ///
    /// An I/O syscall on X is exactly the consumption signal the sampling
    /// can't see — the guest serviced the delivered edge, so the next
    /// asserted sample is a NEW edge and must be delivered. Clearing on
    /// every read (not only EAGAIN) can at worst re-deliver one spurious
    /// event, which epoll's contract permits (and ET consumers drain to
    /// EAGAIN by contract). HUP/ERR are cleared on both directions: poll(2)
    /// reports them regardless of the requested set, and a guest that just
    /// touched the fd must see a still-standing terminal condition again.
    #[cfg(any(
        target_os = "macos",
        target_os = "linux",
        target_os = "freebsd",
        target_os = "netbsd"
    ))]
    pub(crate) fn epoll_rearm_after_io(&self, request: &SyscallRequest, outcome: &DispatchOutcome) {
        const READ_CLEAR: u32 =
            LINUX_EPOLLIN | LINUX_EPOLLRDHUP | LINUX_EPOLLPRI | LINUX_EPOLLHUP | LINUX_EPOLLERR;
        const WRITE_CLEAR: u32 = LINUX_EPOLLOUT | LINUX_EPOLLHUP | LINUX_EPOLLERR;
        let positive = matches!(outcome, DispatchOutcome::Returned { value } if *value > 0);
        let positive_value = match outcome {
            DispatchOutcome::Returned { value } if *value > 0 => Some(*value as u64),
            _ => None,
        };
        let zero = matches!(outcome, DispatchOutcome::Returned { value } if *value == 0);
        let eagain = matches!(outcome, DispatchOutcome::Errno { errno } if *errno == LINUX_EAGAIN);
        let read_consumed = positive || zero || eagain;
        let write_consumed = positive;
        let a = |i: usize| request.arg(i) as i32;
        let read_progress_bytes = if positive {
            match request.number.raw() {
                // read / readv / pread64 / preadv / preadv2, recvfrom /
                // recvmsg / recvmmsg: positive return is bytes consumed.
                63 | 65 | 67 | 69 | 286 | 207 | 212 | 243 => positive_value,
                // sendfile/splice/copy_file_range/tee: positive return is bytes
                // consumed from the read-side fd.
                71 | 76 | 285 | 77 => positive_value,
                // accept/accept4 consume listener readiness but return a new fd,
                // not a byte count; clear the read latch outright.
                202 | 242 => None,
                _ => None,
            }
        } else {
            None
        };
        let write_eagain_targets: [Option<i32>; 2] = if eagain {
            match request.number.raw() {
                64 | 66 | 68 | 70 | 287 | 206 | 211 | 269 => [Some(a(0)), None],
                71 => [Some(a(0)), None],
                76 | 285 => [Some(a(2)), None],
                77 => [Some(a(1)), None],
                _ => [None, None],
            }
        } else {
            [None, None]
        };
        // (fd, bits-to-clear) per direction the syscall consumed. aarch64 nrs.
        let targets: [Option<(i32, u32)>; 2] = match request.number.raw() {
            // read / readv / pread64 / preadv / preadv2, accept / accept4,
            // recvfrom / recvmsg / recvmmsg: consume the read side of arg0.
            63 | 65 | 67 | 69 | 286 | 202 | 242 | 207 | 212 | 243 if read_consumed => {
                [Some((a(0), READ_CLEAR)), None]
            }
            // write / writev / pwrite64 / pwritev / pwritev2, sendto /
            // sendmsg / sendmmsg: consume the write side of arg0.
            64 | 66 | 68 | 70 | 287 | 206 | 211 | 269 if write_consumed => {
                [Some((a(0), WRITE_CLEAR)), None]
            }
            // sendfile(out_fd, in_fd, ..): reads in_fd, writes out_fd.
            71 if positive => [Some((a(1), READ_CLEAR)), Some((a(0), WRITE_CLEAR))],
            71 if zero || eagain => [Some((a(1), READ_CLEAR)), None],
            // splice(fd_in, off_in, fd_out, ..) / copy_file_range: reads
            // arg0, writes arg2. tee(fd_in, fd_out, ..): reads arg0, writes
            // arg1.
            76 | 285 if positive => [Some((a(0), READ_CLEAR)), Some((a(2), WRITE_CLEAR))],
            76 | 285 if zero || eagain => [Some((a(0), READ_CLEAR)), None],
            77 if positive => [Some((a(0), READ_CLEAR)), Some((a(1), WRITE_CLEAR))],
            77 if zero || eagain => [Some((a(0), READ_CLEAR)), None],
            _ if write_eagain_targets.iter().any(Option::is_some) => [None, None],
            _ => return,
        };
        // Snapshot the registered epoll fds and DROP the set lock before
        // touching any description lock (epoll_ctl registers while holding no
        // description lock either, keeping the order acyclic).
        let epfds: Vec<i32> = self
            .captured_file_table()
            .read_epoll_fds()
            .iter()
            .copied()
            .collect();
        for epfd in epfds {
            let stale = match self.open_file(epfd) {
                None => true,
                Some(open_file) => {
                    let Some(mut open) =
                        crate::kernel::FileDescription::write_for_io(&open_file.description)
                    else {
                        return;
                    };
                    if let OpenDescription::Epoll {
                        interest,
                        kqueue: _kqueue,
                        ..
                    } = &mut *open
                    {
                        #[cfg(any(
                            target_os = "macos",
                            target_os = "freebsd",
                            target_os = "netbsd"
                        ))]
                        let mut host_rearms: Vec<i32> = Vec::new();
                        for (fd, clear) in targets.iter().flatten() {
                            let target_host_fd = self.host_fd_for_poll(*fd);
                            let target_description = self
                                .open_file(*fd)
                                .map(|file| Arc::clone(&file.description));
                            let matching_fds = interest
                                .iter()
                                .filter_map(|(candidate, slot)| {
                                    let matches = match (&slot.target, &target_description) {
                                        (Some(registered), Some(target)) => {
                                            Arc::ptr_eq(registered, target)
                                        }
                                        _ => {
                                            *candidate == *fd
                                                || (target_host_fd.is_some()
                                                    && self.interest_host_fd(slot, *candidate)
                                                        == target_host_fd)
                                        }
                                    };
                                    matches.then_some(*candidate)
                                })
                                .collect::<Vec<_>>();
                            for matching_fd in matching_fds {
                                let Some(slot) = interest.get_mut(&matching_fd) else {
                                    continue;
                                };
                                let before = slot.last_ready;
                                let before_read_avail = slot.last_read_avail;
                                slot.io_gen = slot.io_gen.wrapping_add(1);
                                crate::event_ring::rec(
                                    crate::event_ring::EPCMSUM,
                                    matching_fd,
                                    slot.io_gen as i32,
                                    *clear as i32,
                                );
                                if clear & READ_CLEAR != 0 {
                                    if let Some(bytes) = read_progress_bytes {
                                        slot.last_read_avail =
                                            slot.last_read_avail.saturating_sub(bytes);
                                        if slot.last_read_avail == 0 {
                                            slot.last_ready &= !READ_CLEAR;
                                        }
                                    } else {
                                        slot.last_ready &= !READ_CLEAR;
                                        slot.last_read_avail = 0;
                                    }
                                }
                                if clear & !READ_CLEAR != 0 {
                                    slot.last_ready &= !(clear & !READ_CLEAR);
                                }
                                if clear & WRITE_CLEAR != 0 {
                                    slot.write_backpressured = false;
                                }
                                if epoll_io_progress_needs_host_rebind(
                                    before,
                                    slot.last_ready,
                                    before_read_avail,
                                    slot.last_read_avail,
                                ) || slot.event.events & LINUX_EPOLLET != 0
                                {
                                    #[cfg(any(
                                        target_os = "macos",
                                        target_os = "freebsd",
                                        target_os = "netbsd"
                                    ))]
                                    if let Some(host_fd) = self.host_fd_for_poll(matching_fd) {
                                        host_rearms.push(host_fd.get());
                                    }
                                }
                            }
                        }
                        for fd in write_eagain_targets.iter().flatten() {
                            let target_host_fd = self.host_fd_for_poll(*fd);
                            let target_description = self
                                .open_file(*fd)
                                .map(|file| Arc::clone(&file.description));
                            let matching_fds = interest
                                .keys()
                                .copied()
                                .filter(|candidate| {
                                    *candidate == *fd
                                        || target_host_fd.is_some()
                                            && self.host_fd_for_poll(*candidate) == target_host_fd
                                        || target_description.as_ref().is_some_and(|target| {
                                            self.open_file(*candidate).is_some_and(|candidate| {
                                                Arc::ptr_eq(&candidate.description, target)
                                            })
                                        })
                                })
                                .collect::<Vec<_>>();
                            for matching_fd in matching_fds {
                                let Some(slot) = interest.get_mut(&matching_fd) else {
                                    continue;
                                };
                                if slot.event.events & LINUX_EPOLLET == 0
                                    || slot.event.events & LINUX_EPOLLOUT == 0
                                {
                                    continue;
                                }
                                if !slot.write_backpressured {
                                    slot.write_backpressured = true;
                                }
                                #[cfg(any(
                                    target_os = "macos",
                                    target_os = "freebsd",
                                    target_os = "netbsd"
                                ))]
                                if let Some(host_fd) = self.host_fd_for_poll(matching_fd) {
                                    host_rearms.push(host_fd.get());
                                }
                            }
                        }
                        #[cfg(any(
                            target_os = "macos",
                            target_os = "freebsd",
                            target_os = "netbsd"
                        ))]
                        {
                            host_rearms.sort_unstable();
                            host_rearms.dedup();
                            for host_fd in host_rearms {
                                self.rebind_epoll_host_registration(
                                    _kqueue,
                                    interest,
                                    HostFd(host_fd),
                                    EPOLL_REBIND_REASON_IO_REARM,
                                    None,
                                );
                            }
                        }
                        // Host sockets in kqueue are woken by the host kernel on new edges;
                        // waking on every read/write progress causes massive spurious wakeups.
                        // kqueue.wake_parked();
                        false
                    } else {
                        true
                    }
                }
            };
            // Lazy prune: the fd was closed or recycled as a non-epoll.
            if stale {
                self.captured_file_table().write_epoll_fds().remove(&epfd);
            }
        }
    }

    fn detach_description_from_all_epolls(
        &self,
        target: &Arc<crate::kernel::FileDescription>,
        detached_host_fd: Option<HostFd>,
    ) {
        for (owner, registration_fd) in target.take_epoll_owners() {
            let Some(mut guard) = crate::kernel::FileDescription::write_for_io(&owner) else {
                continue;
            };
            let OpenDescription::Epoll {
                interest,
                synthetic_interest_count,
                pending_ready,
                kqueue,
                zone,
                ..
            } = &mut *guard
            else {
                continue;
            };
            let registered_target = interest
                .get(&registration_fd)
                .and_then(|slot| slot.target.as_ref());
            if !registered_target.is_some_and(|registered| Arc::ptr_eq(registered, target)) {
                continue;
            }
            let _ = remove_epoll_interest(interest, synthetic_interest_count, registration_fd);
            if let Some(zone) = zone {
                zone.set_host_items(interest.len());
            }
            clear_pending_epoll_ready(pending_ready, registration_fd);
            if let Some(host_fd) = detached_host_fd {
                kqueue.with_mux(|mux| {
                    let _ = mux.deregister(host_fd.get());
                });
            }
            kqueue.wake_parked();
            drop(guard);
            if let Some(wq) = owner.wait_queue() {
                wq.wake_all();
            }
            crate::event_ring::rec(
                crate::event_ring::EPRETIRE,
                owner.id().raw() as i32,
                target.id().raw() as i32,
                0,
            );
        }
    }

    pub(in crate::dispatch) fn detach_open_file_from_epolls(&self, fd: i32, open_file: &OpenFile) {
        let target = &open_file.description;
        if !target.has_epoll_registrations() {
            return;
        }
        let detached_host_fd = Self::description_initialized_host_fd_for_poll(target);
        let logical_refs = target.fd_ref_count();
        if logical_refs == 1 {
            self.detach_description_from_all_epolls(target, detached_host_fd);
            return;
        }
        let owners = target.epoll_owners();
        if owners.is_empty() {
            return;
        }
        self.detach_epoll_owners(fd, Some(target), owners, false, detached_host_fd);
    }

    pub(in crate::dispatch) fn detach_fd_from_epolls(&self, fd: i32) {
        let (detached_description, owners, should_auto_detach) = {
            let files = self.captured_file_table();
            let table = files.read_open_files();
            let detached_description = table.get(&fd).map(|file| file.description.clone());
            let logical_refs = detached_description
                .as_ref()
                .map_or(1, |target| target.fd_ref_count());
            // Only the epoll instances registered on the closing description
            // can hold an entry for it, and the description records them at
            // EPOLL_CTL_ADD; a table-wide walk here made every non-final
            // alias close cost the size of the fd table. A bare inherited
            // stdio fd is registered without a table-backed description
            // (`target: None`, matched by number), so only that case still
            // scans the table's epoll descriptions; any other number absent
            // from the table can hold no registration at all.
            let owners: Vec<Arc<crate::kernel::FileDescription>> = match &detached_description {
                Some(target) => target.epoll_owners(),
                None if is_stdio_fd(fd) => table
                    .values()
                    .filter(|of| of.description.is_epoll())
                    .map(|of| of.description.clone())
                    .collect(),
                None => Vec::new(),
            };
            // Linux retains every registration for an open description until
            // its final fd slot closes, including registrations installed
            // through a dup alias whose numeric slot closed earlier.
            let should_auto_detach = logical_refs == 1;
            (detached_description, owners, should_auto_detach)
        };
        let detached_host_fd = detached_description
            .as_ref()
            .and_then(Self::description_initialized_host_fd_for_poll)
            .or_else(|| self.initialized_host_fd_for_poll(fd));
        if should_auto_detach && let Some(target) = &detached_description {
            self.detach_description_from_all_epolls(target, detached_host_fd);
            return;
        }
        self.detach_epoll_owners(
            fd,
            detached_description.as_ref(),
            owners,
            should_auto_detach,
            detached_host_fd,
        );
    }

    fn detach_epoll_owners(
        &self,
        fd: i32,
        detached_description: Option<&Arc<crate::kernel::FileDescription>>,
        owners: Vec<Arc<crate::kernel::FileDescription>>,
        should_auto_detach: bool,
        detached_host_fd: Option<HostFd>,
    ) {
        for description in owners {
            let Some(mut guard) = crate::kernel::FileDescription::write_for_io(&description) else {
                continue;
            };
            if let OpenDescription::Epoll {
                interest,
                synthetic_interest_count,
                pending_ready,
                kqueue,
                zone,
                ..
            } = &mut *guard
            {
                let matching_fds = interest
                    .iter()
                    .filter_map(|(registered_fd, slot)| {
                        let matches = match (&slot.target, &detached_description) {
                            (Some(registered), Some(closing)) => Arc::ptr_eq(registered, closing),
                            (None, None) => *registered_fd == fd,
                            _ => false,
                        };
                        matches.then_some(*registered_fd)
                    })
                    .collect::<Vec<_>>();
                if matching_fds.is_empty() {
                    continue;
                }
                if should_auto_detach {
                    for registered_fd in matching_fds {
                        let _ = remove_epoll_interest(
                            interest,
                            synthetic_interest_count,
                            registered_fd,
                        );
                        clear_pending_epoll_ready(pending_ready, registered_fd);
                    }
                    if let Some(zone) = zone {
                        zone.set_host_items(interest.len());
                    }
                }
                if let Some(host_fd) = detached_host_fd {
                    // A non-final close after fork is local to the CHILD fd
                    // table, while the inherited epoll description (and its
                    // host multiplexer) is shared with the parent.  If this
                    // table has no other registration for the host fd, deleting
                    // the filter here deafens the parent's still-valid numeric
                    // registration.  Rebind only when this table can name a
                    // surviving registration; a final description close still
                    // deregisters as usual.
                    let has_local_registered_survivor = interest.keys().any(|other| {
                        *other != fd && self.host_fd_for_poll(*other) == Some(host_fd)
                    });
                    if !should_auto_detach && !has_local_registered_survivor {
                        continue;
                    }
                    #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "netbsd"))]
                    self.rebind_epoll_host_registration(
                        kqueue,
                        interest,
                        host_fd,
                        EPOLL_REBIND_REASON_CLOSE_DETACH,
                        Some(fd),
                    );
                    #[cfg(not(any(
                        target_os = "macos",
                        target_os = "freebsd",
                        target_os = "netbsd"
                    )))]
                    {
                        let mut survivor: Option<(i32, u32)> = None;
                        let mut union_events: u32 = 0;
                        for (&other, slot) in interest.iter() {
                            if other != fd && self.host_fd_for_poll(other) == Some(host_fd) {
                                survivor.get_or_insert((other, slot.reg_gen));
                                union_events |= slot.event.events;
                            }
                        }
                        kqueue.with_mux(|mux| match survivor {
                            Some((sfd, sgen)) => {
                                let union_events = LinuxEpollEvents::from_bits_retain(union_events);
                                let _ = mux.register_io(
                                    host_fd.get(),
                                    HostEpollUdata::pack(sfd, sgen).raw(),
                                    epoll_interest_for(union_events),
                                    epoll_host_trigger_mode(union_events),
                                );
                            }
                            None => {
                                let _ = mux.deregister(host_fd.get());
                            }
                        });
                    }
                }
                // A parked waiter still ppolls the closed fd's host fd (a
                // closed entry never wakes poll); pop it so it rebuilds.
                kqueue.wake_parked();
            }
        }
    }

    /// `epoll_wait`/`epoll_pwait` on the host. The zone half (contract
    /// `kernel.el1.epoll-zone`) is harvested through the shared record's
    /// routine. On a set with both halves, calls alternate which half
    /// reports first and the other fills what is left of the `maxevents`
    /// budget (the zone's unsent reports are queued again), so neither half
    /// starves the other. Candid divergence from Linux: such a set has no
    /// single ready order across its halves; within each half the order is
    /// Linux's.
    fn epoll_pwait_wait_core<M: CurrentMmMemory>(
        &self,
        memory: &mut M,
        mut args: EpollPwaitWaitArgs,
        context: &crate::kernel::KernelContext,
    ) -> Result<DispatchOutcome, DispatchError> {
        if !args.open_file.description.is_epoll() {
            return Ok(DispatchOutcome::errno(LINUX_EINVAL));
        }
        let event_size = match args.guest_abi {
            LinuxGuestAbi::Aarch64 => LinuxEpollEvent::ABI_SIZE,
            LinuxGuestAbi::X86_64 => LinuxX8664EpollEvent::ABI_SIZE,
        };
        if args.timeout_ms == 0 {
            let limit = args.max_events.min(copyout::COPYOUT_MAX_BYTES / event_size);
            let (zone, queued) = args
                .open_file
                .description
                .inspect_kind(|open| match open {
                    OpenDescription::Epoll {
                        zone,
                        pending_ready,
                        ..
                    } => Some((zone.clone(), pending_ready.len().min(limit))),
                    _ => None,
                })
                .flatten()
                .ok_or(LINUX_EINVAL)?;
            // Only the neutral membership authority can certify zone-only
            // eligibility. Host-backed/unknown sets keep prepare-first ordering
            // until #986 owns host selection and retention across suspension.
            if let Some(count) = zone
                .as_ref()
                .and_then(|zone| zone.ready_count(limit - queued))
            {
                args.max_events = queued + count.records();
                if args.max_events == 0 {
                    return Ok(DispatchOutcome::Returned { value: 0 });
                }
            }
        }
        let out = match copyout::prepare_array(
            context,
            memory,
            carrick_guest_mem::GuestVa::new(args.events_address),
            args.max_events,
            event_size,
        ) {
            Ok(out) => out,
            Err(refusal) => return Ok(refusal.into_outcome()),
        };
        if out.records() == 0 {
            // An invalid destination must not drain host edges or disarm an
            // item. A timeout with no ready source never accesses the buffer.
            if self.epoll_ready_events(args.epfd, LINUX_EPOLLIN) != 0 {
                return Ok(DispatchOutcome::errno(LINUX_EFAULT));
            }
            if args.timeout_ms == 0 {
                return Ok(DispatchOutcome::Returned { value: 0 });
            }
            let (kq_fd, zoned) = args
                .open_file
                .description
                .inspect_kind(|open| match open {
                    OpenDescription::Epoll { kqueue, zone, .. } => {
                        Some((kqueue.poll_fd(), zone.is_some()))
                    }
                    _ => None,
                })
                .flatten()
                .ok_or(LINUX_EINVAL)?;
            let files = self.captured_file_table();
            let fds = if zoned {
                zone_epoll_wait_fds(
                    &files,
                    args.epfd,
                    kq_fd,
                    carrick_abi::LinuxPollEvents::IN,
                    &[],
                )
            } else {
                WaitFds::raw_one(kq_fd, libc::POLLIN).with_redispatch_and_watched_slots(
                    &files,
                    [args.epfd],
                    [],
                )
            };
            return Ok(DispatchOutcome::WaitOnFds {
                fds: match fds {
                    Ok(fds) => fds,
                    Err(errno) => return Ok(DispatchOutcome::errno(errno)),
                },
                timeout: (args.timeout_ms >= 0)
                    .then(|| Duration::from_millis(args.timeout_ms as u64)),
                sig_mask: args.sig_mask,
                completion: FdWaitCompletion::Poll { on_timeout: 0 },
            });
        }
        args.max_events = out.records();
        let zone = args
            .open_file
            .description
            .inspect_kind(|open| match open {
                OpenDescription::Epoll { zone, .. } => zone.clone(),
                _ => None,
            })
            .flatten();
        let Some(zone) = zone else {
            return self.epoll_pwait_host_core(out, args, ZoneTake::default());
        };
        let harvested = zone.harvest(args.max_events);
        // Mixed sets alternate which half reports first (see `ZoneTake`).
        let host_first = harvested.host_items != 0 && zone.take_host_turn();
        let take = ZoneTake {
            events: harvested.events,
            taken: harvested.taken,
            zone: Some(zone),
            host_first,
            budget: args.max_events,
        };
        // The zone filled the budget on its turn, or there is no host half
        // to add to it.
        if (!host_first && take.events.len() >= args.max_events)
            || (harvested.host_items == 0 && !take.events.is_empty())
        {
            crate::probes::epoll_result(args.epfd, take.events.len() as i32, 0, args.timeout_ms, 0);
            return deliver_epoll_reports(out, args.guest_abi, &take, Vec::new());
        }
        self.epoll_pwait_host_core(out, args, take)
    }

    // Destination admission is shared by the host and zone halves.
    #[allow(unused_variables)]
    fn epoll_pwait_host_core<M: CurrentMmMemory>(
        &self,
        out: PreparedArrayOut<'_, M>,
        args: EpollPwaitWaitArgs,
        take: ZoneTake,
    ) -> Result<DispatchOutcome, DispatchError> {
        let EpollPwaitWaitArgs {
            open_file,
            epfd,
            events_address,
            guest_abi,
            max_events,
            timeout_ms,
            sig_mask,
        } = args;
        // The host half fills what the zone half left of the budget, or the
        // whole budget on its turn.
        let max_events = if take.host_first {
            max_events
        } else {
            max_events - take.events.len()
        };
        let this = self;
        // Snapshot any already-queued ready events first. `ready` is
        // reassigned on the multiplexer path below (it collects the
        // drained-and-tagged events), so the `mut` is load-bearing.
        let pending_ready = {
            let Some(mut open) =
                crate::kernel::FileDescription::write_for_io(&open_file.description)
            else {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            };
            let OpenDescription::Epoll { pending_ready, .. } = &mut *open else {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            };
            drain_pending_epoll_ready(pending_ready, max_events)
        };
        let mut ready: Vec<LinuxEpollEvent> =
            pending_ready.iter().map(|(_fd, event)| *event).collect();
        if !ready.is_empty() {
            for (fd, event) in &pending_ready {
                crate::event_ring::rec(crate::event_ring::EPREADY, epfd, *fd, event.events as i32);
            }
            crate::probes::epoll_result(
                epfd,
                (take.events.len() + ready.len()) as i32,
                0,
                timeout_ms,
                0,
            );
            return deliver_epoll_reports(out, guest_abi, &take, ready);
        }

        // Multiplexer-backed readiness (kqueue on macOS, epoll on Linux). The
        // multiplexer is the authoritative readiness source for host-backed fds
        // (sockets/pipes/ptys/eventfds) — crucially, it monitors fds registered
        // by OTHER threads while this thread is blocked, fixing the
        // interest-snapshot race that lost a netpoller wakeup. If a drained host
        // event names a guest fd that is not in this snapshot, fall back to the
        // live map before dropping it; that covers the narrow concurrent ADD
        // race without putting a live lock lookup on every returned event.
        {
            let (interests, kq, kq_fd) = {
                let Some(open) = crate::kernel::FileDescription::inspect(&open_file.description)
                else {
                    return Ok(DispatchOutcome::errno(LINUX_EINVAL));
                };
                let OpenDescription::Epoll {
                    interest, kqueue, ..
                } = &*open
                else {
                    return Ok(DispatchOutcome::errno(LINUX_EINVAL));
                };
                (
                    interest
                        .iter()
                        .map(|(fd, interest)| (*fd, interest.clone()))
                        .collect::<Vec<_>>(),
                    Arc::clone(kqueue),
                    kqueue.poll_fd(),
                )
            };
            let has_interests = !interests.is_empty();
            let watched_guest_fds = interests.iter().map(|(fd, _)| *fd).collect::<Vec<_>>();

            // guest_fd -> (accumulated epoll events, epoll_data); read+write filters
            // for the same fd merge into one returned event.
            let mut acc: HashMap<i32, (u32, carrick_abi::EpollUserData)> = HashMap::new();
            type ReadyUpdate = (
                i32,
                u32,
                u64,
                u32,
                Option<u64>,
                Option<u64>,
                Option<u64>,
                bool,
                bool,
                bool,
            );
            let mut ready_updates: Vec<ReadyUpdate> = Vec::new();
            let mut host_ready_sampled = std::collections::HashSet::<i32>::new();
            const READ_READY_BITS: u32 =
                LINUX_EPOLLIN | LINUX_EPOLLRDHUP | LINUX_EPOLLHUP | LINUX_EPOLLERR;
            // (1) Drain the instance kqueue (non-blocking) for host-backed fds.
            // `kq_drained_all_filtered` tracks the corner case where the kqueue
            // had readiness events but the user's interest mask filters them
            // all out (e.g. `epoll_ctl(ADD, fd, events=0)` plus data on the
            // pipe). The poll-backed wait below uses an empty event mask and a
            // short retry slice: it avoids re-polling kq_fd as immediately
            // readable while still re-dispatching for a concurrent MOD/HUP and
            // preserving the guest deadline.
            let mut kq_drained_all_filtered = false;
            {
                // Non-blocking drain of the multiplexer for host-backed fds.
                let mut poll_events: Vec<carrick_hal::event::PollEvent> = Vec::new();
                if kq
                    .with_mux(|mux| mux.wait(&mut poll_events, Some(Duration::ZERO)))
                    .is_ok()
                {
                    kq.clear_user_wake_pending();
                    let acc_before = acc.len();
                    // Each drained event's udata is a GENERATIONAL handle
                    // `(guest_fd, reg_gen)` (the multiplexer IDENT stays the host
                    // fd). Guest AND host fd numbers recycle rapidly under churn, so
                    // routing by a bare fd is an ABA hazard; the gen lets us confirm
                    // the edge belongs to the CURRENT registration of guest_fd and
                    // drop a stale edge for a recycled fd (see below). For each valid
                    // edge we RE-POLL the live owner(s) rather than trust the drained
                    // bits, which stays correct even when the host fd was recycled
                    // mid-drain. bits==0 is an EVFILT_USER(0) in-memory wake or a
                    // filter with no translatable bits — in-memory readiness is
                    // recomputed in step (2), so it is skipped (and must NOT count
                    // toward `kq_drained_all_filtered`: it auto-resets, so polling
                    // kq_fd won't spin, whereas the all-filtered path parks on the
                    // signal pipe — the Node worker-teardown hang).
                    let mut filtered_ready_events = 0usize;
                    if !poll_events.is_empty() {
                        // Build the per-wait routing tables from the LIVE interest map
                        // (NOT the pre-drain snapshot): an fd ADDed by another thread
                        // AFTER the snapshot whose edge is already in THIS batch must
                        // still be routable — its single EV_CLEAR/EPOLLET edge is
                        // consumed and will not re-fire. `gfd_info` resolves a guest
                        // fd to its (host_fd, mask, data, reg_gen); `host_to_gfds` is
                        // the reverse index for dup fan-out (one host fd may back
                        // several guest fds — Linux wakes each pollDesc). Built once
                        // here, then the epoll lock is dropped before the per-fd
                        // re-poll so a concurrent epoll_ctl isn't blocked on syscalls.
                        // gfd_info: guest fd -> (host_fd, requested events,
                        // epoll_data, reg_gen, io_gen, last_ready, last_read_avail,
                        // write_backpressured). host_to_gfds: host fd
                        // -> guest fds sharing it (dup fan-out). Types inferred
                        // from the inserts.
                        let (gfd_info, host_to_gfds) = {
                            let Some(open) =
                                crate::kernel::FileDescription::inspect(&open_file.description)
                            else {
                                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
                            };
                            // Per-guest-fd epoll interest snapshot: (host_fd,
                            // events, epoll data, reg_gen, io_gen, last_ready,
                            // last_read_avail, last in-zone arrival generation,
                            // write_backpressured).
                            type GfdInterest = (
                                i32,
                                u32,
                                carrick_abi::EpollUserData,
                                u32,
                                u64,
                                u32,
                                u64,
                                Option<u64>,
                                Option<u64>,
                                bool,
                            );
                            let mut info: HashMap<i32, GfdInterest> = HashMap::new();
                            let mut rev: HashMap<i32, Vec<i32>> = HashMap::new();
                            if let OpenDescription::Epoll { interest, .. } = &*open {
                                for (gfd, slot) in interest.iter() {
                                    if let Some(hfd) = this.interest_host_fd(slot, *gfd) {
                                        info.insert(
                                            *gfd,
                                            (
                                                hfd.get(),
                                                slot.event.events,
                                                slot.event.data,
                                                slot.reg_gen,
                                                slot.io_gen,
                                                slot.last_ready,
                                                slot.last_read_avail,
                                                slot.last_inzone_arrival_generation,
                                                slot.last_host_listener_count,
                                                slot.write_backpressured,
                                            ),
                                        );
                                        rev.entry(hfd.get()).or_default().push(*gfd);
                                    }
                                }
                            }
                            (info, rev)
                        };
                        // Resolve each drained event through its generational handle.
                        // The udata is (guest_fd, gen); trust it only if the live
                        // interest for guest_fd carries the SAME gen — otherwise the
                        // fd was recycled (ABA) and this is a stale edge for a gone
                        // registration: drop it (the current owner, if any, gets its
                        // own edge) and probe so the race stays observable. A valid
                        // hit fans out to every guest fd currently sharing that host
                        // fd (dups). bits==0 is an EVFILT_USER(0) wake / untranslatable
                        // filter — in-memory readiness is recomputed in step (2).
                        let mut deliver: HashMap<i32, (u32, u64)> = HashMap::new();
                        for ev in &poll_events {
                            let edge_bits = pollevent_to_epoll(ev);
                            if edge_bits == 0 {
                                continue;
                            }
                            let edge_readiness_count = if ev.readiness_count > 0 {
                                ev.readiness_count as u64
                            } else {
                                0
                            };
                            let (guest_fd, generation) =
                                HostEpollUdata::from_raw(ev.token).unpack();
                            crate::event_ring::rec(
                                crate::event_ring::EPEDGE,
                                guest_fd,
                                edge_bits as i32,
                                edge_readiness_count.min(i32::MAX as u64) as i32,
                            );
                            match gfd_info.get(&guest_fd) {
                                Some(&(hfd, _, _, reg_gen, _, _, _, _, _, _))
                                    if reg_gen == generation =>
                                {
                                    if let Some(siblings) = host_to_gfds.get(&hfd) {
                                        for sibling in siblings {
                                            let entry = deliver.entry(*sibling).or_insert((0, 0));
                                            merge_epoll_edge_sample(
                                                entry,
                                                edge_bits,
                                                edge_readiness_count,
                                            );
                                        }
                                    }
                                }
                                _ => {
                                    let live_generation =
                                        gfd_info.get(&guest_fd).map_or(-1, |entry| entry.3 as i32);
                                    crate::event_ring::rec(
                                        crate::event_ring::EPSTALE,
                                        guest_fd,
                                        generation as i32,
                                        live_generation,
                                    );
                                    crate::probes::epoll_stale_edge(ev.token, guest_fd, generation);
                                }
                            }
                        }
                        // Deliver each owner's CURRENT readiness. RE-POLLING (rather
                        // than trusting the drained bits) keeps delivery correct even
                        // when the host fd was recycled between the edge and now — the
                        // live poll(2) state is always the truth. illumos devpoll
                        // model: the edge only FLAGS the fd; we re-poll just the
                        // flagged owners (polling ALL registered fds was O(nfds) and
                        // too slow).
                        for (gfd, (edge_bits, edge_readiness_count)) in deliver {
                            if let Some(&(
                                hfd,
                                requested,
                                data,
                                reg_gen,
                                io_gen,
                                last_ready,
                                last_read_avail,
                                last_inzone_arrival_generation,
                                last_host_listener_count,
                                write_backpressured,
                            )) = gfd_info.get(&gfd)
                            {
                                host_ready_sampled.insert(gfd);
                                let slot =
                                    interests.iter().find(|(fd, _)| *fd == gfd).map(|(_, s)| s);
                                let listener_sample = match slot {
                                    Some(s) => this.listening_socket_readiness_sample_for_interest(
                                        s, gfd, requested,
                                    ),
                                    None => this
                                        .listening_socket_readiness_sample_for_poll(gfd, requested),
                                };
                                // Sampled before readiness: a write landing in
                                // between re-delivers once, never hides an edge.
                                let ipc_arrival_generation = match slot {
                                    Some(s) => this.ipc_read_arrival_for_interest(s, gfd),
                                    None => this.ipc_read_arrival_for_poll(gfd),
                                };
                                let mut raw = listener_sample.as_ref().map_or_else(
                                    || match slot {
                                        Some(s) => {
                                            this.epoll_ready_events_for_interest(s, gfd, requested)
                                        }
                                        None => this.epoll_ready_events(gfd, requested),
                                    },
                                    |sample| sample.ready.bits(),
                                );
                                let terminal_edge = edge_bits
                                    & (LINUX_EPOLLRDHUP | LINUX_EPOLLHUP | LINUX_EPOLLERR);
                                raw |= terminal_edge;
                                if terminal_edge & LINUX_EPOLLRDHUP != 0 {
                                    raw |= LINUX_EPOLLIN;
                                }
                                let read_avail = if raw & READ_READY_BITS != 0 {
                                    match slot {
                                        Some(s) => this.host_read_avail_for_interest(s, gfd),
                                        None => this.host_read_avail_for_poll(gfd),
                                    }
                                } else {
                                    0
                                };
                                let observed_read_avail = if read_avail > 0 {
                                    read_avail
                                } else {
                                    edge_readiness_count
                                };
                                let inzone_arrival_generation = listener_sample
                                    .as_ref()
                                    .and_then(|sample| {
                                        sample.inzone.and_then(|snapshot| {
                                            (snapshot.pending > 0)
                                                .then_some(snapshot.arrival_generation)
                                        })
                                    })
                                    .or(ipc_arrival_generation);
                                let host_listener_count =
                                    listener_sample.as_ref().and_then(|sample| {
                                        (sample.inzone.is_some()
                                            && sample
                                                .host_ready
                                                .contains(carrick_abi::LinuxEpollEvents::IN))
                                        .then_some(edge_readiness_count)
                                    });
                                let clear_write_backpressure =
                                    write_backpressured && raw & LINUX_EPOLLOUT != 0;
                                // Linux's native EPOLLET listener wake is the
                                // arrival authority: epoll supplies no queue
                                // depth, and listener FIONREAD stays zero.
                                let native_listener_arrival = cfg!(target_os = "linux")
                                    && edge_bits & LINUX_EPOLLIN != 0
                                    && listener_sample.as_ref().is_some_and(|sample| {
                                        sample.host_ready.contains(LinuxEpollEvents::IN)
                                    });
                                // Growth over the recorded baseline delivers a
                                // SECOND ET edge while the first is still
                                // unconsumed. It is not the mechanism that
                                // carries the ordinary "ready again after you
                                // drained" case — that is `raw & !last_ready`
                                // once consumption re-armed the latch
                                // (`epoll_rearm_after_io`). See
                                // `EpollInterest::last_read_avail` for what the
                                // count means per fd and why growth is a sound
                                // arrival predicate for a listener even though
                                // its accept-queue depth is non-monotone.
                                let read_growth = if requested & LINUX_EPOLLET != 0
                                    && raw & READ_READY_BITS != 0
                                    && if native_listener_arrival {
                                        true
                                    } else if inzone_arrival_generation.is_some() {
                                        inzone_arrival_generation != last_inzone_arrival_generation
                                            || host_listener_count > last_host_listener_count
                                    } else {
                                        observed_read_avail > last_read_avail
                                    } {
                                    raw & READ_READY_BITS
                                } else {
                                    0
                                };
                                let mut ready_events = if requested & LINUX_EPOLLET != 0 {
                                    (raw & !last_ready) | read_growth
                                } else {
                                    raw
                                };
                                if clear_write_backpressure {
                                    ready_events |= raw & LINUX_EPOLLOUT;
                                }
                                let edge_filtered_by_interest =
                                    edge_bits & (requested | LINUX_EPOLLHUP | LINUX_EPOLLERR) == 0;
                                let read_avail_update = if raw & READ_READY_BITS == 0 {
                                    Some(0)
                                } else {
                                    Some(observed_read_avail)
                                };
                                let masked_ready =
                                    ready_events == 0 && (raw != 0 || edge_filtered_by_interest);
                                ready_updates.push((
                                    gfd,
                                    reg_gen,
                                    io_gen,
                                    raw,
                                    read_avail_update,
                                    inzone_arrival_generation,
                                    host_listener_count,
                                    clear_write_backpressure,
                                    true,
                                    masked_ready,
                                ));
                                crate::probes::epoll_interest(
                                    epfd,
                                    gfd,
                                    requested,
                                    raw,
                                    last_ready,
                                    ready_events,
                                );
                                if masked_ready {
                                    crate::event_ring::rec(
                                        crate::event_ring::EPMASK,
                                        1,
                                        raw as i32,
                                        last_ready as i32,
                                    );
                                    crate::event_ring::rec(
                                        crate::event_ring::EPMASKFD,
                                        1,
                                        gfd,
                                        hfd,
                                    );
                                    crate::probes::epoll_masked(crate::probes::EpollMaskedProbe {
                                        origin: 1,
                                        fd: gfd,
                                        host_fd: hfd,
                                        requested,
                                        raw_ready: raw,
                                        last_ready,
                                        read_avail: observed_read_avail,
                                        last_read_avail,
                                    });
                                }
                                if ready_events != 0 {
                                    acc.entry(gfd).or_insert((0, data)).0 |= ready_events;
                                } else if requested & LINUX_EPOLLET == 0
                                    && (raw != 0 || edge_filtered_by_interest)
                                {
                                    filtered_ready_events += 1;
                                }
                            }
                        }
                    }
                    // A REAL, CURRENT host-fd readiness event fired but the interest
                    // masks let none through (the events=0-with-data case): polling
                    // kq_fd would see the same level readiness and spin, so park on
                    // the signal pipe instead. Stale (recycled-fd) edges are excluded
                    // from `translatable_events`: their host edge was consumed, so
                    // kq_fd won't spin and the kqueue-poll path stays reachable by the
                    // current owner's own later edge. A pure EVFILT_USER drain is
                    // likewise excluded — it auto-resets.
                    kq_drained_all_filtered = filtered_ready_events > 0 && acc.len() == acc_before;
                }
            }

            // (2) Host-backed fds: the multiplexer edge says which owners are
            // worth re-polling, but the live host level is still the authority.
            // Re-sample any host-backed interest that was not already sampled
            // from a drained mux event so a missed/stale edge cannot park an
            // epoll waiter while the host fd is already readable/writable.
            for (fd, interest) in &interests {
                if host_ready_sampled.contains(fd) || this.interest_host_fd(interest, *fd).is_none()
                {
                    continue;
                }
                if interest.event.events & LINUX_EPOLLET != 0
                    && interest.last_ready != 0
                    && !interest.write_backpressured
                    && this.interest_is_connected_host_socket(interest, *fd)
                {
                    continue;
                }
                host_ready_sampled.insert(*fd);
                let requested = interest.event.events;
                let listener_sample =
                    this.listening_socket_readiness_sample_for_interest(interest, *fd, requested);
                // Sampled before readiness (see the drained-edge path).
                let ipc_arrival_generation = this.ipc_read_arrival_for_interest(interest, *fd);
                let raw_ready = listener_sample.as_ref().map_or_else(
                    || this.epoll_ready_events_for_interest(interest, *fd, requested),
                    |sample| {
                        listener_level_ready(sample, LinuxEpollEvents::from_bits_retain(requested))
                    },
                );
                let read_avail = if raw_ready & READ_READY_BITS != 0 {
                    this.host_read_avail_for_interest(interest, *fd)
                } else {
                    0
                };
                let inzone_arrival_generation = listener_sample
                    .as_ref()
                    .and_then(|sample| {
                        sample.inzone.and_then(|snapshot| {
                            (snapshot.pending > 0).then_some(snapshot.arrival_generation)
                        })
                    })
                    .or(ipc_arrival_generation);
                let host_listener_count = listener_sample.as_ref().and_then(|sample| {
                    sample
                        .host_ready
                        .contains(carrick_abi::LinuxEpollEvents::IN)
                        .then_some(interest.last_host_listener_count.unwrap_or(0).max(1))
                });
                let clear_write_backpressure =
                    interest.write_backpressured && raw_ready & LINUX_EPOLLOUT != 0;
                let read_growth = if requested & LINUX_EPOLLET != 0
                    && raw_ready & READ_READY_BITS != 0
                    && if inzone_arrival_generation.is_some() {
                        inzone_arrival_generation != interest.last_inzone_arrival_generation
                    } else {
                        read_avail > interest.last_read_avail
                    } {
                    raw_ready & READ_READY_BITS
                } else {
                    0
                };
                let mut ready_events = if requested & LINUX_EPOLLET != 0 {
                    (raw_ready & !interest.last_ready) | read_growth
                } else {
                    raw_ready
                };
                if clear_write_backpressure {
                    ready_events |= raw_ready & LINUX_EPOLLOUT;
                }
                let read_avail_update = if raw_ready & READ_READY_BITS == 0 {
                    Some(0)
                } else if read_avail == 0 {
                    // Readable, but FIONREAD reports no byte count. The case
                    // this floor EXISTS for is a LISTENER: its readiness count
                    // is the pending accept-queue depth, which lives in the
                    // multiplexer edge's `readiness_count` (>=1), not in
                    // FIONREAD. Recording 0 here would DESYNC this level
                    // re-sample from the edge path: if this path observes and
                    // reports the readiness first (its poll(2) can beat the
                    // not-yet-drained knote) and stores 0, the later drain of
                    // that SAME knote sees `count (1) > last_read_avail (0)`,
                    // reads it as growth, and spuriously redelivers the
                    // already-reported, still-unaccepted connection. Flooring
                    // the baseline at the readiness just reported keeps only a
                    // genuine depth increase (a NEW connection) re-arming the
                    // edge. A real byte count takes the branch below.
                    //
                    // The branch is NOT listener-only, so be precise about what
                    // it does to the other two fds that report readable with
                    // FIONREAD == 0 (for both, the edge path's count is 0 too,
                    // so there is no desync to fix and the floor is pure
                    // conservatism):
                    //   - an EOF/HUP read end: terminal. No later count can
                    //     ever exceed the floor because no more data can arrive,
                    //     and consumption (a read returning 0) resets the
                    //     baseline outright. Inert.
                    //   - a 0-length datagram: the one case where the floor can
                    //     defer an edge. A follow-up 1-byte datagram lands at
                    //     count 1, which no longer exceeds the floored baseline,
                    //     so it is not reported as growth while the 0-length
                    //     readiness is STILL UNCONSUMED (a recv of any size
                    //     resets the baseline and re-arms). Bounded to that
                    //     window, and only on the level-first ordering; fixing
                    //     it properly needs the multiplexer to report a count
                    //     FIONREAD cannot see (an arrival counter / queue depth)
                    //     rather than this path guessing one, so it is left
                    //     documented instead of special-cased here.
                    Some(interest.last_read_avail.max(1))
                } else {
                    Some(read_avail)
                };
                let masked_ready = ready_events == 0 && raw_ready != 0;
                ready_updates.push((
                    *fd,
                    interest.reg_gen,
                    interest.io_gen,
                    raw_ready,
                    read_avail_update,
                    inzone_arrival_generation,
                    host_listener_count,
                    clear_write_backpressure,
                    false,
                    masked_ready,
                ));
                crate::probes::epoll_interest(
                    epfd,
                    *fd,
                    requested,
                    raw_ready,
                    interest.last_ready,
                    ready_events,
                );
                if masked_ready {
                    crate::event_ring::rec(
                        crate::event_ring::EPMASK,
                        2,
                        raw_ready as i32,
                        interest.last_ready as i32,
                    );
                    let host_fd = this
                        .interest_host_fd(interest, *fd)
                        .map_or(-1, |host_fd| host_fd.get());
                    crate::event_ring::rec(crate::event_ring::EPMASKFD, 2, *fd, host_fd);
                    crate::probes::epoll_masked(crate::probes::EpollMaskedProbe {
                        origin: 2,
                        fd: *fd,
                        host_fd,
                        requested,
                        raw_ready,
                        last_ready: interest.last_ready,
                        read_avail,
                        last_read_avail: interest.last_read_avail,
                    });
                }
                if ready_events != 0 {
                    let entry = acc.entry(*fd).or_insert((0, interest.event.data));
                    entry.0 |= ready_events;
                }
            }

            // (3) In-memory fds (no host fd): recompute readiness.
            for (fd, interest) in &interests {
                if host_ready_sampled.contains(fd) {
                    continue;
                }
                // Host-fd fds are handled by the kqueue drain above — EXCEPT a
                // named-FIFO read-end whose writer has closed: macOS kqueue won't
                // report that (dispatch::fifo_beacon decides it via a kernel
                // beacon pipe), so recompute it here so the notify_inmem_epoll
                // wake on writer-close surfaces EOF instead of blocking forever.
                if let Some(hfd) = this.interest_host_fd(interest, *fd)
                    && !crate::dispatch::fifo_beacon::read_end_at_eof(hfd.get())
                {
                    continue;
                }
                let requested = interest.event.events;
                let listener_sample =
                    this.listening_socket_readiness_sample_for_interest(interest, *fd, requested);
                // Sampled before readiness (see the drained-edge path).
                let ipc_arrival_generation = this.ipc_read_arrival_for_interest(interest, *fd);
                let raw_ready = listener_sample.as_ref().map_or_else(
                    || this.epoll_ready_events_for_interest(interest, *fd, requested),
                    |sample| sample.ready.bits(),
                );
                let read_avail = if raw_ready & READ_READY_BITS != 0 {
                    this.host_read_avail_for_interest(interest, *fd)
                } else {
                    0
                };
                let inzone_arrival_generation = listener_sample
                    .as_ref()
                    .and_then(|sample| {
                        sample.inzone.and_then(|snapshot| {
                            (snapshot.pending > 0).then_some(snapshot.arrival_generation)
                        })
                    })
                    .or(ipc_arrival_generation);
                let read_growth = if requested & LINUX_EPOLLET != 0
                    && raw_ready & READ_READY_BITS != 0
                    && if inzone_arrival_generation.is_some() {
                        inzone_arrival_generation != interest.last_inzone_arrival_generation
                    } else {
                        read_avail > interest.last_read_avail
                    } {
                    raw_ready & READ_READY_BITS
                } else {
                    0
                };
                let ready_events = if requested & LINUX_EPOLLET != 0 {
                    (raw_ready & !interest.last_ready) | read_growth
                } else {
                    raw_ready
                };
                let read_avail_update = if raw_ready & READ_READY_BITS == 0 {
                    Some(0)
                } else {
                    Some(read_avail)
                };
                ready_updates.push((
                    *fd,
                    interest.reg_gen,
                    interest.io_gen,
                    raw_ready,
                    read_avail_update,
                    inzone_arrival_generation,
                    None,
                    false,
                    false,
                    false,
                ));
                crate::probes::epoll_interest(
                    epfd,
                    *fd,
                    requested,
                    raw_ready,
                    interest.last_ready,
                    ready_events,
                );
                if ready_events == 0 && raw_ready != 0 {
                    crate::event_ring::rec(
                        crate::event_ring::EPMASK,
                        3,
                        raw_ready as i32,
                        interest.last_ready as i32,
                    );
                    crate::event_ring::rec(crate::event_ring::EPMASKFD, 3, *fd, -1);
                    crate::probes::epoll_masked(crate::probes::EpollMaskedProbe {
                        origin: 3,
                        fd: *fd,
                        host_fd: -1,
                        requested,
                        raw_ready,
                        last_ready: interest.last_ready,
                        read_avail: 0,
                        last_read_avail: interest.last_read_avail,
                    });
                }
                if ready_events != 0 {
                    let entry = acc.entry(*fd).or_insert((0, interest.event.data));
                    entry.0 |= ready_events;
                }
            }

            // EPOLLONESHOT: every interest that just fired must be disarmed
            // until EPOLL_CTL_MOD re-arms it (Linux semantics — the fd never
            // appears in a subsequent epoll_wait without an explicit MOD).
            // Collect the fds-to-disarm before consuming `acc`.
            let oneshot_fds: Vec<i32> = acc
                .iter()
                .filter(|(fd, _)| {
                    interests.iter().any(|(ifd, slot)| {
                        ifd == *fd && slot.event.events & LINUX_EPOLLONESHOT != 0
                    })
                })
                .map(|(fd, _)| *fd)
                .collect();

            if !ready_updates.is_empty() || !oneshot_fds.is_empty() {
                if let Some(mut open) =
                    crate::kernel::FileDescription::write_for_io(&open_file.description)
                {
                    if let OpenDescription::Epoll {
                        interest, kqueue, ..
                    } = &mut *open
                    {
                        #[cfg(any(
                            target_os = "macos",
                            target_os = "freebsd",
                            target_os = "netbsd"
                        ))]
                        let mut host_rearms: Vec<i32> = Vec::new();
                        for (
                            fd,
                            reg_gen,
                            io_gen,
                            raw,
                            read_avail,
                            inzone_arrival_generation,
                            host_listener_count,
                            clear_write_backpressure,
                            edge_drained,
                            masked_ready,
                        ) in ready_updates
                        {
                            if let Some(slot) = interest.get_mut(&fd) {
                                if !epoll_ready_sample_is_current(
                                    reg_gen,
                                    io_gen,
                                    slot.reg_gen,
                                    slot.io_gen,
                                ) {
                                    continue;
                                }
                                let before = slot.last_ready;
                                let read_avail_changed = read_avail
                                    .is_some_and(|read_avail| read_avail != slot.last_read_avail);
                                slot.last_ready = raw;
                                if let Some(read_avail) = read_avail {
                                    slot.last_read_avail = read_avail;
                                }
                                slot.last_inzone_arrival_generation = inzone_arrival_generation;
                                if host_listener_count.is_some() {
                                    slot.last_host_listener_count = host_listener_count;
                                }
                                if clear_write_backpressure {
                                    slot.write_backpressured = false;
                                }
                                #[cfg(any(
                                    target_os = "macos",
                                    target_os = "freebsd",
                                    target_os = "netbsd"
                                ))]
                                if slot.event.events & LINUX_EPOLLET != 0
                                    && epoll_wait_sample_needs_host_rebind(
                                        before,
                                        raw,
                                        clear_write_backpressure,
                                    )
                                    && let Some(host_fd) = this.interest_host_fd(slot, fd)
                                {
                                    host_rearms.push(host_fd.get());
                                }
                            }
                        }
                        #[cfg(any(
                            target_os = "macos",
                            target_os = "freebsd",
                            target_os = "netbsd"
                        ))]
                        {
                            host_rearms.sort_unstable();
                            host_rearms.dedup();
                            for host_fd in host_rearms {
                                this.rebind_epoll_host_registration(
                                    kqueue,
                                    interest,
                                    HostFd(host_fd),
                                    EPOLL_REBIND_REASON_WAIT_SAMPLE,
                                    None,
                                );
                            }
                        }
                        for fd in &oneshot_fds {
                            if let Some(slot) = interest.get_mut(fd) {
                                // Clear the events mask so subsequent waits never
                                // surface this fd until EPOLL_CTL_MOD re-arms it.
                                slot.event.events = 0;
                            }
                        }
                    }
                }
            }
            // Also remove the host kqueue filter for each disarmed fd so the
            // level-triggered EVFILT_READ doesn't keep firing and tight-loop
            // the next epoll_wait (the same shape as the events=0 fix above,
            // applied to the freshly-disarmed ONESHOT slot).
            for fd in &oneshot_fds {
                let host_fd = match interests.iter().find(|(ifd, _)| ifd == fd) {
                    Some((_, s)) => this.interest_host_fd(s, *fd),
                    None => this.host_fd_for_poll(*fd),
                };
                if let Some(host_fd) = host_fd {
                    kq.with_mux(|mux| {
                        let _ = mux.deregister(host_fd.get());
                    });
                }
            }

            // Tag each ready event with its ORIGINATING guest fd (acc is keyed by
            // guest fd) so an overflow queued into pending_ready can be purged by
            // fd on EPOLL_CTL_DEL/MOD even when epoll_data != fd. Split the tail
            // (still fd-tagged) into pending_ready, THEN strip fds for the
            // guest-visible `ready`. (audit M3; probe epollstaledel)
            let mut ready_tagged: Vec<(i32, LinuxEpollEvent)> = acc
                .into_iter()
                .map(|(fd, (events, data))| {
                    (
                        fd,
                        LinuxEpollEvent {
                            events,
                            _pad: 0,
                            data,
                        },
                    )
                })
                .collect();
            if ready_tagged.len() > max_events {
                let overflow: Vec<(i32, LinuxEpollEvent)> = ready_tagged.split_off(max_events);
                if let Some(mut open) =
                    crate::kernel::FileDescription::write_for_io(&open_file.description)
                {
                    if let OpenDescription::Epoll { pending_ready, .. } = &mut *open {
                        pending_ready.extend(overflow);
                    }
                }
            }
            for (fd, event) in &ready_tagged {
                crate::event_ring::rec(crate::event_ring::EPREADY, epfd, *fd, event.events as i32);
            }
            ready = ready_tagged.into_iter().map(|(_fd, event)| event).collect();

            crate::event_ring::rec(
                crate::event_ring::EPWAIT,
                kq_fd,
                ready.len() as i32,
                timeout_ms,
            );
            if ready.is_empty() && take.events.is_empty() && timeout_ms != 0 {
                let timeout = if timeout_ms < 0 {
                    None
                } else {
                    Some(Duration::from_millis(timeout_ms as u64))
                };
                if kq_drained_all_filtered {
                    // The instance kqueue is readable, but every drained event
                    // was masked by the guest interest. Poll kq_fd with an
                    // empty event mask: the poll-backed wait uses a short
                    // backstop to re-dispatch without spinning, while still
                    // observing a concurrent epoll_ctl MOD or a later HUP/ERR.
                    crate::probes::epoll_result(epfd, 0, 1, timeout_ms, 2);
                    crate::event_ring::rec(crate::event_ring::EPWFD, kq_fd, 0, timeout_ms);
                    let files = self.captured_file_table();
                    let built = if take.zone.is_some() {
                        zone_epoll_wait_fds(
                            &files,
                            epfd,
                            kq_fd,
                            carrick_abi::LinuxPollEvents::empty(),
                            &watched_guest_fds,
                        )
                    } else {
                        WaitFds::raw_one(kq_fd, 0).with_redispatch_and_watched_slots(
                            &files,
                            [epfd],
                            watched_guest_fds.iter().copied(),
                        )
                    };
                    let fds = match built {
                        Ok(fds) => fds,
                        Err(errno) => return Ok(DispatchOutcome::errno(errno)),
                    };
                    return Ok(DispatchOutcome::WaitOnFds {
                        fds,
                        timeout,
                        sig_mask,
                        completion: FdWaitCompletion::Poll { on_timeout: 0 },
                    });
                }
                if !has_interests {
                    // epoll_pwait with an empty interest set must still honour
                    // timeout + signal interruption, not return 0 immediately.
                    // Poll the instance's durable user-wake source as well: a
                    // concurrent epoll_ctl ADD can make the formerly-empty set
                    // ready and must force a registry recomputation.
                    crate::probes::epoll_result(epfd, 0, 1, timeout_ms, 2);
                    crate::event_ring::rec(
                        crate::event_ring::EPWFD,
                        kq_fd,
                        libc::POLLIN as i32,
                        timeout_ms,
                    );
                    let files = self.captured_file_table();
                    let built = if take.zone.is_some() {
                        zone_epoll_wait_fds(
                            &files,
                            epfd,
                            kq_fd,
                            carrick_abi::LinuxPollEvents::IN,
                            &watched_guest_fds,
                        )
                    } else {
                        WaitFds::raw_one(kq_fd, libc::POLLIN).with_redispatch_and_watched_slots(
                            &files,
                            [epfd],
                            watched_guest_fds.iter().copied(),
                        )
                    };
                    let fds = match built {
                        Ok(fds) => fds,
                        Err(errno) => return Ok(DispatchOutcome::errno(errno)),
                    };
                    return Ok(DispatchOutcome::WaitOnFds {
                        fds,
                        timeout,
                        sig_mask,
                        completion: FdWaitCompletion::Poll { on_timeout: 0 },
                    });
                }
                crate::probes::epoll_result(epfd, 0, 1, timeout_ms, 1);
                crate::probes::epoll_wait_fd(epfd, -1, kq_fd, libc::POLLIN as i32, timeout_ms);
                crate::event_ring::rec(
                    crate::event_ring::EPWFD,
                    kq_fd,
                    libc::POLLIN as i32,
                    timeout_ms,
                );
                // Poll the instance kqueue fd for readability. This avoids nesting
                // the epoll kqueue inside the per-thread kqueue, and unlike calling
                // kevent() here it does not consume pending epoll events before the
                // re-dispatched epoll_pwait can copy them out.
                let files = self.captured_file_table();
                let built = if take.zone.is_some() {
                    zone_epoll_wait_fds(
                        &files,
                        epfd,
                        kq_fd,
                        carrick_abi::LinuxPollEvents::IN,
                        &watched_guest_fds,
                    )
                } else {
                    WaitFds::raw_one(kq_fd, libc::POLLIN).with_redispatch_and_watched_slots(
                        &files,
                        [epfd],
                        watched_guest_fds.iter().copied(),
                    )
                };
                let fds = match built {
                    Ok(fds) => fds,
                    Err(errno) => return Ok(DispatchOutcome::errno(errno)),
                };
                return Ok(DispatchOutcome::WaitOnFds {
                    fds,
                    timeout,
                    sig_mask,
                    completion: FdWaitCompletion::Poll { on_timeout: 0 },
                });
            }

            crate::probes::epoll_result(
                epfd,
                (take.events.len() + ready.len()) as i32,
                0,
                timeout_ms,
                0,
            );
            deliver_epoll_reports(out, guest_abi, &take, ready)
        }
    }
}

#[cfg(test)]
mod synthetic_datagram_readiness_tests {
    use super::*;

    /// A datagram carrick itself queued on a host-backed UDP socket (the bridge
    /// DNS gateway's answer, a loopback ICMP echo reply) lives in
    /// `synthetic_recv`, not in the host kernel, so the host `poll(2)` that
    /// `epoll_ready_events` trusts for sockets can never see it. Linux reports
    /// EPOLLIN for any queued datagram; so must the recompute `epoll_pwait`
    /// runs on every host-backed interest, and the ET read-growth baseline
    /// must count its bytes the way it counts an in-memory pipe's.
    #[test]
    fn queued_synthetic_datagram_is_epollin_ready() {
        let dispatcher = SyscallDispatcher::new();
        let fd = match dispatcher.host_socket_install(LINUX_AF_INET, LINUX_SOCK_DGRAM, 0) {
            DispatchOutcome::Returned { value } => value as i32,
            other => panic!("udp socket creation failed: {other:?}"),
        };
        // An unbound, unconnected UDP socket: the host kernel has nothing
        // queued, so any readiness below comes from the synthetic queue alone.
        assert_eq!(dispatcher.epoll_ready_events(fd, LINUX_EPOLLIN), 0);
        assert_eq!(dispatcher.host_read_avail_for_poll(fd), 0);

        let payload = b"\x12\x34\x81\x80reply".to_vec();
        let source = socket_addr_to_linux_sockaddr("172.31.0.1:53".parse().unwrap()).unwrap();
        {
            let open_file = dispatcher.open_file(fd).expect("udp socket open file");
            let mut open = crate::kernel::FileDescription::write_for_io(&open_file.description)
                .expect("udp socket open description");
            let OpenDescription::HostSocket { synthetic_recv, .. } = &mut *open else {
                panic!("udp socket must be a HostSocket");
            };
            synthetic_recv.push_back((payload.clone(), source));
        }

        let ready = dispatcher.epoll_ready_events(fd, LINUX_EPOLLIN);
        assert_eq!(
            ready & LINUX_EPOLLIN,
            LINUX_EPOLLIN,
            "synthetic datagram must make the socket EPOLLIN-ready, got {ready:#x}"
        );
        assert_eq!(
            dispatcher.host_read_avail_for_poll(fd),
            payload.len() as u64,
            "the ET read-growth baseline must count synthetic bytes"
        );

        // Draining the queue takes the readiness with it.
        assert!(dispatcher.synthetic_datagram_drain(fd).is_some());
        assert_eq!(dispatcher.epoll_ready_events(fd, LINUX_EPOLLIN), 0);
        assert_eq!(dispatcher.host_read_avail_for_poll(fd), 0);
    }
}

#[cfg(test)]
pub(super) fn epoll_kqueue_for_wake_test(
    dispatcher: &SyscallDispatcher,
) -> crate::dispatch::EpollKqueue {
    let mut mux = crate::event_mux::make_event_multiplexer().expect("event multiplexer");
    mux.register_user(0).expect("register user wake");
    crate::dispatch::EpollKqueue::new(
        mux,
        Arc::clone(dispatcher.captured_file_table().epoll_wake_registry()),
    )
}

#[cfg(test)]
mod dns_gateway_wake_tests {
    use super::*;
    use hickory_proto::op::{Message, Query};
    use hickory_proto::rr::{Name, RecordType};

    fn poll_fd_readable(fd: i32) -> bool {
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd as *mut _, 1, 0) };
        rc == 1 && pfd.revents & libc::POLLIN != 0
    }

    /// The bridge DNS gateway answers a guest query in-process, straight into
    /// the socket's `synthetic_recv`. A thread already parked in `epoll_wait`
    /// on that socket sits on the instance kqueue, which only the host kernel
    /// or `notify_inmem_epoll` can pulse; the host never sees the reply, so
    /// the gateway must publish the wake itself (as the ICMP echo path does).
    #[test]
    fn dns_gateway_reply_wakes_parked_epoll_instance() {
        let network = crate::network::RuntimeNetwork::create(
            &carrick_spec::NetworkNamespaceSpec::bridge_default(
                Some("dns-epoll-wake".to_string()),
                Vec::new(),
                Vec::new(),
            ),
        )
        .expect("create bridge network");
        // Direct field assignment (net.rs is a child module of `dispatch`, so
        // the private field is visible) rather than
        // `SyscallDispatcher::with_network`: that constructor also publishes
        // the root net view process-wide and mounts `/etc/resolv.conf`,
        // neither of which this test needs and the former of which would leak
        // into sibling tests in the same process.
        let mut dispatcher = SyscallDispatcher::new();
        dispatcher.network = Arc::new(network);
        let gateway =
            std::net::SocketAddr::new(std::net::IpAddr::V4(dispatcher.network.spec.gateway_v4), 53);
        assert!(dispatcher.is_dns_gateway_addr(gateway));

        let fd = match dispatcher.host_socket_install(LINUX_AF_INET, LINUX_SOCK_DGRAM, 0) {
            DispatchOutcome::Returned { value } => value as i32,
            other => panic!("udp socket creation failed: {other:?}"),
        };

        // Exactly what `epoll_create1` builds (net.rs:4430-4439): a multiplexer
        // with its user-wake armed, registered in THIS dispatcher's wake
        // registry.
        let epoll = epoll_kqueue_for_wake_test(&dispatcher);
        assert!(
            !poll_fd_readable(epoll.poll_fd()),
            "a fresh epoll instance must be quiet"
        );

        let mut query = Message::query();
        query.add_query(Query::query(
            Name::from_ascii("localhost.").expect("name"),
            RecordType::A,
        ));
        let request = query.to_vec().expect("encode query");

        assert!(
            dispatcher.maybe_queue_dns_response(fd, &request, gateway),
            "the gateway must answer a query addressed to gateway_v4:53"
        );
        assert!(
            poll_fd_readable(epoll.poll_fd()),
            "DNS gateway reply must wake the epoll instance's poll fd"
        );

        let (reply, source) = dispatcher
            .synthetic_datagram_drain(fd)
            .expect("reply queued on the querying socket");
        assert_eq!(
            Message::from_vec(&reply).expect("parse reply").metadata.id,
            query.metadata.id
        );
        assert_eq!(source, socket_addr_to_linux_sockaddr(gateway).unwrap());
    }
}

#[cfg(test)]
mod epoll_interest_tests {
    use super::*;

    #[test]
    fn in_memory_pipe_host_filters_follow_the_linux_endpoint_direction() {
        let mut dispatcher = SyscallDispatcher::new();
        let mut memory = crate::dispatch::LinearMemory::new(0x1000, vec![0; 0x100]);
        let context = dispatcher.capture_one_task_context().unwrap();
        let reporter = CompatReporter::default();
        let outcome = dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(59, SyscallArgs::from([0x1000, 0, 0, 0, 0, 0])),
                &mut memory,
                &reporter,
            )
            .expect("pipe2 dispatch");
        assert_eq!(outcome, DispatchOutcome::Returned { value: 0 });
        let fds = memory.read_bytes(0x1000, 8).expect("pipe fds");
        let reader = i32::from_le_bytes(fds[0..4].try_into().unwrap());
        let writer = i32::from_le_bytes(fds[4..8].try_into().unwrap());

        let writer_read = dispatcher.epoll_effective_interest(writer, LINUX_EPOLLIN, 0, false);
        assert!(
            !writer_read.read && !writer_read.write,
            "a write endpoint's writable readiness pipe must not stand in for EPOLLIN"
        );
        let writer_write = dispatcher.epoll_effective_interest(writer, LINUX_EPOLLOUT, 0, false);
        assert!(writer_write.write);

        let reader_write = dispatcher.epoll_effective_interest(reader, LINUX_EPOLLOUT, 0, false);
        assert!(
            !reader_write.read && !reader_write.write,
            "a read endpoint's readable readiness pipe must not stand in for EPOLLOUT"
        );
        let reader_read = dispatcher.epoll_effective_interest(reader, LINUX_EPOLLIN, 0, false);
        assert!(reader_read.read);
    }

    #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "netbsd"))]
    #[test]
    fn et_write_latch_temporarily_disarms_host_write_filter() {
        let dispatcher = SyscallDispatcher::new();
        let events = LINUX_EPOLLET | LINUX_EPOLLIN | LINUX_EPOLLOUT;

        let fresh = dispatcher.epoll_effective_interest(12345, events, 0, false);
        assert!(fresh.read);
        assert!(fresh.write);

        let latched = dispatcher.epoll_effective_interest(12345, events, LINUX_EPOLLOUT, false);
        assert!(latched.read);
        assert!(!latched.write);

        let backpressured =
            dispatcher.epoll_effective_interest(12345, events, LINUX_EPOLLOUT, true);
        assert!(backpressured.read);
        assert!(backpressured.write);

        let level = dispatcher.epoll_effective_interest(
            12345,
            LINUX_EPOLLIN | LINUX_EPOLLOUT,
            LINUX_EPOLLOUT,
            false,
        );
        assert!(level.read);
        assert!(level.write);
    }

    #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "netbsd"))]
    #[test]
    fn et_terminal_latch_disarms_host_filters() {
        let dispatcher = SyscallDispatcher::new();
        let events = LINUX_EPOLLET | LINUX_EPOLLIN | LINUX_EPOLLOUT;

        let hup_latched = dispatcher.epoll_effective_interest(
            12345,
            events,
            LINUX_EPOLLIN | LINUX_EPOLLHUP,
            false,
        );
        assert!(!hup_latched.read);
        assert!(!hup_latched.write);

        let err_latched = dispatcher.epoll_effective_interest(12345, events, LINUX_EPOLLERR, false);
        assert!(!err_latched.read);
        assert!(!err_latched.write);

        let backpressured = dispatcher.epoll_effective_interest(
            12345,
            events,
            LINUX_EPOLLIN | LINUX_EPOLLHUP,
            true,
        );
        assert!(!backpressured.read);
        assert!(backpressured.write);

        let in_latched_zero =
            dispatcher.epoll_effective_interest(12345, events, LINUX_EPOLLIN, false);
        assert!(in_latched_zero.read);
        assert!(in_latched_zero.write);
    }
}

#[cfg(test)]
mod nested_epoll_readiness_tests {
    use super::*;
    use crate::dispatch::LinearMemory;

    fn create_epoll(
        dispatcher: &mut SyscallDispatcher,
        kernel: &crate::kernel::KernelContext,
        mem: &mut LinearMemory,
        reporter: &CompatReporter,
    ) -> i32 {
        let req = SyscallRequest::new(20, SyscallArgs::from([0, 0, 0, 0, 0, 0]));
        match dispatcher.dispatch(kernel, req, mem, reporter).unwrap() {
            DispatchOutcome::Returned { value } => value as i32,
            other => panic!("epoll_create1 failed: {other:?}"),
        }
    }

    fn create_eventfd(
        dispatcher: &mut SyscallDispatcher,
        kernel: &crate::kernel::KernelContext,
        mem: &mut LinearMemory,
        reporter: &CompatReporter,
        init_val: u64,
    ) -> i32 {
        let req = SyscallRequest::new(19, SyscallArgs::from([init_val, 0, 0, 0, 0, 0]));
        match dispatcher.dispatch(kernel, req, mem, reporter).unwrap() {
            DispatchOutcome::Returned { value } => value as i32,
            other => panic!("eventfd2 failed: {other:?}"),
        }
    }

    fn close_guest_fd(
        dispatcher: &mut SyscallDispatcher,
        kernel: &crate::kernel::KernelContext,
        mem: &mut LinearMemory,
        reporter: &CompatReporter,
        fd: i32,
    ) -> bool {
        let req = SyscallRequest::new(57, SyscallArgs::from([fd as u64, 0, 0, 0, 0, 0]));
        matches!(
            dispatcher.dispatch(kernel, req, mem, reporter),
            Ok(DispatchOutcome::Returned { value: 0 })
        )
    }

    fn write_guest_epoll_event(mem: &mut LinearMemory, address: u64, events: u32, data: u64) {
        let ev = LinuxEpollEvent {
            events,
            _pad: 0,
            data: carrick_abi::EpollUserData::from_guest(data),
        };
        mem.write_bytes(address, zerocopy::IntoBytes::as_bytes(&ev))
            .unwrap();
    }

    fn read_guest_epoll_event(mem: &LinearMemory, address: u64) -> LinuxEpollEvent {
        read_kernel_struct(mem, address).unwrap()
    }

    /// `man 7 epoll`: an item belongs to the (open file, fd number) it was
    /// added with. Register an eventfd, keep its file open through a dup,
    /// close the registered number and let a fresh eventfd reuse it: MOD and
    /// DEL of the fresh file are ENOENT (probe `epollzoneclose`).
    #[test]
    fn epoll_ctl_mod_del_of_a_reused_fd_number_is_enoent() {
        let mut dispatcher = SyscallDispatcher::new();
        let mut guest_mem = LinearMemory::new(0x1000, vec![0; 0x1000]);
        let kernel = dispatcher.capture_one_task_context().unwrap();
        let reporter = CompatReporter::default();
        let ctl = |dispatcher: &mut SyscallDispatcher,
                   mem: &mut LinearMemory,
                   epfd: i32,
                   op: u64,
                   fd: i32| {
            let req = SyscallRequest::new(
                21,
                SyscallArgs::from([epfd as u64, op, fd as u64, 0x1000, 0, 0]),
            );
            dispatcher.dispatch(&kernel, req, mem, &reporter).unwrap()
        };

        let epfd = create_epoll(&mut dispatcher, &kernel, &mut guest_mem, &reporter);
        let efd = create_eventfd(&mut dispatcher, &kernel, &mut guest_mem, &reporter, 0);
        write_guest_epoll_event(&mut guest_mem, 0x1000, LINUX_EPOLLIN, 111);
        assert!(matches!(
            ctl(
                &mut dispatcher,
                &mut guest_mem,
                epfd,
                LINUX_EPOLL_CTL_ADD,
                efd
            ),
            DispatchOutcome::Returned { value: 0 }
        ));
        let dup = SyscallRequest::new(23, SyscallArgs::from([efd as u64, 0, 0, 0, 0, 0]));
        let DispatchOutcome::Returned { value: dupfd } = dispatcher
            .dispatch(&kernel, dup, &mut guest_mem, &reporter)
            .unwrap()
        else {
            panic!("dup failed");
        };
        assert!(close_guest_fd(
            &mut dispatcher,
            &kernel,
            &mut guest_mem,
            &reporter,
            efd
        ));
        let fresh = create_eventfd(&mut dispatcher, &kernel, &mut guest_mem, &reporter, 0);
        assert_eq!(fresh, efd, "the fresh eventfd reuses the closed number");

        for op in [LINUX_EPOLL_CTL_MOD, LINUX_EPOLL_CTL_DEL] {
            assert_eq!(
                ctl(&mut dispatcher, &mut guest_mem, epfd, op, fresh),
                DispatchOutcome::errno(LINUX_ENOENT),
                "op {op} on a new file reusing a registered number"
            );
        }
        // The dup keeps the old file (and its item) alive throughout.
        assert!(dupfd >= 0);
    }

    /// Linux pipe poll: a write end whose last reader closed is both
    /// writable and in error, EPOLLOUT|EPOLLERR (probe `epollzonetrigger`,
    /// `writer_reader_closed_mask=12`).
    #[test]
    fn pipe_writer_with_closed_reader_is_out_and_err() {
        let mut dispatcher = SyscallDispatcher::new();
        let mut guest_mem = LinearMemory::new(0x1000, vec![0; 0x1000]);
        let kernel = dispatcher.capture_one_task_context().unwrap();
        let reporter = CompatReporter::default();
        let pipe2 = SyscallRequest::new(59, SyscallArgs::from([0x1000, 0, 0, 0, 0, 0]));
        assert!(matches!(
            dispatcher.dispatch(&kernel, pipe2, &mut guest_mem, &reporter),
            Ok(DispatchOutcome::Returned { value: 0 })
        ));
        let fds = guest_mem.read_bytes(0x1000, 8).unwrap();
        let read_fd = i32::from_ne_bytes([fds[0], fds[1], fds[2], fds[3]]);
        let write_fd = i32::from_ne_bytes([fds[4], fds[5], fds[6], fds[7]]);
        assert_eq!(
            dispatcher.epoll_ready_events(write_fd, LINUX_EPOLLOUT),
            LINUX_EPOLLOUT
        );
        assert!(close_guest_fd(
            &mut dispatcher,
            &kernel,
            &mut guest_mem,
            &reporter,
            read_fd
        ));
        assert_eq!(
            dispatcher.epoll_ready_events(write_fd, LINUX_EPOLLOUT),
            LINUX_EPOLLOUT | LINUX_EPOLLERR
        );
    }

    #[test]
    fn empty_inner_epoll_has_no_false_in_on_poll_or_outer_epoll() {
        let mut dispatcher = SyscallDispatcher::new();
        let mut guest_mem = LinearMemory::new(0x1000, vec![0; 0x1000]);
        let kernel = dispatcher.capture_one_task_context().unwrap();
        let reporter = CompatReporter::default();

        // Create empty inner epoll
        let inner_epfd = create_epoll(&mut dispatcher, &kernel, &mut guest_mem, &reporter);

        // Create outer epoll
        let outer_epfd = create_epoll(&mut dispatcher, &kernel, &mut guest_mem, &reporter);

        // Register inner in outer
        let event_ptr = 0x1000u64;
        write_guest_epoll_event(&mut guest_mem, event_ptr, LINUX_EPOLLIN, 42);

        let add_req = SyscallRequest::new(
            21,
            SyscallArgs::from([
                outer_epfd as u64,
                LINUX_EPOLL_CTL_ADD,
                inner_epfd as u64,
                event_ptr,
                0,
                0,
            ]),
        );
        assert!(matches!(
            dispatcher.dispatch(&kernel, add_req, &mut guest_mem, &reporter),
            Ok(DispatchOutcome::Returned { value: 0 })
        ));

        // Authoritative readiness must NOT return POLLIN/EPOLLIN because inner epoll has no deliverable events!
        assert_eq!(
            dispatcher.poll_ready_events(inner_epfd, LINUX_POLLIN),
            0,
            "empty inner epoll must not report POLLIN under poll(2)"
        );
        assert_eq!(
            dispatcher.epoll_ready_events(inner_epfd, LINUX_EPOLLIN),
            0,
            "empty inner epoll must not report EPOLLIN under epoll"
        );
        assert_eq!(
            dispatcher.epoll_ready_events(outer_epfd, LINUX_EPOLLIN),
            0,
            "outer epoll monitoring empty inner epoll must not report EPOLLIN"
        );
        assert_eq!(
            dispatcher.poll_ready_events(outer_epfd, LINUX_POLLIN),
            0,
            "outer epoll monitoring empty inner epoll must not report POLLIN"
        );
    }

    #[test]
    fn threaded_eventfd_nested_epoll_wake() {
        let mut dispatcher = SyscallDispatcher::new();
        let mut guest_mem = LinearMemory::new(0x1000, vec![0; 0x1000]);
        let kernel = dispatcher.capture_one_task_context().unwrap();
        let reporter = CompatReporter::default();

        // Create eventfd (initially 0)
        let efd = create_eventfd(&mut dispatcher, &kernel, &mut guest_mem, &reporter, 0);

        // Create inner epoll
        let inner_epfd = create_epoll(&mut dispatcher, &kernel, &mut guest_mem, &reporter);

        // Create outer epoll
        let outer_epfd = create_epoll(&mut dispatcher, &kernel, &mut guest_mem, &reporter);

        // Add efd to inner_epfd
        let event_ptr1 = 0x1000u64;
        write_guest_epoll_event(&mut guest_mem, event_ptr1, LINUX_EPOLLIN, 101);
        let add_efd = SyscallRequest::new(
            21,
            SyscallArgs::from([
                inner_epfd as u64,
                LINUX_EPOLL_CTL_ADD,
                efd as u64,
                event_ptr1,
                0,
                0,
            ]),
        );
        assert!(matches!(
            dispatcher.dispatch(&kernel, add_efd, &mut guest_mem, &reporter),
            Ok(DispatchOutcome::Returned { value: 0 })
        ));

        // Add inner_epfd to outer_epfd
        let event_ptr2 = 0x1020u64;
        write_guest_epoll_event(&mut guest_mem, event_ptr2, LINUX_EPOLLIN, 202);
        let add_inner = SyscallRequest::new(
            21,
            SyscallArgs::from([
                outer_epfd as u64,
                LINUX_EPOLL_CTL_ADD,
                inner_epfd as u64,
                event_ptr2,
                0,
                0,
            ]),
        );
        assert!(matches!(
            dispatcher.dispatch(&kernel, add_inner, &mut guest_mem, &reporter),
            Ok(DispatchOutcome::Returned { value: 0 })
        ));

        // Initially neither is ready
        assert_eq!(dispatcher.epoll_ready_events(inner_epfd, LINUX_EPOLLIN), 0);
        assert_eq!(dispatcher.epoll_ready_events(outer_epfd, LINUX_EPOLLIN), 0);

        // Get outer epoll's wait_queue
        let outer_file = dispatcher.open_file(outer_epfd).unwrap();
        let outer_wq = outer_file.wait_queue().unwrap();
        let outer_kqueue_poll_fd = dispatcher
            .host_fd_for_poll(outer_epfd)
            .map(|h| h.get())
            .unwrap_or(-1);

        // Spawn a background waiter that waits for outer epoll wake_queue or kqueue poll_fd
        let (tx, rx) = std::sync::mpsc::channel();
        let outer_wq_clone = Arc::clone(&outer_wq);
        let waiter = std::thread::spawn(move || {
            let wait_set = crate::kernel::WaitSet::for_current_executor();
            let _enrollment = wait_set.enroll(&outer_wq_clone);
            let mut pfd = libc::pollfd {
                fd: outer_kqueue_poll_fd,
                events: libc::POLLIN,
                revents: 0,
            };
            tx.send(()).unwrap();
            let outcome = wait_set.wait(&[], Some(std::time::Duration::from_secs(5)), || false);
            let kq_ready = if outer_kqueue_poll_fd >= 0 {
                unsafe { libc::poll(&mut pfd, 1, 0) }
            } else {
                0
            };
            (
                outcome == crate::kernel::WaitSetOutcome::Woken,
                kq_ready > 0 && pfd.revents & libc::POLLIN != 0,
            )
        });

        // Wait until waiter has enrolled
        rx.recv().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));

        // Write to eventfd (0 -> 1)
        let write_buf = 0x1040u64;
        guest_mem
            .write_bytes(write_buf, &1u64.to_le_bytes())
            .unwrap();
        let write_req =
            SyscallRequest::new(64, SyscallArgs::from([efd as u64, write_buf, 8, 0, 0, 0]));
        let write_outcome = dispatcher.dispatch(&kernel, write_req, &mut guest_mem, &reporter);
        assert!(matches!(
            write_outcome,
            Ok(DispatchOutcome::Returned { value: 8 })
        ));

        let (wq_woken, kq_woken) = waiter.join().expect("waiter thread joined");
        assert!(
            wq_woken,
            "registered wait queue must wake before deadline; late kqueue readiness={kq_woken}"
        );

        // After write, outer and inner are both ready
        assert_eq!(
            dispatcher.epoll_ready_events(inner_epfd, LINUX_EPOLLIN) & LINUX_EPOLLIN,
            LINUX_EPOLLIN
        );
        assert_eq!(
            dispatcher.epoll_ready_events(outer_epfd, LINUX_EPOLLIN) & LINUX_EPOLLIN,
            LINUX_EPOLLIN
        );
    }

    #[test]
    fn nested_epoll_dup_close_reuse() {
        let mut dispatcher = SyscallDispatcher::new();
        let mut guest_mem = LinearMemory::new(0x1000, vec![0; 0x1000]);
        let kernel = dispatcher.capture_one_task_context().unwrap();
        let reporter = CompatReporter::default();

        // Create eventfd (initially 0)
        let efd = create_eventfd(&mut dispatcher, &kernel, &mut guest_mem, &reporter, 0);

        // Create inner epoll
        let inner_epfd = create_epoll(&mut dispatcher, &kernel, &mut guest_mem, &reporter);

        // Add efd to inner_epfd
        let event_ptr1 = 0x1000u64;
        write_guest_epoll_event(&mut guest_mem, event_ptr1, LINUX_EPOLLIN, 101);
        let add_efd = SyscallRequest::new(
            21,
            SyscallArgs::from([
                inner_epfd as u64,
                LINUX_EPOLL_CTL_ADD,
                efd as u64,
                event_ptr1,
                0,
                0,
            ]),
        );
        assert!(matches!(
            dispatcher.dispatch(&kernel, add_efd, &mut guest_mem, &reporter),
            Ok(DispatchOutcome::Returned { value: 0 })
        ));

        // Dup inner_epfd to alias_inner_fd
        let inner_open_file = dispatcher.open_file(inner_epfd).unwrap();
        let alias_inner_fd = dispatcher
            .install_fd_at_or_above(30, inner_open_file)
            .unwrap();

        // Create outer epoll
        let outer_epfd = create_epoll(&mut dispatcher, &kernel, &mut guest_mem, &reporter);

        // Add inner_epfd to outer_epfd
        let event_ptr2 = 0x1020u64;
        write_guest_epoll_event(&mut guest_mem, event_ptr2, LINUX_EPOLLIN, 202);
        let add_inner = SyscallRequest::new(
            21,
            SyscallArgs::from([
                outer_epfd as u64,
                LINUX_EPOLL_CTL_ADD,
                inner_epfd as u64,
                event_ptr2,
                0,
                0,
            ]),
        );
        assert!(matches!(
            dispatcher.dispatch(&kernel, add_inner, &mut guest_mem, &reporter),
            Ok(DispatchOutcome::Returned { value: 0 })
        ));

        // Close original inner_epfd
        assert!(close_guest_fd(
            &mut dispatcher,
            &kernel,
            &mut guest_mem,
            &reporter,
            inner_epfd
        ));

        // Install a new Netlink socket (empty) into the exact slot inner_epfd
        let netlink_open_file = OpenFile::from_open_description_with_status_flags(
            Arc::new(RwLock::new(OpenDescription::Netlink {
                base: OpenDescriptionBase::new(0),
                protocol: 0,
                sock_type: LINUX_SOCK_DGRAM,
                pid: 0,
                groups: 0,
                recv_queue: VecDeque::new(),
                wait_queue: Arc::new(crate::kernel::WaitQueue::new()),
            })),
            0,
            0,
        );
        let reused_fd = dispatcher
            .install_fd_at_or_above(inner_epfd, netlink_open_file)
            .unwrap();
        assert_eq!(reused_fd, inner_epfd);

        // Write to eventfd (0 -> 1)
        let write_buf = 0x1040u64;
        guest_mem
            .write_bytes(write_buf, &1u64.to_le_bytes())
            .unwrap();
        let write_req =
            SyscallRequest::new(64, SyscallArgs::from([efd as u64, write_buf, 8, 0, 0, 0]));
        assert!(matches!(
            dispatcher.dispatch(&kernel, write_req, &mut guest_mem, &reporter),
            Ok(DispatchOutcome::Returned { value: 8 })
        ));

        // Outer epoll must report ready because it tracks the underlying Epoll description identity (referenced by alias_inner_fd)
        assert_eq!(
            dispatcher.epoll_ready_events(outer_epfd, LINUX_EPOLLIN) & LINUX_EPOLLIN,
            LINUX_EPOLLIN,
            "outer epoll must track stored description identity, not newly installed netlink at reused fd"
        );

        // Now close alias_inner_fd (the last handle to the inner epoll description)
        assert!(close_guest_fd(
            &mut dispatcher,
            &kernel,
            &mut guest_mem,
            &reporter,
            alias_inner_fd
        ));

        // Outer epoll must now evaluate to not ready because the target description is closed
        assert_eq!(
            dispatcher.epoll_ready_events(outer_epfd, LINUX_EPOLLIN),
            0,
            "outer epoll must not report ready after inner epoll description is closed"
        );
    }

    #[test]
    fn s1_epoll_refusal_keeps_pipe_bytes_and_pending_report() {
        use crate::dispatch::copyout::owner_fixture::OwnerRefusingMemory;
        let mut dispatcher = SyscallDispatcher::new();
        let kernel = dispatcher.capture_one_task_context().unwrap();
        let reporter = CompatReporter::default();
        let mut setup = LinearMemory::new(0x1000, vec![0; 0x2000]);
        let epfd = create_epoll(&mut dispatcher, &kernel, &mut setup, &reporter);
        assert_eq!(
            dispatcher
                .dispatch(
                    &kernel,
                    SyscallRequest::new(59, SyscallArgs::from([0x1800, 0, 0, 0, 0, 0])),
                    &mut setup,
                    &reporter
                )
                .unwrap(),
            DispatchOutcome::Returned { value: 0 }
        );
        let fds = setup.read_bytes(0x1800, 8).unwrap();
        let reader = i32::from_le_bytes(fds[..4].try_into().unwrap());
        let writer = i32::from_le_bytes(fds[4..].try_into().unwrap());
        setup.write_bytes(0x1900, b"pipe").unwrap();
        assert_eq!(
            dispatcher
                .dispatch(
                    &kernel,
                    SyscallRequest::new(64, SyscallArgs::from([writer as u64, 0x1900, 4, 0, 0, 0])),
                    &mut setup,
                    &reporter
                )
                .unwrap(),
            DispatchOutcome::Returned { value: 4 }
        );
        write_guest_epoll_event(&mut setup, 0x1000, LINUX_EPOLLIN | LINUX_EPOLLONESHOT, 711);
        assert_eq!(
            dispatcher
                .dispatch(
                    &kernel,
                    SyscallRequest::new(
                        21,
                        SyscallArgs::from([
                            epfd as u64,
                            LINUX_EPOLL_CTL_ADD,
                            reader as u64,
                            0x1000,
                            0,
                            0
                        ])
                    ),
                    &mut setup,
                    &reporter
                )
                .unwrap(),
            DispatchOutcome::Returned { value: 0 }
        );
        let mut memory = OwnerRefusingMemory::new(0x1000, 0x1000, 0xa5);
        let request = memory.refuse_next_supply_grant();
        let call = SyscallRequest::new(22, SyscallArgs::from([epfd as u64, 0x1100, 1, 0, 0, 0]));
        assert_eq!(
            dispatcher
                .dispatch(&kernel, call, &mut memory, &reporter)
                .unwrap(),
            DispatchOutcome::OwnerMemorySupply {
                request,
                committed: 0
            }
        );
        assert_eq!(
            dispatcher
                .dispatch(&kernel, call, &mut memory, &reporter)
                .unwrap(),
            DispatchOutcome::Returned { value: 1 }
        );
        assert_eq!(
            dispatcher
                .dispatch(
                    &kernel,
                    SyscallRequest::new(63, SyscallArgs::from([reader as u64, 0x1200, 4, 0, 0, 0])),
                    &mut setup,
                    &reporter
                )
                .unwrap(),
            DispatchOutcome::Returned { value: 4 }
        );
        assert_eq!(setup.read_bytes(0x1200, 4).unwrap(), b"pipe");
    }

    #[test]
    fn s1_epoll_copyout_encodes_both_guest_layouts() {
        use crate::dispatch::copyout::owner_fixture::OwnerRefusingMemory;
        let dispatcher = SyscallDispatcher::new();
        let kernel = dispatcher.capture_one_task_context().unwrap();
        for abi in [LinuxGuestAbi::Aarch64, LinuxGuestAbi::X86_64] {
            let mut memory = OwnerRefusingMemory::new(0x1000, 32, 0xa5);
            let size = match abi {
                LinuxGuestAbi::Aarch64 => 16,
                LinuxGuestAbi::X86_64 => 12,
            };
            let out = copyout::prepare_array(
                &kernel,
                &mut memory,
                carrick_guest_mem::GuestVa::new(0x1000),
                1,
                size,
            )
            .unwrap();
            let event = LinuxEpollEvent {
                events: LINUX_EPOLLIN,
                _pad: 0,
                data: carrick_abi::EpollUserData::from_guest(711),
            };
            assert_eq!(
                write_epoll_events(out, &[event], abi).unwrap(),
                DispatchOutcome::Returned { value: 1 }
            );
            assert_eq!(
                memory.inner.read_bytes(0x1000, 4).unwrap(),
                LINUX_EPOLLIN.to_le_bytes()
            );
            assert_eq!(
                memory
                    .inner
                    .read_bytes(0x1000 + size as u64 - 8, 8)
                    .unwrap(),
                711u64.to_le_bytes()
            );
            assert_eq!(
                memory
                    .inner
                    .read_bytes(0x1000 + size as u64, 32 - size)
                    .unwrap(),
                vec![0xa5; 32 - size]
            );
        }
    }

    #[test]
    fn s1_host_epoll_refusals_preserve_edge_and_empty_host_policy() {
        use crate::dispatch::copyout::owner_fixture::OwnerRefusingMemory;
        for supply in [false, true] {
            let mut dispatcher = SyscallDispatcher::new();
            let kernel = dispatcher.capture_one_task_context().unwrap();
            let reporter = CompatReporter::default();
            let mut setup = LinearMemory::new(0x1000, vec![0; 0x2000]);
            let fd = match dispatcher.host_socket_install(LINUX_AF_INET, LINUX_SOCK_DGRAM, 0) {
                DispatchOutcome::Returned { value } => value as i32,
                other => panic!("host UDP socket: {other:?}"),
            };
            let epfd = create_epoll(&mut dispatcher, &kernel, &mut setup, &reporter);
            write_guest_epoll_event(&mut setup, 0x1000, LINUX_EPOLLOUT | LINUX_EPOLLET, 711);
            assert_eq!(
                dispatcher
                    .dispatch(
                        &kernel,
                        SyscallRequest::new(
                            21,
                            SyscallArgs::from([
                                epfd as u64,
                                LINUX_EPOLL_CTL_ADD,
                                fd as u64,
                                0x1000,
                                0,
                                0
                            ])
                        ),
                        &mut setup,
                        &reporter
                    )
                    .unwrap(),
                DispatchOutcome::Returned { value: 0 }
            );
            let mut memory = OwnerRefusingMemory::new(0x1000, 0x2000, 0xa5);
            let expected = if supply {
                DispatchOutcome::OwnerMemorySupply {
                    request: memory.refuse_next_supply_grant(),
                    committed: 0,
                }
            } else {
                DispatchOutcome::OwnerMemoryWait {
                    wait: memory.refuse_next(),
                    committed: 0,
                }
            };
            let request =
                SyscallRequest::new(22, SyscallArgs::from([epfd as u64, 0x1100, 1, 0, 0, 0]));
            assert_eq!(
                dispatcher
                    .dispatch(&kernel, request, &mut memory, &reporter)
                    .unwrap(),
                expected
            );
            assert_eq!(memory.read_bytes(0x1100, 16).unwrap(), [0xa5; 16]);
            assert_eq!(
                dispatcher
                    .dispatch(&kernel, request, &mut memory, &reporter)
                    .unwrap(),
                DispatchOutcome::Returned { value: 1 }
            );
            let event: LinuxEpollEvent = read_kernel_struct(&memory, 0x1100).unwrap();
            assert_ne!(event.events & LINUX_EPOLLOUT, 0);
            let data = event.data;
            assert_eq!(data.raw(), 711);
            assert_eq!(
                dispatcher
                    .dispatch(&kernel, request, &mut memory, &reporter)
                    .unwrap(),
                DispatchOutcome::Returned { value: 0 }
            );
            // Deliberate #986 limitation: a host-backed set keeps prepare-first
            // ordering even when the previously delivered edge is no longer ready.
            let wait = memory.refuse_next();
            assert_eq!(
                dispatcher
                    .dispatch(&kernel, request, &mut memory, &reporter)
                    .unwrap(),
                DispatchOutcome::OwnerMemoryWait { wait, committed: 0 }
            );
            assert_eq!(
                dispatcher
                    .dispatch(&kernel, request, &mut memory, &reporter)
                    .unwrap(),
                DispatchOutcome::Returned { value: 0 }
            );
        }
    }

    #[test]
    fn epoll_ctl_read_refusal_redispatches_before_add() {
        use crate::dispatch::copyout::owner_fixture::OwnerRefusingMemory;
        for abi in [LinuxGuestAbi::Aarch64, LinuxGuestAbi::X86_64] {
            let mut dispatcher = SyscallDispatcher::new();
            let kernel = dispatcher.capture_one_task_context().unwrap();
            let sibling = kernel
                .kernel()
                .clone_thread(
                    &kernel,
                    crate::kernel::ClonePlan::from_flags(
                        carrick_abi::LinuxCloneFlags::VM
                            | carrick_abi::LinuxCloneFlags::SIGHAND
                            | carrick_abi::LinuxCloneFlags::THREAD,
                    )
                    .unwrap(),
                    carrick_hal::ThreadId::synthetic_for_tests(1704),
                    None,
                )
                .unwrap();
            let kernel = kernel
                .kernel()
                .context(kernel.task().key().id, kernel.thread().key().tid)
                .unwrap();
            assert!(kernel.exact_thread_is_live() && sibling.exact_thread_is_live());
            assert_eq!(kernel.shared().mm().id(), sibling.shared().mm().id());
            let reporter = CompatReporter::default();
            let mut setup = LinearMemory::new(0x1000, vec![0; 0x2000]);
            let efd = create_eventfd(&mut dispatcher, &kernel, &mut setup, &reporter, 1);
            let epfd = create_epoll(&mut dispatcher, &kernel, &mut setup, &reporter);
            let mut memory = OwnerRefusingMemory::new(0x1000, 0x2000, 0xa5);
            let mut bytes = vec![
                0;
                if abi == LinuxGuestAbi::Aarch64 {
                    16
                } else {
                    12
                }
            ];
            bytes[..4].copy_from_slice(&(LINUX_EPOLLIN | LINUX_EPOLLONESHOT).to_le_bytes());
            let offset = bytes.len() - 8;
            bytes[offset..].copy_from_slice(&1704u64.to_le_bytes());
            memory.seed(0x1000, &bytes);
            let request = SyscallRequest::new(
                21,
                SyscallArgs::from([epfd as u64, LINUX_EPOLL_CTL_ADD, efd as u64, 0x1000, 0, 0]),
            )
            .with_guest_abi(abi);
            let wait = memory.refuse_next_read();
            assert_eq!(
                dispatcher
                    .dispatch(&kernel, request, &mut memory, &reporter)
                    .unwrap(),
                DispatchOutcome::OwnerMemoryWait { wait, committed: 0 }
            );
            assert_eq!(
                dispatcher
                    .dispatch(&kernel, request, &mut memory, &reporter)
                    .unwrap(),
                DispatchOutcome::Returned { value: 0 }
            );
            assert_eq!(
                dispatcher
                    .dispatch(&kernel, request, &mut memory, &reporter)
                    .unwrap(),
                DispatchOutcome::errno(LINUX_EEXIST)
            );
            // Both wait variants read the temporary mask before fd lookup.
            for nr in [22, 441] {
                let request =
                    SyscallRequest::new(nr, SyscallArgs::from([u64::MAX, 0x1100, 1, 0, 0x1200, 8]))
                        .with_guest_abi(abi);
                memory.seed(0x1200, &[0; 8]);
                let wait = memory.refuse_next_read();
                assert_eq!(
                    dispatcher
                        .dispatch(&kernel, request, &mut memory, &reporter)
                        .unwrap(),
                    DispatchOutcome::OwnerMemoryWait { wait, committed: 0 }
                );
                assert_eq!(
                    dispatcher
                        .dispatch(&kernel, request, &mut memory, &reporter)
                        .unwrap(),
                    DispatchOutcome::errno(LINUX_EBADF)
                );
            }
            // Output supply is admitted before consuming or disarming readiness.
            let request =
                SyscallRequest::new(22, SyscallArgs::from([epfd as u64, 0x1100, 1, 0, 0, 0]))
                    .with_guest_abi(abi);
            let supply = memory.refuse_next_supply_grant();
            assert_eq!(
                dispatcher
                    .dispatch(&kernel, request, &mut memory, &reporter)
                    .unwrap(),
                DispatchOutcome::OwnerMemorySupply {
                    request: supply,
                    committed: 0
                }
            );
            assert_eq!(
                memory.inner.read_bytes(0x1100, bytes.len()).unwrap(),
                vec![0xa5; bytes.len()]
            );
            assert_eq!(
                dispatcher
                    .dispatch(&kernel, request, &mut memory, &reporter)
                    .unwrap(),
                DispatchOutcome::Returned { value: 1 }
            );
            bytes[..4].copy_from_slice(&LINUX_EPOLLIN.to_le_bytes());
            assert_eq!(memory.inner.read_bytes(0x1100, bytes.len()).unwrap(), bytes);
            assert_eq!(
                dispatcher
                    .dispatch(&kernel, request, &mut memory, &reporter)
                    .unwrap(),
                DispatchOutcome::Returned { value: 0 }
            );
            assert_eq!(memory.commits.len(), 1);
        }
    }

    #[test]
    fn epoll_ctl_mod_read_refusal_redispatches_before_replacing_mask() {
        use crate::dispatch::copyout::owner_fixture::OwnerRefusingMemory;
        for abi in [LinuxGuestAbi::Aarch64, LinuxGuestAbi::X86_64] {
            let mut dispatcher = SyscallDispatcher::new();
            let kernel = dispatcher.capture_one_task_context().unwrap();
            let sibling = kernel
                .kernel()
                .clone_thread(
                    &kernel,
                    crate::kernel::ClonePlan::from_flags(
                        carrick_abi::LinuxCloneFlags::VM
                            | carrick_abi::LinuxCloneFlags::SIGHAND
                            | carrick_abi::LinuxCloneFlags::THREAD,
                    )
                    .unwrap(),
                    carrick_hal::ThreadId::synthetic_for_tests(1704),
                    None,
                )
                .unwrap();
            let kernel = kernel
                .kernel()
                .context(kernel.task().key().id, kernel.thread().key().tid)
                .unwrap();
            assert!(kernel.exact_thread_is_live() && sibling.exact_thread_is_live());
            assert_eq!(kernel.shared().mm().id(), sibling.shared().mm().id());
            let reporter = CompatReporter::default();
            let mut setup = LinearMemory::new(0x1000, vec![0; 0x2000]);
            let efd = create_eventfd(&mut dispatcher, &kernel, &mut setup, &reporter, 1);
            let epfd = create_epoll(&mut dispatcher, &kernel, &mut setup, &reporter);
            let mut memory = OwnerRefusingMemory::new(0x1000, 0x2000, 0xa5);
            let mut bytes = vec![
                0;
                if abi == LinuxGuestAbi::Aarch64 {
                    16
                } else {
                    12
                }
            ];
            bytes[..4].copy_from_slice(&(LINUX_EPOLLIN | LINUX_EPOLLONESHOT).to_le_bytes());
            let offset = bytes.len() - 8;
            bytes[offset..].copy_from_slice(&1704u64.to_le_bytes());
            memory.seed(0x1000, &bytes);
            let request = SyscallRequest::new(
                21,
                SyscallArgs::from([epfd as u64, LINUX_EPOLL_CTL_ADD, efd as u64, 0x1000, 0, 0]),
            )
            .with_guest_abi(abi);
            // Register writable interest first; MOD must replace it with readable.
            memory.seed(0x1000, &{
                let mut old = bytes.clone();
                old[..4].copy_from_slice(&LINUX_EPOLLOUT.to_le_bytes());
                old
            });
            assert_eq!(
                dispatcher
                    .dispatch(&kernel, request, &mut memory, &reporter)
                    .unwrap(),
                DispatchOutcome::Returned { value: 0 }
            );
            memory.seed(0x1000, &bytes);
            let request = SyscallRequest::new(
                21,
                SyscallArgs::from([epfd as u64, LINUX_EPOLL_CTL_MOD, efd as u64, 0x1000, 0, 0]),
            )
            .with_guest_abi(abi);
            let wait = memory.refuse_next_read();
            assert_eq!(
                dispatcher
                    .dispatch(&kernel, request, &mut memory, &reporter)
                    .unwrap(),
                DispatchOutcome::OwnerMemoryWait { wait, committed: 0 }
            );
            assert_eq!(
                dispatcher
                    .dispatch(&kernel, request, &mut memory, &reporter)
                    .unwrap(),
                DispatchOutcome::Returned { value: 0 }
            );
            // Output supply is admitted before consuming or disarming readiness.
            let request =
                SyscallRequest::new(22, SyscallArgs::from([epfd as u64, 0x1100, 1, 0, 0, 0]))
                    .with_guest_abi(abi);
            let supply = memory.refuse_next_supply_grant();
            assert_eq!(
                dispatcher
                    .dispatch(&kernel, request, &mut memory, &reporter)
                    .unwrap(),
                DispatchOutcome::OwnerMemorySupply {
                    request: supply,
                    committed: 0
                }
            );
            assert_eq!(
                memory.inner.read_bytes(0x1100, bytes.len()).unwrap(),
                vec![0xa5; bytes.len()]
            );
            assert_eq!(
                dispatcher
                    .dispatch(&kernel, request, &mut memory, &reporter)
                    .unwrap(),
                DispatchOutcome::Returned { value: 1 }
            );
            bytes[..4].copy_from_slice(&LINUX_EPOLLIN.to_le_bytes());
            assert_eq!(memory.inner.read_bytes(0x1100, bytes.len()).unwrap(), bytes);
            assert_eq!(
                dispatcher
                    .dispatch(&kernel, request, &mut memory, &reporter)
                    .unwrap(),
                DispatchOutcome::Returned { value: 0 }
            );
            assert_eq!(memory.commits.len(), 1);
        }
    }

    #[test]
    fn epoll_pwait2_timeout_read_refusal_redispatches_before_wait() {
        use crate::dispatch::copyout::owner_fixture::OwnerRefusingMemory;
        for abi in [LinuxGuestAbi::Aarch64, LinuxGuestAbi::X86_64] {
            let mut dispatcher = SyscallDispatcher::new();
            let kernel = dispatcher.capture_one_task_context().unwrap();
            let reporter = CompatReporter::default();
            let mut setup = LinearMemory::new(0x1000, vec![0; 0x2000]);
            let epfd = create_epoll(&mut dispatcher, &kernel, &mut setup, &reporter);
            let mut memory = OwnerRefusingMemory::new(0x1000, 0x2000, 0xa5);
            memory.seed(0x1200, &[0; 16]);
            let request = SyscallRequest::new(
                441,
                SyscallArgs::from([epfd as u64, 0x1100, 1, 0x1200, 0, 0]),
            )
            .with_guest_abi(abi);
            let wait = memory.refuse_next_read();
            assert_eq!(
                dispatcher
                    .dispatch(&kernel, request, &mut memory, &reporter)
                    .unwrap(),
                DispatchOutcome::OwnerMemoryWait { wait, committed: 0 }
            );
            assert_eq!(memory.inner.read_bytes(0x1100, 16).unwrap(), vec![0xa5; 16]);
            assert_eq!(
                dispatcher
                    .dispatch(&kernel, request, &mut memory, &reporter)
                    .unwrap(),
                DispatchOutcome::Returned { value: 0 }
            );
            let bad = SyscallRequest::new(
                441,
                SyscallArgs::from([epfd as u64, 0x1100, 1, 0x9000, 0, 0]),
            )
            .with_guest_abi(abi);
            assert_eq!(
                dispatcher
                    .dispatch(&kernel, bad, &mut memory, &reporter)
                    .unwrap(),
                DispatchOutcome::errno(LINUX_EFAULT)
            );
            memory.seed(0x1200, &(-1i64).to_le_bytes());
            assert_eq!(
                dispatcher
                    .dispatch(&kernel, request, &mut memory, &reporter)
                    .unwrap(),
                DispatchOutcome::errno(LINUX_EINVAL)
            );
        }
    }

    #[test]
    fn s1_empty_epoll_skips_owner_preparation() {
        use crate::dispatch::copyout::owner_fixture::OwnerRefusingMemory;
        let mut dispatcher = SyscallDispatcher::new();
        let kernel = dispatcher.capture_one_task_context().unwrap();
        let reporter = CompatReporter::default();
        let mut setup = LinearMemory::new(0x1000, vec![0; 0x2000]);
        let epfd = create_epoll(&mut dispatcher, &kernel, &mut setup, &reporter);
        let mut memory = OwnerRefusingMemory::new(0x1000, 16, 0xa5);
        memory.refuse_next();
        assert_eq!(
            dispatcher
                .dispatch(
                    &kernel,
                    SyscallRequest::new(22, SyscallArgs::from([epfd as u64, 0x1000, 64, 0, 0, 0])),
                    &mut memory,
                    &reporter
                )
                .unwrap(),
            DispatchOutcome::Returned { value: 0 }
        );
        assert_eq!(memory.prepares, 0);
    }

    #[test]
    fn s1_epoll_copyout_refusal_preserves_oneshot_and_edge_readiness() {
        use crate::dispatch::copyout::owner_fixture::OwnerRefusingMemory;
        for supply in [true, false] {
            for flags in [LINUX_EPOLLONESHOT, LINUX_EPOLLET] {
                let mut dispatcher = SyscallDispatcher::new();
                let kernel = dispatcher.capture_one_task_context().unwrap();
                let reporter = CompatReporter::default();
                let mut setup = LinearMemory::new(0x1000, vec![0; 0x2000]);
                let efd = create_eventfd(&mut dispatcher, &kernel, &mut setup, &reporter, 1);
                let epfd = create_epoll(&mut dispatcher, &kernel, &mut setup, &reporter);
                write_guest_epoll_event(&mut setup, 0x1000, LINUX_EPOLLIN | flags, 711);
                assert_eq!(
                    dispatcher
                        .dispatch(
                            &kernel,
                            SyscallRequest::new(
                                21,
                                SyscallArgs::from([
                                    epfd as u64,
                                    LINUX_EPOLL_CTL_ADD,
                                    efd as u64,
                                    0x1000,
                                    0,
                                    0
                                ])
                            ),
                            &mut setup,
                            &reporter
                        )
                        .unwrap(),
                    DispatchOutcome::Returned { value: 0 }
                );
                let mut memory = OwnerRefusingMemory::new(0x1000, 0x2000, 0xa5);
                let expected = if supply {
                    DispatchOutcome::OwnerMemorySupply {
                        request: memory.refuse_next_supply_grant(),
                        committed: 0,
                    }
                } else {
                    DispatchOutcome::OwnerMemoryWait {
                        wait: memory.refuse_next(),
                        committed: 0,
                    }
                };
                let request =
                    SyscallRequest::new(22, SyscallArgs::from([epfd as u64, 0x1100, 1, 0, 0, 0]));
                assert_eq!(
                    dispatcher
                        .dispatch(&kernel, request, &mut memory, &reporter)
                        .unwrap(),
                    expected
                );
                assert_eq!(memory.read_bytes(0x1100, 16).unwrap(), [0xa5; 16]);
                assert_eq!(
                    memory.prepares, 1,
                    "refusal must stop before any state consumption"
                );
                assert_eq!(
                    dispatcher
                        .dispatch(&kernel, request, &mut memory, &reporter)
                        .unwrap(),
                    DispatchOutcome::Returned { value: 1 }
                );
                let event: LinuxEpollEvent = read_kernel_struct(&memory, 0x1100).unwrap();
                assert_eq!(event.events & LINUX_EPOLLIN, LINUX_EPOLLIN);
                let data = event.data;
                assert_eq!(data.raw(), 711);
                assert_eq!(
                    dispatcher
                        .dispatch(&kernel, request, &mut memory, &reporter)
                        .unwrap(),
                    DispatchOutcome::Returned { value: 0 }
                );
            }
        }
    }

    #[test]
    fn nested_epoll_et_and_oneshot() {
        let mut dispatcher = SyscallDispatcher::new();
        let mut guest_mem = LinearMemory::new(0x1000, vec![0; 0x2000]);
        let kernel = dispatcher.capture_one_task_context().unwrap();
        let reporter = CompatReporter::default();

        // EventFd 1 (for ET test)
        let efd1 = create_eventfd(&mut dispatcher, &kernel, &mut guest_mem, &reporter, 0);
        let inner1 = create_epoll(&mut dispatcher, &kernel, &mut guest_mem, &reporter);
        let outer1 = create_epoll(&mut dispatcher, &kernel, &mut guest_mem, &reporter);

        // Add efd1 to inner1
        let ep1 = 0x1000u64;
        write_guest_epoll_event(&mut guest_mem, ep1, LINUX_EPOLLIN, 1);
        let _ = dispatcher.dispatch(
            &kernel,
            SyscallRequest::new(
                21,
                SyscallArgs::from([inner1 as u64, LINUX_EPOLL_CTL_ADD, efd1 as u64, ep1, 0, 0]),
            ),
            &mut guest_mem,
            &reporter,
        );

        // Add inner1 to outer1 with EPOLLET | EPOLLIN
        let ep2 = 0x1020u64;
        write_guest_epoll_event(&mut guest_mem, ep2, LINUX_EPOLLET | LINUX_EPOLLIN, 2);
        let _ = dispatcher.dispatch(
            &kernel,
            SyscallRequest::new(
                21,
                SyscallArgs::from([outer1 as u64, LINUX_EPOLL_CTL_ADD, inner1 as u64, ep2, 0, 0]),
            ),
            &mut guest_mem,
            &reporter,
        );

        // Write to efd1 (0 -> 1)
        let write_buf = 0x1040u64;
        guest_mem
            .write_bytes(write_buf, &1u64.to_le_bytes())
            .unwrap();
        let _ = dispatcher.dispatch(
            &kernel,
            SyscallRequest::new(64, SyscallArgs::from([efd1 as u64, write_buf, 8, 0, 0, 0])),
            &mut guest_mem,
            &reporter,
        );

        // Outer1 is ready
        assert_eq!(
            dispatcher.epoll_ready_events(outer1, LINUX_EPOLLIN) & LINUX_EPOLLIN,
            LINUX_EPOLLIN
        );

        // Consume outer1 readiness via epoll_pwait (syscall 22 on aarch64)
        let events_out = 0x1100u64;
        let wait_outcome = dispatcher.dispatch(
            &kernel,
            SyscallRequest::new(
                22,
                SyscallArgs::from([outer1 as u64, events_out, 10, 0, 0, 0]),
            ),
            &mut guest_mem,
            &reporter,
        );
        assert!(
            matches!(&wait_outcome, Ok(DispatchOutcome::Returned { value: 1 })),
            "outer ET epoll first delivery: {wait_outcome:?}"
        );

        // Verify delivered 16-byte event struct and user data payload
        let delivered_event = read_guest_epoll_event(&guest_mem, events_out);
        assert_eq!(
            { delivered_event.events } & LINUX_EPOLLIN,
            LINUX_EPOLLIN,
            "delivered event mask must include EPOLLIN"
        );
        assert_eq!(
            delivered_event.data.raw(),
            2,
            "delivered event data must match registered payload"
        );

        // Outer1 is now latched (ET suppresses repeat report without new readiness change)
        assert_eq!(
            dispatcher.epoll_ready_events(outer1, LINUX_EPOLLIN),
            0,
            "ET registration must be suppressed once latched"
        );

        // Test ONESHOT:
        let outer2 = create_epoll(&mut dispatcher, &kernel, &mut guest_mem, &reporter);
        let ep3 = 0x1060u64;
        write_guest_epoll_event(&mut guest_mem, ep3, LINUX_EPOLLONESHOT | LINUX_EPOLLIN, 3);
        let _ = dispatcher.dispatch(
            &kernel,
            SyscallRequest::new(
                21,
                SyscallArgs::from([outer2 as u64, LINUX_EPOLL_CTL_ADD, inner1 as u64, ep3, 0, 0]),
            ),
            &mut guest_mem,
            &reporter,
        );

        // Outer2 is ready
        assert_eq!(
            dispatcher.epoll_ready_events(outer2, LINUX_EPOLLIN) & LINUX_EPOLLIN,
            LINUX_EPOLLIN
        );

        // Consume outer2 readiness via epoll_pwait (disarms ONESHOT)
        let wait_outcome2 = dispatcher.dispatch(
            &kernel,
            SyscallRequest::new(
                22,
                SyscallArgs::from([outer2 as u64, events_out, 10, 0, 0, 0]),
            ),
            &mut guest_mem,
            &reporter,
        );
        assert!(matches!(
            wait_outcome2,
            Ok(DispatchOutcome::Returned { value: 1 })
        ));

        let delivered_event2 = read_guest_epoll_event(&guest_mem, events_out);
        assert_eq!(delivered_event2.data.raw(), 3);

        // Outer2 is now not ready (disarmed by delivery)
        assert_eq!(
            dispatcher.epoll_ready_events(outer2, LINUX_EPOLLIN),
            0,
            "disarmed ONESHOT registration must not report ready"
        );

        // Re-arm via MOD
        write_guest_epoll_event(&mut guest_mem, ep3, LINUX_EPOLLONESHOT | LINUX_EPOLLIN, 33);
        let _ = dispatcher.dispatch(
            &kernel,
            SyscallRequest::new(
                21,
                SyscallArgs::from([outer2 as u64, LINUX_EPOLL_CTL_MOD, inner1 as u64, ep3, 0, 0]),
            ),
            &mut guest_mem,
            &reporter,
        );

        // Outer2 is ready again
        assert_eq!(
            dispatcher.epoll_ready_events(outer2, LINUX_EPOLLIN) & LINUX_EPOLLIN,
            LINUX_EPOLLIN,
            "re-armed ONESHOT registration must report ready"
        );
    }

    #[test]
    fn nested_epoll_drain_and_rearm() {
        let mut dispatcher = SyscallDispatcher::new();
        let mut guest_mem = LinearMemory::new(0x1000, vec![0; 0x1000]);
        let kernel = dispatcher.capture_one_task_context().unwrap();
        let reporter = CompatReporter::default();

        let efd = create_eventfd(&mut dispatcher, &kernel, &mut guest_mem, &reporter, 0);
        let inner = create_epoll(&mut dispatcher, &kernel, &mut guest_mem, &reporter);
        let outer = create_epoll(&mut dispatcher, &kernel, &mut guest_mem, &reporter);

        let ep1 = 0x1000u64;
        write_guest_epoll_event(&mut guest_mem, ep1, LINUX_EPOLLIN, 10);
        let _ = dispatcher.dispatch(
            &kernel,
            SyscallRequest::new(
                21,
                SyscallArgs::from([inner as u64, LINUX_EPOLL_CTL_ADD, efd as u64, ep1, 0, 0]),
            ),
            &mut guest_mem,
            &reporter,
        );

        let ep2 = 0x1020u64;
        write_guest_epoll_event(&mut guest_mem, ep2, LINUX_EPOLLIN, 20);
        let _ = dispatcher.dispatch(
            &kernel,
            SyscallRequest::new(
                21,
                SyscallArgs::from([outer as u64, LINUX_EPOLL_CTL_ADD, inner as u64, ep2, 0, 0]),
            ),
            &mut guest_mem,
            &reporter,
        );

        // Initial: 0
        assert_eq!(dispatcher.epoll_ready_events(inner, LINUX_EPOLLIN), 0);
        assert_eq!(dispatcher.epoll_ready_events(outer, LINUX_EPOLLIN), 0);

        // Write 5 to eventfd
        let write_buf = 0x1040u64;
        guest_mem
            .write_bytes(write_buf, &5u64.to_le_bytes())
            .unwrap();
        let _ = dispatcher.dispatch(
            &kernel,
            SyscallRequest::new(64, SyscallArgs::from([efd as u64, write_buf, 8, 0, 0, 0])),
            &mut guest_mem,
            &reporter,
        );

        // Both ready
        assert_eq!(
            dispatcher.epoll_ready_events(inner, LINUX_EPOLLIN) & LINUX_EPOLLIN,
            LINUX_EPOLLIN
        );
        assert_eq!(
            dispatcher.epoll_ready_events(outer, LINUX_EPOLLIN) & LINUX_EPOLLIN,
            LINUX_EPOLLIN
        );

        // Drain eventfd (read 8 bytes)
        let read_buf_addr = 0x1060u64;
        let _ = dispatcher.dispatch(
            &kernel,
            SyscallRequest::new(
                63,
                SyscallArgs::from([efd as u64, read_buf_addr, 8, 0, 0, 0]),
            ),
            &mut guest_mem,
            &reporter,
        );

        // After drain: both not ready
        assert_eq!(dispatcher.epoll_ready_events(inner, LINUX_EPOLLIN), 0);
        assert_eq!(dispatcher.epoll_ready_events(outer, LINUX_EPOLLIN), 0);

        // Write 1 to eventfd again
        guest_mem
            .write_bytes(write_buf, &1u64.to_le_bytes())
            .unwrap();
        let _ = dispatcher.dispatch(
            &kernel,
            SyscallRequest::new(64, SyscallArgs::from([efd as u64, write_buf, 8, 0, 0, 0])),
            &mut guest_mem,
            &reporter,
        );

        // Both ready again
        assert_eq!(
            dispatcher.epoll_ready_events(inner, LINUX_EPOLLIN) & LINUX_EPOLLIN,
            LINUX_EPOLLIN
        );
        assert_eq!(
            dispatcher.epoll_ready_events(outer, LINUX_EPOLLIN) & LINUX_EPOLLIN,
            LINUX_EPOLLIN
        );
    }

    #[test]
    fn nested_epoll_active_wait_cancel_and_retirement() {
        let mut dispatcher = SyscallDispatcher::new();
        let mut guest_mem = LinearMemory::new(0x1000, vec![0; 0x1000]);
        let kernel = dispatcher.capture_one_task_context().unwrap();
        let reporter = CompatReporter::default();

        let inner = create_epoll(&mut dispatcher, &kernel, &mut guest_mem, &reporter);
        let outer = create_epoll(&mut dispatcher, &kernel, &mut guest_mem, &reporter);

        let ep1 = 0x1000u64;
        write_guest_epoll_event(&mut guest_mem, ep1, LINUX_EPOLLIN, 99);
        let _ = dispatcher.dispatch(
            &kernel,
            SyscallRequest::new(
                21,
                SyscallArgs::from([outer as u64, LINUX_EPOLL_CTL_ADD, inner as u64, ep1, 0, 0]),
            ),
            &mut guest_mem,
            &reporter,
        );

        let outer_file = dispatcher.open_file(outer).unwrap();
        let outer_wq = outer_file.wait_queue().unwrap();

        // Spawn a waiter on outer's wait queue
        let (tx, rx) = std::sync::mpsc::channel();
        let outer_wq_clone = Arc::clone(&outer_wq);
        let waiter = std::thread::spawn(move || {
            let wait_set = crate::kernel::WaitSet::for_current_executor();
            let _enrollment = wait_set.enroll(&outer_wq_clone);
            tx.send(()).unwrap();
            wait_set.wait(&[], Some(std::time::Duration::from_secs(5)), || false)
        });

        rx.recv().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));

        // Delete inner from outer
        let del_req = SyscallRequest::new(
            21,
            SyscallArgs::from([outer as u64, LINUX_EPOLL_CTL_DEL, inner as u64, 0, 0, 0]),
        );
        assert!(matches!(
            dispatcher.dispatch(&kernel, del_req, &mut guest_mem, &reporter),
            Ok(DispatchOutcome::Returned { value: 0 })
        ));

        // Waiter must be woken!
        let outcome = waiter.join().expect("waiter thread joined");
        assert_eq!(
            outcome,
            crate::kernel::WaitSetOutcome::Woken,
            "waiter must be woken when registration is deleted"
        );

        // Readiness on outer is 0
        assert_eq!(dispatcher.epoll_ready_events(outer, LINUX_EPOLLIN), 0);
    }

    #[test]
    fn nested_epoll_3_levels_deep_wake() {
        let mut dispatcher = SyscallDispatcher::new();
        let mut guest_mem = LinearMemory::new(0x1000, vec![0; 0x1000]);
        let kernel = dispatcher.capture_one_task_context().unwrap();
        let reporter = CompatReporter::default();

        let efd = create_eventfd(&mut dispatcher, &kernel, &mut guest_mem, &reporter, 0);
        let ep1 = create_epoll(&mut dispatcher, &kernel, &mut guest_mem, &reporter);
        let ep2 = create_epoll(&mut dispatcher, &kernel, &mut guest_mem, &reporter);
        let ep3 = create_epoll(&mut dispatcher, &kernel, &mut guest_mem, &reporter);

        // ep1 watches efd
        let ev1 = 0x1000u64;
        write_guest_epoll_event(&mut guest_mem, ev1, LINUX_EPOLLIN, 1);
        assert!(matches!(
            dispatcher.dispatch(
                &kernel,
                SyscallRequest::new(
                    21,
                    SyscallArgs::from([ep1 as u64, LINUX_EPOLL_CTL_ADD, efd as u64, ev1, 0, 0]),
                ),
                &mut guest_mem,
                &reporter,
            ),
            Ok(DispatchOutcome::Returned { value: 0 })
        ));

        // ep2 watches ep1
        let ev2 = 0x1020u64;
        write_guest_epoll_event(&mut guest_mem, ev2, LINUX_EPOLLIN, 2);
        assert!(matches!(
            dispatcher.dispatch(
                &kernel,
                SyscallRequest::new(
                    21,
                    SyscallArgs::from([ep2 as u64, LINUX_EPOLL_CTL_ADD, ep1 as u64, ev2, 0, 0]),
                ),
                &mut guest_mem,
                &reporter,
            ),
            Ok(DispatchOutcome::Returned { value: 0 })
        ));

        // ep3 watches ep2
        let ev3 = 0x1040u64;
        write_guest_epoll_event(&mut guest_mem, ev3, LINUX_EPOLLIN, 3);
        assert!(matches!(
            dispatcher.dispatch(
                &kernel,
                SyscallRequest::new(
                    21,
                    SyscallArgs::from([ep3 as u64, LINUX_EPOLL_CTL_ADD, ep2 as u64, ev3, 0, 0]),
                ),
                &mut guest_mem,
                &reporter,
            ),
            Ok(DispatchOutcome::Returned { value: 0 })
        ));

        // Background waiter on ep3
        let ep3_file = dispatcher.open_file(ep3).unwrap();
        let ep3_wq = ep3_file.wait_queue().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let waiter = std::thread::spawn(move || {
            let wait_set = crate::kernel::WaitSet::for_current_executor();
            let _enrollment = wait_set.enroll(&ep3_wq);
            tx.send(()).unwrap();
            wait_set.wait(&[], Some(std::time::Duration::from_secs(5)), || false)
        });

        rx.recv().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));

        // Write to eventfd (0 -> 1)
        let write_buf = 0x1060u64;
        guest_mem
            .write_bytes(write_buf, &1u64.to_le_bytes())
            .unwrap();
        assert!(matches!(
            dispatcher.dispatch(
                &kernel,
                SyscallRequest::new(64, SyscallArgs::from([efd as u64, write_buf, 8, 0, 0, 0])),
                &mut guest_mem,
                &reporter,
            ),
            Ok(DispatchOutcome::Returned { value: 8 })
        ));

        let outcome = waiter.join().expect("waiter thread joined");
        assert_eq!(
            outcome,
            crate::kernel::WaitSetOutcome::Woken,
            "waiter on 3-level deep epoll must wake on leaf write"
        );

        // All 3 levels must report ready
        assert_eq!(
            dispatcher.epoll_ready_events(ep1, LINUX_EPOLLIN),
            LINUX_EPOLLIN
        );
        assert_eq!(
            dispatcher.epoll_ready_events(ep2, LINUX_EPOLLIN),
            LINUX_EPOLLIN
        );
        assert_eq!(
            dispatcher.epoll_ready_events(ep3, LINUX_EPOLLIN),
            LINUX_EPOLLIN
        );
    }

    #[test]
    fn nested_epoll_ppoll_continuation_yield_and_wake() {
        let mut dispatcher = SyscallDispatcher::new();
        let mut guest_mem = LinearMemory::new(0x1000, vec![0; 0x2000]);
        let kernel = dispatcher.capture_one_task_context().unwrap();
        let reporter = CompatReporter::default();

        let efd = create_eventfd(&mut dispatcher, &kernel, &mut guest_mem, &reporter, 0);
        let inner = create_epoll(&mut dispatcher, &kernel, &mut guest_mem, &reporter);
        let outer = create_epoll(&mut dispatcher, &kernel, &mut guest_mem, &reporter);

        let ev1_addr = 0x1000u64;
        write_guest_epoll_event(&mut guest_mem, ev1_addr, LINUX_EPOLLIN, 111);
        let _ = dispatcher.dispatch(
            &kernel,
            SyscallRequest::new(
                21,
                SyscallArgs::from([
                    inner as u64,
                    LINUX_EPOLL_CTL_ADD,
                    efd as u64,
                    ev1_addr,
                    0,
                    0,
                ]),
            ),
            &mut guest_mem,
            &reporter,
        );

        let ev2_addr = 0x1020u64;
        write_guest_epoll_event(&mut guest_mem, ev2_addr, LINUX_EPOLLIN, 222);
        let _ = dispatcher.dispatch(
            &kernel,
            SyscallRequest::new(
                21,
                SyscallArgs::from([
                    outer as u64,
                    LINUX_EPOLL_CTL_ADD,
                    inner as u64,
                    ev2_addr,
                    0,
                    0,
                ]),
            ),
            &mut guest_mem,
            &reporter,
        );

        // Call ppoll on outer with timeout = 500ms
        let pollfds_addr = 0x1100u64;
        let pfd = LinuxPollFd {
            fd: outer,
            events: LINUX_POLLIN,
            revents: 0,
        };
        guest_mem
            .write_bytes(pollfds_addr, zerocopy::IntoBytes::as_bytes(&pfd))
            .unwrap();

        let timeout_addr = 0x1120u64;
        let timespec = LinuxTimespec {
            tv_sec: 0,
            tv_nsec: 500_000_000,
        };
        guest_mem
            .write_bytes(timeout_addr, zerocopy::IntoBytes::as_bytes(&timespec))
            .unwrap();

        // ppoll must return WaitOnPollFds continuation rather than blocking synchronously
        let ppoll_outcome = dispatcher
            .dispatch(
                &kernel,
                SyscallRequest::new(
                    73,
                    SyscallArgs::from([pollfds_addr, 1, timeout_addr, 0, 0, 0]),
                ),
                &mut guest_mem,
                &reporter,
            )
            .unwrap();

        match &ppoll_outcome {
            DispatchOutcome::WaitOnFds {
                fds,
                timeout,
                completion,
                ..
            } => {
                assert_eq!(*timeout, Some(std::time::Duration::from_millis(500)));
                match completion {
                    FdWaitCompletion::Fd { on_timeout } | FdWaitCompletion::Poll { on_timeout } => {
                        assert_eq!(*on_timeout, 0);
                    }
                    FdWaitCompletion::Select { .. } => {
                        panic!("unexpected Select completion for ppoll");
                    }
                }
                assert!(!fds.is_empty(), "WaitFds must contain host poll target");
            }
            other => panic!("expected WaitOnFds outcome, got {other:?}"),
        }

        // Write to eventfd (0 -> 1)
        let write_buf = 0x1140u64;
        guest_mem
            .write_bytes(write_buf, &1u64.to_le_bytes())
            .unwrap();
        assert!(matches!(
            dispatcher.dispatch(
                &kernel,
                SyscallRequest::new(64, SyscallArgs::from([efd as u64, write_buf, 8, 0, 0, 0])),
                &mut guest_mem,
                &reporter
            ),
            Ok(DispatchOutcome::Returned { value: 8 })
        ));

        // Re-dispatch ppoll -> now returns ready value = 1
        let ppoll_ready = dispatcher
            .dispatch(
                &kernel,
                SyscallRequest::new(
                    73,
                    SyscallArgs::from([pollfds_addr, 1, timeout_addr, 0, 0, 0]),
                ),
                &mut guest_mem,
                &reporter,
            )
            .unwrap();

        assert_eq!(ppoll_ready, DispatchOutcome::Returned { value: 1 });
        let out_pfd: LinuxPollFd = read_kernel_struct(&guest_mem, pollfds_addr).unwrap();
        assert_eq!(out_pfd.revents & LINUX_POLLIN, LINUX_POLLIN);
    }

    #[test]
    fn nested_epoll_negative_control_control_wake_no_false_readiness() {
        let mut dispatcher = SyscallDispatcher::new();
        let mut guest_mem = LinearMemory::new(0x1000, vec![0; 0x2000]);
        let kernel = dispatcher.capture_one_task_context().unwrap();
        let reporter = CompatReporter::default();

        let inner = create_epoll(&mut dispatcher, &kernel, &mut guest_mem, &reporter);
        let outer = create_epoll(&mut dispatcher, &kernel, &mut guest_mem, &reporter);

        let ev_addr = 0x1000u64;
        write_guest_epoll_event(&mut guest_mem, ev_addr, LINUX_EPOLLIN, 555);
        let _ = dispatcher.dispatch(
            &kernel,
            SyscallRequest::new(
                21,
                SyscallArgs::from([
                    outer as u64,
                    LINUX_EPOLL_CTL_ADD,
                    inner as u64,
                    ev_addr,
                    0,
                    0,
                ]),
            ),
            &mut guest_mem,
            &reporter,
        );

        // Control wake pulse on inner and outer
        let inner_file = dispatcher.open_file(inner).unwrap();
        if let Some(wq) = inner_file.wait_queue() {
            wq.wake_all();
        }
        let outer_file = dispatcher.open_file(outer).unwrap();
        if let Some(wq) = outer_file.wait_queue() {
            wq.wake_all();
        }

        // Logical readiness MUST remain 0!
        assert_eq!(dispatcher.epoll_ready_events(inner, LINUX_EPOLLIN), 0);
        assert_eq!(dispatcher.epoll_ready_events(outer, LINUX_EPOLLIN), 0);
        assert_eq!(dispatcher.poll_ready_events(outer, LINUX_POLLIN), 0);

        // epoll_pwait with timeout 0 returns 0 (no false events delivered)
        let events_out = 0x1100u64;
        let wait_outcome = dispatcher
            .dispatch(
                &kernel,
                SyscallRequest::new(
                    22,
                    SyscallArgs::from([outer as u64, events_out, 10, 0, 0, 0]),
                ),
                &mut guest_mem,
                &reporter,
            )
            .unwrap();
        assert_eq!(wait_outcome, DispatchOutcome::Returned { value: 0 });
    }

    #[test]
    fn epoll_user_data_roundtrip_arbitrary_u64_both_layouts_zone() {
        let mut tokens = vec![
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

        let (ctl_nr, pwait_nr) = (21u64, 22u64);
        for abi in [
            carrick_abi::LinuxGuestAbi::Aarch64,
            carrick_abi::LinuxGuestAbi::X86_64,
        ] {
            let mut dispatcher = SyscallDispatcher::new();
            let mut guest_mem = LinearMemory::new(0x1000, vec![0; 0x2000]);
            let kernel = dispatcher.capture_one_task_context().unwrap();
            let reporter = CompatReporter::default();

            let epfd = create_epoll(&mut dispatcher, &kernel, &mut guest_mem, &reporter);
            let efd = create_eventfd(&mut dispatcher, &kernel, &mut guest_mem, &reporter, 1);
            let ev_in = 0x1000u64;
            let ev_out = 0x1100u64;

            for (idx, &token) in tokens.iter().enumerate() {
                let canonical = LinuxEpollEvent::new(
                    LINUX_EPOLLIN,
                    carrick_abi::EpollUserData::from_guest(token),
                );
                let encoded: Vec<u8> = match abi {
                    carrick_abi::LinuxGuestAbi::Aarch64 => canonical.encode_aarch64().to_vec(),
                    carrick_abi::LinuxGuestAbi::X86_64 => {
                        LinuxX8664EpollEvent::encode_event(canonical).to_vec()
                    }
                };
                guest_mem.write_bytes(ev_in, &encoded).unwrap();
                let op = if idx == 0 {
                    LINUX_EPOLL_CTL_ADD
                } else {
                    LINUX_EPOLL_CTL_MOD
                };
                let ctl_req = SyscallRequest::new(
                    ctl_nr,
                    SyscallArgs::from([epfd as u64, op as u64, efd as u64, ev_in, 0, 0]),
                )
                .with_guest_abi(abi);
                assert_eq!(
                    dispatcher
                        .dispatch(&kernel, ctl_req, &mut guest_mem, &reporter)
                        .unwrap(),
                    DispatchOutcome::Returned { value: 0 }
                );

                let wait_req = SyscallRequest::new(
                    pwait_nr,
                    SyscallArgs::from([epfd as u64, ev_out, 1, 0, 0, 0]),
                )
                .with_guest_abi(abi);
                assert_eq!(
                    dispatcher
                        .dispatch(&kernel, wait_req, &mut guest_mem, &reporter)
                        .unwrap(),
                    DispatchOutcome::Returned { value: 1 }
                );

                let decoded = match abi {
                    carrick_abi::LinuxGuestAbi::Aarch64 => {
                        let b = guest_mem.read_bytes(ev_out, 16).unwrap();
                        LinuxEpollEvent::decode_aarch64(b.try_into().unwrap())
                    }
                    carrick_abi::LinuxGuestAbi::X86_64 => {
                        let b = guest_mem.read_bytes(ev_out, 12).unwrap();
                        LinuxX8664EpollEvent::decode_event(b.try_into().unwrap())
                    }
                };
                assert_eq!(decoded.data.raw(), token, "abi={abi:?} idx={idx}");
            }
        }
    }

    #[test]
    fn epoll_pwait_maxevents_one_purges_closed_and_reused_fd_before_next_harvest() {
        let mut dispatcher = SyscallDispatcher::new();
        let mut guest_mem = LinearMemory::new(0x1000, vec![0; 0x2000]);
        let kernel = dispatcher.capture_one_task_context().unwrap();
        let reporter = CompatReporter::default();

        let epfd = create_epoll(&mut dispatcher, &kernel, &mut guest_mem, &reporter);
        let efd_a = create_eventfd(&mut dispatcher, &kernel, &mut guest_mem, &reporter, 1);
        let efd_b = create_eventfd(&mut dispatcher, &kernel, &mut guest_mem, &reporter, 1);
        let tok_a = 0xdead_0001_0000_0001u64;
        let tok_b = 0xdead_0002_0000_0002u64;
        let tok_c = 0xbeef_0003_0000_0003u64;

        write_guest_epoll_event(
            &mut guest_mem,
            0x1000,
            LINUX_EPOLLIN | carrick_abi::LINUX_EPOLLEXCLUSIVE,
            tok_a,
        );
        assert_eq!(
            dispatcher
                .dispatch(
                    &kernel,
                    SyscallRequest::new(
                        21,
                        SyscallArgs::from([
                            epfd as u64,
                            LINUX_EPOLL_CTL_ADD as u64,
                            efd_a as u64,
                            0x1000,
                            0,
                            0
                        ])
                    ),
                    &mut guest_mem,
                    &reporter,
                )
                .unwrap(),
            DispatchOutcome::Returned { value: 0 }
        );
        write_guest_epoll_event(
            &mut guest_mem,
            0x1020,
            LINUX_EPOLLIN | carrick_abi::LINUX_EPOLLEXCLUSIVE,
            tok_b,
        );
        assert_eq!(
            dispatcher
                .dispatch(
                    &kernel,
                    SyscallRequest::new(
                        21,
                        SyscallArgs::from([
                            epfd as u64,
                            LINUX_EPOLL_CTL_ADD as u64,
                            efd_b as u64,
                            0x1020,
                            0,
                            0
                        ])
                    ),
                    &mut guest_mem,
                    &reporter,
                )
                .unwrap(),
            DispatchOutcome::Returned { value: 0 }
        );

        // Harvest 1 event: leaves the second event queued in pending_ready.
        assert_eq!(
            dispatcher
                .dispatch(
                    &kernel,
                    SyscallRequest::new(22, SyscallArgs::from([epfd as u64, 0x1100, 1, 0, 0, 0])),
                    &mut guest_mem,
                    &reporter,
                )
                .unwrap(),
            DispatchOutcome::Returned { value: 1 }
        );
        let first = read_guest_epoll_event(&guest_mem, 0x1100).data.raw();
        assert!(first == tok_a || first == tok_b);
        let (kept_fd, stale_fd, stale_tok) = if first == tok_a {
            (efd_a, efd_b, tok_b)
        } else {
            (efd_b, efd_a, tok_a)
        };

        // Close the queued fd and reuse its exact numeric fd for a fresh ready eventfd.
        assert_eq!(
            dispatcher
                .dispatch(
                    &kernel,
                    SyscallRequest::new(57, SyscallArgs::from([stale_fd as u64, 0, 0, 0, 0, 0])),
                    &mut guest_mem,
                    &reporter,
                )
                .unwrap(),
            DispatchOutcome::Returned { value: 0 }
        );
        let reused_fd = create_eventfd(&mut dispatcher, &kernel, &mut guest_mem, &reporter, 1);
        assert_eq!(
            reused_fd, stale_fd,
            "allocator should reuse the closed fd slot"
        );
        // Also close kept_fd so the next harvest can only see reused_fd (if registered) or nothing.
        assert_eq!(
            dispatcher
                .dispatch(
                    &kernel,
                    SyscallRequest::new(57, SyscallArgs::from([kept_fd as u64, 0, 0, 0, 0, 0])),
                    &mut guest_mem,
                    &reporter,
                )
                .unwrap(),
            DispatchOutcome::Returned { value: 0 }
        );

        assert_eq!(
            dispatcher
                .dispatch(
                    &kernel,
                    SyscallRequest::new(22, SyscallArgs::from([epfd as u64, 0x1100, 1, 0, 0, 0])),
                    &mut guest_mem,
                    &reporter,
                )
                .unwrap(),
            DispatchOutcome::Returned { value: 0 },
            "closed host registrations must not leave a queued token"
        );

        write_guest_epoll_event(&mut guest_mem, 0x1040, LINUX_EPOLLIN, tok_c);
        assert_eq!(
            dispatcher
                .dispatch(
                    &kernel,
                    SyscallRequest::new(
                        21,
                        SyscallArgs::from([
                            epfd as u64,
                            LINUX_EPOLL_CTL_ADD as u64,
                            reused_fd as u64,
                            0x1040,
                            0,
                            0
                        ])
                    ),
                    &mut guest_mem,
                    &reporter,
                )
                .unwrap(),
            DispatchOutcome::Returned { value: 0 }
        );

        assert_eq!(
            dispatcher
                .dispatch(
                    &kernel,
                    SyscallRequest::new(22, SyscallArgs::from([epfd as u64, 0x1100, 1, 0, 0, 0])),
                    &mut guest_mem,
                    &reporter,
                )
                .unwrap(),
            DispatchOutcome::Returned { value: 1 }
        );
        let second = read_guest_epoll_event(&guest_mem, 0x1100).data.raw();
        assert_ne!(
            second, stale_tok,
            "closed fd token must be purged from pending_ready"
        );
        assert_eq!(second, tok_c);
    }

    #[test]
    fn epoll_shared_open_file_preserves_opaque_user_data_tokens() {
        let mut parent = SyscallDispatcher::new();
        let mut parent_mem = LinearMemory::new(0x1000, vec![0; 0x2000]);
        let parent_kernel = parent.capture_one_task_context().unwrap();
        let reporter = CompatReporter::default();

        let epfd = create_epoll(&mut parent, &parent_kernel, &mut parent_mem, &reporter);
        let shared_epoll = parent.open_file(epfd).unwrap();

        let mut child = SyscallDispatcher::new();
        let mut child_mem = LinearMemory::new(0x1000, vec![0; 0x2000]);
        let child_kernel = child.capture_one_task_context().unwrap();
        let child_epfd = child
            .install_fd_at_or_above(3, shared_epoll)
            .expect("install shared epoll");
        let efd = create_eventfd(&mut child, &child_kernel, &mut child_mem, &reporter, 1);
        let tok1 = (0x1234_5678_9abcu64 << 16) | 0xcafe;
        write_guest_epoll_event(&mut child_mem, 0x1000, LINUX_EPOLLIN, tok1);
        assert_eq!(
            child
                .dispatch(
                    &child_kernel,
                    SyscallRequest::new(
                        21,
                        SyscallArgs::from([
                            child_epfd as u64,
                            LINUX_EPOLL_CTL_ADD as u64,
                            efd as u64,
                            0x1000,
                            0,
                            0
                        ])
                    ),
                    &mut child_mem,
                    &reporter,
                )
                .unwrap(),
            DispatchOutcome::Returned { value: 0 }
        );

        assert_eq!(
            parent
                .dispatch(
                    &parent_kernel,
                    SyscallRequest::new(22, SyscallArgs::from([epfd as u64, 0x1100, 1, 0, 0, 0])),
                    &mut parent_mem,
                    &reporter,
                )
                .unwrap(),
            DispatchOutcome::Returned { value: 1 }
        );
        assert_eq!(read_guest_epoll_event(&parent_mem, 0x1100).data.raw(), tok1);

        write_guest_epoll_event(&mut child_mem, 0x1000, LINUX_EPOLLIN, u64::MAX);
        assert_eq!(
            child
                .dispatch(
                    &child_kernel,
                    SyscallRequest::new(
                        21,
                        SyscallArgs::from([
                            child_epfd as u64,
                            LINUX_EPOLL_CTL_MOD as u64,
                            efd as u64,
                            0x1000,
                            0,
                            0
                        ])
                    ),
                    &mut child_mem,
                    &reporter,
                )
                .unwrap(),
            DispatchOutcome::Returned { value: 0 }
        );
        assert_eq!(
            parent
                .dispatch(
                    &parent_kernel,
                    SyscallRequest::new(22, SyscallArgs::from([epfd as u64, 0x1100, 1, 0, 0, 0])),
                    &mut parent_mem,
                    &reporter,
                )
                .unwrap(),
            DispatchOutcome::Returned { value: 1 }
        );
        assert_eq!(
            read_guest_epoll_event(&parent_mem, 0x1100).data.raw(),
            u64::MAX
        );
    }
}

impl<'a> NetView<'a> {
    define_syscall! {
        fn epoll_create1(this, cx, flags: u64) {

            if flags & !LINUX_EPOLL_CLOEXEC != 0 {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            let description = match this.epoll_description(EpollRecord::New(
                cx.kernel.kernel().ipc().ok(),
            )) {
                Ok(description) => description,
                Err(errno) => return Ok(DispatchOutcome::errno(errno)),
            };
            Ok(this.install_fd(description, linux_fd_flags_from_open_flags(flags)))

        }

        fn x86_epoll_create(this, cx, size: u64) {

            // x86_64 legacy epoll_create(size): the size is ignored since 2.6.8
            // but the kernel still rejects size <= 0 with EINVAL (epoll-ltp /
            // epoll_create02). Validate, then create exactly as epoll_create1(0).
            if (size as i32) <= 0 {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            let description = match new_epoll_description(
                Arc::clone(this.captured_file_table().epoll_wake_registry()),
                cx.kernel.kernel().ipc().ok(),
            ) {
                Ok(description) => description,
                Err(errno) => return Ok(DispatchOutcome::errno(errno)),
            };
            Ok(this.install_fd(description, linux_fd_flags_from_open_flags(0)))

        }

        fn epoll_ctl(this, cx, epfd: Fd, op: u64, fd: Fd, event: GuestPtr) {

            let memory = &*cx.memory;
            let epfd = epfd.0;
            let operation = op;
            let fd = fd.0;
            let event_address = event.0;
            // A bad target fd is EBADF; a target equal to the epoll fd itself is
            // EINVAL (an epoll instance can't monitor itself). (LTP epoll_ctl02.)
            // A run root's ring pipe end or eventfd is a zone member the host
            // table does not hold (#1671): its item lives in the record only.
            let ring_member = if this.fd_is_valid(fd) {
                None
            } else {
                match this.ring_zone_member(fd) {
                    Some(member) => Some(member),
                    None => return Ok(DispatchOutcome::errno(LINUX_EBADF)),
                }
            };
            if epfd == fd {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }

            let Some(open_file) = this.epoll_open_file(epfd) else {
                return Ok(DispatchOutcome::errno(if this.fd_is_valid(epfd) {
                    LINUX_EINVAL
                } else {
                    LINUX_EBADF
                }));
            };
            let epoll_description = Arc::clone(&open_file.description);
            let read_event = || {
                read_epoll_event(memory, event_address, cx.guest_abi()).map_err(|error| {
                    Box::new(
                        DispatchOutcome::from_owner_memory_error(error)
                            .unwrap_or_else(|| DispatchOutcome::errno(LINUX_EFAULT)),
                    )
                })
            };
            if let Some(member) = ring_member {
                use super::epoll_zone::ZoneCtl;
                let zone = epoll_description
                    .inspect_kind(|open| match open {
                        OpenDescription::Epoll { zone, .. } => zone.clone(),
                        _ => None,
                    })
                    .flatten();
                let Some(zone) = zone.filter(|zone| zone.belongs_to(&member.owner)) else {
                    return Ok(DispatchOutcome::errno(LINUX_EBADF));
                };
                let zone_result =
                    match zone_epoll_ctl(&zone, &member, operation, fd, read_event, || false) {
                        Ok(result) => result,
                        Err(outcome) => return Ok(*outcome),
                    };
                return Ok(match zone_result {
                    ZoneCtl::Done => {
                        crate::probes::epoll_ctl(epfd, operation, fd, 0, 0, 0);
                        DispatchOutcome::Returned { value: 0 }
                    }
                    ZoneCtl::Exists => DispatchOutcome::errno(LINUX_EEXIST),
                    ZoneCtl::Invalid => DispatchOutcome::errno(LINUX_EINVAL),
                    ZoneCtl::NotFound => DispatchOutcome::errno(LINUX_ENOENT),
                    // The host half cannot watch a member it holds no
                    // description for: no room for the item.
                    ZoneCtl::HostHalf(_) => DispatchOutcome::errno(carrick_abi::LINUX_ENOMEM),
                });
            }
            let Some(target_file) = this.open_file(fd) else {
                return Ok(DispatchOutcome::errno(LINUX_EBADF));
            };
            // Same-description alias check (LTP / Linux epoll_ctl EINVAL when target refers to this epoll instance)
            if epoll_description.id() == target_file.description.id() {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            // The host fd backing this target (sockets/pipes/ptys); `None` for an
            // in-memory eventfd/pipe/timerfd, whose readiness is recomputed each
            // `epoll_wait` rather than registered on the kqueue. Computed before
            // taking the epoll write lock (it locks the *target* fd's description).
            let host_fd = this.host_fd_for_poll(fd);
            let target_description = Some(Arc::clone(&target_file.description));

            // Zone half (contract kernel.el1.epoll-zone): an item whose member
            // is an IPC object lives in the epoll's shared record, keyed on
            // (fd, open file); every other item in `interest` below. An
            // item's home is chosen here, at ADD, and never changes.
            let zone = epoll_description
                .inspect_kind(|open| match open {
                    OpenDescription::Epoll { zone, .. } => zone.clone(),
                    _ => None,
                })
                .flatten();
            let (member, target_is_epoll) = target_file
                .description
                .inspect_kind(|open| {
                    (open.zone_epoll_member(), matches!(open, OpenDescription::Epoll { .. }))
                })
                .unwrap_or_default();
            if let (Some(zone), Some(member)) = (&zone, &member)
                && zone.belongs_to(&member.owner)
            {
                use super::epoll_zone::ZoneCtl;
                // The exact (fd, file) already lives in the host half (a
                // placement refusal earlier): one item per pair.
                let in_host_half = || {
                    epoll_description
                        .inspect_kind(|open| match open {
                            OpenDescription::Epoll { interest, .. } => {
                                interest.get(&fd).is_some_and(|slot| {
                                    epoll_slot_names_current_file(slot, &target_file.description)
                                })
                            }
                            _ => false,
                        })
                        .unwrap_or(false)
                };
                let zone_result =
                    match zone_epoll_ctl(zone, member, operation, fd, read_event, in_host_half) {
                        Ok(result) => result,
                        Err(outcome) => return Ok(*outcome),
                    };
                match zone_result {
                    ZoneCtl::Done => {
                        crate::probes::epoll_ctl(epfd, operation, fd, 0, 0, 0);
                        return Ok(DispatchOutcome::Returned { value: 0 });
                    }
                    ZoneCtl::Exists => return Ok(DispatchOutcome::errno(LINUX_EEXIST)),
                    ZoneCtl::Invalid => return Ok(DispatchOutcome::errno(LINUX_EINVAL)),
                    // Not a zone item (MOD/DEL), or placed in the host half
                    // (ADD): the host interest map below decides.
                    ZoneCtl::NotFound | ZoneCtl::HostHalf(_) => {}
                }
            }

            // Record this epoll instance for the consumption-based EPOLLET
            // re-arm ([`Self::epoll_rearm_after_io`]) BEFORE taking the
            // description lock (the re-arm path snapshots this set first, then
            // locks descriptions — registering here keeps the lock order
            // acyclic). A non-epoll epfd inserted on the error path below is
            // harmless: the re-arm prunes it lazily.
            this.captured_file_table().write_epoll_fds().insert(epfd);

            let Some(mut open) = crate::kernel::FileDescription::write_for_io(&open_file.description) else {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            };
            let OpenDescription::Epoll {
                interest,
                synthetic_interest_count,
                pending_ready,
                kqueue,
                wait_queue,
                ..
            } = &mut *open
            else {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            };

            match operation {
                LINUX_EPOLL_CTL_ADD => {
                    let event = match read_epoll_event(memory, event_address, cx.guest_abi()) {
                            Ok(event) => event,
                            Err(error) => return Ok(DispatchOutcome::from_owner_memory_error(error)
                                .unwrap_or_else(|| DispatchOutcome::errno(LINUX_EFAULT))),
                        };
                    if let Err(errno) = LinuxEpollEvents::from_bits_retain(event.events)
                        .validate_add(target_is_epoll)
                    {
                        return Ok(DispatchOutcome::errno(errno));
                    }
                    // The kernel rejects ADD of a target that has no ->poll support
                    // (regular files, directories) with EPERM. (LTP epoll_ctl02/05.)
                    if !this.fd_is_epollable(fd) {
                        return Ok(DispatchOutcome::errno(LINUX_EPERM));
                    }
                    if this.epoll_add_would_loop_desc(&target_file.description, epoll_description.id()) {
                        return Ok(DispatchOutcome::errno(carrick_abi::LINUX_ELOOP));
                    }
                    // Candid divergence: an item still live for a closed
                    // descriptor whose number `fd` now reuses (another
                    // descriptor keeps its open file alive) occupies the
                    // number here, so this ADD is EEXIST where Linux would
                    // add a second (file, fd) item. MOD and DEL of the new
                    // file do follow Linux (ENOENT) below.
                    if interest.contains_key(&fd) {
                        return Ok(DispatchOutcome::errno(LINUX_EEXIST));
                    }
                    // Generational handle: the multiplexer IDENT is the host fd
                    // (the kernel's stable key, auto-removed on close); the udata
                    // is `(guest_fd, reg_gen)`. Guest AND host fd numbers recycle
                    // rapidly under churn, so a drained event keyed by a bare fd is
                    // an ABA hazard — by delivery time the fd may name a different
                    // registration. `epoll_pwait` routes by the udata's guest fd
                    // and requires `reg_gen` to match the live interest, so a stale
                    // edge for a recycled fd is dropped, not mis-delivered.
                    // (epoll_et_pipe_eof_not_lost.)
                    let reg_gen = next_epoll_reg_gen();
                    if let Some(host_fd) = host_fd {
                        let ev_events = event.events;
                        let effective = this.epoll_effective_interest(fd, ev_events, 0, false);
                        let register = kqueue.with_mux(|mux| {
                            mux.register_io(
                                host_fd.get(),
                                HostEpollUdata::pack(fd, reg_gen).raw(),
                                effective,
                                epoll_host_trigger_mode(LinuxEpollEvents::from_bits_retain(
                                    ev_events,
                                )),
                            )
                        });
                        // An error-queue socket's ICMP error lands on its
                        // SHADOW, which the guest knows nothing about. Register
                        // it under the SAME udata so an event there wakes this
                        // epoll and the level recompute reports the queued
                        // error. Without it the guest parks in epoll_wait with
                        // an error it is never told about — the error arrives
                        // asynchronously, after the send has already returned.
                        if let Some(shadow) = recverr::shadow_fd(host_fd.get()) {
                            let _ = kqueue.with_mux(|mux| {
                                mux.register_io(
                                    shadow,
                                    HostEpollUdata::pack(fd, reg_gen).raw(),
                                    effective,
                                    epoll_host_trigger_mode(LinuxEpollEvents::from_bits_retain(
                                        ev_events,
                                    )),
                                )
                            });
                        }
                        if let Err(err) = register {
                            return Ok(DispatchOutcome::errno(crate::host_to_linux_errno(
                                err.errno,
                            )));
                        }
                        crate::event_ring::rec(
                            crate::event_ring::EPADD,
                            kqueue.poll_fd(),
                            host_fd.get(),
                            ev_events as i32,
                        );
                    }
                    let kqueue_weak = Arc::downgrade(kqueue);
                    let owner_wq_weak = Arc::downgrade(wait_queue);
                    let owner_id = epoll_description.id();
                    let callback_enrollment = if let Some(target) = &target_description
                        && let Some(target_wq) = target.wait_queue()
                    {
                        let target_id = target.id();
                        Some(Arc::new(target_wq.enroll_callback(move |depth: usize| {
                            if let Some(kqueue) = kqueue_weak.upgrade() {
                                kqueue.wake_parked();
                            }
                            if let Some(owner_wq) = owner_wq_weak.upgrade() {
                                owner_wq.wake_all_with_depth(depth);
                            }
                            crate::event_ring::rec(
                                crate::event_ring::EPWAKE,
                                owner_id.raw() as i32,
                                target_id.raw() as i32,
                                depth as i32,
                            );
                        })))
                    } else {
                        None
                    };
                    if let Some(target) = &target_description {
                        target.register_epoll_owner(&epoll_description, fd);
                        crate::event_ring::rec(
                            crate::event_ring::EPOWNER,
                            epoll_description.id().raw() as i32,
                            target.id().raw() as i32,
                            fd,
                        );
                    }
                    interest.insert(
                        fd,
                        EpollInterest {
                            target: target_description,
                            host_poll_source: host_fd.is_some(),
                            event,
                            last_ready: 0,
                            last_read_avail: 0,
                            last_inzone_arrival_generation: None,
                            last_host_listener_count: None,
                            write_backpressured: false,
                            io_gen: 0,
                            reg_gen,
                            _callback_enrollment: callback_enrollment,
                        },
                    );
                    let is_synthetic = host_fd.is_none();
                    if is_synthetic {
                        *synthetic_interest_count += 1;
                    }
                    if let Some(zone) = &zone {
                        zone.set_host_items(interest.len());
                    }
                    if is_synthetic || interest.len() == 1 {
                        kqueue.wake_parked();
                        drop(open);
                        if let Some(wq) = open_file.description.wait_queue() {
                            wq.wake_all();
                        }
                    } else {
                        drop(open);
                    }
                    crate::probes::epoll_ctl(epfd, operation, fd, event.events, event.data.raw(), 0);
                    Ok(DispatchOutcome::Returned { value: 0 })
                }
                LINUX_EPOLL_CTL_MOD => {
                    let event = match read_epoll_event(memory, event_address, cx.guest_abi()) {
                            Ok(event) => event,
                            Err(error) => return Ok(DispatchOutcome::from_owner_memory_error(error)
                                .unwrap_or_else(|| DispatchOutcome::errno(LINUX_EFAULT))),
                        };
                    let slot = interest
                        .get_mut(&fd)
                        .filter(|slot| epoll_slot_names_current_file(slot, &target_file.description));
                    let previous = slot.as_ref().map_or_else(LinuxEpollEvents::empty, |slot| {
                        LinuxEpollEvents::from_bits_retain(slot.event.events)
                    });
                    if let Err(errno) = LinuxEpollEvents::from_bits_retain(event.events)
                        .validate_modify(previous)
                    {
                        return Ok(DispatchOutcome::errno(errno));
                    }
                    let Some(slot) = slot else {
                        return Ok(DispatchOutcome::errno(LINUX_ENOENT));
                    };
                    // `register_io` re-arms the filters present in the new mask and
                    // EV_DELETEs the ones no longer present in a single call, so the
                    // old "add new, then delete removed" sequence — which avoided a
                    // no-interest gap where a readiness edge could be lost — is now
                    // atomic per direction (no transient gap at all). MOD keeps the
                    // SAME registration, so it preserves `reg_gen` (the generational
                    // handle is unchanged — see EPOLL_CTL_ADD).
                    let reg_gen = slot.reg_gen;
                    let host_poll_source = slot.host_poll_source;
                    if let Some(host_fd) = host_fd {
                        let effective =
                            this.epoll_effective_interest(fd, event.events, 0, false);
                        let register = kqueue.with_mux(|mux| {
                            mux.register_io(
                                host_fd.get(),
                                HostEpollUdata::pack(fd, reg_gen).raw(),
                                effective,
                                epoll_host_trigger_mode(LinuxEpollEvents::from_bits_retain(
                                    event.events,
                                )),
                            )
                        });
                        if let Err(err) = register {
                            return Ok(DispatchOutcome::errno(crate::host_to_linux_errno(
                                err.errno,
                            )));
                        }
                    }
                    clear_pending_epoll_ready(pending_ready, fd);
                    *slot = EpollInterest {
                        target: slot.target.clone(),
                        host_poll_source,
                        event,
                            last_ready: 0,
                            last_read_avail: 0,
                            last_inzone_arrival_generation: None,
                            last_host_listener_count: None,
                            write_backpressured: false,
                        io_gen: 0,
                        reg_gen,
                        _callback_enrollment: slot._callback_enrollment.clone(),
                    };
                    if host_fd.is_none() {
                        kqueue.wake_parked();
                        drop(open);
                        if let Some(wq) = open_file.description.wait_queue() {
                            wq.wake_all();
                        }
                    } else {
                        drop(open);
                    }
                    crate::probes::epoll_ctl(epfd, operation, fd, event.events, event.data.raw(), 0);
                    Ok(DispatchOutcome::Returned { value: 0 })
                }
                LINUX_EPOLL_CTL_DEL => {
                    if interest
                        .get(&fd)
                        .is_some_and(|slot| !epoll_slot_names_current_file(slot, &target_file.description))
                    {
                        return Ok(DispatchOutcome::errno(LINUX_ENOENT));
                    }
                    let Some(removed) =
                        remove_epoll_interest(interest, synthetic_interest_count, fd)
                    else {
                        return Ok(DispatchOutcome::errno(LINUX_ENOENT));
                    };
                    if let Some(zone) = &zone {
                        zone.set_host_items(interest.len());
                    }
                    let removed_reg_gen = removed.reg_gen;
                    if let Some(target) = &removed.target {
                        target.unregister_epoll_owner(&epoll_description, fd);
                        crate::event_ring::rec(
                            crate::event_ring::EPRETIRE,
                            epoll_description.id().raw() as i32,
                            fd,
                            removed_reg_gen as i32,
                        );
                    }
                    if let Some(host_fd) = host_fd {
                        // Other guest fds in THIS epoll instance can be dups of the
                        // same socket/pipe, all sharing ONE host fd. The multiplexer
                        // registration (kqueue filter / epoll entry) is keyed by host
                        // fd, so an unconditional DELETE here would deafen those
                        // survivors — but Linux epoll interest is per-fd, so they
                        // must keep getting readiness. (This is the Go `net`
                        // TestFileListener hang: File() + FileListener dup the
                        // listener, then the intermediate dup is DEL'd, which used to
                        // rip out the shared registration.) Re-bind the registration
                        // to a surviving fd with the UNION of all survivors' masks,
                        // and only drop interest classes no survivor still wants.
                        // With no survivor, deregister as before. Native epoll is
                        // per-fd and auto-removes on close, but a *dup* keeps the host
                        // fd alive, so the host-fd-keyed registration must be rebound
                        // rather than dropped — identical to the kqueue case.
                        // With a survivor: re-arm the host registration to the
                        // UNION of all survivors' currently unlatched masks
                        // (register_io also clears interest classes no survivor still
                        // wants), re-using one surviving fd's generational handle.
                        // With none: drop the host registration entirely.
                        #[cfg(any(
                            target_os = "macos",
                            target_os = "freebsd",
                            target_os = "netbsd"
                        ))]
                        this.rebind_epoll_host_registration(
                            kqueue,
                            interest,
                            host_fd,
                            EPOLL_REBIND_REASON_CTL_DEL,
                            None,
                        );
                        #[cfg(not(any(
                            target_os = "macos",
                            target_os = "freebsd",
                            target_os = "netbsd"
                        )))]
                        {
                            let mut survivor: Option<(i32, u32)> = None;
                            let mut union_events: u32 = 0;
                            for (&other, slot) in interest.iter() {
                                if this.host_fd_for_poll(other) == Some(host_fd) {
                                    survivor.get_or_insert((other, slot.reg_gen));
                                    union_events |= slot.event.events;
                                }
                            }
                            kqueue.with_mux(|mux| match survivor {
                                Some((sfd, sgen)) => {
                                    let union_events =
                                        LinuxEpollEvents::from_bits_retain(union_events);
                                    let _ = mux.register_io(
                                        host_fd.get(),
                                        HostEpollUdata::pack(sfd, sgen).raw(),
                                        epoll_interest_for(union_events),
                                        epoll_host_trigger_mode(union_events),
                                    );
                                }
                                None => {
                                    let _ = mux.deregister(host_fd.get());
                                }
                            });
                        }
                    }
                    clear_pending_epoll_ready(pending_ready, fd);
                    if host_fd.is_none() {
                        kqueue.wake_parked();
                        drop(open);
                        if let Some(wq) = open_file.description.wait_queue() {
                            wq.wake_all();
                        }
                    } else {
                        drop(open);
                    }
                    crate::probes::epoll_ctl(epfd, operation, fd, 0, 0, 0);
                    Ok(DispatchOutcome::Returned { value: 0 })
                }
                _ => Ok(DispatchOutcome::errno(LINUX_EINVAL)),
            }

        }

        fn epoll_pwait(this, cx, epfd: Fd, events: GuestPtr, maxevents: u64, timeout: u64, sigmask: GuestPtr, sigsetsize: u64) {

            let epfd = epfd.0;
            let events_address = events.0;
            let guest_abi = cx.guest_abi();
            // maxevents is a signed int; the kernel rejects <= 0 with EINVAL. A
            // negative value arrives as a huge u64, so check the signed form.
            // (LTP epoll_wait03.)
            let max_events_signed = maxevents as i32;
            let clock = Arc::clone(cx.kernel.task().container().clock());
            let timeout_ms = if timeout as i32 > 0 && clock.is_scaled() {
                let scaled =
                    clock.scale_timeout(std::time::Duration::from_millis(timeout as i32 as u64));
                i32::try_from(scaled.as_millis()).unwrap_or(i32::MAX)
            } else {
                timeout as i32
            };
            // epoll_pwait carries a sigmask (arg4) + sigsetsize (arg5); epoll_wait
            // passes a NULL mask. A non-NULL mask must have the right size and a
            // readable pointer, else EINVAL/EFAULT. (LTP epoll_pwait04.)
            let sigmask_ptr = sigmask.0;
            let memory = &mut *cx.memory;
            if max_events_signed <= 0 {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            let max_events = max_events_signed as usize;
            // The sigmask temporarily blocks signals for the duration of the wait;
            // capture it as a typed SigSet (converted at the guest sigset_t read)
            // to carry into WaitOnFds so a blocked signal doesn't interrupt the
            // wait (LTP epoll_pwait01).
            let block_signals: carrick_abi::SigSet = if sigmask_ptr != 0 {
                if sigsetsize != crate::linux_abi::LINUX_RT_SIGSET_SIZE {
                    return Ok(DispatchOutcome::errno(LINUX_EINVAL));
                }
                match read_epoll_sigmask(memory, sigmask_ptr) {
                    Ok(mask) => mask,
                    Err(error) => return Ok(DispatchOutcome::from_owner_memory_error(error)
                        .unwrap_or_else(|| DispatchOutcome::errno(LINUX_EFAULT))),
                }
            } else {
                carrick_abi::SigSet::EMPTY
            };
            // epoll_pwait's sigmask (when present) REPLACES the thread's
            // persistent mask for the wait; epoll_wait (NULL mask) is a plain
            // additive wait.
            let sig_mask = if sigmask_ptr != 0 {
                carrick_abi::WaitSigMask::Replace(block_signals)
            } else {
                carrick_abi::WaitSigMask::NONE
            };

            let files = this.captured_file_table();
            let open_file = files.read_open_files().get(&epfd).cloned();
            // A run root's ring epoll copy whose record the host holds a
            // host half for (#1671): EL1 forwards its waits here.
            let open_file = match open_file {
                Some(open_file) => Some(open_file),
                None => this.epoll_open_file(epfd),
            };
            crate::probes::epoll_lookup(|| {
                let (slot_generation, file_description_id, lookup_kind) = match &open_file {
                    Some(open_file) => (
                        open_file.generation(),
                        open_file.description.id().raw(),
                        if open_file.description.is_epoll() { 0 } else { 1 },
                    ),
                    None => (0, 0, 2),
                };
                (
                    files.id().raw(),
                    epfd,
                    slot_generation,
                    file_description_id,
                    lookup_kind,
                )
            });
            let Some(open_file) = open_file else {
                // A valid fd that simply isn't an epoll instance is EINVAL; only a
                // genuinely bad fd is EBADF. (LTP epoll_wait03.)
                return Ok(DispatchOutcome::errno(if this.fd_is_valid(epfd) {
                    LINUX_EINVAL
                } else {
                    LINUX_EBADF
                }));
            };
            this.epoll_pwait_wait_core(
                memory,
                EpollPwaitWaitArgs {
                    open_file,
                    epfd,
                    events_address,
                    guest_abi,
                    max_events,
                    timeout_ms,
                    sig_mask,
                },
                cx.kernel,
            )

        }

        fn epoll_pwait2(this, cx, epfd: Fd, events: GuestPtr, maxevents: u64, timeout: GuestPtr, sigmask: GuestPtr, sigsetsize: u64) {
            let epfd = epfd.0;
            let events_address = events.0;
            let timeout_addr = timeout.0;
            let sigmask_ptr = sigmask.0;
            let guest_abi = cx.guest_abi();
            let memory = &mut *cx.memory;
            let max_events_signed = maxevents as i32;
            if max_events_signed <= 0 {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            let max_events = max_events_signed as usize;
            // epoll_pwait2 carries the SAME sigmask (arg4) + sigsetsize (arg5)
            // contract as epoll_pwait: a non-NULL mask must have the right size
            // and a readable pointer (else EINVAL/EFAULT), and it REPLACES the
            // thread mask for the wait so a blocked signal doesn't interrupt it.
            // Capture it as a typed SigSet exactly like epoll_pwait so both feed
            // the shared wait core identically (LTP epoll_pwait01).
            let block_signals: carrick_abi::SigSet = if sigmask_ptr != 0 {
                if sigsetsize != crate::linux_abi::LINUX_RT_SIGSET_SIZE {
                    return Ok(DispatchOutcome::errno(LINUX_EINVAL));
                }
                match read_epoll_sigmask(memory, sigmask_ptr) {
                    Ok(mask) => mask,
                    Err(error) => return Ok(DispatchOutcome::from_owner_memory_error(error)
                        .unwrap_or_else(|| DispatchOutcome::errno(LINUX_EFAULT))),
                }
            } else {
                carrick_abi::SigSet::EMPTY
            };
            let sig_mask = if sigmask_ptr != 0 {
                carrick_abi::WaitSigMask::Replace(block_signals)
            } else {
                carrick_abi::WaitSigMask::NONE
            };
            // epoll_pwait2's timeout is a *timespec (nsec), unlike epoll_pwait's
            // millisecond int; decode it to the timeout_ms the shared wait core
            // consumes. NULL = block forever (-1). Invalid timespec -> EINVAL,
            // bad pointer -> EFAULT (LTP epoll_pwait04).
            let timeout_ms = if timeout_addr == 0 {
                -1
            } else {
                let timespec = match memory.read_struct::<LinuxTimespec>(timeout_addr) {
                    Ok(timespec) => timespec,
                    Err(error) => return Ok(DispatchOutcome::from_owner_memory_error(error)
                        .unwrap_or_else(|| DispatchOutcome::errno(LINUX_EFAULT))),
                };
                let sec = timespec.tv_sec;
                let nsec = timespec.tv_nsec;
                if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
                    return Ok(DispatchOutcome::errno(LINUX_EINVAL));
                }
                let ms = sec.saturating_mul(1000).saturating_add(nsec / 1_000_000);
                if ms <= 0 {
                    0
                } else {
                    let dur = std::time::Duration::from_millis(ms as u64);
                    let clock = Arc::clone(cx.kernel.task().container().clock());
                    let scaled = clock.scale_timeout(dur);
                    i32::try_from(scaled.as_millis()).unwrap_or(i32::MAX)
                }
            };
            let files = this.captured_file_table();
            let open_file = files.read_open_files().get(&epfd).cloned();
            // A run root's ring epoll copy whose record the host holds a
            // host half for (#1671): EL1 forwards its waits here.
            let open_file = match open_file {
                Some(open_file) => Some(open_file),
                None => this.epoll_open_file(epfd),
            };
            crate::probes::epoll_lookup(|| {
                let (slot_generation, file_description_id, lookup_kind) = match &open_file {
                    Some(open_file) => (
                        open_file.generation(),
                        open_file.description.id().raw(),
                        if open_file.description.is_epoll() { 0 } else { 1 },
                    ),
                    None => (0, 0, 2),
                };
                (
                    files.id().raw(),
                    epfd,
                    slot_generation,
                    file_description_id,
                    lookup_kind,
                )
            });
            let Some(open_file) = open_file else {
                return Ok(DispatchOutcome::errno(if this.fd_is_valid(epfd) {
                    LINUX_EINVAL
                } else {
                    LINUX_EBADF
                }));
            };
            // Delegate to the SHARED epoll_pwait wait core. epoll_pwait2 formerly
            // returned ENOSYS whenever a real wait/readiness sample was required,
            // diverging from epoll_pwait (LTP epoll_pwait01/02/03).
            this.epoll_pwait_wait_core(
                memory,
                EpollPwaitWaitArgs {
                    open_file,
                    epfd,
                    events_address,
                    guest_abi,
                    max_events,
                    timeout_ms,
                    sig_mask,
                },
                cx.kernel,
            )
        }

    }
}

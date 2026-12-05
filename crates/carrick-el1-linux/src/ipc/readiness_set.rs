//! select(2)/pselect6(2) over several zone descriptors, served in ring as a
//! client of the zone epoll owner (contract `kernel.el1.poll-select-owner`).
//!
//! The single-description owner (`serve_zone_readiness`) parks on one
//! object's lane. A set whose answer is not known at once must park on
//! every member, which is what an epoll already does: members publish
//! readiness onto an epoll's lock-free ready list and wake its `Readable`
//! lane. So a multi-descriptor select builds a TRANSIENT epoll: an epoll
//! object whose only reference is a description pinned by the call's
//! operation (no descriptor number, so no guest `epoll_ctl` reaches it).
//! Each selected descriptor becomes one edge-triggered item (its member
//! object and kind, the description's key, and a [`SetWord`] holding the fd
//! and its select interest). The wait is the epoll wait's: snapshot the
//! epoll's lane, harvest, translate the reports back into the three
//! `fd_set`s, and park on that lane if nothing is select-ready. Edge
//! triggering keeps an item that reported without a select class (a hangup
//! on a write-only interest) from staying queued and swallowing a later
//! publication.
//!
//! The operation is an ordinary [`IpcOpKind::SelectWait`] whose `pin` names
//! the transient description, so every existing retirement (completion,
//! EINTR, the host's settlement, a dying task) drops that pin, and the
//! description's final release destroys the epoll and unlinks its items.
//! The deadline, the output layout and the armed mask follow the
//! single-description protocol exactly; so does a full operation arena
//! (`super::begin_readiness_operation`).
//!
//! A host-backed descriptor of any kind (a carrier socket, a host file,
//! pipe or terminal, a stdio stream) joins the same transient epoll as a
//! carrier item (#1051): this set is the one owner of `select` and
//! `pselect6` on a native venue. The ring cannot register a host
//! descriptor itself, so a set naming one admits its operation, retains
//! it, and hands the carrier one `ReadinessSetCtl` record naming each such
//! member by the host resource token pinned at enrolment. The carrier
//! registers them through the one ADD body a guest `epoll_ctl` uses, with
//! Linux's readiness per kind (a regular file is always readable and
//! writable), and publishes each one's initial level as an edge; a member
//! it cannot serve exactly leaves the whole call unrouted (a counted
//! ENOSYS); the venue then reruns the
//! call, which takes its retained operation (`resume`) and harvests the
//! whole set once before it parks on the epoll's lane, as a zone-only set
//! does. A carrier-held epoll lock is "not now": the harvest enrols on the
//! holder's release and reruns (`super::epoll_harvest`).
//!
//! The operation, not the record, owns the set: it is admitted
//! [`SelectHosts::Owed`] and only the carrier's successful registration
//! makes it `Registered`. A rerun that takes it still owed (the record never
//! reached the carrier: a refusal before publication, or an ARM exit that
//! replays the call first) retires the set whole and rebuilds it from the
//! call's entry, keeping the armed mask and the call's deadline. So a set
//! never harvests or parks without the host members it names.
//!
//! Scope: every selected descriptor must be a zone object an epoll can
//! hold (pipe ends, eventfds, stream ends) or a host descriptor, on a venue
//! that publishes ring records ([`GuestDispatchFrame::accepts_ring_record`]).
//! A host descriptor on any other venue, a nested epoll, a member already
//! watched by [`carrick_el1_abi::ipc::epoll::MAX_MEMBER_ITEMS`] epolls, or
//! a host half too large for one record leaves the call unrouted before
//! any effect. A zone-only caller's set (`SelectMembers::ZoneOnly`: the ARM
//! root, whose host descriptors stay with the host, #3668) never carries a
//! host member, whatever its venue publishes.

extern crate alloc;

use super::epoll_harvest::{Harvest, harvest};
use super::{
    Begun, EL1_WAIT, IpcExecution, IpcServed, IpcVenue, Parked, PollOutput, SELECT_INTERESTS,
    SelectReady, UserCopy, begin_readiness_operation, finish, mm_key, native_select_output, park,
    park_key, poll_result, release_pin, retain_native_operation, select_ready, snapshot, task_key,
};
use crate::dispatch::GuestDispatchFrame;
use alloc::boxed::Box;
use alloc::vec::Vec;
use carrick_core_abi::host_file::ReadinessSetEntry;
use carrick_el1_abi::ipc::epoll::{
    EpollHarvest, EpollItemRef, EpollMember, EpollReport, IPC_EPOLL_ITEMS, TransientEpollHandle,
    events,
};
use carrick_el1_abi::ipc::fd::{
    AccessMode, Description, Error as FdError, Fd, StatusFlags, TableId,
};
use carrick_el1_abi::ipc::pipe::WaitFor;
use carrick_el1_abi::ipc::{
    IpcBacking, IpcCounterDeadline, IpcError, IpcObjectHandle, IpcOpKind, IpcOpToken, IpcOperation,
    IpcRegion, IpcSelectOutput, IpcUserVa, OfdPin, SelectHosts,
};
use carrick_sched_core::LockWait;
use carrick_syscall_abi::LinuxErrno;

/// One transient item's `data` word: the descriptor, the select classes it
/// asked for and, once the host decided the answer, those it reports.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SetWord {
    pub fd: i32,
    pub interest: i16,
    pub ready: i16,
}

impl SetWord {
    pub const fn to_raw(self) -> u64 {
        (self.fd as u32 as u64)
            | ((self.interest as u16 as u64) << 32)
            | ((self.ready as u16 as u64) << 48)
    }

    pub const fn from_raw(raw: u64) -> Self {
        Self {
            fd: raw as u32 as i32,
            interest: (raw >> 32) as u16 as i16,
            ready: (raw >> 48) as u16 as i16,
        }
    }
}

/// The epoll events an item requests for a select interest. ERR and HUP
/// are always reported; [`select_ready`] maps them to their classes.
const fn select_events(interest: i16) -> u32 {
    let mut requested = events::ET;
    if interest & SELECT_INTERESTS[0] != 0 {
        requested |= events::IN | events::RDNORM | events::RDBAND;
    }
    if interest & SELECT_INTERESTS[1] != 0 {
        requested |= events::OUT | events::WRNORM | events::WRBAND;
    }
    if interest & SELECT_INTERESTS[2] != 0 {
        requested |= events::PRI;
    }
    requested
}

/// The epoll events an item requests for a poll(2)/ppoll(2) `events` mask.
/// ERR and HUP are always reported; [`poll_ready`] masks to `events | ERR | HUP`.
const fn poll_events(interest: i16) -> u32 {
    const POLL_MASK: u32 = events::IN
        | events::PRI
        | events::OUT
        | events::RDNORM
        | events::RDBAND
        | events::WRNORM
        | events::WRBAND
        | events::RDHUP;
    events::ET | ((interest as u16 as u32) & POLL_MASK)
}

/// Linux poll(2)/ppoll(2) `revents` from an epoll level report.
pub const fn poll_ready(requested: i16, level: u32) -> i16 {
    (level as i16)
        & (requested | crate::file_table::LINUX_POLLERR | crate::file_table::LINUX_POLLHUP)
}

fn item_ready(kind: IpcOpKind, requested: i16, level: u32) -> i16 {
    match kind {
        IpcOpKind::PollWait => poll_ready(requested, level),
        _ => select_ready(requested, level),
    }
}

/// The transient epoll a set operation's pinned description names.
pub fn transient_epoll<W: LockWait>(
    region: &IpcRegion<'_>,
    op: &IpcOperation,
    wait: W,
) -> Option<IpcObjectHandle> {
    if !matches!(op.kind, IpcOpKind::SelectWait | IpcOpKind::PollWait) {
        return None;
    }
    let pin = OfdPin::from_raw(op.pin);
    let description = region.fd(wait).pinned(&pin);
    let _ = pin.into_raw();
    match IpcBacking::decode(description.ok()?.backing)? {
        IpcBacking::Epoll { object } if object.to_raw() == op.object => Some(object),
        _ => None,
    }
}

/// Whether a retained select operation is a set (its pin names a transient
/// epoll) rather than a single description.
pub(super) fn names_set(region: &IpcRegion<'_>, op: &IpcOperation) -> bool {
    transient_epoll(region, op, EL1_WAIT).is_some()
}

/// Harvest the set and translate the reports into select classes. The one
/// probe both venues use; an empty answer means nothing is select-ready
/// (reports without a class are dropped).
pub fn harvest_ready(
    region: &IpcRegion<'_>,
    epoll: IpcObjectHandle,
    wait: &impl LockWait,
) -> Result<Vec<SelectReady>, IpcError> {
    harvest_ready_for(region, epoll, IpcOpKind::SelectWait, wait)
}

/// Harvest a readiness set for either `SelectWait` or `PollWait`.
pub fn harvest_ready_for(
    region: &IpcRegion<'_>,
    epoll: IpcObjectHandle,
    kind: IpcOpKind,
    wait: &impl LockWait,
) -> Result<Vec<SelectReady>, IpcError> {
    let items = region.epoll_zone_items(epoll, wait)? as usize;
    collect_ready(
        items.max(1),
        items.saturating_add(1),
        kind,
        |reports, taken| region.epoll_harvest(epoll, reports, taken, wait),
    )
}

/// Scans the EL1 harvest allows a set: one window of
/// [`EL1_HARVEST_WINDOW`] reports per window of the item arena, plus one
/// scan that finds the list drained.
const EL1_HARVEST_SCANS: usize = IPC_EPOLL_ITEMS.div_ceil(EL1_HARVEST_WINDOW) + 1;
/// Reports one EL1 scan takes; a carrier-socket scan is capped at the
/// same batch by the shared harvest.
const EL1_HARVEST_WINDOW: usize = 32;

/// Scan the set's ready list until a scan is not truncated (at most
/// `scans` times), merging each scan's reports by descriptor/slot (the OR of
/// their classes). Each scan opens a new harvest epoch, so an edge
/// republished between two scans reports its item twice; the merge keeps
/// it one descriptor of the answer. A set larger than one window (more
/// than 32 ready carrier sockets, condition A of #1051) is answered whole.
pub(super) fn collect_ready<R: From<IpcError>>(
    window: usize,
    scans: usize,
    kind: IpcOpKind,
    mut scan: impl FnMut(&mut [EpollReport], &mut [EpollItemRef]) -> Result<EpollHarvest, R>,
) -> Result<Vec<SelectReady>, R> {
    let mut reports = Vec::new();
    let mut taken = Vec::new();
    if reports.try_reserve_exact(window).is_err() || taken.try_reserve_exact(window).is_err() {
        return Err(IpcError::NoObjects.into());
    }
    reports.resize(window, EpollReport::default());
    taken.resize(window, EpollItemRef::default());
    let mut ready: Vec<SelectReady> = Vec::new();
    for _ in 0..scans {
        let harvest = match scan(&mut reports, &mut taken) {
            Ok(harvest) => harvest,
            // A later scan refused or contended: the reports already taken
            // are the answer (select reports what was ready when it looked).
            Err(_) if !ready.is_empty() => break,
            Err(refused) => return Err(refused),
        };
        for report in &reports[..harvest.reported] {
            let word = SetWord::from_raw(report.set_word);
            let classes = item_ready(kind, word.interest, report.events);
            if classes == 0 {
                continue;
            }
            match ready.iter_mut().find(|entry| entry.fd == word.fd) {
                Some(entry) => entry.ready |= classes,
                None => {
                    if ready.try_reserve(1).is_err() {
                        return Err(IpcError::NoObjects.into());
                    }
                    ready.push(SelectReady {
                        fd: word.fd,
                        ready: classes,
                    });
                }
            }
        }
        if !harvest.truncated {
            break;
        }
    }
    Ok(ready)
}

/// Why an EL1 harvest of a set did not answer.
enum Unharvested {
    /// The carrier holds the epoll lock: park on its release, then rerun
    /// (the harvest hands back the same operation it was given).
    WaitForRelease(
        carrick_sched_core::object_wait::ObjectWaitKey,
        carrick_sched_core::object_wait::ObjectStateSnapshot,
    ),
    Refused,
}

impl From<IpcError> for Unharvested {
    fn from(_: IpcError) -> Self {
        Self::Refused
    }
}

/// The EL1 harvest of a set: through the tracked release once the set
/// holds carrier sockets, so a carrier-held lock is "not now".
fn harvest_in_ring<E: IpcExecution>(
    sched: &E,
    region: &IpcRegion<'_>,
    epoll: IpcObjectHandle,
    op: IpcOperation,
) -> Result<Vec<SelectReady>, Unharvested> {
    collect_ready(
        EL1_HARVEST_WINDOW,
        EL1_HARVEST_SCANS,
        op.kind,
        |reports, taken| match harvest(sched, region, epoll, op, reports, taken) {
            Harvest::Ready(harvest) => Ok(harvest),
            Harvest::WaitForRelease(_, key, observed) => {
                Err(Unharvested::WaitForRelease(key, observed))
            }
            Harvest::Refused => Err(Unharvested::Refused),
        },
    )
}

/// Keep a decided answer in the set's own items (the host's copy-out may
/// be refused and resumed; it must render the same bytes each time).
pub fn record_answer(
    region: &IpcRegion<'_>,
    epoll: IpcObjectHandle,
    ready: &[SelectReady],
    wait: &impl LockWait,
) -> Result<(), IpcError> {
    let transient = region.transient_epoll(epoll).ok_or(IpcError::Corrupt)?;
    region.epoll_update_data(transient, wait, |raw| {
        let word = SetWord::from_raw(raw);
        let classes = ready
            .iter()
            .find(|entry| entry.fd == word.fd)
            .map_or(0, |entry| entry.ready);
        SetWord {
            ready: classes,
            ..word
        }
        .to_raw()
    })
}

/// The answer [`record_answer`] kept.
pub fn recorded_answer(
    region: &IpcRegion<'_>,
    epoll: IpcObjectHandle,
    wait: &impl LockWait,
) -> Result<Vec<SelectReady>, IpcError> {
    let mut ready = Vec::new();
    let mut refused = false;
    let transient = region.transient_epoll(epoll).ok_or(IpcError::Corrupt)?;
    region.epoll_update_data(transient, wait, |raw| {
        let word = SetWord::from_raw(raw);
        if word.ready != 0 {
            refused |= ready.try_reserve(1).is_err();
            if !refused {
                ready.push(SelectReady {
                    fd: word.fd,
                    ready: word.ready,
                });
            }
        }
        raw
    })?;
    if refused {
        return Err(IpcError::NoObjects);
    }
    Ok(ready)
}

/// Descriptors named by a readiness set call at entry.
pub(super) enum SetInput {
    /// Read, write and except bitmaps, `layout.words` each (empty when no
    /// descriptor is named).
    Select(Vec<u64>),
    /// Decoded `struct pollfd` entries copied in once at entry.
    Poll(Vec<crate::file_table::PollFd>),
}

impl SetInput {
    fn poll_nfds(&self) -> u64 {
        match self {
            Self::Select(_) => 0,
            Self::Poll(fds) => fds.len() as u64,
        }
    }
}

/// What a fresh set call accepted at entry.
pub(super) struct SetCall {
    pub kind: IpcOpKind,
    pub layout: IpcSelectOutput,
    pub input: SetInput,
    pub timeout: IpcUserVa,
    pub deadline: IpcCounterDeadline,
    /// A pselect6/ppoll mask not yet armed (a slot-wait replay armed it already).
    pub sigmask: Option<u64>,
    pub arg0: u64,
    /// Which descriptors the caller's set may name: a zone-only caller's
    /// set never hands the carrier a host member.
    pub members: super::SelectMembers,
}

enum Build {
    Errno(LinuxErrno),
    /// Not a set this owner serves; nothing was changed.
    Unrouted,
}

/// Flags stored in `op.select.ready` for readiness-set operations (unused by
/// sets otherwise; single-description host settlement uses it for non-set ops).
pub const SET_FLAG_POLL_NVAL: i16 = 1 << 0;
pub const SET_FLAG_ZONE_ALIASED: i16 = 1 << 1;

/// Whether `op` is a `PollWait` set that already has at least one `POLLNVAL`
/// slot (so it must never park, even if the epoll harvest is empty).
pub fn has_poll_nval(op: &IpcOperation) -> bool {
    op.kind == IpcOpKind::PollWait && (op.select.ready & SET_FLAG_POLL_NVAL != 0)
}

struct ZoneEnrol {
    member: IpcObjectHandle,
    kind: EpollMember,
    item_key: i32,
    file_key: u64,
    interest: i16,
    epoll_events: u32,
}

struct BuiltSet {
    pin: OfdPin,
    epoll: IpcObjectHandle,
    hosts: Vec<ReadinessSetEntry>,
    nval_slots: Vec<usize>,
    aliased: bool,
}

/// Serve a select or poll over a descriptor set from its entry.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub(super) fn serve<E: IpcExecution, M: UserCopy>(
    sched: &mut E,
    frame: &mut E::Frame,
    venue: &IpcVenue<'_>,
    user: &mut M,
    output: &mut Option<PollOutput>,
    keep_sigmask: &mut bool,
    table: TableId,
    mut call: SetCall,
) -> IpcServed {
    let region = &venue.region;
    loop {
        let carrier = call.members == super::SelectMembers::Venue && frame.accepts_ring_record();
        let BuiltSet {
            pin,
            epoll,
            hosts,
            nval_slots,
            aliased,
        } = match build(sched, region, table, &call, carrier) {
            Ok(built) => built,
            Err(Build::Errno(errno)) => return poll_result(frame, errno.guest_retval()),
            Err(Build::Unrouted) => return IpcServed::Forward,
        };
        let has_nval = !nval_slots.is_empty();
        let mut select_layout = call.layout;
        if has_nval {
            // Marks a PollWait that encountered at least one BadFd slot so a
            // host-staged rerun never parks and still marks absent slots POLLNVAL.
            select_layout.ready |= SET_FLAG_POLL_NVAL;
        }
        if aliased {
            select_layout.ready |= SET_FLAG_ZONE_ALIASED;
        }
        let deadline = if has_nval {
            IpcCounterDeadline::at(sched.now())
        } else {
            call.deadline
        };
        let op = IpcOperation {
            kind: call.kind,
            pin: pin.into_raw(),
            object: epoll.to_raw(),
            task: task_key(sched.task()),
            mm: mm_key(sched.task()),
            buf: if call.kind == IpcOpKind::PollWait {
                IpcUserVa(call.arg0)
            } else {
                call.timeout
            },
            value: carrick_el1_abi::ipc::IpcEventValue(call.input.poll_nfds()),
            orig_x0: call.arg0,
            select: select_layout,
            nr: frame.native_number().raw() as u32,
            deadline,
            ..IpcOperation::EMPTY
        };
        if !hosts.is_empty() {
            match stage_hosts(
                sched,
                frame,
                venue,
                user,
                keep_sigmask,
                op,
                &hosts,
                &mut call.sigmask,
            ) {
                Some(served) => return served,
                None => continue,
            }
        }
        match wait(
            sched,
            frame,
            region,
            table,
            user,
            output,
            keep_sigmask,
            op,
            None,
            &mut call.sigmask,
            &nval_slots,
        ) {
            Some(served) => return served,
            // A slot was released before the arena park: build again.
            None => continue,
        }
    }
}

/// Resume a parked set operation (its mask is armed; nothing is reread).
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub(super) fn resume<E: IpcExecution, M: UserCopy>(
    sched: &mut E,
    frame: &mut E::Frame,
    venue: &IpcVenue<'_>,
    table: TableId,
    user: &mut M,
    output: &mut Option<PollOutput>,
    keep_sigmask: &mut bool,
    token: IpcOpToken,
    op: IpcOperation,
) -> IpcServed {
    let region = &venue.region;
    // A retained operation only completes or parks again: it never builds.
    wait(
        sched,
        frame,
        region,
        table,
        user,
        output,
        keep_sigmask,
        op,
        Some(token),
        &mut None,
        &[],
    )
    .unwrap_or_else(|| {
        crate::dispatch::invalid_completion(crate::dispatch::NativeInvariant::EntryBinding)
    })
}

/// A set with carrier sockets: admit its operation, then hand the carrier
/// one `ReadinessSetCtl` record and keep the operation for the rerun. The
/// venue publishes the record after this call's `Forward` and reruns the
/// call once the carrier settles it; the rerun takes the retained
/// operation ([`resume`]) and harvests the whole set once before it parks.
/// `None`: a slot was released before the arena park; build again.
#[allow(clippy::too_many_arguments)]
fn stage_hosts<E: IpcExecution, M: UserCopy>(
    sched: &mut E,
    frame: &mut E::Frame,
    venue: &IpcVenue<'_>,
    user: &mut M,
    keep_sigmask: &mut bool,
    op: IpcOperation,
    hosts: &[ReadinessSetEntry],
    sigmask: &mut Option<u64>,
) -> Option<IpcServed> {
    let region = &venue.region;
    let epoll = IpcObjectHandle::from_raw(op.object);
    let record =
        super::native_table(venue, sched.task()).and_then(|table| host_record(table, epoll, hosts));
    let Some(record) = record else {
        release_pin(sched, OfdPin::from_raw(op.pin), region);
        return Some(IpcServed::Forward);
    };
    // Armed before admission, as a parked set's is: the rerun's probe and
    // park observe the temporary mask and never re-arm it.
    if let Some(mask) = sigmask.take() {
        if !user.arm_wait_sigmask(mask) {
            release_pin(sched, OfdPin::from_raw(op.pin), region);
            return Some(IpcServed::Forward);
        }
        *keep_sigmask = true;
    }
    // Owed until the carrier registers the record's members: a rerun that
    // finds it still owed rebuilds the set rather than harvest without them.
    let mut op = op;
    op.select.hosts = SelectHosts::Owed;
    let token = match begin_readiness_operation(sched, frame, region, user, op, keep_sigmask) {
        Begun::Operation(token) => token,
        Begun::Served(served) => return Some(served),
        Begun::Rerun => return None,
    };
    retain_native_operation(sched, token);
    // The retained operation owns whatever mask is armed: the entry's, or
    // the one a replay (an arena park, an owed rebuild) armed before.
    *keep_sigmask = true;
    frame.stage_ring_record(record);
    Some(IpcServed::Forward)
}

/// The `ReadinessSetCtl` record of a set's carrier sockets; `None` when the
/// host half does not fit one record (left unrouted before any effect).
fn host_record(
    table: [u64; 3],
    epoll: IpcObjectHandle,
    hosts: &[ReadinessSetEntry],
) -> Option<Box<[u8]>> {
    use carrick_core_abi::host_file::{self, HostFileHeader, HostFileOp};
    let bytes = hosts.len().checked_mul(ReadinessSetEntry::BYTES)?;
    let len = host_file::record_len(bytes, 0)?;
    let mut input = Vec::new();
    input.try_reserve_exact(bytes).ok()?;
    for host in hosts {
        input.extend_from_slice(&host.encode());
    }
    let mut record = Vec::new();
    record.try_reserve_exact(len).ok()?;
    record.resize(len, 0);
    let mut record = record.into_boxed_slice();
    let raw = epoll.to_raw();
    let header = HostFileHeader {
        op: HostFileOp::ReadinessSetCtl,
        table,
        fd: -1,
        flags: 0,
        args: [
            u64::from(raw.index) | (u64::from(raw.generation) << 32),
            hosts.len() as u64,
            0,
            0,
        ],
    };
    host_file::encode(&mut record, header, &input, 0).ok()?;
    Some(record)
}

/// Make the transient epoll and enrol every selected descriptor on it.
/// Host-backed members are returned for the carrier's record, and only
/// when `carrier` (the venue publishes ring records); otherwise a host
/// member leaves the call unrouted.
#[inline(never)]
fn build<E: IpcExecution>(
    sched: &mut E,
    region: &IpcRegion<'_>,
    table: TableId,
    call: &SetCall,
    carrier: bool,
) -> Result<BuiltSet, Build> {
    let epoll = loop {
        let seen = region.object_count();
        match region.create_transient_epoll(&EL1_WAIT) {
            Ok(transient) => break transient,
            Err(IpcError::NoObjects) => {
                if region.grow_objects(seen).is_err() {
                    return Err(Build::Errno(carrick_abi::LINUX_ENOMEM));
                }
            }
            Err(_) => return Err(Build::Unrouted),
        }
    };
    let backing = IpcBacking::Epoll {
        object: epoll.object(),
    }
    .encode();
    let authority = region.fd(EL1_WAIT);
    let pin = match authority.create_pinned(Description::new(
        backing,
        AccessMode::ReadWrite,
        StatusFlags::default(),
    )) {
        Ok(pin) => pin,
        Err(_) => {
            let _ = region.release_backing(backing, &super::Finish);
            return Err(Build::Unrouted);
        }
    };
    match enrol(sched, region, table, call, epoll, carrier) {
        Ok((hosts, nval_slots, aliased)) => Ok(BuiltSet {
            pin,
            epoll: epoll.object(),
            hosts,
            nval_slots,
            aliased,
        }),
        Err(refused) => {
            // The description's final release destroys the epoll and
            // unlinks every item enrolled so far.
            release_pin(sched, pin, region);
            Err(refused)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn enrol_one<E: IpcExecution>(
    sched: &mut E,
    region: &IpcRegion<'_>,
    table: TableId,
    carrier: bool,
    dedup_zone: bool,
    guest_fd: i32,
    item_key: i32,
    interest: i16,
    epoll_events: u32,
    hosts: &mut Vec<ReadinessSetEntry>,
    zones: &mut Vec<ZoneEnrol>,
    aliased: &mut bool,
) -> Result<bool, Build> {
    let authority = region.fd(EL1_WAIT);
    let (pin, description) = loop {
        match authority.pin(table, Fd(guest_fd)) {
            Ok(pinned) => break pinned,
            Err(FdError::BadFd) => return Ok(false),
            // Freed and reused under the pin: drop it and resolve again.
            Err(FdError::PinRaced(raw)) => {
                release_pin(sched, OfdPin::from_raw(raw), region);
            }
            Err(_) => return Err(Build::Unrouted),
        }
    };
    let key = pin.key();
    let file_key = (u64::from(key.index) << 32) | (key.generation & u64::from(u32::MAX));
    let word = SetWord {
        fd: item_key,
        interest,
        ready: 0,
    };
    if let Some(IpcBacking::Host(token)) = IpcBacking::decode(description.backing) {
        // The carrier registers it by the token pinned now, never by
        // the number again.
        release_pin(sched, pin, region);
        if !carrier || hosts.try_reserve(1).is_err() {
            return Err(Build::Unrouted);
        }
        hosts.push(ReadinessSetEntry {
            token: token.get(),
            file_key,
            fd: item_key,
            events: epoll_events,
            data: word.to_raw(),
        });
        return Ok(true);
    }
    let Some((member, kind)) =
        IpcBacking::decode(description.backing).and_then(EpollMember::of_backing)
    else {
        release_pin(sched, pin, region);
        return Err(Build::Unrouted);
    };
    release_pin(sched, pin, region);
    // Deduplicate aliased descriptors pointing to the same zone object (e.g.
    // dup()'d pipe ends) in PollWait so a single set uses at most one epoll
    // link per member.
    if dedup_zone
        && let Some(existing) = zones
            .iter_mut()
            .find(|z| z.member == member && z.kind == kind)
    {
        existing.epoll_events |= epoll_events;
        existing.interest |= interest;
        *aliased = true;
    } else {
        if zones.try_reserve(1).is_err() {
            return Err(Build::Errno(carrick_abi::LINUX_ENOMEM));
        }
        zones.push(ZoneEnrol {
            member,
            kind,
            item_key,
            file_key,
            interest,
            epoll_events,
        });
    }
    Ok(true)
}

fn enrol<E: IpcExecution>(
    sched: &mut E,
    region: &IpcRegion<'_>,
    table: TableId,
    call: &SetCall,
    epoll: TransientEpollHandle,
    carrier: bool,
) -> Result<(Vec<ReadinessSetEntry>, Vec<usize>, bool), Build> {
    let mut hosts = Vec::new();
    let mut nval_slots = Vec::new();
    let mut zones = Vec::new();
    let mut aliased = false;
    match &call.input {
        SetInput::Select(sets) => {
            if sets.is_empty() {
                return Ok((hosts, nval_slots, false));
            }
            let words = call.layout.words as usize;
            for index in 0..words {
                let mut any = sets[index] | sets[words + index] | sets[2 * words + index];
                while any != 0 {
                    let bit = any.trailing_zeros() as usize;
                    any &= any - 1;
                    let interest = SELECT_INTERESTS
                        .iter()
                        .enumerate()
                        .filter(|&(set, _)| sets[set * words + index] & (1 << bit) != 0)
                        .fold(0, |interest, (_, &class)| interest | class);
                    let fd = (index * 64 + bit) as i32;
                    if !enrol_one(
                        sched,
                        region,
                        table,
                        carrier,
                        false,
                        fd,
                        fd,
                        interest,
                        select_events(interest),
                        &mut hosts,
                        &mut zones,
                        &mut aliased,
                    )? {
                        return Err(Build::Errno(carrick_syscall_abi::LINUX_EBADF));
                    }
                }
            }
        }
        SetInput::Poll(pollfds) => {
            for (slot, entry) in pollfds.iter().enumerate() {
                if entry.fd < 0 {
                    continue;
                }
                let Ok(slot_key) = i32::try_from(slot) else {
                    return Err(Build::Unrouted);
                };
                if !enrol_one(
                    sched,
                    region,
                    table,
                    carrier,
                    true,
                    entry.fd,
                    slot_key,
                    entry.events,
                    poll_events(entry.events),
                    &mut hosts,
                    &mut zones,
                    &mut aliased,
                )? {
                    if nval_slots.try_reserve(1).is_err() {
                        return Err(Build::Errno(carrick_abi::LINUX_ENOMEM));
                    }
                    nval_slots.push(slot);
                }
            }
        }
    }
    for zone in zones {
        let word = SetWord {
            fd: zone.item_key,
            interest: zone.interest,
            ready: 0,
        };
        let added = region.epoll_add_set_item(
            epoll,
            zone.member,
            zone.kind,
            zone.item_key,
            zone.file_key,
            zone.epoll_events,
            word.to_raw(),
            &EL1_WAIT,
        );
        if added.is_err() {
            return Err(Build::Unrouted);
        }
    }
    Ok((hosts, nval_slots, aliased))
}

/// Settle a `PollWait` readiness set into per-slot `revents` and the Linux
/// return count (number of slots with non-zero `revents`).
///
/// This is the single settlement owner shared by both the ring completion path
/// (`complete_poll_set_output`) and the host continuation (`complete_readiness`).
/// When `SET_FLAG_ZONE_ALIASED` is set, each slot resolving to an in-zone epoll
/// member is settled from that member's current readiness level masked by that
/// slot's own `events` (plus `POLLERR | POLLHUP`), replacing any widened
/// interest from the deduplicated epoll item.
#[inline(never)]
pub fn settle_poll_set<W: LockWait>(
    region: &IpcRegion<'_>,
    table: Option<TableId>,
    wait: &W,
    op: &IpcOperation,
    ready: &[SelectReady],
    nval_slots: &[usize],
    mut read_entry: impl FnMut(u64, &mut [u8; 6]) -> bool,
) -> Result<(Vec<i16>, i64), LinuxErrno> {
    struct RefWait<'a, W>(&'a W);
    impl<W: LockWait> LockWait for RefWait<'_, W> {
        fn wait(&self, attempt: u32) -> bool {
            self.0.wait(attempt)
        }
        fn complete_object_wake(
            &self,
            zone: &carrick_sched_core::ZoneTables<carrick_sched_core::ThreadCtx>,
            effects: carrick_sched_core::object_wait::OwnedObjectWakeEffects<
                '_,
                carrick_sched_core::ThreadCtx,
            >,
        ) {
            self.0.complete_object_wake(zone, effects);
        }
    }

    let nfds = op.value.0 as usize;
    if nfds == 0 {
        return Ok((Vec::new(), 0));
    }
    let mut revents = Vec::new();
    revents
        .try_reserve_exact(nfds)
        .map_err(|_| carrick_abi::LINUX_ENOMEM)?;
    revents.resize(nfds, 0i16);
    for entry in ready {
        if let Ok(slot) = usize::try_from(entry.fd)
            && let Some(slot_revents) = revents.get_mut(slot)
        {
            *slot_revents |= entry.ready;
        }
    }
    for &slot in nval_slots {
        if let Some(slot_revents) = revents.get_mut(slot) {
            *slot_revents = crate::file_table::LINUX_POLLNVAL;
        }
    }
    let need_nval_rescan = nval_slots.is_empty() && (op.select.ready & SET_FLAG_POLL_NVAL != 0);
    let need_alias_rescan = op.select.ready & SET_FLAG_ZONE_ALIASED != 0;
    if (need_nval_rescan || need_alias_rescan)
        && let Some(table) = table
    {
        let authority = region.fd(RefWait(wait));
        for (slot, slot_revents) in revents.iter_mut().enumerate() {
            let Some(entry_va) = op.buf.0.checked_add(
                (slot as u64)
                    .saturating_mul(core::mem::size_of::<crate::file_table::PollFd>() as u64),
            ) else {
                break;
            };
            let mut raw = [0u8; 6];
            if !read_entry(entry_va, &mut raw) {
                break;
            }
            let fd = i32::from_ne_bytes([raw[0], raw[1], raw[2], raw[3]]);
            let events = i16::from_ne_bytes([raw[4], raw[5]]);
            if fd < 0 {
                *slot_revents = 0;
                continue;
            }
            match authority.get(table, Fd(fd)) {
                Err(FdError::BadFd) => {
                    // A closed fd (>= 0) always yields POLLNVAL, regardless of
                    // whether the set also has aliased zone slots.
                    *slot_revents = crate::file_table::LINUX_POLLNVAL;
                }
                Ok(description) if need_alias_rescan => {
                    if let Some((member, kind)) =
                        IpcBacking::decode(description.backing).and_then(EpollMember::of_backing)
                    {
                        *slot_revents = match region.lock(member, wait) {
                            Ok(mut guard) => match guard.member_level(kind) {
                                Ok(level) => poll_ready(events, level),
                                Err(_) => 0,
                            },
                            Err(_) => 0,
                        };
                    }
                }
                _ => {}
            }
        }
    }
    let result = revents.iter().filter(|&&r| r != 0).count() as i64;
    Ok((revents, result))
}

#[inline(never)]
fn complete_poll_set_output<M: UserCopy>(
    region: &IpcRegion<'_>,
    table: TableId,
    user: &mut M,
    op: &IpcOperation,
    ready: &[SelectReady],
    nval_slots: &[usize],
) -> Result<(Option<PollOutput>, i64), LinuxErrno> {
    let (revents, result) = settle_poll_set(
        region,
        Some(table),
        &EL1_WAIT,
        op,
        ready,
        nval_slots,
        |va, raw| user.copy_in(raw, va),
    )?;
    if revents.is_empty() {
        return Ok((None, 0));
    }
    Ok((
        Some(PollOutput::PollArray {
            address: op.buf,
            revents,
            result,
        }),
        result,
    ))
}

/// Probe and park until the set answers, its deadline passes or a signal
/// ends it. `None`: the arena admitted no operation and a slot was released
/// meanwhile, so a fresh call builds its set again.
#[allow(clippy::too_many_arguments)]
fn wait<E: IpcExecution, M: UserCopy>(
    sched: &mut E,
    frame: &mut E::Frame,
    region: &IpcRegion<'_>,
    table: TableId,
    user: &mut M,
    output: &mut Option<PollOutput>,
    keep_sigmask: &mut bool,
    op: IpcOperation,
    mut token: Option<IpcOpToken>,
    sigmask: &mut Option<u64>,
    nval_slots: &[usize],
) -> Option<IpcServed> {
    let epoll = IpcObjectHandle::from_raw(op.object);
    let retire = |sched: &mut E, token: Option<IpcOpToken>, op: &IpcOperation| match token {
        Some(token) => finish(sched, token, region),
        None => release_pin(sched, OfdPin::from_raw(op.pin), region),
    };
    loop {
        // Before the harvest: an item queued after it moves this snapshot.
        let snap = snapshot(sched, epoll, WaitFor::Readable);
        let ready = match harvest_in_ring(sched, region, epoll, op) {
            Ok(ready) => ready,
            // A carrier holds the set's lock: "not now". Park on its release
            // with the retained operation, then harvest again.
            Err(Unharvested::WaitForRelease(key, observed)) => {
                let Some(admitted) = token.take() else {
                    // Only a set holding carrier sockets contends with the
                    // carrier, and its operation is admitted before any harvest.
                    crate::dispatch::invalid_completion(
                        crate::dispatch::NativeInvariant::EntryBinding,
                    );
                };
                match park_key(
                    sched,
                    frame,
                    region,
                    admitted,
                    op,
                    key,
                    observed,
                    None,
                    Some(&mut || user.interrupt_pending_wait()),
                ) {
                    Parked::Done(served) => {
                        *keep_sigmask = true;
                        return Some(served);
                    }
                    Parked::Retry(retained) => {
                        token = Some(retained);
                        continue;
                    }
                    Parked::Refused(retained) => {
                        finish(sched, retained, region);
                        return Some(IpcServed::Forward);
                    }
                }
            }
            Err(Unharvested::Refused) => {
                retire(sched, token, &op);
                return Some(IpcServed::Forward);
            }
        };
        let deadline = op.deadline;
        if !ready.is_empty()
            || !nval_slots.is_empty()
            || has_poll_nval(&op)
            || deadline.get().is_some_and(|end| sched.now() >= end)
        {
            retire(sched, token, &op);
            if op.kind == IpcOpKind::PollWait {
                return Some(
                    match complete_poll_set_output(region, table, user, &op, &ready, nval_slots) {
                        Ok((answer, result)) => {
                            *output = answer;
                            poll_result(frame, result)
                        }
                        Err(errno) => poll_result(frame, errno.guest_retval()),
                    },
                );
            }
            let result = ready
                .iter()
                .map(|entry| i64::from(entry.ready.count_ones()))
                .sum();
            return Some(
                match native_select_output(op.select, op.buf, sched, &ready, deadline, result) {
                    Ok(answer) => {
                        *output = Some(answer);
                        poll_result(frame, result)
                    }
                    Err(errno) => poll_result(frame, errno.guest_retval()),
                },
            );
        }
        let Some(snap) = snap else {
            retire(sched, token, &op);
            return Some(IpcServed::Forward);
        };
        // Armed once before admission and park, so the post-enrollment
        // probe observes the temporary mask and a retry never re-arms.
        if let Some(mask) = sigmask.take()
            && !user.arm_wait_sigmask(mask)
        {
            retire(sched, token, &op);
            return Some(IpcServed::Forward);
        }
        let admitted = match token.take() {
            Some(admitted) => admitted,
            None => match begin_readiness_operation(sched, frame, region, user, op, keep_sigmask) {
                Begun::Operation(admitted) => admitted,
                Begun::Served(served) => return Some(served),
                Begun::Rerun => return None,
            },
        };
        match park(
            sched,
            frame,
            region,
            admitted,
            op,
            epoll,
            WaitFor::Readable,
            snap,
            deadline.get(),
            &mut || user.interrupt_pending_wait(),
        ) {
            Parked::Done(served) => {
                *keep_sigmask = true;
                return Some(served);
            }
            Parked::Retry(retained) => token = Some(retained),
            Parked::Refused(retained) => {
                finish(sched, retained, region);
                return Some(IpcServed::Forward);
            }
        }
    }
}

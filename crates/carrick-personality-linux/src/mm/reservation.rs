//! Linux placement, remap and byte-brk interpretation over one borrowed owner guard.
use super::{LinuxReservationLayout, LinuxReservationPolicy, LinuxReservationState};
use carrick_core_abi::*;

pub(super) fn place<M: ReservationPolicyAccess>(
    root: &mut M,
    placement: Placement,
    len: GuestLen,
) -> Result<ReservationRange, Refusal> {
    let len = len.raw();
    if !root.is_admitted() {
        return Err(Refusal::Stale);
    }
    if len == 0
        || matches!(placement, Placement::Fixed(addr) | Placement::NoReplace(addr) if !addr.is_multiple_of(4096))
    {
        return Err(Refusal::Invalid);
    }
    let len = len
        .checked_add(4095)
        .map(|v| v & !4095)
        .ok_or(Refusal::Limit)?;
    let address = match placement {
        Placement::Fixed(addr) | Placement::NoReplace(addr) => addr,
        Placement::Anywhere => root
            .first_fit(GuestLen::new(len))
            .ok_or(Refusal::Limit)?
            .raw(),
        Placement::Hint(addr) => {
            let addr = addr & !4095;
            match addr
                .checked_add(len)
                .and_then(|end| ReservationRange::new(addr, end))
            {
                Some(r) if root.in_layout(r) => {
                    // A hint is a hint (mmap(2)): an occupied or owed range
                    // relocates instead of refusing.
                    if root
                        .next_range(UserVa::new(addr))
                        .is_none_or(|n| n.start() >= r.end())
                        && !root.return_owed_within(r)
                    {
                        addr
                    } else {
                        root.first_fit(GuestLen::new(len))
                            .ok_or(Refusal::Limit)?
                            .raw()
                    }
                }
                // Linux honours a free hint anywhere; the host serves
                // out-of-arena hints (Go's 0xc000000000 probe) with alias
                // VAs. Relocating here would give a second answer.
                _ => return Err(Refusal::ForeignMapping),
            }
        }
    };
    let end = address.checked_add(len).ok_or(Refusal::Limit)?;
    let range = ReservationRange::new(address, end).ok_or(Refusal::Invalid)?;
    if matches!(placement, Placement::NoReplace(_))
        && root
            .next_range(UserVa::new(address))
            .is_some_and(|n| n.start() < range.end())
    {
        return Err(Refusal::Collision);
    }
    Ok(range)
}

pub(super) fn mmap<M: ReservationPolicyAccess>(
    root: &mut M,
    placement: Placement,
    len: GuestLen,
    prot: ReservationProtection,
) -> Result<Decision, Refusal> {
    let len = len.raw();
    if root.has_pending_edit() || root.fork_pending() {
        return Err(Refusal::Busy);
    }
    let range = place(root, placement, GuestLen::new(len))?;
    let address = range.start();
    root.propose(ReservationProposal {
        range,
        protection: prot,
        operation: ReservationOperation::Prepare,
        result: UserVa::new(address),
        policy_value: UserVa::new(LinuxReservationLayout::from(root.layout()).brk),
        require_coverage: false,
        source: None,
        flags: ReservationNodeFlags::ANONYMOUS_PRIVATE,
    })
}

/// Linux `MAP_PRIVATE` of a file: the placement and charges of a private
/// mapping, with its bytes supplied from `backing` on first touch (the same
/// byte-source node an inherited private file mapping carries). A read-only
/// `MAP_SHARED` mapping takes the same custody, marked so that it is shown
/// as shared and never becomes writable; a writable one is `Invalid` here.
/// A shared file window ([`FileMapSharing::Shared`]) is `FILE` without
/// `PRIVATE`: its pages are the file's, so it may be writable.
pub(super) fn mmap_private_file<M: ReservationPolicyAccess>(
    root: &mut M,
    placement: Placement,
    len: GuestLen,
    prot: ReservationProtection,
    backing: HostBackingIdentity,
    sharing: FileMapSharing,
) -> Result<Decision, Refusal> {
    let len = len.raw();
    let custody = ReservationNodeFlags::PRIVATE.union(ReservationNodeFlags::FILE);
    let flags = match sharing {
        FileMapSharing::Private => custody,
        FileMapSharing::SharedReadOnly
            if prot.bits() & ReservationProtection::WRITE.bits() == 0 =>
        {
            custody.union(ReservationNodeFlags::SHARED_READ_ONLY)
        }
        FileMapSharing::SharedReadOnly => return Err(Refusal::Invalid),
        FileMapSharing::Shared => {
            ReservationNodeFlags::FILE.union(ReservationNodeFlags::SHARED_WINDOW)
        }
    };
    if root.has_pending_edit() || root.fork_pending() {
        return Err(Refusal::Busy);
    }
    if backing.advance(len).is_none() {
        return Err(Refusal::Invalid);
    }
    let range = place(root, placement, GuestLen::new(len))?;
    let address = range.start();
    let decision = root.propose(ReservationProposal {
        range,
        protection: prot,
        operation: ReservationOperation::Prepare,
        result: UserVa::new(address),
        policy_value: UserVa::new(LinuxReservationLayout::from(root.layout()).brk),
        require_coverage: false,
        source: None,
        flags,
    })?;
    if let Decision::Work(request) = decision
        && let Err(refusal) = root.write_pending_backing(backing)
    {
        // Never leave a proposal pending behind a refused source.
        root.refuse(request)?;
        return Err(refusal);
    }
    Ok(decision)
}

pub(super) fn mremap<M: ReservationPolicyAccess>(
    root: &mut M,
    source: ReservationRange,
    new_len: GuestLen,
    target: MoveTarget,
) -> Result<Decision, Refusal> {
    let new_len = new_len.raw();
    let backing = root
        .mapping(UserVa::new(source.start()))
        .and_then(|mapping| {
            mapping.host_backing.and_then(|source_backing| {
                source_backing.advance(source.start() - mapping.range.start())
            })
        });
    let decision = mremap_inner(root, source, new_len, target)?;
    if let (Some(backing), Decision::Work(request)) = (backing, decision)
        && matches!(
            request.operation,
            ReservationOperation::Prepare | ReservationOperation::Move
        )
    {
        let result = root.pending_result().ok_or(Refusal::Stale)?;
        let backing = if result.raw() == source.start() && request.range.start() == source.end() {
            backing.advance(source.len()).ok_or(Refusal::Invalid)?
        } else {
            backing
        };
        if backing.advance(request.range.len()).is_none() {
            root.refuse(request)?;
            return Err(Refusal::Invalid);
        }
        root.write_pending_backing(backing)?;
    }
    Ok(decision)
}

fn mremap_inner<M: ReservationPolicyAccess>(
    root: &mut M,
    source: ReservationRange,
    new_len: u64,
    target: MoveTarget,
) -> Result<Decision, Refusal> {
    if !root.is_admitted() {
        return Err(Refusal::Stale);
    }
    if root.has_pending_edit() || root.fork_pending() {
        return Err(Refusal::Busy);
    }
    let fixed = match target {
        MoveTarget::Fixed(address) | MoveTarget::KeepSource(Some(address)) => Some(address),
        _ => None,
    };
    if new_len == 0 || fixed.is_some_and(|address| !address.is_multiple_of(4096)) {
        return Err(Refusal::Invalid);
    }
    let new_len = new_len
        .checked_add(4095)
        .map(|v| v & !4095)
        .ok_or(Refusal::Limit)?;
    let keep_source = matches!(target, MoveTarget::KeepSource(_));
    if keep_source && new_len != source.len() {
        return Err(Refusal::Invalid);
    }
    // Linux shrinks before it asks for one mapping (mremap(2), and the
    // native oracle on #3165): a shrink, or a same-size call, needs only a
    // mapping at `old_address` (else EFAULT), and retires the tail across
    // whatever mappings and holes it spans, as munmap does (#3171).
    let shrinks = !keep_source && fixed.is_none() && new_len <= source.len();
    let covered = if shrinks {
        ReservationRange::new(source.start(), source.start() + source.len().min(4096))
            .ok_or(Refusal::Invalid)?
    } else {
        source
    };
    let node = root.run_covering(covered).ok_or(Refusal::Hole)?;
    if !LinuxReservationPolicy::root_editable(&node) {
        return Err(Refusal::ForeignMapping);
    }
    let prot = LinuxReservationPolicy::protection(&node);
    // A relocation into the allocation layout needs no external placement
    // capability. It must not mint that provenance through a generic proposal.
    let flags = LinuxReservationPolicy::flags(&node)
        .difference(ReservationNodeFlags::PLACED_OUTSIDE_LAYOUT);
    let brk = LinuxReservationLayout::from(root.layout()).brk;
    let (operation, moved) = if keep_source {
        (ReservationOperation::Prepare, None)
    } else {
        (ReservationOperation::Move, Some(source))
    };
    if let Some(address) = fixed {
        let range = address
            .checked_add(new_len)
            .and_then(|end| ReservationRange::new(address, end))
            .ok_or(Refusal::Invalid)?;
        if range.start() < source.end() && source.start() < range.end() {
            return Err(Refusal::Invalid);
        }
        return root.propose(ReservationProposal {
            range,
            protection: prot,
            operation,
            result: UserVa::new(address),
            policy_value: UserVa::new(brk),
            require_coverage: false,
            source: moved,
            flags,
        });
    }
    if !keep_source {
        if new_len <= source.len() {
            if new_len == source.len() {
                return Ok(Decision::Complete(source.start()));
            }
            let tail = ReservationRange::new(source.start() + new_len, source.end())
                .ok_or(Refusal::Invalid)?;
            return root.propose(ReservationProposal {
                range: tail,
                protection: ReservationProtection::NONE,
                operation: ReservationOperation::Retire,
                result: UserVa::new(source.start()),
                policy_value: UserVa::new(brk),
                require_coverage: false,
                source: None,
                flags: ReservationNodeFlags::EMPTY,
            });
        }
        let extension = source
            .start()
            .checked_add(new_len)
            .and_then(|end| ReservationRange::new(source.end(), end))
            .filter(|r| root.in_layout(*r));
        let free = extension.is_some_and(|r| {
            root.next_range(UserVa::new(r.start()))
                .is_none_or(|n| n.start() >= r.end())
        });
        if let Some(extension) = extension.filter(|_| free) {
            return root.propose(ReservationProposal {
                range: extension,
                protection: prot,
                operation: ReservationOperation::Prepare,
                result: UserVa::new(source.start()),
                policy_value: UserVa::new(brk),
                require_coverage: false,
                source: None,
                flags,
            });
        }
        if target == MoveTarget::InPlace {
            return Err(Refusal::Limit);
        }
    }
    let address = root
        .first_fit(GuestLen::new(new_len))
        .ok_or(Refusal::Limit)?
        .raw();
    let range = ReservationRange::new(address, address + new_len).ok_or(Refusal::Invalid)?;
    root.propose(ReservationProposal {
        range,
        protection: prot,
        operation,
        result: UserVa::new(address),
        policy_value: UserVa::new(brk),
        require_coverage: false,
        source: moved,
        flags,
    })
}

pub(super) fn brk<M: ReservationPolicyAccess>(
    root: &mut M,
    requested: UserVa,
) -> Result<Decision, Refusal> {
    let requested = requested.raw();
    if !root.is_admitted() {
        return Err(Refusal::Stale);
    }
    if root.has_pending_edit() || root.fork_pending() {
        return Err(Refusal::Busy);
    }
    let old = LinuxReservationLayout::from(root.layout()).brk;
    let heap = root.layout().heap;
    if requested == 0 || requested < heap.start() || requested > heap.end() {
        return Ok(Decision::Complete(old));
    }
    let old_end = old.checked_add(4095).ok_or(Refusal::Invalid)? & !4095;
    let new_end = requested.checked_add(4095).ok_or(Refusal::Invalid)? & !4095;
    if old_end == new_end {
        // Decided, not committed (#3225): the caller that serves the call
        // commits it; a parked call's reprobe drops it.
        if old != requested {
            return Ok(Decision::Policy(
                root.byte_break_change(UserVa::new(requested)),
            ));
        }
        return Ok(Decision::Complete(requested));
    }
    if new_end > old_end
        && root
            .next_range(UserVa::new(old_end))
            .is_some_and(|n| n.start() < new_end)
    {
        return Ok(Decision::Complete(old));
    }
    let range = ReservationRange::new(old_end.min(new_end), old_end.max(new_end))
        .ok_or(Refusal::Invalid)?;
    let (prot, op) = if new_end > old_end {
        (
            ReservationProtection::READ_WRITE,
            ReservationOperation::Prepare,
        )
    } else {
        (ReservationProtection::NONE, ReservationOperation::Retire)
    };
    match root.propose(ReservationProposal {
        range,
        protection: prot,
        operation: op,
        result: UserVa::new(requested),
        policy_value: UserVa::new(requested),
        require_coverage: false,
        source: None,
        flags: ReservationNodeFlags::ANONYMOUS_PRIVATE,
    }) {
        Err(Refusal::Limit | Refusal::ForeignMapping) => Ok(Decision::Complete(old)),
        result => result,
    }
}

/// Linux limit admission: shrinking remains possible after lowering a limit.
pub(super) fn admits_charges(
    layout: LinuxReservationState,
    total: Charges,
    removed: Charges,
    added: Charges,
) -> Result<(), Refusal> {
    let bytes = total
        .bytes
        .checked_sub(removed.bytes)
        .ok_or(Refusal::Stale)?;
    let data = total.data.checked_sub(removed.data).ok_or(Refusal::Stale)?;
    if (bytes
        .checked_add(added.bytes)
        .and_then(|n| n.checked_add(layout.external_address_bytes))
        .is_none_or(|n| n > layout.address_limit)
        || data
            .checked_add(added.data)
            .and_then(|n| n.checked_add(layout.external_data_bytes))
            .is_none_or(|n| n > layout.data_limit))
        && (added.bytes > removed.bytes || added.data > removed.data)
    {
        return Err(Refusal::Limit);
    }
    Ok(())
}

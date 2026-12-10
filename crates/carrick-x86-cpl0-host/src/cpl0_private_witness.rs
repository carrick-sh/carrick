//! Historical proof of PRIVATE anonymous leaves, authenticated while live at settlement.
//! Work is bounded by the edited grant; no process census or inventory scan is retained.
use carrick_guest_arch::CpuId;
use std::collections::{BTreeMap, BTreeSet};

pub(crate) struct SettledPrivateGrant<'a, M: crate::carrier_memory::CarrierMemoryIo> {
    pub cpu: CpuId,
    pub memory: &'a crate::carrier_memory::CarrierMemory<M>,
    pub inventory: &'a dyn carrick_hal::PhysicalFrameInventory,
    pub binding: carrick_el1_abi::ExecutionBinding,
    pub context: carrick_guest_arch::AddressContext<carrick_guest_arch::RootGpa>,
    pub window: carrick_el1_abi::PortalGrantWindow,
    pub txn: &'a carrick_mmu_core::aarch64::descriptor_txn::DescriptorTxn,
    pub publication: carrick_el1_abi::GuestMmuPublication,
    /// Who could edit the leaves between the guest edit and this
    /// settlement: the same custody `CarrierMemory::publish` judged them by.
    pub custody: crate::carrier_memory::SettlementCustody,
    pub peer: PeerActivity,
}
/// Whether the peer CPU executed guest code while one grant was in flight.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct PeerActivity(bool);
/// Every peer CPU's guest-run lane, read when a grant is prepared. The grant
/// overlaps a peer when that peer was in the guest at that reading, at any
/// point until the grant settles, or at its settlement (#3638): two instant
/// samples at the ends miss a peer that ran only between them. A carrier has
/// as many peers as its topology, never one fixed partner (#3680).
#[derive(Clone, Copy, Debug)]
pub(crate) struct PeerRunWindow(
    [Option<crate::guest_run_lane::GuestRunReading>; carrick_x86::cpl0_entry::CPL0_MAX_CPUS],
);
impl PeerRunWindow {
    pub(crate) fn open(
        lanes: &[crate::guest_run_lane::GuestRunLane; carrick_x86::cpl0_entry::CPL0_MAX_CPUS],
        own: usize,
    ) -> Self {
        Self(core::array::from_fn(|lane| {
            (lane != own).then(|| lanes[lane].read())
        }))
    }
    pub(crate) fn close(
        self,
        lanes: &[crate::guest_run_lane::GuestRunLane; carrick_x86::cpl0_entry::CPL0_MAX_CPUS],
    ) -> PeerActivity {
        PeerActivity(
            self.0
                .iter()
                .zip(lanes.iter())
                .any(|(reading, lane)| reading.is_some_and(|reading| lane.ran_since(reading))),
        )
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrivateAnonymousMmEvidence {
    pub mm: u64,
    pub root: u64,
    pub incarnation: u64,
    pub generation: u64,
    pub private_pages: u64,
    pub cpu_mask: u64,
}
#[derive(Default)]
pub(crate) struct PrivateAnonymousWitness {
    carrier: Option<crate::carrier_memory::CarrierVmId>,
    rows: BTreeMap<(u64, u64, u64, u64), BTreeSet<u64>>,
    cpu_masks: BTreeMap<(u64, u64, u64, u64), u64>,
    physical: BTreeMap<(u64, u64), u64>,
    grants: BTreeSet<(u64, u64, u64)>,
    aliases: u64,
    peer_grants: u64,
}
impl PrivateAnonymousWitness {
    pub(crate) fn record_settled<M: crate::carrier_memory::CarrierMemoryIo>(
        &mut self,
        grant: SettledPrivateGrant<'_, M>,
    ) -> Result<(), carrick_hal::TrapError> {
        use crate::carrier_memory::SettlementCustody;
        use carrick_guest_arch::{FrameGpa, UserVa};
        use carrick_mmu_core::x86::descriptor_txn::{
            ADDRESS, COW, DescriptorOp, PAGE, PREPARED, PRESENT, PRIVATE, RETIRED, WRITE,
            private_leaf_state, read_terminal_descriptor,
        };
        let fail = |message: &str| carrick_hal::TrapError::Hypervisor(message.to_owned());
        let mm = grant.context.mm.raw();
        if grant.memory.is_quarantined()
            || grant.memory.root(mm) != Some(grant.context)
            || grant.binding.mm.raw() != mm.get()
            || grant.binding.task.raw() == 0
            || self.carrier.is_some_and(|id| id != grant.memory.identity())
            || grant.window.operation.carrier != grant.memory.identity().nonzero()
            || grant.window.operation.mm.raw() != mm.get()
            || grant.window.operation.incarnation != grant.context.generation.raw()
            || !grant.window.valid()
            || grant.window.host_backing.is_some()
        {
            return Err(fail("private witness caller/context mismatch"));
        }
        let leaves = carrick_mmu_core::x86::owner_mmu::X86Mmu::project_grant(
            grant.txn.root.raw(),
            grant.txn,
            |txn| {
                if txn.root != grant.context.root
                    || txn.id.mm_key != mm
                    || txn.id.generation != grant.window.operation.sequence
                    || !grant.publication.matches_x86_txn(txn)
                {
                    return Err(fail("private witness receipt mismatch"));
                }
                let DescriptorOp::Prepare {
                    span,
                    output,
                    permissions,
                    backing,
                    ..
                } = txn.op
                else {
                    return Err(fail("private witness requires anonymous prepare"));
                };
                if !permissions.user
                    || span.va != grant.window.range.start()
                    || span.len != grant.window.range.len()
                    || !span.len.is_multiple_of(PAGE)
                {
                    return Err(fail("private witness grant span mismatch"));
                }
                let inventory = grant.inventory.bind(grant.context.into());
                let length = std::num::NonZeroU64::new(span.len)
                    .ok_or_else(|| fail("private witness empty grant"))?;
                if !inventory.mapping_is_live_exact_generation(
                    carrick_hal::MappingId::from_kernel_allocation(backing.mapping_id),
                    carrick_hal::FrameId::from_kernel_allocation(backing.frame_id),
                    carrick_hal::MappingGeneration::from_backend_counter(backing.owner_generation),
                    carrick_guest_mem::Gpa::new(output.raw()),
                    carrick_hal::FrameLength::from_mapping_extent(length),
                ) {
                    return Err(fail("private witness inventory not settled"));
                }
                let mut leaves = Vec::with_capacity((span.len / PAGE) as usize);
                for offset in (0..span.len).step_by(PAGE as usize) {
                    let va = span
                        .va
                        .checked_add(offset)
                        .ok_or_else(|| fail("private witness VA overflow"))?;
                    let pa = output
                        .raw()
                        .checked_add(offset)
                        .ok_or_else(|| fail("private witness PA overflow"))?;
                    let (entry, size) =
                        read_terminal_descriptor(&grant.memory.words(), txn.root, UserVa::new(va))
                            .map_err(|_| fail("private witness terminal unavailable"))?;
                    // A COW-armed leaf is still this grant's settled page when
                    // the ring released the editor before this settlement: a
                    // sibling's fork (a vfork is served as one) may have armed
                    // it in between (#3153), as `CarrierMemory::publish`
                    // accepts (#3151). It keeps this frame and identity
                    // (checked below) and has no hardware write. With the
                    // editor held nobody could have armed it.
                    let armed = match grant.custody {
                        SettlementCustody::EditorReleased => entry & COW != 0 && entry & WRITE == 0,
                        SettlementCustody::EditorHeld => false,
                    };
                    // Likewise a sibling's `munmap` may have retired it
                    // (#3153): the leaf keeps this frame and identity until
                    // its owed return settles, after this grant.
                    let retired = match grant.custody {
                        SettlementCustody::EditorReleased => {
                            private_leaf_state(entry)
                                == carrick_guest_arch::El1PrivateLeafState::Retired
                        }
                        SettlementCustody::EditorHeld => false,
                    };
                    if size != PAGE
                        || entry & PRIVATE == 0
                        || (entry & (PRESENT | PREPARED) == 0) != retired
                        || (entry & RETIRED != 0) != retired
                        || (entry & COW != 0 && !armed)
                        || entry & ADDRESS != pa
                        || grant
                            .memory
                            .frame_identity(mm, FrameGpa::new(pa))
                            .map_err(|_| fail("private witness frame unavailable"))?
                            != backing
                    {
                        return Err(fail(&format!(
                            "private witness terminal/backing mismatch: va={va:#x} \
                             entry={entry:#x} expected_pa={pa:#x} span={:#x}+{:#x}",
                            span.va, span.len
                        )));
                    }
                    leaves.push((va, pa, backing.frame_id.get()));
                }
                Ok(leaves)
            },
        )
        .map_err(|_| fail("private witness projection refused"))??;
        self.record(
            grant.cpu,
            (
                mm.get(),
                grant.context.root.address().raw(),
                grant.context.generation.raw().get(),
                grant.window.mapping_incarnation.raw(),
            ),
            grant.window.operation.sequence.get(),
            &leaves,
            grant.peer,
        )
        .map_err(fail)?;
        self.carrier = Some(grant.memory.identity());
        Ok(())
    }
    fn record(
        &mut self,
        cpu: CpuId,
        key: (u64, u64, u64, u64),
        sequence: u64,
        leaves: &[(u64, u64, u64)],
        peer: PeerActivity,
    ) -> Result<(), &'static str> {
        let cpu_mask = 1_u64
            .checked_shl(cpu.raw())
            .ok_or("private witness CPU mask exhausted")?;
        if leaves.iter().any(|&(_, pa, frame)| {
            self.physical
                .get(&(pa, frame))
                .is_some_and(|&mm| mm != key.0)
        }) {
            self.aliases = self
                .aliases
                .checked_add(1)
                .ok_or("private alias counter overflow")?;
            return Err("cross-MM PRIVATE physical alias");
        }
        let operation = (key.0, key.2, sequence);
        let first = !self.grants.contains(&operation);
        let peers = if first && peer.0 {
            self.peer_grants
                .checked_add(1)
                .ok_or("private peer counter overflow")?
        } else {
            self.peer_grants
        };
        for &(va, pa, frame) in leaves {
            self.rows.entry(key).or_default().insert(va);
            self.physical.insert((pa, frame), key.0);
        }
        self.cpu_masks
            .entry(key)
            .and_modify(|mask| *mask |= cpu_mask)
            .or_insert(cpu_mask);
        self.grants.insert(operation);
        self.peer_grants = peers;
        Ok(())
    }
    pub(crate) fn rows(&self) -> Vec<PrivateAnonymousMmEvidence> {
        self.rows
            .iter()
            .map(
                |(&(mm, root, incarnation, generation), pages)| PrivateAnonymousMmEvidence {
                    mm,
                    root,
                    incarnation,
                    generation,
                    private_pages: pages.len() as u64,
                    cpu_mask: self
                        .cpu_masks
                        .get(&(mm, root, incarnation, generation))
                        .copied()
                        .unwrap_or(0),
                },
            )
            .collect()
    }
    /// Count authenticated anonymous leaves, excluding other physical loans
    /// such as an inherited process-entry stack's COW replacement.
    pub fn private_pages(&self) -> u64 {
        self.rows.values().map(|pages| pages.len() as u64).sum()
    }
    pub fn cross_mm_private_aliases(&self) -> u64 {
        self.aliases
    }
    pub fn peer_active_private_grants(&self) -> u64 {
        self.peer_grants
    }
}

impl<M: crate::carrier_memory::CarrierMemoryIo> crate::cpl0_boot::Cpl0HostCustody<M> {
    pub fn anonymous_private_mms(&self) -> Vec<PrivateAnonymousMmEvidence> {
        self.private_anonymous_witness.rows()
    }
    pub fn cross_mm_private_aliases(&self) -> u64 {
        self.private_anonymous_witness.cross_mm_private_aliases()
    }
    pub fn peer_active_private_grants(&self) -> u64 {
        self.private_anonymous_witness.peer_active_private_grants()
    }
}

#[cfg(test)]
mod tests;

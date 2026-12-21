//! Host-provisioned replacement frames for guest EL1 fork-COW resolution.
//!
//! A fork arms an MM's private anonymous leaves read-only (`SW_EL1_COW`). On
//! the guest-owned descriptor lane EL1 resolves the first write to such a
//! leaf itself: it takes a *grant* from this pool (a 16 KiB replacement
//! compound whose stage-2 owner and kernel inventory mapping the host already
//! made live for exactly this MM), copies the still-shared bytes into it
//! through the MM's COW copy window, repoints the leaves, and records the
//! completion in the same record. No host exit is taken.
//!
//! The host later *settles* each completion (inventory split, old-frame
//! references, alias publication, disarm) while it excludes the MM's EL1
//! editor, and refills the pool in batches. Every record has exactly one
//! owner at a time, named by its state:
//!
//! ```text
//!   EMPTY --host publish--> WRITING --> READY --EL1 claim--> CLAIMED
//!     ^                                   |                    |  \
//!     |                          host revoke                   |   EL1 abandon
//!     +-----------------------------------+                    |   (back to READY)
//!     +--------------------host settle-------------- USED <----+ EL1 complete
//! ```
//!
//! EL1 claims, completes and abandons only while it holds the MM's exact
//! page-table editor; the host revokes and settles only while it excludes
//! that editor. So a CLAIMED record never exists for an MM the host has
//! excluded, and a USED record is final for EL1: the host is its only
//! reader until it frees the slot. Every (re)publication bumps the record's
//! epoch, so a stale host handle (slot, epoch) can never settle or revoke a
//! successor grant.
//!
//! Lookups are bounded: an MM's records live on a 64-probe chain from a hash
//! of its key. A full chain only declines the guest fast path (the fault is
//! forwarded and the host resolves it as before).

pub use crate::{
    COW_DECLINE_REASONS, COW_GRANT_SIZE, CowDecline, CowGrant, CowGrantCompletion, CowGrantPurpose,
    CowSplitTables,
};
use carrick_mmu_core::aarch64::descriptor_txn::BackingIdentity;
use carrick_sched_core::ExcludedEditor;
use core::num::NonZeroU64;
use core::sync::atomic::{AtomicU64, Ordering};

/// Row 7 of the carrier record admits this carrier to supply guest COW
/// grants (`CowSupply::GuestGrant`). The one carrier-wide decision every
/// host grant supplier and the global settlement install consult: it is
/// minted only from a stamped record, so no supplier can issue a grant on a
/// `HostOnly` (or unstamped) carrier.
///
/// ```compile_fail,E0451
/// let _ = carrick_core_abi::CowSupplyAdmission { _row: () };
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CowSupplyAdmission {
    _row: (),
}

impl CowSupplyAdmission {
    /// Admit from the carrier record: `Some` only for `GuestGrant`.
    pub const fn of_record(
        record: Option<crate::carrier_capabilities::CarrierCapabilities>,
    ) -> Option<Self> {
        match record {
            Some(record)
                if matches!(
                    record.cow_supply(),
                    crate::carrier_capabilities::CowSupply::GuestGrant
                ) =>
            {
                Some(Self { _row: () })
            }
            _ => None,
        }
    }

    /// Admit from the zone's stamped record (see [`Self::of_record`]).
    pub fn of_zone<C: Copy + Send + Sync + zerocopy::FromZeros>(
        zone: &carrick_sched_core::ZoneTables<C>,
    ) -> Option<Self> {
        Self::of_record(zone.carrier_capabilities())
    }
}

/// Records in the carrier-wide pool.
pub const COW_GRANT_POOL_SLOTS: usize = 1024;
/// Probe chain length for one MM's records.
pub const COW_GRANT_PROBES: usize = 64;
/// Protocol revision, included in each image ABI layout identity.
pub const COW_GRANT_PROTOCOL_VERSION: u64 = 3;

const EMPTY: u64 = 0;
const WRITING: u64 = 1;
const READY: u64 = 2;
const CLAIMED: u64 = 3;
const USED: u64 = 4;
const STATE_MASK: u64 = 7;
const EPOCH_ONE: u64 = 8;

/// One pool record. The state word is published last (Release) by its
/// owner and read first (Acquire) by the other venue.
#[repr(C, align(64))]
#[derive(Debug)]
pub struct CowGrantRecord {
    state: AtomicU64,
    mm_key: AtomicU64,
    physical_ipa: AtomicU64,
    frame_id: AtomicU64,
    mapping_id: AtomicU64,
    owner_generation: AtomicU64,
    inventory_revision: AtomicU64,
    span_va: AtomicU64,
    span_len: AtomicU64,
    old_ipa: AtomicU64,
    new_ipa: AtomicU64,
    purpose: AtomicU64,
    /// Split tables published with the grant (0 = none), then how many the
    /// repoint linked.
    tables: [AtomicU64; crate::COW_GRANT_MAX_SPLIT_TABLES],
    tables_linked: AtomicU64,
}

impl CowGrantRecord {
    pub const fn new() -> Self {
        Self {
            state: AtomicU64::new(EMPTY),
            mm_key: AtomicU64::new(0),
            physical_ipa: AtomicU64::new(0),
            frame_id: AtomicU64::new(0),
            mapping_id: AtomicU64::new(0),
            owner_generation: AtomicU64::new(0),
            inventory_revision: AtomicU64::new(0),
            span_va: AtomicU64::new(0),
            span_len: AtomicU64::new(0),
            old_ipa: AtomicU64::new(0),
            new_ipa: AtomicU64::new(0),
            purpose: AtomicU64::new(0),
            tables: [const { AtomicU64::new(0) }; crate::COW_GRANT_MAX_SPLIT_TABLES],
            tables_linked: AtomicU64::new(0),
        }
    }

    fn grant(&self, slot: usize, word: u64) -> Option<CowGrant> {
        let nz = |cell: &AtomicU64| NonZeroU64::new(cell.load(Ordering::Relaxed));
        let pages = self
            .tables
            .each_ref()
            .map(|cell| cell.load(Ordering::Relaxed));
        let count = pages.iter().take_while(|&&page| page != 0).count();
        let tables = CowSplitTables::new(&pages[..count])?;
        Some(CowGrant {
            slot,
            epoch: word & !STATE_MASK,
            mm_key: self.mm_key.load(Ordering::Relaxed),
            physical_ipa: self.physical_ipa.load(Ordering::Relaxed),
            backing: BackingIdentity {
                frame_id: nz(&self.frame_id)?,
                mapping_id: nz(&self.mapping_id)?,
                owner_generation: nz(&self.owner_generation)?,
                inventory_revision: nz(&self.inventory_revision)?,
            },
            tables,
        })
    }
}

impl Default for CowGrantRecord {
    fn default() -> Self {
        Self::new()
    }
}

/// The carrier-wide pool, in the shared EL1 region. All-zero bytes are an
/// empty pool.
#[repr(C, align(64))]
#[derive(Debug)]
pub struct CowGrantPool {
    /// One bit per record in the USED state, so settlement visits only
    /// completions. A set bit is a hint; the record state is the authority.
    used: [AtomicU64; COW_GRANT_POOL_SLOTS / 64],
    /// Guest COW faults EL1 resolved with a grant.
    resolved: AtomicU64,
    /// Guest COW write faults EL1 left to the host, by [`CowDecline`].
    declined: [AtomicU64; COW_DECLINE_REASONS],
    records: [CowGrantRecord; COW_GRANT_POOL_SLOTS],
}

impl CowGrantPool {
    pub const fn new() -> Self {
        Self {
            used: [const { AtomicU64::new(0) }; COW_GRANT_POOL_SLOTS / 64],
            resolved: AtomicU64::new(0),
            declined: [const { AtomicU64::new(0) }; COW_DECLINE_REASONS],
            records: [const { CowGrantRecord::new() }; COW_GRANT_POOL_SLOTS],
        }
    }

    fn probe(mm_key: u64, offset: usize) -> usize {
        let mixed = mm_key.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        ((mixed >> 32) as usize + offset) & (COW_GRANT_POOL_SLOTS - 1)
    }

    /// Host, while it excludes `mm_key`'s EL1 editor: publish one grant whose
    /// replacement compound, stage-2 owner and kernel mapping are live for
    /// exactly this MM. `None`: the MM's probe chain has no free record (the
    /// caller keeps the backing and rolls it back).
    pub fn publish(
        &self,
        mm_key: u64,
        physical_ipa: u64,
        backing: BackingIdentity,
    ) -> Option<CowGrant> {
        self.publish_with_tables(mm_key, physical_ipa, backing, CowSplitTables::NONE)
    }

    /// [`Self::publish`] a grant that also carries `tables`, unlinked table
    /// pages the host reserved from this MM's table allocator for the split
    /// of an armed block. Only a repoint that needs them claims it.
    pub fn publish_with_tables(
        &self,
        mm_key: u64,
        physical_ipa: u64,
        backing: BackingIdentity,
        tables: CowSplitTables,
    ) -> Option<CowGrant> {
        if mm_key == 0 || physical_ipa == 0 || !physical_ipa.is_multiple_of(COW_GRANT_SIZE) {
            return None;
        }
        for offset in 0..COW_GRANT_PROBES {
            let slot = Self::probe(mm_key, offset);
            let record = &self.records[slot];
            let word = record.state.load(Ordering::Acquire);
            if word & STATE_MASK != EMPTY {
                continue;
            }
            let Some(epoch) = (word & !STATE_MASK).checked_add(EPOCH_ONE) else {
                continue;
            };
            let writing = epoch | WRITING;
            if record
                .state
                .compare_exchange(word, writing, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                continue;
            }
            record.mm_key.store(mm_key, Ordering::Relaxed);
            record.physical_ipa.store(physical_ipa, Ordering::Relaxed);
            record
                .frame_id
                .store(backing.frame_id.get(), Ordering::Relaxed);
            record
                .mapping_id
                .store(backing.mapping_id.get(), Ordering::Relaxed);
            record
                .owner_generation
                .store(backing.owner_generation.get(), Ordering::Relaxed);
            record
                .inventory_revision
                .store(backing.inventory_revision.get(), Ordering::Relaxed);
            for cell in [
                &record.span_va,
                &record.span_len,
                &record.old_ipa,
                &record.new_ipa,
                &record.tables_linked,
            ] {
                cell.store(0, Ordering::Relaxed);
            }
            for (index, cell) in record.tables.iter().enumerate() {
                cell.store(
                    tables.as_slice().get(index).copied().unwrap_or(0),
                    Ordering::Relaxed,
                );
            }
            let ready = (writing & !STATE_MASK) | READY;
            record.state.store(ready, Ordering::Release);
            return Some(CowGrant {
                slot,
                epoch: ready & !STATE_MASK,
                mm_key,
                physical_ipa,
                backing,
                tables,
            });
        }
        None
    }

    /// EL1, holding `mm_key`'s editor: take one ready grant of this MM that
    /// [`CowGrant::serves`] a repoint linking `split_tables` tables.
    pub fn claim(&self, mm_key: u64, split_tables: usize) -> Option<CowGrant> {
        if mm_key == 0 {
            return None;
        }
        for offset in 0..COW_GRANT_PROBES {
            let slot = Self::probe(mm_key, offset);
            let record = &self.records[slot];
            let word = record.state.load(Ordering::Acquire);
            if word & STATE_MASK != READY || record.mm_key.load(Ordering::Relaxed) != mm_key {
                continue;
            }
            let Some(grant) = record.grant(slot, word) else {
                continue;
            };
            if !grant.serves(split_tables) {
                continue;
            }
            if record
                .state
                .compare_exchange(
                    word,
                    (word & !STATE_MASK) | CLAIMED,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                return Some(grant);
            }
        }
        None
    }

    /// Authenticate the exact in-progress guest claim before physical cache
    /// publication. A ready, settled or recycled record cannot authorize it.
    pub fn authenticates_claimed(&self, grant: &CowGrant) -> bool {
        let Some(record) = self.records.get(grant.slot) else {
            return false;
        };
        let state = record.state.load(Ordering::Acquire);
        state == (grant.epoch | CLAIMED) && record.grant(grant.slot, state) == Some(*grant)
    }
    /// EL1, still holding the editor: the claimed grant was not used (the
    /// repoint refused before storing anything); it is ready again.
    pub fn abandon(&self, grant: &CowGrant) -> bool {
        if !self.authenticates_claimed(grant) {
            return false;
        }
        let Some(record) = self.records.get(grant.slot) else {
            return false;
        };
        record
            .state
            .compare_exchange(
                grant.epoch | CLAIMED,
                grant.epoch | READY,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    /// EL1, still holding the editor, after the repoint was applied and the
    /// MM's stale translations invalidated: record what moved. The record
    /// becomes the host's to settle.
    pub fn complete(&self, completion: &CowGrantCompletion) -> bool {
        let grant = completion.grant;
        let Some(record) = self.records.get(grant.slot) else {
            return false;
        };
        if !completion.is_well_formed() || !self.authenticates_claimed(&grant) {
            return false;
        }
        record
            .purpose
            .store(completion.purpose as u64, Ordering::Relaxed);
        record.span_va.store(completion.span_va, Ordering::Relaxed);
        record
            .span_len
            .store(completion.span_len, Ordering::Relaxed);
        record.old_ipa.store(completion.old_ipa, Ordering::Relaxed);
        record.new_ipa.store(completion.new_ipa, Ordering::Relaxed);
        record
            .tables_linked
            .store(u64::from(completion.tables_linked), Ordering::Relaxed);
        if record
            .state
            .compare_exchange(
                grant.epoch | CLAIMED,
                grant.epoch | USED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return false;
        }
        self.used[grant.slot / 64].fetch_or(1 << (grant.slot % 64), Ordering::Release);
        self.resolved.fetch_add(1, Ordering::Relaxed);
        true
    }

    /// EL1: a COW write fault was left to the host.
    pub fn note_declined(&self, reason: CowDecline) {
        self.declined[reason as usize].fetch_add(1, Ordering::Relaxed);
    }

    /// Guest COW faults EL1 resolved so far.
    #[must_use]
    pub fn resolved(&self) -> u64 {
        self.resolved.load(Ordering::Relaxed)
    }

    /// Guest COW write faults EL1 left to the host, by [`CowDecline`].
    #[must_use]
    pub fn declined(&self) -> [u64; COW_DECLINE_REASONS] {
        core::array::from_fn(|index| self.declined[index].load(Ordering::Relaxed))
    }

    /// Host, while it excludes the MM's EL1 editor: every completion of the
    /// MM, oldest slot first. The host settles each and then frees it with
    /// [`Self::finish`]. The exclusion proof is what makes the records
    /// final: no EL1 editor of the MM can complete or claim meanwhile.
    pub fn completions<'p>(
        &'p self,
        excluded: &ExcludedEditor<'_>,
    ) -> impl Iterator<Item = CowGrantCompletion> + 'p {
        let mm_key = excluded.key();
        self.used
            .iter()
            .enumerate()
            .flat_map(move |(word_index, bits)| {
                let mut bits = bits.load(Ordering::Acquire);
                core::iter::from_fn(move || {
                    while bits != 0 {
                        let bit = bits.trailing_zeros() as usize;
                        bits &= bits - 1;
                        let slot = word_index * 64 + bit;
                        let record = &self.records[slot];
                        let word = record.state.load(Ordering::Acquire);
                        if word & STATE_MASK != USED
                            || record.mm_key.load(Ordering::Relaxed) != mm_key
                        {
                            continue;
                        }
                        let Some(grant) = record.grant(slot, word) else {
                            continue;
                        };
                        return Some(CowGrantCompletion {
                            purpose: match record.purpose.load(Ordering::Relaxed) {
                                0 => CowGrantPurpose::UserWrite,
                                1 => CowGrantPurpose::RetiredBacking,
                                _ => CowGrantPurpose::Invalid,
                            },
                            grant,
                            span_va: record.span_va.load(Ordering::Relaxed),
                            span_len: record.span_len.load(Ordering::Relaxed),
                            old_ipa: record.old_ipa.load(Ordering::Relaxed),
                            new_ipa: record.new_ipa.load(Ordering::Relaxed),
                            tables_linked: u8::try_from(
                                record.tables_linked.load(Ordering::Relaxed),
                            )
                            .unwrap_or(u8::MAX),
                        });
                    }
                    None
                })
            })
    }

    /// Host (read-only): whether `mm_key` has a completion awaiting
    /// settlement. A host path that builds from the MM's frames asserts this
    /// is false after the exclusion that settles it.
    #[must_use]
    pub fn has_completions_for(&self, mm_key: u64) -> bool {
        self.any_completed()
            && self.used.iter().enumerate().any(|(word_index, bits)| {
                let mut bits = bits.load(Ordering::Acquire);
                while bits != 0 {
                    let slot = word_index * 64 + bits.trailing_zeros() as usize;
                    bits &= bits - 1;
                    let record = &self.records[slot];
                    if record.state.load(Ordering::Acquire) & STATE_MASK == USED
                        && record.mm_key.load(Ordering::Relaxed) == mm_key
                    {
                        return true;
                    }
                }
                false
            })
    }

    /// Host: whether any MM has a completion awaiting settlement.
    #[must_use]
    pub fn any_completed(&self) -> bool {
        self.used
            .iter()
            .any(|bits| bits.load(Ordering::Acquire) != 0)
    }

    /// Host: every ready grant of `mm_key` (the host's own ledger decides
    /// what to revoke; this is its authenticated view of the shared side).
    pub fn ready(&self, mm_key: u64) -> impl Iterator<Item = CowGrant> + '_ {
        (0..COW_GRANT_PROBES).filter_map(move |offset| {
            let slot = Self::probe(mm_key, offset);
            let record = &self.records[slot];
            let word = record.state.load(Ordering::Acquire);
            (word & STATE_MASK == READY && record.mm_key.load(Ordering::Relaxed) == mm_key)
                .then(|| record.grant(slot, word))
                .flatten()
        })
    }

    /// Host, while it excludes the grant MM's EL1 editor: free a settled
    /// completion. Only the exact (slot, epoch) the host settled may free it.
    pub fn finish(&self, excluded: &ExcludedEditor<'_>, grant: &CowGrant) -> bool {
        grant.mm_key == excluded.key() && self.release(grant, USED)
    }

    /// Host, while it excludes the grant MM's EL1 editor: withdraw an unused
    /// grant. `false` if EL1 already used it.
    pub fn revoke(&self, excluded: &ExcludedEditor<'_>, grant: &CowGrant) -> bool {
        grant.mm_key == excluded.key() && self.release(grant, READY)
    }

    /// Host, while it excludes the MM's EL1 editor, as the MM retires: free
    /// every record it holds, ready or used. The MM's backend inventory
    /// retires their frames with the rest of its mappings.
    pub fn release_mm(&self, excluded: &ExcludedEditor<'_>) -> usize {
        let mm_key = excluded.key();
        let mut released = 0;
        for offset in 0..COW_GRANT_PROBES {
            let slot = Self::probe(mm_key, offset);
            let record = &self.records[slot];
            let word = record.state.load(Ordering::Acquire);
            if record.mm_key.load(Ordering::Relaxed) != mm_key {
                continue;
            }
            let Some(grant) = record.grant(slot, word) else {
                continue;
            };
            if matches!(word & STATE_MASK, READY | USED) && self.release(&grant, word & STATE_MASK)
            {
                released += 1;
            }
        }
        released
    }

    fn release(&self, grant: &CowGrant, from: u64) -> bool {
        let Some(record) = self.records.get(grant.slot) else {
            return false;
        };
        if record.grant(grant.slot, grant.epoch | from) != Some(*grant) {
            return false;
        }
        let freed = record
            .state
            .compare_exchange(
                grant.epoch | from,
                grant.epoch | EMPTY,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok();
        if freed && from == USED {
            self.used[grant.slot / 64].fetch_and(!(1 << (grant.slot % 64)), Ordering::AcqRel);
        }
        freed
    }

    /// Host, while it excludes the MM's EL1 editor: whether EL1 still holds
    /// a claimed grant of the MM. Always `false` under a correct exclusion.
    #[must_use]
    pub fn claimed_by(&self, excluded: &ExcludedEditor<'_>) -> bool {
        let mm_key = excluded.key();
        (0..COW_GRANT_PROBES).any(|offset| {
            let record = &self.records[Self::probe(mm_key, offset)];
            record.state.load(Ordering::Acquire) & STATE_MASK == CLAIMED
                && record.mm_key.load(Ordering::Relaxed) == mm_key
        })
    }
}

/// The host's settlement of guest COW completions, installed by the carrier
/// and run by every host exclusion of an MM's EL1 editor before the host
/// touches that MM's translations or frames.
pub trait CowGrantSettlement: Send + Sync {
    /// Settle every completion of the excluded MM.
    fn settle(&self, excluded: &ExcludedEditor<'_>);
    /// The excluded MM is retiring: free its pool records (its inventory
    /// retires their frames).
    fn release(&self, excluded: &ExcludedEditor<'_>);
}

impl crate::CowGrantVenue for CowGrantPool {
    fn claim(&self, mm_key: u64, split_tables: usize) -> Option<CowGrant> {
        self.claim(mm_key, split_tables)
    }
    fn abandon(&self, grant: &CowGrant) -> bool {
        self.abandon(grant)
    }
    fn complete(&self, completion: &CowGrantCompletion) -> bool {
        self.complete(completion)
    }
    fn note_declined(&self, reason: CowDecline) {
        self.note_declined(reason);
    }
}

impl Default for CowGrantPool {
    fn default() -> Self {
        Self::new()
    }
}

pub const COW_GRANT_RECORDS_OFFSET: u64 = core::mem::offset_of!(CowGrantPool, records) as u64;

#[cfg(not(target_os = "none"))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for CowGrantRecord {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self {
                state: _,
                mm_key: _,
                physical_ipa: _,
                frame_id: _,
                mapping_id: _,
                owner_generation: _,
                inventory_revision: _,
                span_va: _,
                span_len: _,
                old_ipa: _,
                new_ipa: _,
                purpose: _,
                tables: _,
                tables_linked: _,
            } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.state,
            base_offset + ::core::mem::offset_of!(Self, state) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.mm_key,
            base_offset + ::core::mem::offset_of!(Self, mm_key) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.physical_ipa,
            base_offset + ::core::mem::offset_of!(Self, physical_ipa) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.frame_id,
            base_offset + ::core::mem::offset_of!(Self, frame_id) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.mapping_id,
            base_offset + ::core::mem::offset_of!(Self, mapping_id) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.owner_generation,
            base_offset + ::core::mem::offset_of!(Self, owner_generation) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.inventory_revision,
            base_offset + ::core::mem::offset_of!(Self, inventory_revision) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.span_va,
            base_offset + ::core::mem::offset_of!(Self, span_va) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.span_len,
            base_offset + ::core::mem::offset_of!(Self, span_len) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.old_ipa,
            base_offset + ::core::mem::offset_of!(Self, old_ipa) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.new_ipa,
            base_offset + ::core::mem::offset_of!(Self, new_ipa) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.purpose,
            base_offset + ::core::mem::offset_of!(Self, purpose) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.tables,
            base_offset + ::core::mem::offset_of!(Self, tables) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.tables_linked,
            base_offset + ::core::mem::offset_of!(Self, tables_linked) as u64,
            sink,
        );
    }
}

#[cfg(not(target_os = "none"))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for CowGrantPool {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self {
                used: _,
                resolved: _,
                declined: _,
                records: _,
            } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.used,
            base_offset + ::core::mem::offset_of!(Self, used) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.resolved,
            base_offset + ::core::mem::offset_of!(Self, resolved) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.declined,
            base_offset + ::core::mem::offset_of!(Self, declined) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.records,
            base_offset + ::core::mem::offset_of!(Self, records) as u64,
            sink,
        );
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec;
    use std::vec::Vec;

    fn zone() -> std::boxed::Box<carrick_sched_core::ZoneTables> {
        let layout = std::alloc::Layout::new::<carrick_sched_core::ZoneTables>();
        // SAFETY: ZoneTables is atomics and plain data; all-zero is valid.
        unsafe {
            let ptr = std::alloc::alloc_zeroed(layout).cast::<carrick_sched_core::ZoneTables>();
            assert!(!ptr.is_null());
            std::boxed::Box::from_raw(ptr)
        }
    }

    fn record(
        cow_supply: crate::carrier_capabilities::CowSupply,
    ) -> crate::carrier_capabilities::CarrierCapabilities {
        use crate::carrier_capabilities::{
            CarrierCapabilities, CarrierCapabilitiesInit, CpuCount, ExecVenue, JobControl,
            PrivateFileVenue, ProcessFork, SignalDelivery, ThreadExecutors, TimerDelivery,
            VcpuBudget,
        };
        unsafe {
            CarrierCapabilities::from_parts_unchecked(CarrierCapabilitiesInit {
                executors: ThreadExecutors::Siblings,
                cpu_count: CpuCount::new(core::num::NonZeroU8::MIN),
                vcpu_budget: VcpuBudget::new(core::num::NonZeroU32::MIN),
                counter_frequency: carrick_guest_arch::CounterFrequency::new(NonZeroU64::MIN),
                process_fork: ProcessFork::Native,
                exec_venue: ExecVenue::NativeSuccessor,
                signal_delivery: SignalDelivery::Full,
                timer_delivery: TimerDelivery::Full,
                job_control: JobControl::Served,
                host_thread_birth: crate::carrier_capabilities::HostThreadBirth::Refused,
                cow_supply,
                private_file_venue: PrivateFileVenue::OwnerGrant,
            })
        }
    }

    /// Row 7 is the one carrier-wide permission to issue guest COW grants:
    /// a zone stamped `HostOnly` (or never stamped) mints no admission, so
    /// no host supplier (HVF's root and native-child refills, the HAL
    /// `publish_cow`) can issue a grant; only `GuestGrant` admits supply.
    #[test]
    fn a_host_only_carrier_record_admits_no_guest_cow_supply() {
        use crate::carrier_capabilities::CowSupply;
        let unstamped = zone();
        assert_eq!(CowSupplyAdmission::of_zone(&*unstamped), None);
        let host_only = zone();
        assert!(unsafe {
            host_only
                .carrier_capabilities_slot()
                .publish_carrier_capabilities_unchecked(record(CowSupply::HostOnly))
        });
        assert_eq!(
            CowSupplyAdmission::of_zone(&*host_only),
            None,
            "a HostOnly carrier was admitted to issue guest COW grants"
        );
        let guest_grant = zone();
        assert!(unsafe {
            guest_grant
                .carrier_capabilities_slot()
                .publish_carrier_capabilities_unchecked(record(CowSupply::GuestGrant))
        });
        assert!(CowSupplyAdmission::of_zone(&*guest_grant).is_some());
        // The admission is the stamped row, not any other policy: a record
        // serving everything else still refuses supply on row 7 alone.
        assert_eq!(
            CowSupplyAdmission::of_record(Some(record(CowSupply::HostOnly))),
            None
        );
        assert_eq!(CowSupplyAdmission::of_record(None), None);
    }

    fn backing(seed: u64) -> BackingIdentity {
        let nz = |v| NonZeroU64::new(v).unwrap();
        BackingIdentity {
            frame_id: nz(seed),
            mapping_id: nz(seed + 1),
            owner_generation: nz(seed + 2),
            inventory_revision: nz(seed + 3),
        }
    }

    /// No published address space names these test MMs: EL1 cannot edit
    /// them, which is the exclusion the host API demands.
    fn excluded(spaces: &carrick_sched_core::AddressSpaces, mm: u64) -> ExcludedEditor<'_> {
        spaces.unpublished(mm).unwrap()
    }

    fn completion(grant: CowGrant) -> CowGrantCompletion {
        CowGrantCompletion {
            purpose: CowGrantPurpose::UserWrite,
            grant,
            span_va: 0x4000_1000,
            span_len: 0x3000,
            old_ipa: 0x9_0000_1000,
            new_ipa: grant.physical_ipa + 0x1000,
            tables_linked: 0,
        }
    }

    /// #2276: a block's split tables travel with exactly one grant. A page
    /// repoint never spends them, a block repoint never takes a grant that
    /// cannot split it, and the completion names the linked prefix so the
    /// host takes back exactly the rest.
    #[test]
    fn split_tables_travel_with_one_grant_and_only_a_block_spends_them() {
        let spaces = carrick_sched_core::AddressSpaces::new();
        let seven = excluded(&spaces, 7);
        let pool = CowGrantPool::new();
        let plain = pool.publish(7, 0x8_0000_4000, backing(10)).unwrap();
        assert!(plain.tables.is_empty());
        assert!(
            pool.claim(7, 1).is_none(),
            "a table-less grant cannot split a block"
        );
        let tables = CowSplitTables::new(&[0x7_0000_1000, 0x7_0000_2000]).unwrap();
        let split = pool
            .publish_with_tables(7, 0x8_0000_8000, backing(20), tables)
            .unwrap();
        assert_eq!(split.tables, tables);
        assert_eq!(pool.ready(7).filter(|grant| grant.serves(2)).count(), 1);
        let page = pool.claim(7, 0).unwrap();
        assert_eq!(page, plain, "a page repoint takes only a table-less grant");
        assert!(pool.claim(7, 0).is_none());
        let block = pool.claim(7, 1).unwrap();
        assert_eq!(block, split);
        let done = CowGrantCompletion {
            tables_linked: 1,
            new_ipa: block.physical_ipa + 0x1000,
            ..completion(block)
        };
        assert!(done.is_well_formed());
        assert_eq!(done.unused_tables(), &[0x7_0000_2000]);
        assert!(
            !CowGrantCompletion {
                tables_linked: 3,
                ..done
            }
            .is_well_formed(),
            "a repoint cannot link more tables than its grant carried"
        );
        assert!(pool.complete(&done));
        assert_eq!(pool.completions(&seven).collect::<Vec<_>>(), vec![done]);
        assert!(pool.finish(&seven, &block));
        assert!(CowSplitTables::new(&[0x1000, 0x1000]).is_none());
        assert!(CowSplitTables::new(&[0x1001]).is_none());
        assert!(CowSplitTables::new(&[0x1000, 0x2000, 0x3000]).is_none());
    }

    #[test]
    fn a_grant_moves_ready_claimed_used_and_back_to_empty() {
        let spaces = carrick_sched_core::AddressSpaces::new();
        let seven = excluded(&spaces, 7);
        let eight = excluded(&spaces, 8);
        let pool = CowGrantPool::new();
        let published = pool.publish(7, 0x8_0000_4000, backing(10)).unwrap();
        assert_eq!(pool.ready(7).collect::<Vec<_>>(), vec![published]);
        assert!(
            pool.claim(8, 0).is_none(),
            "another MM never takes this grant"
        );
        let claimed = pool.claim(7, 0).unwrap();
        assert_eq!(claimed, published);
        assert!(
            pool.claim(7, 0).is_none(),
            "one owner: a claimed grant is gone"
        );
        assert!(pool.claimed_by(&seven));
        assert!(
            !pool.revoke(&seven, &published),
            "the host cannot revoke a claimed grant"
        );
        let done = completion(claimed);
        assert!(pool.complete(&done));
        assert!(!pool.claimed_by(&seven));
        assert!(pool.any_completed());
        assert_eq!(pool.completions(&seven).collect::<Vec<_>>(), vec![done]);
        assert_eq!(pool.completions(&eight).count(), 0);
        assert!(
            !pool.revoke(&seven, &published),
            "a used grant is settled, not revoked"
        );
        assert!(
            !pool.finish(&eight, &published),
            "another MM's exclusion settles nothing"
        );
        assert!(pool.finish(&seven, &published));
        assert!(!pool.finish(&seven, &published), "settled exactly once");
        assert!(!pool.any_completed());
        assert_eq!(pool.resolved(), 1);
    }

    #[test]
    fn an_abandoned_claim_is_ready_again_and_revocable() {
        let spaces = carrick_sched_core::AddressSpaces::new();
        let pool = CowGrantPool::new();
        let grant = pool.publish(7, 0x8_0000_4000, backing(10)).unwrap();
        let claimed = pool.claim(7, 0).unwrap();
        assert!(pool.abandon(&claimed));
        assert!(!pool.abandon(&claimed));
        assert!(pool.revoke(&excluded(&spaces, 7), &grant));
        assert!(pool.claim(7, 0).is_none());
        assert_eq!(pool.ready(7).count(), 0);
    }

    #[test]
    fn a_stale_host_handle_never_settles_or_revokes_a_successor() {
        let spaces = carrick_sched_core::AddressSpaces::new();
        let seven = excluded(&spaces, 7);
        let pool = CowGrantPool::new();
        let first = pool.publish(7, 0x8_0000_4000, backing(10)).unwrap();
        assert!(pool.revoke(&seven, &first));
        let second = pool.publish(7, 0x8_0000_8000, backing(20)).unwrap();
        assert_eq!(second.slot, first.slot, "the chain reuses the freed record");
        assert_ne!(second.epoch, first.epoch);
        assert!(
            !pool.revoke(&seven, &first),
            "the old epoch names no live grant"
        );
        let claimed = pool.claim(7, 0).unwrap();
        assert_eq!(claimed.backing, backing(20));
        assert!(pool.complete(&completion(claimed)));
        assert!(!pool.finish(&seven, &first));
        assert!(pool.finish(&seven, &second));
    }

    #[test]
    fn a_completion_must_describe_one_compound_at_the_old_offset() {
        let pool = CowGrantPool::new();
        pool.publish(7, 0x8_0000_4000, backing(10)).unwrap();
        let claimed = pool.claim(7, 0).unwrap();
        let mut bad = completion(claimed);
        bad.new_ipa = claimed.physical_ipa + 0x2000; // offset differs from old
        assert!(!pool.complete(&bad));
        bad = completion(claimed);
        bad.span_len = 0x4000; // runs past the grant compound
        assert!(!pool.complete(&bad));
        bad = completion(claimed);
        bad.span_len = 0;
        assert!(!pool.complete(&bad));
        assert!(pool.complete(&completion(claimed)));
    }

    #[test]
    fn publication_refuses_bad_grants_and_a_full_chain() {
        let pool = CowGrantPool::new();
        assert!(pool.publish(0, 0x8_0000_4000, backing(1)).is_none());
        assert!(pool.publish(7, 0x8_0000_1000, backing(1)).is_none());
        for index in 0..COW_GRANT_PROBES as u64 {
            assert!(
                pool.publish(7, 0x8_0000_0000 + (index + 1) * COW_GRANT_SIZE, backing(1))
                    .is_some()
            );
        }
        assert!(
            pool.publish(7, 0x9_0000_0000, backing(1)).is_none(),
            "an MM's chain is bounded"
        );
        assert_eq!(pool.ready(7).count(), COW_GRANT_PROBES);
    }

    #[test]
    fn a_retiring_mm_releases_exactly_its_own_records() {
        let spaces = carrick_sched_core::AddressSpaces::new();
        let pool = CowGrantPool::new();
        pool.publish(7, 0x8_0000_4000, backing(10)).unwrap();
        pool.publish(7, 0x8_0000_8000, backing(20)).unwrap();
        pool.publish(8, 0x8_0000_c000, backing(30)).unwrap();
        let used = pool.claim(7, 0).unwrap();
        assert!(pool.complete(&completion(used)));
        assert_eq!(pool.release_mm(&excluded(&spaces, 7)), 2);
        assert_eq!(pool.ready(7).count(), 0);
        assert!(!pool.any_completed());
        assert_eq!(pool.ready(8).count(), 1, "another MM keeps its grants");
    }

    #[test]
    fn pending_completions_are_visible_per_mm_until_settled() {
        let spaces = carrick_sched_core::AddressSpaces::new();
        let pool = CowGrantPool::new();
        pool.publish(7, 0x8_0000_4000, backing(10)).unwrap();
        let claimed = pool.claim(7, 0).unwrap();
        assert!(!pool.has_completions_for(7), "a claim is not a completion");
        assert!(pool.complete(&completion(claimed)));
        assert!(pool.has_completions_for(7));
        assert!(!pool.has_completions_for(8));
        assert!(pool.finish(&excluded(&spaces, 7), &claimed));
        assert!(!pool.has_completions_for(7));
    }

    #[test]
    fn completion_and_abandon_require_the_exact_claimed_identity() {
        for field in 0..3 {
            let pool = CowGrantPool::new();
            pool.publish(7, 0x8_0000_4000, backing(10)).unwrap();
            let claimed = pool.claim(7, 0).unwrap();
            let mut wrong = claimed;
            match field {
                0 => wrong.mm_key = 8,
                1 => wrong.physical_ipa += COW_GRANT_SIZE,
                _ => wrong.backing = backing(20),
            }
            assert!(
                !pool.complete(&completion(wrong)),
                "foreign grant field {field} completed"
            );
            assert!(
                !pool.abandon(&wrong),
                "foreign grant field {field} abandoned"
            );
            assert!(pool.authenticates_claimed(&claimed));
            assert!(pool.complete(&completion(claimed)));
        }
    }

    #[test]
    fn settlement_requires_the_exact_backing_identity() {
        let spaces = carrick_sched_core::AddressSpaces::new();
        let seven = excluded(&spaces, 7);
        let pool = CowGrantPool::new();
        let original = pool.publish(7, 0x8_0000_4000, backing(10)).unwrap();
        let mut wrong = original;
        wrong.backing = backing(20);
        assert!(
            !pool.revoke(&seven, &wrong),
            "wrong backing revoked a live record"
        );
        let claimed = pool.claim(7, 0).unwrap();
        assert!(pool.complete(&completion(claimed)));
        assert!(
            !pool.finish(&seven, &wrong),
            "wrong backing settled a used record"
        );
        assert!(pool.finish(&seven, &original));
    }

    #[test]
    fn declines_are_counted_by_reason() {
        let pool = CowGrantPool::new();
        pool.note_declined(CowDecline::PoolEmpty);
        pool.note_declined(CowDecline::PoolEmpty);
        pool.note_declined(CowDecline::NotCowArmed);
        assert_eq!(pool.declined(), [0, 1, 0, 0, 0, 2, 0, 0, 0]);
    }
    #[test]
    fn exhausted_grant_epoch_never_reuses_an_incarnation() {
        let pool = CowGrantPool::new();
        for offset in 0..COW_GRANT_PROBES {
            pool.records[CowGrantPool::probe(7, offset)]
                .state
                .store(!STATE_MASK, Ordering::Relaxed);
        }
        assert!(
            pool.publish(7, 0x8_0000_4000, backing(10)).is_none(),
            "exhausted epoch minted a reused incarnation"
        );
    }

    #[test]
    fn overflowed_completion_span_is_refused_without_panicking() {
        let pool = CowGrantPool::new();
        pool.publish(7, 0x8_0000_4000, backing(10)).unwrap();
        let claimed = pool.claim(7, 0).unwrap();
        let mut bad = completion(claimed);
        bad.span_len = !4095;
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| pool.complete(&bad)));
        assert!(result.is_ok(), "wire span overflow panicked");
        assert!(!result.unwrap());
        assert!(pool.authenticates_claimed(&claimed));
    }
}

// Literal wire layout captured from 3fd7862be on a 64-bit host.
// Keep these values fixed when moving the shared kernel implementation.
#[cfg(test)]
mod layout_manifest {
    use super::*;
    use core::mem::{align_of, offset_of, size_of};

    macro_rules! field {
        ($record:ty, $field:ident, $ty:ty, $offset:literal, $size:literal, $align:literal) => {
            // Type-check the manifest's field type without constructing a record.
            let _ = |record: &$record| {
                let _: &$ty = &record.$field;
            };
            assert_eq!(
                (
                    offset_of!($record, $field),
                    size_of::<$ty>(),
                    align_of::<$ty>()
                ),
                ($offset, $size, $align),
                concat!(stringify!($record), "::", stringify!($field))
            );
        };
    }

    #[test]
    fn cow_grant_record() {
        assert_eq!(
            (size_of::<CowGrantRecord>(), align_of::<CowGrantRecord>()),
            (128, 64)
        );
        // Exhaustive pattern makes newly added fields require a manifest entry.
        let _ = |CowGrantRecord {
                     state: _,
                     mm_key: _,
                     physical_ipa: _,
                     frame_id: _,
                     mapping_id: _,
                     owner_generation: _,
                     inventory_revision: _,
                     span_va: _,
                     span_len: _,
                     old_ipa: _,
                     new_ipa: _,
                     purpose: _,
                     tables: _,
                     tables_linked: _,
                 }: CowGrantRecord| {};
        field!(CowGrantRecord, state, AtomicU64, 0, 8, 8);
        field!(CowGrantRecord, mm_key, AtomicU64, 8, 8, 8);
        field!(CowGrantRecord, physical_ipa, AtomicU64, 16, 8, 8);
        field!(CowGrantRecord, frame_id, AtomicU64, 24, 8, 8);
        field!(CowGrantRecord, mapping_id, AtomicU64, 32, 8, 8);
        field!(CowGrantRecord, owner_generation, AtomicU64, 40, 8, 8);
        field!(CowGrantRecord, inventory_revision, AtomicU64, 48, 8, 8);
        field!(CowGrantRecord, span_va, AtomicU64, 56, 8, 8);
        field!(CowGrantRecord, span_len, AtomicU64, 64, 8, 8);
        field!(CowGrantRecord, old_ipa, AtomicU64, 72, 8, 8);
        field!(CowGrantRecord, new_ipa, AtomicU64, 80, 8, 8);
        field!(CowGrantRecord, purpose, AtomicU64, 88, 8, 8);
        field!(
            CowGrantRecord,
            tables,
            [AtomicU64; crate::COW_GRANT_MAX_SPLIT_TABLES],
            96,
            16,
            8
        );
        field!(CowGrantRecord, tables_linked, AtomicU64, 112, 8, 8);
    }

    #[test]
    fn cow_grant_pool() {
        assert_eq!(
            (size_of::<CowGrantPool>(), align_of::<CowGrantPool>()),
            (131328, 64)
        );
        // Exhaustive pattern makes newly added fields require a manifest entry.
        let _ = |CowGrantPool {
                     used: _,
                     resolved: _,
                     declined: _,
                     records: _,
                 }: CowGrantPool| {};
        field!(
            CowGrantPool,
            used,
            [AtomicU64; COW_GRANT_POOL_SLOTS / 64],
            0,
            128,
            8
        );
        field!(CowGrantPool, resolved, AtomicU64, 128, 8, 8);
        field!(
            CowGrantPool,
            declined,
            [AtomicU64; COW_DECLINE_REASONS],
            136,
            72,
            8
        );
        field!(
            CowGrantPool,
            records,
            [CowGrantRecord; COW_GRANT_POOL_SLOTS],
            256,
            131072,
            64
        );
    }
}

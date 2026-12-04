//! Neutral fork identity and physically retained table/custody receipts.
use crate::{El1MmHandle, PortalOperation, ReservationGeneration, ReservationMm};

/// An unlinked table extent retained by the physical custodian until settlement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortalForkTableArena {
    pub base: u64,
    pub len: u64,
}
impl PortalForkTableArena {
    pub fn new(base: u64, len: u64) -> Option<Self> {
        (base != 0
            && base.is_multiple_of(4096)
            && len != 0
            && len.is_multiple_of(4096)
            && base.checked_add(len).is_some())
        .then_some(Self { base, len })
    }
    pub fn contains(self, address: u64) -> bool {
        address >= self.base
            && address
                .checked_add(8)
                .is_some_and(|end| end <= self.base + self.len)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortalForkRequest {
    pub operation: PortalOperation,
    pub parent_generation: ReservationGeneration,
    pub child_mm: ReservationMm,
    pub child_tables: PortalForkTableArena,
    pub parent_tables: PortalForkTableArena,
    pub kernel_control_ipa: u64,
}
impl PortalForkRequest {
    pub fn valid(self) -> bool {
        self.kernel_control_ipa != 0
            && self.kernel_control_ipa.is_multiple_of(0x20_0000)
            && self.kernel_control_ipa.checked_add(0x20_0000).is_some()
            && self.operation.mm != self.child_mm
            && PortalForkTableArena::new(self.child_tables.base, self.child_tables.len).is_some()
            && PortalForkTableArena::new(self.parent_tables.base, self.parent_tables.len).is_some()
            && (self.child_tables.base + self.child_tables.len <= self.parent_tables.base
                || self.parent_tables.base + self.parent_tables.len <= self.child_tables.base)
    }

    /// What names this request across the fork-stock crossing: the parent
    /// and its incarnation, the child and the loaned arenas, without the
    /// parent snapshot the owner prepares the child against (#3079).
    #[must_use]
    pub fn identity(self) -> PortalForkRequestIdentity {
        PortalForkRequestIdentity {
            carrier: self.operation.carrier,
            mm: self.operation.mm,
            incarnation: self.operation.incarnation,
            child_mm: self.child_mm,
            child_tables: self.child_tables,
            parent_tables: self.parent_tables,
            kernel_control_ipa: self.kernel_control_ipa,
        }
    }

    /// The parent snapshot this request was prepared against.
    #[must_use]
    pub fn snapshot(self) -> PortalForkSnapshot {
        PortalForkSnapshot {
            generation: self.parent_generation,
            sequence: self.operation.sequence,
        }
    }

    /// The same request, prepared against `snapshot`: its identity is
    /// unchanged. The owner rebases a loaned request under the parent's
    /// held editor and root when a sibling edited the parent during the
    /// stock crossing, so the loan is kept rather than returned (#3079).
    #[must_use]
    pub fn rebased(mut self, snapshot: PortalForkSnapshot) -> Self {
        self.parent_generation = snapshot.generation;
        self.operation.sequence = snapshot.sequence;
        self
    }
}

/// The identity of a [`PortalForkRequest`]: every field except the parent
/// snapshot. Only [`PortalForkRequest::identity`] builds one, so two
/// identities compare equal exactly when they name the same parent
/// incarnation, child and loaned arenas.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortalForkRequestIdentity {
    carrier: core::num::NonZeroU64,
    mm: ReservationMm,
    incarnation: core::num::NonZeroU64,
    child_mm: ReservationMm,
    child_tables: PortalForkTableArena,
    parent_tables: PortalForkTableArena,
    kernel_control_ipa: u64,
}

/// The parent generation and operation sequence a fork was prepared
/// against. It varies across a loan's life (a rebase under the held
/// editor); the [`PortalForkRequestIdentity`] does not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortalForkSnapshot {
    pub generation: ReservationGeneration,
    pub sequence: core::num::NonZeroU64,
}

impl PortalForkSnapshot {
    /// The two exchange words, generation then sequence.
    #[must_use]
    pub fn words(self) -> [u64; 2] {
        [self.generation.raw(), self.sequence.get()]
    }

    /// The inverse of [`Self::words`]; `None` when either word is zero.
    #[must_use]
    pub fn from_words(words: [u64; 2]) -> Option<Self> {
        Some(Self {
            generation: ReservationGeneration::new(words[0])?,
            sequence: core::num::NonZeroU64::new(words[1])?,
        })
    }
}

/// Owner-selected backing. The host authenticates physical custody, never
/// selects guest mappings or access policy from this receipt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortalForkCustody {
    Frame {
        va: u64,
        ipa: u64,
        len: u64,
        shared: bool,
    },
    StructuralCopy {
        source_ipa: u64,
        destination_ipa: u64,
        len: u64,
        executable: bool,
    },
    HostBacking {
        handle: core::num::NonZeroU64,
        generation: core::num::NonZeroU64,
    },
}

impl PortalForkCustody {
    /// The original four-word custody record shared by physical adapters.
    pub fn words(self) -> [u64; 4] {
        match self {
            Self::Frame {
                va,
                ipa,
                len,
                shared,
            } => [if shared { 4 } else { 1 }, va, ipa, len],
            Self::StructuralCopy {
                source_ipa,
                destination_ipa,
                len,
                executable,
            } => [
                if executable { 5 } else { 3 },
                source_ipa,
                destination_ipa,
                len,
            ],
            Self::HostBacking { handle, generation } => [2, handle.get(), generation.get(), 0],
        }
    }
    pub fn decode(words: [u64; 4]) -> Option<Self> {
        Some(match words[0] {
            tag @ (1 | 4)
                if words[3] != 0
                    && words[1].checked_add(words[3]).is_some()
                    && words[2].checked_add(words[3]).is_some() =>
            {
                Self::Frame {
                    va: words[1],
                    ipa: words[2],
                    len: words[3],
                    shared: tag == 4,
                }
            }
            tag @ (3 | 5)
                if words[3] != 0
                    && words[1].checked_add(words[3]).is_some()
                    && words[2].checked_add(words[3]).is_some() =>
            {
                Self::StructuralCopy {
                    source_ipa: words[1],
                    destination_ipa: words[2],
                    len: words[3],
                    executable: tag == 5,
                }
            }
            2 if words[3] == 0 => Self::HostBacking {
                handle: core::num::NonZeroU64::new(words[1])?,
                generation: core::num::NonZeroU64::new(words[2])?,
            },
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortalForkCompletion {
    pub request: PortalForkRequest,
    pub child: El1MmHandle,
    pub parent_generation: ReservationGeneration,
    pub child_tables_used: u64,
    pub parent_tables_used: u64,
}

impl crate::ForkRequestRecord for PortalForkRequest {
    fn operation(self) -> PortalOperation {
        self.operation
    }
    fn parent_generation(self) -> ReservationGeneration {
        self.parent_generation
    }
    fn child_mm(self) -> ReservationMm {
        self.child_mm
    }
}

//! Typed owner refusal; Linux errno encoding is a client operation.
use crate::mm::reservation::Refusal;
use carrick_mmu_core::aarch64::PageTableError;

impl From<crate::mm::transfer::TransferError> for MmError {
    fn from(error: crate::mm::transfer::TransferError) -> Self {
        match error {
            crate::mm::transfer::TransferError::Stale => Self::Stale,
            crate::mm::transfer::TransferError::Invalid => Self::Invalid,
        }
    }
}

impl From<crate::mm::fork::ForkError> for MmError {
    fn from(e: crate::mm::fork::ForkError) -> Self {
        use crate::mm::fork::{ForkError, ForkOwnerRefusal};
        match e {
            ForkError::Invalid => Self::Invalid,
            // An outgrown scratch or loan arena maps to `NoMemory` here; a
            // loaned fork whose parent moved converts that into
            // `RebaseOutgrewLoan` (contention), while an unmoved mismatch
            // stays a refusal rather than looping as `Busy` (#3623).
            ForkError::NoMemory | ForkError::Outgrown => Self::NoMemory,
            ForkError::Busy => Self::Busy,
            ForkError::Stale => Self::Stale,
            ForkError::ParentChanged => Self::ParentChanged,
            ForkError::MetadataRequired => Self::MetadataRequired,
            ForkError::OwnerRefusal(refusal) => Self::from(match refusal {
                ForkOwnerRefusal::Invalid => Refusal::Invalid,
                ForkOwnerRefusal::Collision => Refusal::Collision,
                ForkOwnerRefusal::Hole => Refusal::Hole,
                ForkOwnerRefusal::ForeignMapping => Refusal::ForeignMapping,
                ForkOwnerRefusal::Limit => Refusal::Limit,
            }),
            ForkError::Core => Self::Core,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MmError {
    Fault,
    UnsupportedExecutableCow,
    Stale,
    Busy,
    /// A fork's parent changed since its snapshot, at the same incarnation
    /// ([`crate::mm::fork::ForkError::ParentChanged`]): contention, the
    /// fork reruns from a fresh snapshot.
    ParentChanged,
    /// A fork rebased its loaned request to the parent's current snapshot
    /// under the held editor, and the parent had outgrown the loan's table
    /// arenas or the census-sized scratch (#3079). Contention, never an
    /// errno: the fork returns the loan and reruns from a fresh census.
    RebaseOutgrewLoan,
    /// A fork's parent has a guest copy-on-write completion its carrier
    /// has not settled: contention. The fork's venue asks its carrier to
    /// settle the MM's completions and reruns after that settlement (or
    /// after the release of the editor that kept it from settling), never
    /// on a bare retry (#2947).
    CowUnsettled,
    Wait(carrick_core_abi::PortalOwnerWait),
    NoMemory,
    MetadataRequired,
    Invalid,
    Core,
    Reservation(Refusal),
    Table(PageTableError),
}
impl From<Refusal> for MmError {
    fn from(e: Refusal) -> Self {
        match e {
            Refusal::Stale => Self::Stale,
            Refusal::Busy | Refusal::PreparedConflict => Self::Busy,
            Refusal::Hole | Refusal::Limit => Self::Fault,
            Refusal::MetadataRequired => Self::MetadataRequired,
            _ => Self::Reservation(e),
        }
    }
}
impl From<PageTableError> for MmError {
    fn from(e: PageTableError) -> Self {
        Self::Table(e)
    }
}

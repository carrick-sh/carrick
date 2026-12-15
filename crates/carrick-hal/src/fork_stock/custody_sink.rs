//! The one way a fork child's physical custody leaves [`super::ForkStock`].
//!
//! The neutral stock decides when a child's custody `C` retires: an abort
//! settle, a refused admission after retention, a reclaim from quarantine, a
//! settled exec predecessor, or the carrier's teardown. It never drops a `C`
//! itself. It hands each one, keyed by the MM owner it served and the cause,
//! to the backend's [`ForkCustodySink`], under the borrow the crossing already
//! holds. The backend only applies the release.
//!
//! - HVF's custody pins stage-2 records that release through the ledger's own
//!   mutex, and x86's is shared host-backing handles: both name
//!   [`DropReleases`], and a drop is their release.
//! - Soft A64's custody holds linear frame pins with no `Drop` release: its
//!   sink hands them to the sealed release over the stage 2 the crossing
//!   borrows.
//!
//! A sink is bound to one carrier. The stock refuses another carrier's sink
//! before anything moves, so a custody never reaches a stage 2 it does not
//! belong to.

use std::num::NonZeroU64;

use carrick_el1_abi::El1MmHandle;

/// Why the neutral stock retired one child's physical custody.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CustodyRetirement {
    /// The stock refused the admission after the custody was retained.
    Refused,
    /// The parent aborted the fork before the child was published.
    Aborted,
    /// The child's quarantined MM was reclaimed.
    Reclaimed,
    /// An exec successor replaced the child's MM, and the predecessor
    /// settled once no CPU had it installed.
    ExecPredecessor,
    /// The carrier is ending, and its stock handed back every custody.
    Teardown,
}

/// One child's physical custody that left the stock, keyed by the MM owner
/// (carrier, MM and incarnation) it served and the cause.
///
/// Only the stock makes one. It is not `Clone`: the custody inside reaches
/// exactly one release.
///
/// ```compile_fail,E0451
/// use carrick_hal::fork_stock::{CustodyRetirement, RetiredCustody};
/// fn forge(owner: carrick_el1_abi::El1MmHandle) -> RetiredCustody<()> {
///     RetiredCustody { owner, cause: CustodyRetirement::Teardown, custody: () }
/// }
/// ```
#[must_use = "a retired fork custody must reach its backend's release"]
#[derive(Debug)]
pub struct RetiredCustody<C> {
    owner: El1MmHandle,
    cause: CustodyRetirement,
    custody: C,
}

impl<C> RetiredCustody<C> {
    pub(super) fn new(owner: El1MmHandle, cause: CustodyRetirement, custody: C) -> Self {
        Self {
            owner,
            cause,
            custody,
        }
    }

    /// The MM owner whose custody this was.
    pub fn owner(&self) -> El1MmHandle {
        self.owner
    }

    pub fn cause(&self) -> CustodyRetirement {
        self.cause
    }

    /// The custody itself, for the backend's release.
    pub fn into_custody(self) -> C {
        self.custody
    }
}

/// A backend's application of the custody releases the neutral stock
/// decides.
pub trait ForkCustodySink<C> {
    /// The carrier whose memory this sink releases into. The stock refuses a
    /// sink of any other carrier.
    fn carrier(&self) -> NonZeroU64;

    /// Apply one retired custody's release.
    fn release(&mut self, retired: RetiredCustody<C>);
}

/// A custody whose drop is its whole release: nothing it holds outlives it.
///
/// HVF's record pins release through their ledger's own mutex, and x86's
/// custody is shared host-backing handles. A custody holding linear pins
/// (soft A64's frame pins, which only a sealed release over the stage 2
/// ends) must not implement this: its stock then cannot take
/// [`DropReleases`], and its backend supplies its own sink.
pub trait ReleasesOnDrop {}

impl ReleasesOnDrop for () {}

impl ReleasesOnDrop for super::ForkHostBackingCustody {}

/// A shared host-backing handle releases its share when dropped.
impl ReleasesOnDrop for std::sync::Arc<dyn super::HostBackingRetention> {}

/// A collection releases on drop when every custody in it does.
impl<C: ReleasesOnDrop> ReleasesOnDrop for Vec<C> {}

/// The sink of a backend whose custody releases itself when dropped
/// ([`ReleasesOnDrop`]). Naming it at a call is the backend's statement that
/// a drop is its release. A custody that does not release on drop cannot
/// use it:
///
/// ```compile_fail,E0277
/// use carrick_hal::fork_stock::{DropReleases, ForkCustodySink};
/// struct LinearPin;
/// fn sink_for_linear_pins(sink: &mut impl ForkCustodySink<LinearPin>) {}
/// sink_for_linear_pins(&mut DropReleases::new(core::num::NonZeroU64::MIN));
/// ```
#[derive(Debug)]
pub struct DropReleases {
    carrier: NonZeroU64,
}

impl DropReleases {
    pub fn new(carrier: NonZeroU64) -> Self {
        Self { carrier }
    }
}

impl<C: ReleasesOnDrop> ForkCustodySink<C> for DropReleases {
    fn carrier(&self) -> NonZeroU64 {
        self.carrier
    }

    fn release(&mut self, retired: RetiredCustody<C>) {
        drop(retired.into_custody());
    }
}

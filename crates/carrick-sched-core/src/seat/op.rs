//! Pure settlement decisions for a yielded operation (#3948, L4a).
//!
//! This policy carries no registration, lease or admission authority. The
//! operation's owner samples a typed cancellation cause, and its wait source
//! owns readiness and dependency release. Only the exact kernel registration
//! gate can admit a resumed task.

/// An operation whose execution seat has yielded and whose dependency may
/// still be held. This type has no public constructor or authority payload.
///
/// ```compile_fail,E0451
/// let _ = carrick_sched_core::seat::op::Parked { _private: () };
/// ```
pub struct Parked {
    _private: (),
}

/// The first settlement decision, before releasing the wait dependency.
#[must_use]
pub enum ObserveDecision<C> {
    /// The typed cause wins; the owner retires the operation.
    Cancelled(C),
    /// The dependency is not ready; retain the exact operation.
    Waiting,
    /// Release the dependency, then sample cancellation again.
    ReleaseDependency(ReadyUnsettled),
}

/// Readiness has been observed, but it does not authorize load. This value
/// can only be obtained from the pure first settlement decision.
///
/// ```compile_fail,E0451
/// let _ = carrick_sched_core::seat::op::ReadyUnsettled { _private: () };
/// ```
///
/// ```compile_fail,E0616
/// use carrick_sched_core::seat::op::{ObserveDecision, Parked};
/// let ObserveDecision::ReleaseDependency(mut ready) =
///     Parked::observe::<()>(None, || true) else { unreachable!() };
/// ready._private = ();
/// ```
pub struct ReadyUnsettled {
    _private: (),
}

/// The decision after the wait dependency has been released.
#[must_use]
pub enum SettleDecision<C> {
    /// Cancellation won between readiness and dependency release.
    Cancelled(C),
    /// Return the owned operation to its existing exact admission gate.
    Resume,
}

impl Parked {
    /// Cancellation is sampled before readiness. A cancelled operation must
    /// not probe its dependency; a ready one must release that dependency.
    pub fn observe<C>(cancellation: Option<C>, ready: impl FnOnce() -> bool) -> ObserveDecision<C> {
        match cancellation {
            Some(cause) => ObserveDecision::Cancelled(cause),
            None => {
                if ready() {
                    ObserveDecision::ReleaseDependency(ReadyUnsettled { _private: () })
                } else {
                    ObserveDecision::Waiting
                }
            }
        }
    }
}

impl ReadyUnsettled {
    /// The owner calls this only after dropping its wait dependency. The
    /// returned `Resume` is a policy decision, never a settled load grant.
    pub fn after_release<C>(self, cancellation: Option<C>) -> SettleDecision<C> {
        match cancellation {
            Some(cause) => SettleDecision::Cancelled(cause),
            None => SettleDecision::Resume,
        }
    }
}

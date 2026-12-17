//! One stopped-entry dispatcher for both seats. The leaf supplies the frame
//! and port mechanics. Only this module pairs the decoded request with the
//! loaded custody, and only the carrier projects the result onto a seat.
use super::ExecutorExit;
use super::carrier::{
    CarrierSeat, IsaTaskBinding, Lane, LoadedSeat, ParkedContextCodec, ServicedStop, StopSeat,
};
use carrick_hal::TrapError;

pub(super) use super::carrier::ExecutionStop;

/// Only the raw stop leaves the envelope for decoding. A leaf may observe
/// loaded ingress, but cannot select another submission or replace the seat.
pub(crate) enum Stopped<S: CarrierSeat> {
    Loaded(S::Stopped),
    Idle(S::IdleStopped),
}

type Loaded<'a, 'c, S, B, I> = Option<LoadedSeat<'a, 'c, S, B, I>>;
type Decoded<L, S, B> = ExecutionStop<
    <L as IsaLeaf<S, B>>::Crossing,
    <L as IsaLeaf<S, B>>::Fault,
    <L as IsaLeaf<S, B>>::Operation,
>;

struct StopEnvelope<'a, 'c, S: CarrierSeat, B: IsaTaskBinding<S, Service = L>, L: IsaLeaf<S, B>> {
    loaded: Loaded<'a, 'c, S, B, L::Ingress>,
    execution: Decoded<L, S, B>,
}

impl<'a, 'c, S, B, L> StopEnvelope<'a, 'c, S, B, L>
where
    S: CarrierSeat,
    B: IsaTaskBinding<S, Service = L>,
    L: IsaLeaf<S, B>,
{
    /// Decode from this seat and retain its custody. The caller cannot
    /// provide a decoded request separately from its stopped entry.
    fn capture(
        leaf: &mut L,
        lane: &mut Lane<S, B>,
        seat: StopSeat<'a, 'c, S, B, L::Ingress>,
    ) -> Result<Self, TrapError> {
        let (mut loaded, stopped) = match seat {
            StopSeat::Loaded(loaded, stop) => (Some(loaded), Stopped::Loaded(stop)),
            StopSeat::Idle(stop) => (None, Stopped::Idle(stop)),
        };
        Ok(Self {
            execution: leaf.decode(lane, loaded.as_mut(), stopped)?,
            loaded,
        })
    }
}

/// Runtime frame and port mechanics. The HAL leaf retains its existing
/// receipt seal and the leaf's crossing code uses that issuer.
pub(crate) trait IsaLeaf<S: CarrierSeat, B: IsaTaskBinding<S, Service = Self>>:
    ParkedContextCodec<S, B>
{
    type Crossing;
    type Fault;
    type Operation;
    fn decode(
        &mut self,
        lane: &mut Lane<S, B>,
        loaded: Option<&mut LoadedSeat<'_, '_, S, B, Self::Ingress>>,
        stopped: Stopped<S>,
    ) -> Result<Decoded<Self, S, B>, TrapError>;
    fn crossing(
        &mut self,
        lane: &mut Lane<S, B>,
        loaded: Option<&mut LoadedSeat<'_, '_, S, B, Self::Ingress>>,
        frame: Self::Crossing,
    ) -> Result<ExecutorExit, TrapError>;
    fn fault(
        &mut self,
        lane: &mut Lane<S, B>,
        loaded: Option<&mut LoadedSeat<'_, '_, S, B, Self::Ingress>>,
        fault: Self::Fault,
    ) -> Result<ExecutorExit, TrapError>;
    fn operation(
        &mut self,
        lane: &mut Lane<S, B>,
        loaded: Loaded<'_, '_, S, B, Self::Ingress>,
        op: Self::Operation,
    ) -> Result<ServicedStop, TrapError>;
    fn kick_boundary(
        &self,
        _lane: &mut Lane<S, B>,
        _binding: &std::sync::Arc<B>,
    ) -> Result<ExecutorExit, TrapError> {
        Ok(ExecutorExit::ResumeEl1)
    }
}

pub(crate) fn dispatch<S, B, L>(
    leaf: &mut L,
    lane: &mut Lane<S, B>,
    seat: StopSeat<'_, '_, S, B, L::Ingress>,
) -> Result<ServicedStop, TrapError>
where
    S: CarrierSeat,
    B: IsaTaskBinding<S, Service = L>,
    L: IsaLeaf<S, B>,
{
    let StopEnvelope {
        mut loaded,
        execution,
    } = StopEnvelope::capture(leaf, lane, seat)?;
    match execution {
        ExecutionStop::Kick => {
            if let Some(seat) = loaded {
                match leaf.kick_boundary(lane, seat.binding)? {
                    ExecutorExit::ResumeEl1 => (),
                    exit => return Ok(ServicedStop::Settled(exit)),
                }
            }
            Ok(ServicedStop::Returned)
        }
        ExecutionStop::Halt if loaded.is_none() => Ok(ServicedStop::Unsupported),
        ExecutionStop::Halt => Err(TrapError::Hypervisor("unexpected KVM task exit".into())),
        ExecutionStop::Crossing(frame) => {
            let exit = leaf.crossing(lane, loaded.as_mut(), frame)?;
            Ok(if loaded.is_some() {
                ServicedStop::Settled(exit)
            } else {
                ServicedStop::Returned
            })
        }
        ExecutionStop::Fault(fault) => {
            let exit = leaf.fault(lane, loaded.as_mut(), fault)?;
            Ok(if loaded.is_some() {
                ServicedStop::Settled(exit)
            } else {
                ServicedStop::Unsupported
            })
        }
        ExecutionStop::Carrier(op) => leaf.operation(lane, loaded, op),
    }
}

#[cfg(test)]
macro_rules! probe_leaf {
    ($s:ty,$b:ty) => {
        type Crossing = std::convert::Infallible;
        type Fault = std::convert::Infallible;
        type Operation = crate::vcpu_loop::executor::service::Stopped<$s>;
        fn decode(
            &mut self,
            _: &mut Lane<$s, $b>,
            _: Option<
                &mut crate::vcpu_loop::executor::carrier::LoadedSeat<'_, '_, $s, $b, Self::Ingress>,
            >,
            stopped: crate::vcpu_loop::executor::service::Stopped<$s>,
        ) -> Result<
            crate::vcpu_loop::executor::service::ExecutionStop<
                Self::Crossing,
                Self::Fault,
                Self::Operation,
            >,
            TrapError,
        > {
            Ok(crate::vcpu_loop::executor::service::ExecutionStop::Carrier(
                stopped,
            ))
        }
        fn crossing(
            &mut self,
            _: &mut Lane<$s, $b>,
            _: Option<
                &mut crate::vcpu_loop::executor::carrier::LoadedSeat<'_, '_, $s, $b, Self::Ingress>,
            >,
            frame: Self::Crossing,
        ) -> Result<ExecutorExit, TrapError> {
            match frame {}
        }
        fn fault(
            &mut self,
            _: &mut Lane<$s, $b>,
            _: Option<
                &mut crate::vcpu_loop::executor::carrier::LoadedSeat<'_, '_, $s, $b, Self::Ingress>,
            >,
            fault: Self::Fault,
        ) -> Result<ExecutorExit, TrapError> {
            match fault {}
        }
    };
}
#[cfg(test)]
pub(crate) use probe_leaf;

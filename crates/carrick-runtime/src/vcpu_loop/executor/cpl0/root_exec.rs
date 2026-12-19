//! The x86 CPL0 mechanics of the ring-served root exec (#2142): the
//! settlement the CPL0 carrier hands its loaded lane, its entry CPU image
//! and the successor's x86 binding. The transaction itself is the shared
//! ring venue ([`super::super::root_exec`]).

use std::sync::Arc;

use carrick_hal::TrapError;
use carrick_hal::exec_owner::AuthenticatedExecMm;
use carrick_hal::guest_arch_binding::{
    GuestArchBinding,
    core_arch::{AddressContext, ExecutionGeneration as ArchExecutionGeneration, RootGpa},
};
use carrick_hal::threaded::{GuestCpuState, X86TaskCpuStateV1};
use carrick_kernel::dispatch::SyscallDispatcher;
use carrick_kernel::kernel::exec::CommittedExecTransition;
use carrick_x86_cpl0_host::cpl0_boot::exec_service::RootExecSettled;

use super::super::ExecutorSubmissionContext;
use super::super::binding::PendingExecReplacement;
use super::super::root_exec::{RingRootExecSettlement, serve_ring_root_exec};
use super::Cpl0TaskBinding;
use crate::runtime::exec::RingRootExecLoad;

pub(super) use super::super::root_exec::RootExecKilled;

/// Run the Kernel's half of the run root's settled exec on its loaded lane
/// through the shared ring venue. `Ok(None)`: the successor is committed and
/// `submission` carries its exec replacement, which the worker applies
/// before this CPU's next guest entry. `Ok(Some(_))`: the process dies past
/// the point of no return.
pub(super) fn serve_root_exec(
    dispatcher: &SyscallDispatcher,
    predecessor: &Arc<Cpl0TaskBinding>,
    mut settled: RootExecSettled,
    submission: &mut ExecutorSubmissionContext<'_>,
    #[cfg(feature = "carrier-pool-test-control")] inject_failure_past_no_return: bool,
) -> Result<Option<RootExecKilled>, TrapError> {
    let identity = settled
        .take_load()
        .downcast::<RingRootExecLoad>()
        .map_err(|_| TrapError::Hypervisor("root exec settled another loader's load".into()))?
        .identity;
    let state = settled
        .state()
        .cloned()
        .ok_or_else(|| TrapError::Hypervisor("root exec settled without its CPU state".into()))?;
    let successor = settled.successor();
    let execution = settled.execution();
    let context = predecessor.fresh_context()?;
    serve_ring_root_exec(
        dispatcher,
        context,
        Cpl0RootExecSettlement {
            predecessor,
            settled: Some(settled),
            successor,
            execution,
            state: Some(state),
        },
        identity,
        submission,
        #[cfg(feature = "carrier-pool-test-control")]
        inject_failure_past_no_return,
        #[cfg(not(feature = "carrier-pool-test-control"))]
        false,
    )
}

/// The CPL0 carrier's root settlement and the x86 mechanics of its
/// successor.
struct Cpl0RootExecSettlement<'a> {
    predecessor: &'a Arc<Cpl0TaskBinding>,
    /// Consumed when the Kernel preparation takes its authenticated MM.
    settled: Option<RootExecSettled>,
    successor: AddressContext<RootGpa>,
    /// The ring's execution generation of the successor's thread.
    execution: ArchExecutionGeneration,
    state: Option<X86TaskCpuStateV1>,
}

impl RingRootExecSettlement for Cpl0RootExecSettlement<'_> {
    fn take_authenticated_mm(&mut self) -> Option<AuthenticatedExecMm> {
        let (custody, authenticated) = self.settled.take()?.consume();
        custody.consume();
        Some(authenticated)
    }

    fn successor_mm(&self) -> u64 {
        self.successor.mm.raw().get()
    }

    fn successor_generation(&self) -> u64 {
        self.successor.generation.raw().get()
    }

    fn take_entry_cpu(&mut self) -> Option<GuestCpuState> {
        self.state
            .take()
            .map(|state| GuestCpuState::X86_64V1(Arc::new(state)))
    }

    fn replacement(
        &mut self,
        committed: CommittedExecTransition,
    ) -> Result<PendingExecReplacement, TrapError> {
        // The carrier authenticates the successor's forwards against the
        // ring thread's execution generation, not the Kernel thread's.
        let arch = GuestArchBinding::x86(
            carrick_hal::guest_arch_binding::core_arch::TaskIdentity {
                execution: self.execution,
                ..self.predecessor.arch().task()
            },
            self.successor,
        );
        PendingExecReplacement::cpl0(committed, arch)
    }
}

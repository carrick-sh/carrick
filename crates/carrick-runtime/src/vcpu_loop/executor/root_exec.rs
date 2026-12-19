//! The ring venue of the shared root exec transaction: the run root's
//! `execve` served by the native exec service, as a fork child's is (x86
//! CPL0 #2142, soft A64 #4225).
//!
//! The carrier loads and stages the successor, the ring adopts it, commits
//! its own exec effects and switches its slot, then settles on the loaded
//! lane. That settlement ([`RingRootExecSettlement`]) is where the Kernel's
//! half runs: [`drive_root_exec`] from `begin` to `settle`, in one call,
//! before the lane's CPU enters the successor's guest code. The ring is past
//! its no-return point by then, so every recoverable errno (ENOENT, ENOEXEC,
//! E2BIG, the stock's ENOMEM) was already returned before the seal, and any
//! failure here kills the process with the exec's past-no-return verdict.
//!
//! The successor's image, page tables, signal dispositions and ring
//! descriptor table are the ring's; this venue installs none of them. It
//! commits the Kernel task graph to the ring-issued MM the exec owner
//! authenticated, closes the root's host descriptors marked close-on-exec,
//! publishes the successor's executable identity, and hands the worker an
//! exec replacement that retargets the root's loaded custody. Only the
//! ISA's mechanics stay with its carrier: the entry CPU image and the
//! successor binding's venue custody ([`RingRootExecSettlement`]).

use std::future::Future;
use std::sync::Arc;
use std::time::Instant;

use carrick_hal::TrapError;
use carrick_hal::exec_owner::AuthenticatedExecMm;
use carrick_hal::threaded::GuestCpuState;
use carrick_kernel::dispatch::core_publication::CoreReceipt;
use carrick_kernel::dispatch::{PreparedDispatchMmExec, SyscallDispatcher};
use carrick_kernel::kernel::exec::CommittedExecTransition;
use carrick_kernel::kernel::exec_transaction::{
    Drained, ExecImageIdentity, ExecPastNoReturn, ExecStep, ExecTerminal, ImageReplacement,
    RootExecVenue, SignalReset, drive_root_exec,
};
use carrick_kernel::kernel::objects::{ExecutorId, MigratableTaskState};
use carrick_kernel::kernel::{KernelContext, PreparedExec};
use carrick_mem::memory::AddressSpace;

use super::ExecutorSubmissionContext;
use super::binding::PendingExecReplacement;

/// Why the Kernel's half of a settled root exec killed the process, and the
/// receipt of the core published for that death.
pub(crate) struct RootExecKilled {
    pub(crate) cause: String,
    pub(crate) core: CoreReceipt,
}

/// What one carrier settled for the run root's ring-served exec, and the ISA
/// mechanics the shared venue cannot name.
pub(crate) trait RingRootExecSettlement {
    /// Consume the settlement's root custody and return the successor MM
    /// the exec owner authenticated when the ring adopted it. `None`: the
    /// settlement was consumed already.
    fn take_authenticated_mm(&mut self) -> Option<AuthenticatedExecMm>;

    /// The ring-issued successor MM's key.
    fn successor_mm(&self) -> u64;

    /// The ring's root generation of the successor's address context.
    fn successor_generation(&self) -> u64;

    /// The successor's entry CPU image, once.
    fn take_entry_cpu(&mut self) -> Option<GuestCpuState>;

    /// The exec replacement the worker applies before the lane's next guest
    /// entry: `committed` and the successor binding's venue custody.
    fn replacement(
        &mut self,
        committed: CommittedExecTransition,
    ) -> Result<PendingExecReplacement, TrapError>;
}

/// Run the Kernel's half of the run root's settled exec on its loaded lane.
/// `context` is the predecessor's exact Kernel context. `Ok(None)`: the
/// successor is committed and `submission` carries its exec replacement,
/// which the worker applies before this CPU's next guest entry.
/// `Ok(Some(_))`: the process dies past the point of no return.
pub(crate) fn serve_ring_root_exec<R: RingRootExecSettlement>(
    dispatcher: &SyscallDispatcher,
    context: KernelContext,
    settled: R,
    identity: ExecImageIdentity,
    submission: &mut ExecutorSubmissionContext<'_>,
    inject_failure_past_no_return: bool,
) -> Result<Option<RootExecKilled>, TrapError> {
    let worker_executor = submission.execution_lease_mut()?.executor();
    let mut venue = RingRootExecVenue {
        dispatcher,
        context,
        settled,
        image: AddressSpace::from_regions(0, Vec::new())
            .map_err(|error| TrapError::Hypervisor(format!("empty exec image: {error}")))?,
        worker_executor,
        submission,
        inject_failure_past_no_return,
    };
    // The driver awaits nothing: it completes on its first poll.
    let polled = {
        let mut drive = std::pin::pin!(drive_root_exec(
            &mut venue,
            Drained::new(Instant::now()),
            identity,
        ));
        drive
            .as_mut()
            .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
    };
    match polled {
        std::task::Poll::Ready(result) => {
            result.map_err(|error| TrapError::Hypervisor(format!("ring root exec: {error}")))
        }
        std::task::Poll::Pending => Err(TrapError::Hypervisor(
            "ring root exec transaction suspended".into(),
        )),
    }
}

struct RingRootExecVenue<'a, 's, R> {
    dispatcher: &'a SyscallDispatcher,
    /// The caller's exact context, then the committed successor's.
    context: KernelContext,
    settled: R,
    /// The successor's maps and auxv are the ring's: the host's `/proc`
    /// projection of the image is empty, as it is for the booted root.
    image: AddressSpace,
    worker_executor: ExecutorId,
    submission: &'a mut ExecutorSubmissionContext<'s>,
    /// Test control (#3989): fail the Kernel's half past both points of no
    /// return, through the venue's own past-no-return verdict.
    inject_failure_past_no_return: bool,
}

/// The venue kills the process without capturing or publishing a core: the
/// predecessor's image is gone and the successor never ran, and no ring
/// owner writes one. Its terminal carries no publication.
fn killed(cause: impl Into<String>) -> ExecTerminal<RootExecKilled> {
    ExecTerminal::new(Ok(RootExecKilled {
        cause: cause.into(),
        core: CoreReceipt::UNPUBLISHED,
    }))
}

/// The ring installed the successor before it settled: past the predecessor
/// lease's retirement, the image steps have nothing left to do on the host.
struct RingImageReplacement<'a, 's> {
    predecessor: &'a Arc<carrick_kernel::kernel::Thread>,
    submission: &'a mut ExecutorSubmissionContext<'s>,
}

impl<'a, 's, R: RingRootExecSettlement> ImageReplacement<RingRootExecVenue<'a, 's, R>>
    for RingImageReplacement<'_, 's>
{
    fn arm_no_return(
        &mut self,
        mut prepared: PreparedExec,
        _dispatch_mm: Option<&PreparedDispatchMmExec>,
    ) -> ExecStep<PreparedExec, RootExecKilled> {
        prepared.enter_no_return();
        // The predecessor's execution lease ends here; the successor's is
        // claimed once its task state is published.
        let slot = self.submission.authority_slot_mut();
        let lease = slot
            .take_lease()
            .ok_or_else(|| killed("root exec lost its predecessor execution lease"))?;
        let consumed = self
            .predecessor
            .exit_predecessor_for_exec(lease)
            .map_err(|(error, _)| killed(format!("retire the root exec predecessor: {error}")))?;
        slot.consume_predecessor_for_exec(consumed);
        Ok(prepared)
    }

    fn install_image(&mut self, armed: PreparedExec) -> ExecStep<PreparedExec, RootExecKilled> {
        Ok(armed)
    }

    /// The ring allocates the root's descriptors in the namespace the
    /// carrier published for its boot table, and closed their close-on-exec
    /// ones in place at its commit. The successor's staged table takes that
    /// namespace over before the commit retires the predecessor's.
    fn publish_mm(&mut self, installed: PreparedExec) -> ExecStep<PreparedExec, RootExecKilled> {
        installed
            .old_file_table()
            .hand_ipc_to_exec_successor(&installed.replacement_file_table())
            .map_err(|error| {
                killed(format!(
                    "hand the root's descriptor namespace to its successor: {error:?}"
                ))
            })?;
        Ok(installed)
    }
}

impl<'a, 's, R: RingRootExecSettlement> RootExecVenue for RingRootExecVenue<'a, 's, R> {
    type Outcome = RootExecKilled;
    type Prepared = PreparedExec;
    type Envelope = ();
    type Armed = PreparedExec;
    type Installed = PreparedExec;
    type Replaced = PreparedExec;
    type Committed = CommittedExecTransition;
    type Resident = ();
    type Entry = MigratableTaskState;

    fn dispatcher(&self) -> &SyscallDispatcher {
        self.dispatcher
    }

    fn image(&self) -> &AddressSpace {
        &self.image
    }

    fn exec_context(&self) -> &KernelContext {
        &self.context
    }

    /// The carrier process hosts the whole guest.
    fn renames_host_process(&self) -> bool {
        false
    }

    fn record_stage(
        &self,
        _phase: carrick_observability::probes::HvpatchExecRuntimeStagePhase,
        _started: Instant,
    ) {
    }

    fn fail_past_no_return(
        &mut self,
        _verdict: ExecPastNoReturn,
        cause: &str,
    ) -> ExecTerminal<RootExecKilled> {
        killed(cause)
    }

    /// The ring reset the caller's signal state in its own exec commit: the
    /// exec owner yields a root settlement only for a commit-effects word
    /// with every obligation done, which discharged that reset.
    fn reset_exec_signals(&mut self) -> SignalReset {
        SignalReset::Done
    }

    fn prepare_mm(&mut self) -> ExecStep<(PreparedExec, ()), RootExecKilled> {
        let authenticated = self
            .settled
            .take_authenticated_mm()
            .ok_or_else(|| killed("root exec settlement consumed twice"))?;
        let kernel = Arc::clone(self.context.kernel());
        let issued = kernel
            .adopt_authenticated_exec_mm(authenticated)
            .map_err(|error| killed(format!("root exec issued MM: {error}")))?;
        let prepared = kernel
            .prepare_exec_with_registry_id(
                &self.context,
                self.context.thread().registry_id(),
                issued,
                None,
            )
            .map_err(|error| killed(format!("prepare the root's Kernel exec: {error}")))?;
        if prepared.replacement_mm_id().raw() != self.settled.successor_mm() {
            return Err(killed("root exec prepared another MM than the ring's"));
        }
        Ok((prepared, ()))
    }

    fn replace_image<T>(
        &mut self,
        prepared: PreparedExec,
        _topology_lock_started: Instant,
        replace: impl FnOnce(
            &mut dyn ImageReplacement<Self>,
            PreparedExec,
        ) -> ExecStep<T, RootExecKilled>,
    ) -> ExecStep<T, RootExecKilled> {
        let mut transaction = RingImageReplacement {
            predecessor: self.context.thread(),
            submission: &mut *self.submission,
        };
        replace(&mut transaction, prepared)
    }

    fn commit(
        &mut self,
        replaced: PreparedExec,
        dispatch_mm: &mut Option<PreparedDispatchMmExec>,
    ) -> ExecStep<(KernelContext, CommittedExecTransition), RootExecKilled> {
        let kernel = Arc::clone(self.context.kernel());
        let committed = kernel
            .commit_exec_transition(replaced, None)
            .map_err(|error| killed(format!("commit the root's Kernel exec: {error}")))?;
        if let Some(dispatch_mm) = dispatch_mm.take() {
            dispatch_mm.commit();
        }
        let successor_mm = committed.context().shared().mm().id();
        let committed = committed
            .attach_successor_asid_generation(successor_mm, self.settled.successor_generation())
            .map_err(|error| killed(format!("root exec root generation: {error}")))?;
        Ok((committed.context().retain_exact(), committed))
    }

    fn adopt_successor_context(
        &mut self,
        committed_context: &KernelContext,
    ) -> ExecStep<(), RootExecKilled> {
        self.context = committed_context.retain_exact();
        Ok(())
    }

    /// The ring installed the successor's space before it settled.
    fn load_successor_mm(
        &mut self,
        _committed_context: &KernelContext,
        _committed: &mut CommittedExecTransition,
    ) -> ExecStep<(), RootExecKilled> {
        Ok(())
    }

    fn entry_state(
        &mut self,
        committed_context: &KernelContext,
        _resident: (),
    ) -> ExecStep<MigratableTaskState, RootExecKilled> {
        let cpu = self
            .settled
            .take_entry_cpu()
            .ok_or_else(|| killed("root exec entry state taken twice"))?;
        Ok(MigratableTaskState {
            cpu,
            mm: committed_context.shared().mm().id(),
            asid_generation: self.settled.successor_generation(),
        })
    }

    /// Fault-time memory authority is the ring's.
    fn bind_successor_memory(
        &mut self,
        _committed_context: &KernelContext,
    ) -> ExecStep<(), RootExecKilled> {
        Ok(())
    }

    /// The executor's binding follows the successor at the retarget.
    fn rebind_identity(&mut self, _committed_context: &KernelContext) {}

    fn verify_image(&mut self) -> ExecStep<(), RootExecKilled> {
        if self.inject_failure_past_no_return {
            return Err(self.fail_past_no_return(
                ExecPastNoReturn,
                "injected root exec failure past the point of no return",
            ));
        }
        Ok(())
    }

    /// The identity, vvar and thread words are the ring's own.
    fn stamp_port(&mut self, _committed_context: &KernelContext) -> ExecStep<(), RootExecKilled> {
        Ok(())
    }

    /// Publish the successor's task state and claim its execution lease, then
    /// hand the worker the replacement. The seat is retargeted only after
    /// this publication (`retarget_exec_replacement`): the predecessor
    /// stays the seat's until the successor is published.
    fn publish_replacement(
        &mut self,
        committed_context: &KernelContext,
        committed: CommittedExecTransition,
        entry: MigratableTaskState,
    ) -> ExecStep<(), RootExecKilled> {
        let thread = committed_context.thread();
        thread
            .publish_initial_task_state(entry)
            .map_err(|error| killed(format!("publish the root successor: {error}")))?;
        let lease = thread
            .claim_runnable(self.worker_executor)
            .map_err(|error| killed(format!("claim the root successor: {error}")))?;
        self.submission.authority_slot_mut().set_lease(lease);
        let replacement = self
            .settled
            .replacement(committed)
            .map_err(|error| killed(format!("root exec replacement: {error}")))?;
        if self
            .submission
            .exec_replacement
            .replace(replacement)
            .is_some()
        {
            return Err(killed("quantum published more than one exec replacement"));
        }
        Ok(())
    }
}

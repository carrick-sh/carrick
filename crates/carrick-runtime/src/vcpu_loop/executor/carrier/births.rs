//! Host-owned thread births on a carrier pool (#3901).
//!
//! A carrier whose guest kernel publishes a born thread for the host to
//! adopt (the ARM EL1 image) installs [`CarrierThreadBirths`] on the
//! process's task. The pool's zone probe hands each birth to it
//! (`probe_zone_runnable` → `adopt_born_record` →
//! `Kernel::adopt_born_thread_at_first_entry`), and it gives the thread what
//! the pool's root has: a published first image, a binding in the pool's
//! [`TaskBindingDirectory`] and a submission on the pool's scheduler. The
//! thread is then a row any worker of the pool loads on its seat.
//!
//! Nothing here names a backend: the seat and binding are the pool's own,
//! and the birth's first image comes from the process's published image and
//! the born frame through the one ARM derivation
//! ([`ProcessThreadCpuTemplate`]).

use std::marker::PhantomData;
use std::sync::{Arc, Weak};

use carrick_hal::TrapError;
use carrick_kernel::kernel::objects::{MigratableTaskState, Task};
use carrick_kernel::kernel::scheduler::ProcessBirthSubmission;
use carrick_kernel::kernel::thread_adoption::{
    ThreadBirthAdoptionFactory, ThreadBirthAdoptionReservation,
};
use carrick_kernel::kernel::{KernelContext, Scheduler, TaskKey, ThreadKey};

use super::{CarrierSeat, IsaTaskBinding};
use crate::vcpu_loop::executor::binding::{
    TaskActivationProof, TaskBindingDirectory, TaskSubmissionShape,
};
use crate::vcpu_loop::thread_adoption::{ProcessThreadCpuReservation, ProcessThreadCpuTemplate};

/// Builds the binding of one born thread from its context and first image.
pub(crate) type BindBorn<B> =
    dyn Fn(&KernelContext, &MigratableTaskState) -> Result<B, TrapError> + Send + Sync;

/// What one reserved birth holds until its first host entry: its place on
/// the pool's scheduler and its own copy of the process's image.
struct CarrierBirth {
    submission: ProcessBirthSubmission,
    cpu: ProcessThreadCpuReservation,
}

/// The adoption factory of one process on one carrier pool. It holds the
/// pool weakly: the task owns the factory, and a pool that stopped adopts
/// nothing.
pub(crate) struct CarrierThreadBirths<S: CarrierSeat, B: IsaTaskBinding<S>> {
    owner: TaskKey,
    task: Weak<Task>,
    scheduler: Weak<Scheduler>,
    directory: Weak<TaskBindingDirectory<B>>,
    template: ProcessThreadCpuTemplate,
    bind: Box<BindBorn<B>>,
    seat: PhantomData<fn() -> S>,
}

impl<S: CarrierSeat, B: IsaTaskBinding<S>> std::fmt::Debug for CarrierThreadBirths<S, B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CarrierThreadBirths")
            .field("owner", &self.owner)
            .finish_non_exhaustive()
    }
}

impl<S: CarrierSeat, B: IsaTaskBinding<S>> CarrierThreadBirths<S, B> {
    /// Install the factory on `process`'s task: its threads are born from
    /// `image` (the process's published image) and bound by `bind`. A page
    /// that does not serve threads gets none.
    pub(crate) fn install(
        process: &KernelContext,
        image: MigratableTaskState,
        scheduler: &Arc<Scheduler>,
        directory: &Arc<TaskBindingDirectory<B>>,
        bind: Box<BindBorn<B>>,
    ) -> Result<(), TrapError> {
        if !process
            .thread()
            .control_lease()
            .lifecycle()
            .serves_threads()
        {
            return Ok(());
        }
        let factory = Self::over(process, image, scheduler, directory, bind)?;
        process
            .task()
            .install_thread_adoption_factory(Arc::new(factory))
            .map_err(|_| {
                TrapError::Hypervisor("carrier thread births rejected a foreign task".into())
            })?;
        process.kernel().prepare_executable_thread_births(process);
        Ok(())
    }

    /// The factory of `process` over one pool, checked against the pool's
    /// kernel and the process's own image.
    fn over(
        process: &KernelContext,
        image: MigratableTaskState,
        scheduler: &Arc<Scheduler>,
        directory: &Arc<TaskBindingDirectory<B>>,
        bind: Box<BindBorn<B>>,
    ) -> Result<Self, TrapError> {
        if !Arc::ptr_eq(process.kernel(), scheduler.kernel()) {
            return Err(TrapError::Hypervisor(
                "carrier thread births rejected a scheduler of another kernel".into(),
            ));
        }
        Ok(Self {
            owner: process.task().key(),
            task: Arc::downgrade(process.task()),
            scheduler: Arc::downgrade(scheduler),
            directory: Arc::downgrade(directory),
            template: ProcessThreadCpuTemplate::capture(process, image)?,
            bind,
            seat: PhantomData,
        })
    }

    /// A factory over the pool that is not installed on the task, for a
    /// witness that offers it a reservation the Kernel would never hand it.
    #[cfg(test)]
    pub(crate) fn detached(
        process: &KernelContext,
        image: MigratableTaskState,
        scheduler: &Arc<Scheduler>,
        directory: &Arc<TaskBindingDirectory<B>>,
        bind: Box<BindBorn<B>>,
    ) -> Result<Arc<dyn ThreadBirthAdoptionFactory>, TrapError> {
        Ok(Arc::new(Self::over(
            process, image, scheduler, directory, bind,
        )?))
    }

    fn adopt(
        &self,
        context: &KernelContext,
        reservation: ThreadBirthAdoptionReservation,
        frame: &carrick_el1_abi::ThreadCtx,
        before_publish: &mut dyn FnMut() -> Result<(), String>,
    ) -> Result<(), TrapError> {
        if reservation.owner() != self.owner
            || reservation.owner() != context.task().key()
            || reservation.thread() != context.thread().key()
        {
            return Err(TrapError::Hypervisor(
                "carrier birth capacity belongs to another exact task or thread".into(),
            ));
        }
        let CarrierBirth { submission, cpu } =
            reservation.consume::<CarrierBirth>().map_err(|_| {
                TrapError::Hypervisor("carrier birth capacity has another execution lane".into())
            })?;
        let (Some(scheduler), Some(directory)) =
            (self.scheduler.upgrade(), self.directory.upgrade())
        else {
            // The pool stopped: its process is ending. The stopped birth's
            // custody is consumed and nothing is published.
            return before_publish().map_err(TrapError::Hypervisor);
        };
        let state = cpu.for_born(context, frame)?;
        let generation = scheduler
            .publish_initial_task_state_gated(context.thread(), state.clone())
            .map_err(|error| TrapError::Hypervisor(error.to_string()))?;
        let binding = Arc::new((self.bind)(context, &state)?);
        let identity = binding.load_identity();
        let dormant = directory.prepare_submission(
            &scheduler,
            TaskSubmissionShape::ProcessBirth(submission),
            None,
            Arc::clone(context.thread()),
            generation,
            binding,
        )?;
        let gate = context
            .thread()
            .take_opened_start_gate(generation)
            .ok_or_else(|| {
                TrapError::Hypervisor("the born thread has no opened start gate".into())
            })?;
        let proof = TaskActivationProof::validate(context, &state, generation, identity, gate)?;
        // The stopped birth retires before the row is runnable: once it is,
        // a worker may load the thread, and the first-entry record must no
        // longer hold the activation it is replaced by.
        before_publish().map_err(TrapError::Hypervisor)?;
        dormant.activate(&scheduler, Arc::clone(context.thread()), proof)
    }
}

impl<S: CarrierSeat, B: IsaTaskBinding<S>> ThreadBirthAdoptionFactory
    for CarrierThreadBirths<S, B>
{
    fn executable_births(&self) -> bool {
        true
    }

    fn adopt_first_host_entry(
        &self,
        context: &KernelContext,
        reservation: ThreadBirthAdoptionReservation,
        frame: &carrick_el1_abi::ThreadCtx,
        before_publish: &mut dyn FnMut() -> Result<(), String>,
    ) -> Result<(), String> {
        self.adopt(context, reservation, frame, before_publish)
            .map_err(|error| error.to_string())
    }

    fn owner(&self) -> TaskKey {
        self.owner
    }

    fn reserve(&self, thread: ThreadKey) -> Option<ThreadBirthAdoptionReservation> {
        let task = self.task.upgrade()?;
        if task.key() != self.owner {
            return None;
        }
        let scheduler = self.scheduler.upgrade()?;
        let submission = scheduler.reserve_process_birth(&task, thread).ok()?;
        Some(ThreadBirthAdoptionReservation::new(
            self.owner,
            thread,
            CarrierBirth {
                submission,
                cpu: self.template.reserve(),
            },
        ))
    }
}

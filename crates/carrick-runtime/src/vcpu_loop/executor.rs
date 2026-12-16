//! Persistent owner-thread executor pool used to prove the HVPatch M:N
//! lifecycle before a real HVF backend is wired to it.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, mpsc};

use crate::trap::TrapError;
use carrick_fatal::carrick_fatal;
use carrick_kernel::kernel::objects::{
    BlockedReason, ExecutionFailure, ExecutionGeneration, ExecutorId, ThreadKey,
};
use carrick_kernel::kernel::scheduler::BlockedHandoffError;
use carrick_kernel::kernel::{ExecutorKick, Scheduler, SettlementDisposition};

pub mod binding;
pub use binding::*;

pub mod settlement;
pub use settlement::*;

pub mod backend;
pub use backend::*;

/// Materialize a host-owned guest zone record over a carrier's saved AArch64
/// CPU image, using the shared zone-record restoration rules.
#[allow(dead_code)]
pub(crate) fn materialize_zone_guest_record(
    zone: &carrick_el1_abi::ZoneTables,
    base: &carrick_hal::threaded::GuestCpuState,
    record: carrick_el1_abi::RecordRef,
) -> Result<carrick_hal::threaded::GuestCpuState, TrapError> {
    residency::materialize_zone_at(
        zone,
        base,
        record,
        residency::ZoneResumeOrigin::GuestRecord,
        carrick_hal::trap::ZoneRestoreSite::MaterializeAccessor,
    )
}

pub(crate) fn current_owner_thread_port() -> u32 {
    #[cfg(target_os = "macos")]
    {
        carrick_host::host_proc::current_thread_port()
    }
    #[cfg(not(target_os = "macos"))]
    {
        1
    }
}

pub mod pool;
pub use pool::*;

pub mod preemption;
pub use preemption::*;

// The shared carrier executor. Public only for the production soft A64
// entry (`carrier::soft_a64::run_soft_a64_root`); its seat, binding and
// service traits stay crate-private.
pub mod carrier;

#[cfg(all(feature = "platform-linux", target_arch = "x86_64"))]
pub(crate) mod cpl0;

pub(crate) fn probe_executor_lifecycle(
    executor: ExecutorId,
    phase: crate::probes::HvpatchExecutorLifecyclePhase,
    thread: Option<ThreadKey>,
    generation: Option<ExecutionGeneration>,
    asid_generation: u64,
) {
    crate::probes::hvpatch_executor_lifecycle(
        executor.raw_for_probe(),
        phase,
        thread.map_or(0, |key| key.serial.raw()),
        generation.map_or(0, ExecutionGeneration::raw),
        asid_generation,
    );
}

pub(crate) fn executor_worker<F, R>(
    slot: WorkerSlot,
    scheduler: Arc<Scheduler>,
    factory: Arc<F>,
    resolver: Arc<R>,
    receipts: Arc<ReceiptLog>,
    control: Arc<PoolControl>,
    channels: WorkerChannels,
) -> WorkerOutcome
where
    F: PersistentExecutorFactory,
    R: TaskBindingResolver<
        <<F as PersistentExecutorFactory>::Executor as PersistentExecutor>::TaskBinding,
    >,
{
    let WorkerSlot { index, is_spare } = slot;
    let WorkerChannels { commands, startup } = channels;
    if !matches!(commands.recv(), Ok(WorkerCommand::Initialize)) {
        return WorkerOutcome {
            executor: None,
            failure: None,
            retired: false,
        };
    }
    let kick = Arc::new(WorkerKick::new(Arc::clone(&receipts)));
    let registration = match scheduler.register_executor_bound(
        Arc::clone(&kick) as Arc<dyn ExecutorKick>,
        None,
        is_spare,
    ) {
        Ok(registration) => registration,
        Err(error) => {
            let _ = startup.send(StartupStatus {
                index,
                error: Some(error.to_string()),
                executor: None,
                kick: None,
            });
            return WorkerOutcome {
                executor: None,
                failure: Some(error.to_string()),
                retired: true,
            };
        }
    };
    let executor_id = registration.id();
    let mut backend = match catch_unwind(AssertUnwindSafe(|| factory.create(&registration))) {
        Ok(Ok(backend)) => backend,
        Ok(Err(error)) => {
            let _ = scheduler.unregister_executor(&registration);
            let _ = startup.send(StartupStatus {
                index,
                error: Some(error.to_string()),
                executor: Some(executor_id),
                kick: None,
            });
            return WorkerOutcome {
                executor: Some(executor_id),
                failure: Some(error.to_string()),
                retired: true,
            };
        }
        Err(_) => {
            let _ = scheduler.unregister_executor(&registration);
            let message = "executor factory panicked".to_owned();
            let _ = startup.send(StartupStatus {
                index,
                error: Some(message.clone()),
                executor: Some(executor_id),
                kick: None,
            });
            return WorkerOutcome {
                executor: Some(executor_id),
                failure: Some(message),
                retired: true,
            };
        }
    };
    let _run_scope = carrick_hal::vcpu_run::ExecutorRunScope::install(Arc::clone(&kick.run_state));
    let mut startup_sent = false;
    let lifecycle = catch_unwind(AssertUnwindSafe(|| -> Result<(), String> {
        receipts.record(executor_id, ExecutorPoolEvent::Created);
        probe_executor_lifecycle(
            executor_id,
            crate::probes::HvpatchExecutorLifecyclePhase::Create,
            None,
            None,
            0,
        );
        let hardware = backend.hardware_kick().map_err(|error| error.to_string())?;
        if !kick.publish_hardware(hardware) {
            return Err("backend failed to publish exact created hardware kick".to_owned());
        }
        let boundary = WorkerBoundaryAudit::capture()
            .and_then(|boundary| {
                boundary.audit_clean(&mut backend, &kick)?;
                Ok(boundary)
            })
            .map_err(|error| error.to_string())?;
        receipts.record(executor_id, ExecutorPoolEvent::AuditPassed);
        startup
            .send(StartupStatus {
                index,
                error: None,
                executor: Some(executor_id),
                kick: Some(Arc::clone(&kick)),
            })
            .map_err(|error| format!("startup status publication failed: {error}"))?;
        startup_sent = true;
        match commands.recv() {
            Ok(WorkerCommand::Run) => run_executor_loop(
                &scheduler,
                &resolver,
                &mut backend,
                WorkerRuntime {
                    worker: index,
                    registration: &registration,
                    kick: &kick,
                    boundary: &boundary,
                    receipts: &receipts,
                    control: &control,
                },
                &commands,
            ),
            Ok(WorkerCommand::Stop) | Err(_) => Ok(()),
            Ok(WorkerCommand::Initialize) => {
                Err("executor received duplicate initialize".to_owned())
            }
        }
    }));
    let mut retired = false;
    let mut failure = match lifecycle {
        Ok(Ok(())) => None,
        Ok(Err(error)) => {
            retired = true;
            // An executor dying mid-run shrinks the pool for the rest of the
            // carrier's life and its cause was previously visible ONLY at
            // pool shutdown (inside the join) — a wedge that never reaches
            // shutdown showed nothing (the vforkexecthread hunt found a dead
            // executor purely from waiters=9 in the scheduler table). Name
            // the death when it happens.
            tracing::error!(index, %error, "executor worker died");
            Some(error)
        }
        Err(_) => {
            retired = true;
            tracing::error!(index, "executor worker panicked outside containment");
            Some("executor post-create lifecycle panicked; exact lease failed closed".to_owned())
        }
    };
    if let Some(error) = &failure {
        crate::probes::hvpatch_executor_failure(executor_id.raw_for_probe(), error);
    }
    // Report the original failure before releasing slot custody: a refused
    // release must not hide the boundary that stopped this driver.
    backend::leave_driven_zone_slot();
    if !startup_sent {
        let message = failure
            .clone()
            .unwrap_or_else(|| "executor stopped before startup publication".to_owned());
        let _ = startup.send(StartupStatus {
            index,
            error: Some(message),
            executor: Some(executor_id),
            kick: None,
        });
    }
    // Failure settlement has retired the scheduler row and may already have
    // published its result. Release the loaded task on this owner thread
    // before draining other jobs or waiting for VM teardown. Only the vCPU
    // belongs to the VM's lifetime; retaining its binding here prevents the
    // job's physical-retirement receipt and deadlocks carrier shutdown.
    if failure.is_some() {
        let detached = catch_unwind(AssertUnwindSafe(|| backend.detach_loaded_task()));
        let error = match detached {
            Ok(Ok(())) => None,
            Ok(Err(error)) => Some(format!("failed executor task detach: {error}")),
            Err(_) => Some("failed executor task detach panicked".to_owned()),
        };
        if let Some(error) = error
            && let Some(failure) = &mut failure
        {
            failure.push_str("; ");
            failure.push_str(&error);
        }
    }
    if startup_sent
        && failure.is_some()
        && control.retire_failed_worker()
        && let Err(drain_error) =
            terminal_drain(&scheduler, resolver.as_ref(), &registration, &receipts)
    {
        if let Some(existing) = &mut failure {
            existing.push_str("; ");
            existing.push_str(&drain_error);
        } else {
            failure = Some(drain_error);
        }
    }
    // A worker that faulted after publishing its startup leaves the scheduler
    // now, but keeps its idle vCPU until pool shutdown: a vCPU is destroyed
    // only at VM teardown (EL1 plan 1a D2), and the pool's capacity shrinks
    // exactly as before.
    let faulted_after_startup = startup_sent && failure.is_some();
    if faulted_after_startup {
        if let Err(error) = scheduler.unregister_executor(&registration) {
            let message = format!("executor unregister failed: {error}");
            if let Some(existing) = &mut failure {
                existing.push_str("; ");
                existing.push_str(&message);
            }
        }
        // The worker is gone for the rest of the carrier, and so is anything
        // only it could finish: its siblings would park forever. The death is
        // the carrier's terminal verdict (#2420), published before this
        // worker parks so every run wait ends with its exact cause.
        // An arm that died holding a claim already published it, before its
        // failure settlement; this covers the rest (#2420).
        if let Some(error) = &failure {
            WorkerDeathNotice {
                scheduler: &scheduler,
                executor: executor_id,
                worker: index,
            }
            .publish(error.clone());
        }
        control.wait_for_shutdown();
    }
    if let Some(destroy_error) = destroy_and_unregister(
        backend,
        &scheduler,
        &registration,
        &kick,
        &receipts,
        faulted_after_startup,
    ) {
        retired = true;
        if let Some(existing) = &mut failure {
            existing.push_str("; ");
            existing.push_str(&destroy_error);
        } else {
            failure = Some(destroy_error);
        }
    }
    WorkerOutcome {
        executor: Some(executor_id),
        failure,
        retired,
    }
}

/// The running predecessor a committed exec retargets away from, with the
/// submission authority its worker took for the quantum.
pub(crate) struct ExecRetargetPredecessor<'a, B> {
    pub(crate) binding: &'a Arc<B>,
    pub(crate) thread: ThreadKey,
    pub(crate) generation: ExecutionGeneration,
    pub(crate) authority: Option<carrick_kernel::kernel::SubmissionAuthority>,
}

/// Move this worker's running claim, combined binding record and loaded
/// backend task to a committed exec's successor, inside the scheduler's
/// retarget transaction. Returns the successor's binding record and the
/// venue's predecessor retirement. The Kernel has already published the
/// successor image, so any failure would split worker authority and is
/// fatal.
pub(crate) fn retarget_exec_replacement<F, R>(
    scheduler: &Scheduler,
    resolver: &R,
    backend: &mut F,
    running: &mut carrick_kernel::kernel::RunnableThread,
    predecessor: ExecRetargetPredecessor<'_, F::TaskBinding>,
    replacement: PendingExecReplacement,
    lease: carrick_kernel::kernel::objects::ThreadExecutionLease,
) -> (
    ExecBindingReplacement<F::TaskBinding>,
    Option<crate::hvpatch::Stage1MmRetirement>,
)
where
    F: PersistentExecutor,
    R: TaskBindingResolver<F::TaskBinding> + ?Sized,
{
    let executor_id = running.executor();
    let (transition, custody, retired_mm) = replacement.into_parts();
    let successor_generation = lease.generation();
    let binding = predecessor.binding;
    let replacement_record =
        scheduler.retarget_running_exec(running, transition, lease, |committed| {
            backend.validate_loaded_hardware_identity()?;
            let identity = TaskLoadIdentity {
                abi: binding.load_identity().abi,
                version: binding.load_identity().version,
                mm: committed.successor_mm,
                asid_generation: committed.successor_asid_generation,
            };
            let replacement_record = resolver.replace_exec(
                scheduler,
                ExecBindingTransition {
                    predecessor_thread: predecessor.thread,
                    predecessor_generation: predecessor.generation,
                    successor: ExecSuccessorRequest {
                        thread: committed.successor_thread,
                        generation: successor_generation,
                        identity,
                        custody: Some(custody),
                        context: committed.context().retain_exact(),
                    },
                    authority: predecessor.authority,
                },
            )?;
            binding.mark_exec_transferred()?;
            if let Err(error) = backend.retarget_loaded_task(LoadedExecRetarget {
                predecessor: predecessor.generation,
                successor: Arc::clone(&replacement_record.binding),
                successor_generation,
            }) {
                // The combined record now names the replacement;
                // allowing the old Arc to receive saved state would
                // split immutable MM/ASID identity.
                carrick_fatal!(
                    "vcpu_loop::executor_exec_transfer",
                    "backend task retarget failed during exec transfer: executor_id={:?}, error={error}",
                    executor_id
                );
            }
            Ok(replacement_record)
        });
    let replacement_record = replacement_record.and_then(|replacement| {
        backend.refresh_loaded_affinity(running.thread())?;
        Ok(replacement)
    });
    match replacement_record {
        Ok(replacement) => (replacement, retired_mm),
        Err(error) => {
            // Kernel exec has already published the replacement
            // image/thread. Returning through predecessor failure
            // cleanup would orphan the active successor and its
            // authority. This is a split-authority invariant loss,
            // so fail-stop the carrier rather than resume either
            // image.
            carrick_fatal!(
                "vcpu_loop::executor_exec_transfer",
                "worker-owned exec retarget failed after kernel published successor image: executor_id={:?}, error={error}",
                executor_id
            );
        }
    }
}

fn run_executor_loop<F, R>(
    scheduler: &Arc<Scheduler>,
    resolver: &Arc<R>,
    backend: &mut F,
    runtime: WorkerRuntime<'_>,
    commands: &mpsc::Receiver<WorkerCommand>,
) -> Result<(), String>
where
    F: PersistentExecutor,
    R: TaskBindingResolver<F::TaskBinding>,
{
    let WorkerRuntime {
        worker,
        registration,
        kick,
        boundary,
        receipts,
        control,
    } = runtime;
    let death = WorkerDeathNotice {
        scheduler,
        executor: registration.id(),
        worker,
    };
    loop {
        if service_owner_thread_commands(commands)? {
            return Ok(());
        }
        let taken = match next_runnable(scheduler, backend, registration, kick) {
            Ok(taken) => Ok(taken),
            Err(NextError::CarrierClosing) => return Ok(()),
            Err(NextError::Queue(error)) => Err(error),
            Err(NextError::Fatal(error)) => {
                #[cfg(any(test, feature = "test-support"))]
                carrick_kernel::el1_zone::first_entry_test_control::emit(
                    carrick_kernel::el1_zone::first_entry_test_control::Event::NextFatal,
                );
                return Err(error);
            }
        };
        let mut running = match taken {
            Ok(Some(running)) => running,
            Ok(None) => continue,
            Err(carrick_kernel::kernel::RunQueueError::FlushRequested) => {
                backend
                    .flush_resident_task()
                    .map_err(|error| error.to_string())?;
                registration.clear_flush_request();
                continue;
            }
            Err(carrick_kernel::kernel::RunQueueError::ControlPoked) => continue,
            Err(carrick_kernel::kernel::RunQueueError::Closed) => return Ok(()),
            Err(error) => return Err(error.to_string()),
        };
        let executor_id = running.executor();
        let guest_cpu = running.guest_cpu();
        let mut thread = running.thread_key();
        let mut generation = running.generation();
        receipts.record(
            executor_id,
            ExecutorPoolEvent::Claimed { thread, generation },
        );
        let kernel_task = running.thread().task();
        let event_ring_identity = kernel_task
            .as_ref()
            .and_then(|task| process_leader_event_identity(task.key().id.raw(), thread.tid.raw()));
        if let Some((pid, tid)) = event_ring_identity {
            carrick_kernel::event_ring::rec_hvpatch_executor_claim(
                pid,
                tid,
                executor_id.raw_for_probe(),
            );
        }
        if let Some(task) = kernel_task.as_ref() {
            scheduler
                .kernel()
                .auditors()
                .executor_claimed(executor_id, guest_cpu, task.key());
            // A scheduler claim is evidence even when the claimed snapshot is
            // malformed. Preserve the non-reused task/thread/generation join
            // and use zero only for the authority field that could not be
            // validated; the subsequent load path still fails closed.
            let asid_generation = executor_claim_probe_asid_generation(
                running
                    .lease()
                    .task_state_authority()
                    .ok()
                    .map(|(_, asid_generation)| asid_generation),
            );
            crate::probes::hvpatch_executor_claim(
                task.key().serial.raw(),
                thread.serial.raw(),
                executor_id.raw_for_probe(),
                generation.raw(),
                asid_generation,
            );
        }
        if let Err(error) = boundary.audit_runtime(backend) {
            let death_error = death.publish(error.to_string());
            let settlement = fail_running_and_retire::<F::TaskBinding, _>(
                resolver.as_ref(),
                scheduler,
                running,
                ExecutionFailure::SnapshotRestoreFailed,
                receipts,
            );
            return Err(with_settlement_error(death_error, settlement));
        }
        let mut binding = match resolver.resolve(thread, generation) {
            Ok(binding) => binding,
            Err(error) => {
                let death_error = death.publish(error.to_string());
                let settlement = fail_running_and_retire::<F::TaskBinding, _>(
                    resolver.as_ref(),
                    scheduler,
                    running,
                    ExecutionFailure::SnapshotRestoreFailed,
                    receipts,
                );
                return Err(with_settlement_error(death_error, settlement));
            }
        };
        let mut submission_authority = resolver.take_submission_authority(thread, generation);
        let task = RunnableTask {
            thread,
            generation,
            lease: running.lease(),
            binding: Arc::clone(&binding),
        };
        let mut asid_generation = match task.validate_for_load() {
            Ok(state) => state.asid_generation,
            Err(error) => {
                let death_error = death.publish(error.to_string());
                let settlement = fail_running_and_retire::<F::TaskBinding, _>(
                    resolver.as_ref(),
                    scheduler,
                    running,
                    ExecutionFailure::SnapshotRestoreFailed,
                    receipts,
                );
                return Err(with_settlement_error(death_error, settlement));
            }
        };
        if let Some(TaskCpuResidency::Resident { executor, .. }) = task.binding().cpu_residency() {
            if executor != executor_id {
                scheduler.request_residency_flush(executor);
            }
        }
        backend.note_bound_cpu(registration.bound_cpu().map(|cpu| cpu.as_u32()));
        // The root exit retired the in-ring owner's own zone record. Its
        // host thread, woken to take that terminal, resumes no guest state,
        // so its retired zone residency must not be restored: that load
        // reports the record missing and settles it exited, and the terminal
        // would then have no owner. Only the exact owner sees the pending
        // exit; every other thread (and a task sharing the MM) keeps its
        // residency. Its loop top takes the status before anything else, and
        // nothing else can take it, so the check and the take need no common
        // lock: between them the custody can only stay owed to this thread.
        if running
            .thread()
            .task()
            .is_some_and(|task| task.native_root_exit_pending_for(thread))
        {
            binding
                .clear_terminal_cpu_residency()
                .map_err(|error| error.to_string())?;
        }
        if let Err(error) = backend.load(&task) {
            crate::probes::hvpatch_executor_load_failure(
                thread.serial.raw(),
                generation.raw(),
                executor_id.raw_for_probe(),
                &error.to_string(),
            );
            // A load refused because the address space is retiring is not this
            // executor's failure: another thread in the group called `execve`
            // (or the process exited), and Linux terminates every other thread
            // at that point -- this one is already dead, it just had a claim in
            // flight. Settling it and taking the next task is the whole
            // correction. Killing the worker here is what turned an ordinary
            // exec-from-a-thread race into a carrier abort: the dying worker
            // dropped an MM authority whose inventory was published but not yet
            // exactly retired, and that Drop aborts the process.
            if task.binding().address_space_is_retiring() {
                let _settlement = fail_running_and_retire::<F::TaskBinding, _>(
                    resolver.as_ref(),
                    scheduler,
                    running,
                    ExecutionFailure::AddressSpaceRetired,
                    receipts,
                );
                continue;
            }
            if let crate::trap::TrapError::ZoneContinuationMissing { record, .. } = &error {
                let control = running.thread().control_lease();
                let member = &*control;
                let birth = carrick_kernel::kernel::objects::host_birth_identity(
                    running.thread().task_key(),
                    thread,
                );
                let verdict = birth.map(|birth| {
                    carrick_core::terminal::missing_zone_continuation(
                        member,
                        birth,
                        control.birth_identity(),
                        *record,
                        member.zone_record(),
                    )
                });
                if verdict == Some(carrick_core::terminal::MissingContinuationVerdict::Terminal) {
                    // The neutral owner authenticated this exact member's end.
                    // No backend or executor infers death from record absence.
                    binding
                        .clear_terminal_cpu_residency()
                        .map_err(|error| error.to_string())?;
                    let task_key = running.thread().task_key();
                    scheduler
                        .settle_exited(running)
                        .map_err(|error| error.to_string())?;
                    resolver.retire(thread, generation);
                    binding.after_reaped_settlement();
                    notify_exit_settled(scheduler, task_key);
                    receipts.record(
                        executor_id,
                        ExecutorPoolEvent::SettledExited { thread, generation },
                    );
                    continue;
                }
            }
            let death_error = death.publish(error.to_string());
            let settlement = fail_running_and_retire::<F::TaskBinding, _>(
                resolver.as_ref(),
                scheduler,
                running,
                ExecutionFailure::SnapshotRestoreFailed,
                receipts,
            );
            return Err(with_settlement_error(death_error, settlement));
        }
        if let Err(error) = audit_backend_hardware(backend, kick) {
            let death_error = death.publish(error.to_string());
            let settlement = fail_running_and_retire::<F::TaskBinding, _>(
                resolver.as_ref(),
                scheduler,
                running,
                ExecutionFailure::SnapshotRestoreFailed,
                receipts,
            );
            return Err(with_settlement_error(death_error, settlement));
        }
        receipts.record(
            executor_id,
            ExecutorPoolEvent::Loaded { thread, generation },
        );
        if let Some((pid, tid)) = event_ring_identity {
            carrick_kernel::event_ring::rec_hvpatch_executor_load(
                pid,
                tid,
                executor_id.raw_for_probe(),
            );
        }
        probe_executor_lifecycle(
            executor_id,
            crate::probes::HvpatchExecutorLifecyclePhase::Load,
            Some(thread),
            Some(generation),
            asid_generation,
        );
        if let Some(task) = kernel_task.as_ref() {
            if task.mark_first_run() {
                scheduler
                    .kernel()
                    .auditors()
                    .child_first_run(task.key(), executor_id, guest_cpu);
            }
        }

        enum SettlementAuthority {
            Live,
            PredecessorConsumed(carrick_kernel::kernel::objects::ExecConsumedPredecessorAuthority),
        }

        let mut pending_exec_retirement = None;
        let mut pending_exec_cleanup = false;
        let mut first_guest_entry = true;
        // Clear any unconsumed signal-transition slice refresh left by an
        // earlier residency on this slot before entering the new thread.
        if let Some((slot, zone)) = backend.zone_slot().zip(carrick_kernel::el1_zone::zone()) {
            let _ = zone.take_host_slice_refresh(slot);
        }
        let (exit, settlement_authority) = 'quantum: loop {
            // A remote mask change may land after the queue claim, including
            // during backend load. Do not enter that excluded residency even
            // once. Subsequent mid-EL1 exits still resume their owned operation;
            // ordinary boundaries below discharge later migration requests.
            if first_guest_entry && !running.thread().affinity().is_allowed(guest_cpu) {
                break 'quantum (ExecutorExit::Preempted, SettlementAuthority::Live);
            }
            first_guest_entry = false;
            let lease = running.take_lease();
            #[cfg(test)]
            let publish_test_descendant = |child, child_generation| {
                let parent = submission_authority.as_ref().ok_or_else(|| {
                    TrapError::Hypervisor(
                        "test descendant publication has no resolver authority".to_owned(),
                    )
                })?;
                resolver.publish_test_descendant(scheduler, parent, child, child_generation)
            };
            let mut submission = ExecutorSubmissionContext {
                registration: Some(registration),
                scheduler,
                #[cfg(test)]
                publish_test_descendant: &publish_test_descendant,
                current: submission_authority.as_ref(),
                authority: ExecutionLeaseAuthoritySlot::from(Some(lease)),
                exec_replacement: None,
            };
            let attempted =
                catch_unwind(AssertUnwindSafe(|| -> Result<ExecutorExit, TrapError> {
                    match backend.run_until_boundary(&kick.need_resched, &mut submission)? {
                        ExecutorExit::DeferEntry(wait) => {
                            let wake = kick.publish_entry_wait(pool::EntryWaitVenue::Loaded);
                            if !kick.is_shutdown_interrupted() {
                                let capacity = submission.begin_host_wait()?;
                                if !wait.enroll(&wake.notify) && !kick.is_shutdown_interrupted() {
                                    wake.wait();
                                }
                                drop(capacity);
                            }
                            Ok(ExecutorExit::ResumeEl1)
                        }
                        exit => Ok(exit),
                    }
                }));
            let exec_replacement = submission.exec_replacement.take();
            let authority = match submission.take_execution_authority() {
                Ok(authority) => authority,
                Err(error) => {
                    let death_error = death.publish(error.to_string());
                    let settlement = fail_running_and_retire::<F::TaskBinding, _>(
                        resolver.as_ref(),
                        scheduler,
                        running,
                        ExecutionFailure::SnapshotRestoreFailed,
                        receipts,
                    );
                    return Err(with_settlement_error(death_error, settlement));
                }
            };
            let (settlement_auth, is_consumed) = match authority {
                TakenExecutionAuthority::Live(lease) => {
                    if let Some(replacement) = exec_replacement {
                        let successor_generation = lease.generation();
                        let (replacement_record, retired_mm) = retarget_exec_replacement(
                            scheduler,
                            resolver.as_ref(),
                            backend,
                            &mut running,
                            ExecRetargetPredecessor {
                                binding: &binding,
                                thread,
                                generation,
                                authority: submission_authority.take(),
                            },
                            replacement,
                            lease,
                        );
                        binding = replacement_record.binding;
                        pending_exec_retirement = retired_mm;
                        pending_exec_cleanup = true;
                        submission_authority = replacement_record.authority;
                        thread = running.thread_key();
                        generation = successor_generation;
                        asid_generation = binding.load_identity().asid_generation;
                    } else if let Err((error, lease)) = running.restore_lease(lease) {
                        let death_error = death.publish(error.to_string());
                        let settlement = fail_running_and_retire::<F::TaskBinding, _>(
                            resolver.as_ref(),
                            scheduler,
                            running,
                            ExecutionFailure::SnapshotRestoreFailed,
                            receipts,
                        );
                        drop(lease);
                        return Err(with_settlement_error(death_error, settlement));
                    }
                    (SettlementAuthority::Live, false)
                }
                TakenExecutionAuthority::PredecessorConsumed(consumed) => {
                    if exec_replacement.is_some() {
                        let death_error = death.publish("quantum returned both an exec replacement and consumed predecessor authority".to_owned());
                        let settlement = fail_running_and_retire::<F::TaskBinding, _>(
                            resolver.as_ref(),
                            scheduler,
                            running,
                            ExecutionFailure::SnapshotRestoreFailed,
                            receipts,
                        );
                        return Err(with_settlement_error(death_error, settlement));
                    }
                    if consumed.thread_key() != running.thread_key()
                        || consumed.generation() != running.generation()
                        || consumed.executor() != running.executor()
                        || consumed.executor_epoch() != running.executor_epoch()
                    {
                        let death_error = death.publish(
                            "consumed predecessor authority does not match running thread"
                                .to_owned(),
                        );
                        let settlement = fail_running_and_retire::<F::TaskBinding, _>(
                            resolver.as_ref(),
                            scheduler,
                            running,
                            ExecutionFailure::SnapshotRestoreFailed,
                            receipts,
                        );
                        return Err(with_settlement_error(death_error, settlement));
                    }
                    (SettlementAuthority::PredecessorConsumed(consumed), true)
                }
            };
            let cpu = backend.take_cpu_receipt();
            running.thread().charge_user_ns(cpu.user_ns);
            running.thread().charge_system_ns(cpu.system_ns);
            let exit = match attempted {
                Ok(Ok(exit)) => exit,
                Ok(Err(error)) => {
                    let death_error = death.publish(error.to_string());
                    let settlement = match settlement_auth {
                        SettlementAuthority::Live => fail_running_and_retire::<F::TaskBinding, _>(
                            resolver.as_ref(),
                            scheduler,
                            running,
                            ExecutionFailure::SnapshotRestoreFailed,
                            receipts,
                        ),
                        SettlementAuthority::PredecessorConsumed(consumed) => {
                            settle_consumed_predecessor_and_retire::<F::TaskBinding, _>(
                                resolver.as_ref(),
                                scheduler,
                                running,
                                consumed,
                                receipts,
                            )
                        }
                    };
                    return Err(with_settlement_error(death_error, settlement));
                }
                Err(_) => {
                    let death_error = death.publish(
                        "backend run panicked after publishing its exact CPU receipt".to_owned(),
                    );
                    let settlement = match settlement_auth {
                        SettlementAuthority::Live => fail_running_and_retire::<F::TaskBinding, _>(
                            resolver.as_ref(),
                            scheduler,
                            running,
                            ExecutionFailure::SnapshotRestoreFailed,
                            receipts,
                        ),
                        SettlementAuthority::PredecessorConsumed(consumed) => {
                            settle_consumed_predecessor_and_retire::<F::TaskBinding, _>(
                                resolver.as_ref(),
                                scheduler,
                                running,
                                consumed,
                                receipts,
                            )
                        }
                    };
                    return Err(with_settlement_error(death_error, settlement));
                }
            };
            // EL1 is mid-operation on this vCPU: re-enter it now. Neither a
            // syscall boundary nor a preemption point.
            if !is_consumed && matches!(exit, ExecutorExit::ResumeEl1) {
                continue 'quantum;
            }
            // If EL1 just completed caught-signal delivery or `rt_sigreturn`
            // (`refresh_started_slice`) on a host-fairness-owned slot and a
            // pure-`FAIRNESS` kick bounced the return boundary before EL0
            // retired an instruction, re-anchor the residency's fairness slice
            // (bounded per residency) and re-enter EL0 (#4142).
            //
            // Caught-signal delivery (`el0_signal_hook_entry`) surfaces as
            // `ExecutorExit::Preempted`, while `rt_sigreturn`
            // (`FamilyCompletion::FrameRestored` with `PENDING_HOST_KICK_BIT`)
            // exits through `Action::ServedWithWork` -> `ExecutorExit::Syscall`
            // and reaches `scheduler.should_preempt(&running)`. Handle both
            // through one refresh check while still consuming the bit on every
            // non-preempted ordinary syscall so it never leaks.
            if !is_consumed
                && matches!(exit, ExecutorExit::Preempted)
                && !carrick_hal::vcpu_run::current_shutdown_requested()
                && backend
                    .zone_slot()
                    .zip(carrick_kernel::el1_zone::zone())
                    .is_some_and(|(slot, zone)| zone.take_host_slice_refresh(slot))
                && scheduler.refresh_fairness_slice_for_signal(&running, &kick.need_resched)
            {
                continue 'quantum;
            }
            if !is_consumed && matches!(exit, ExecutorExit::Syscall) {
                let slice_refresh = backend
                    .zone_slot()
                    .zip(carrick_kernel::el1_zone::zone())
                    .is_some_and(|(slot, zone)| zone.take_host_slice_refresh(slot));
                scheduler.note_syscall_boundary(&running);
                receipts.record(
                    executor_id,
                    ExecutorPoolEvent::OrdinarySyscall { thread, generation },
                );
                if scheduler.should_preempt(&running) {
                    if !carrick_hal::vcpu_run::current_shutdown_requested()
                        && slice_refresh
                        && scheduler.refresh_fairness_slice_for_signal(&running, &kick.need_resched)
                    {
                        continue 'quantum;
                    }
                    break 'quantum (ExecutorExit::Preempted, settlement_auth);
                }
                continue 'quantum;
            }
            break 'quantum (exit, settlement_auth);
        };
        // The residency is over: commit the system CPU this host thread burned
        // servicing the loaded logical thread before anything downstream can
        // observe that thread's accounting. A thread that exited here is about
        // to be retired and folded into its task's ledger, and its parent's
        // `wait4` rusage must not miss the residency that ran it.
        carrick_kernel::kernel::close_system_charge_window();
        let post_run_event_identity = running.thread().task().as_ref().and_then(|task| {
            process_leader_event_identity(task.key().id.raw(), running.thread_key().tid.raw())
        });
        if let Some((pid, tid)) = post_run_event_identity {
            carrick_kernel::event_ring::rec_hvpatch_executor_boundary(
                pid,
                tid,
                executor_boundary_event_code(&exit),
            );
        }
        if matches!(exit, ExecutorExit::InvalidState) {
            let death_error = death.publish("backend returned invalid executor state".to_owned());
            let settlement = match settlement_authority {
                SettlementAuthority::Live => fail_running_and_retire::<F::TaskBinding, _>(
                    resolver.as_ref(),
                    scheduler,
                    running,
                    ExecutionFailure::SnapshotRestoreFailed,
                    receipts,
                ),
                SettlementAuthority::PredecessorConsumed(consumed) => {
                    settle_consumed_predecessor_and_retire::<F::TaskBinding, _>(
                        resolver.as_ref(),
                        scheduler,
                        running,
                        consumed,
                        receipts,
                    )
                }
            };
            return Err(with_settlement_error(death_error, settlement));
        }
        match settlement_authority {
            SettlementAuthority::Live => {
                if let Err(error) = scheduler.begin_switch_out(&running) {
                    let death_error = death.publish(error.to_string());
                    let settlement = fail_running_and_retire::<F::TaskBinding, _>(
                        resolver.as_ref(),
                        scheduler,
                        running,
                        ExecutionFailure::SnapshotSaveFailed,
                        receipts,
                    );
                    return Err(with_settlement_error(death_error, settlement));
                }
                let lease = running.take_lease();
                let saved = match backend.save(lease) {
                    Ok(saved) => saved,
                    Err(error) => {
                        let (source, lease) = error.into_parts();
                        if let Err((restore_error, lease)) =
                            scheduler.restore_saved_lease(&mut running, lease)
                        {
                            let death_error = death.publish(format!(
                                "{source}; lease restore failed: {restore_error}"
                            ));
                            let settlement = fail_running_and_retire::<F::TaskBinding, _>(
                                resolver.as_ref(),
                                scheduler,
                                running,
                                ExecutionFailure::SnapshotSaveFailed,
                                receipts,
                            );
                            drop(lease);
                            return Err(with_settlement_error(death_error, settlement));
                        }
                        let death_error = death.publish(source.to_string());
                        let settlement = fail_running_and_retire::<F::TaskBinding, _>(
                            resolver.as_ref(),
                            scheduler,
                            running,
                            ExecutionFailure::SnapshotSaveFailed,
                            receipts,
                        );
                        return Err(with_settlement_error(death_error, settlement));
                    }
                };
                receipts.record(executor_id, ExecutorPoolEvent::Saved { thread, generation });
                probe_executor_lifecycle(
                    executor_id,
                    crate::probes::HvpatchExecutorLifecyclePhase::Save,
                    Some(thread),
                    Some(generation),
                    asid_generation,
                );
                if let Err((error, lease)) =
                    scheduler.restore_saved_lease(&mut running, saved.into_lease())
                {
                    let death_error = death.publish(error.to_string());
                    let settlement = fail_running_and_retire::<F::TaskBinding, _>(
                        resolver.as_ref(),
                        scheduler,
                        running,
                        ExecutionFailure::SnapshotRestoreFailed,
                        receipts,
                    );
                    drop(lease);
                    return Err(with_settlement_error(death_error, settlement));
                }
            }
            SettlementAuthority::PredecessorConsumed(_) => {
                if let Err(error) = backend.detach_loaded_task() {
                    let SettlementAuthority::PredecessorConsumed(consumed) = settlement_authority
                    else {
                        unreachable!()
                    };
                    let death_error = death.publish(error.to_string());
                    let settlement = settle_consumed_predecessor_and_retire::<F::TaskBinding, _>(
                        resolver.as_ref(),
                        scheduler,
                        running,
                        consumed,
                        receipts,
                    );
                    return Err(with_settlement_error(death_error, settlement));
                }
            }
        }
        if let Err(error) = boundary.audit_runtime(backend) {
            let death_error = death.publish(error.to_string());
            let settlement = match settlement_authority {
                SettlementAuthority::Live => fail_running_and_retire::<F::TaskBinding, _>(
                    resolver.as_ref(),
                    scheduler,
                    running,
                    ExecutionFailure::SnapshotRestoreFailed,
                    receipts,
                ),
                SettlementAuthority::PredecessorConsumed(consumed) => {
                    settle_consumed_predecessor_and_retire::<F::TaskBinding, _>(
                        resolver.as_ref(),
                        scheduler,
                        running,
                        consumed,
                        receipts,
                    )
                }
            };
            return Err(with_settlement_error(death_error, settlement));
        }
        if let Err(error) = audit_backend_hardware(backend, kick) {
            let death_error = death.publish(error.to_string());
            let settlement = match settlement_authority {
                SettlementAuthority::Live => fail_running_and_retire::<F::TaskBinding, _>(
                    resolver.as_ref(),
                    scheduler,
                    running,
                    ExecutionFailure::SnapshotRestoreFailed,
                    receipts,
                ),
                SettlementAuthority::PredecessorConsumed(consumed) => {
                    settle_consumed_predecessor_and_retire::<F::TaskBinding, _>(
                        resolver.as_ref(),
                        scheduler,
                        running,
                        consumed,
                        receipts,
                    )
                }
            };
            return Err(with_settlement_error(death_error, settlement));
        }
        let terminal_retirement = binding.take_address_space_retirement();
        if terminal_retirement.is_some()
            || pending_exec_retirement.is_some()
            || pending_exec_cleanup
        {
            // The backend is saved/detached and both boundary audits passed. Return
            // a borrowed P before retirement can wait for another owner's ASID ack;
            // that owner may itself be returning from the host wait that lent us P.
            let consumed = match &settlement_authority {
                SettlementAuthority::Live => None,
                SettlementAuthority::PredecessorConsumed(consumed) => Some(consumed),
            };
            if let Err(error) = scheduler.release_saved_host_wait_slot(&running, consumed) {
                let death_error = death.publish(error.to_string());
                let settlement = match settlement_authority {
                    SettlementAuthority::Live => fail_running_and_retire::<F::TaskBinding, _>(
                        resolver.as_ref(),
                        scheduler,
                        running,
                        ExecutionFailure::SnapshotRestoreFailed,
                        receipts,
                    ),
                    SettlementAuthority::PredecessorConsumed(consumed) => {
                        settle_consumed_predecessor_and_retire::<F::TaskBinding, _>(
                            resolver.as_ref(),
                            scheduler,
                            running,
                            consumed,
                            receipts,
                        )
                    }
                };
                return Err(with_settlement_error(death_error, settlement));
            }
        }
        if terminal_retirement.is_some() && pending_exec_cleanup {
            carrick_fatal!(
                "hvpatch::mm_retirement",
                "conflicting address space retirement state encountered during exec cleanup: executor_id={:?}",
                executor_id
            );
        }
        let residency_release = if terminal_retirement.is_some() {
            backend.retire_terminal_resident_task(running.thread_key())
        } else if pending_exec_retirement.is_some() || pending_exec_cleanup {
            backend.flush_resident_task()
        } else {
            Ok(())
        };
        if let Err(error) = residency_release {
            let death_error = death.publish(format!(
                "release resident root before table retirement: {error}"
            ));
            let settlement = match settlement_authority {
                SettlementAuthority::Live => fail_running_and_retire::<F::TaskBinding, _>(
                    resolver.as_ref(),
                    scheduler,
                    running,
                    ExecutionFailure::SnapshotRestoreFailed,
                    receipts,
                ),
                SettlementAuthority::PredecessorConsumed(consumed) => {
                    settle_consumed_predecessor_and_retire::<F::TaskBinding, _>(
                        resolver.as_ref(),
                        scheduler,
                        running,
                        consumed,
                        receipts,
                    )
                }
            };
            return Err(with_settlement_error(death_error, settlement));
        }
        let exec_cleanup_ran = pending_exec_retirement.is_some() || pending_exec_cleanup;
        if let Some(mut retirement) = pending_exec_retirement.take() {
            match control.invalidate_after_exec(
                &retirement,
                executor_id,
                backend,
                boundary,
                receipts,
            ) {
                Ok(()) => {}
                Err(error) => {
                    let death_error =
                        death.publish(format!("exec predecessor ASID retirement failed: {error}"));
                    let settlement = match settlement_authority {
                        SettlementAuthority::Live => fail_running_and_retire::<F::TaskBinding, _>(
                            resolver.as_ref(),
                            scheduler,
                            running,
                            ExecutionFailure::SnapshotRestoreFailed,
                            receipts,
                        ),
                        SettlementAuthority::PredecessorConsumed(consumed) => {
                            settle_consumed_predecessor_and_retire::<F::TaskBinding, _>(
                                resolver.as_ref(),
                                scheduler,
                                running,
                                consumed,
                                receipts,
                            )
                        }
                    };
                    return Err(with_settlement_error(death_error, settlement));
                }
            }
            let root_ticket = match retirement.take_root_retirement_ticket() {
                Ok(ticket) => ticket,
                Err(error) => {
                    let death_error = death.publish(format!(
                        "exec predecessor root retirement ticket failed: {error}"
                    ));
                    let settlement = match settlement_authority {
                        SettlementAuthority::Live => fail_running_and_retire::<F::TaskBinding, _>(
                            resolver.as_ref(),
                            scheduler,
                            running,
                            ExecutionFailure::SnapshotRestoreFailed,
                            receipts,
                        ),
                        SettlementAuthority::PredecessorConsumed(consumed) => {
                            settle_consumed_predecessor_and_retire::<F::TaskBinding, _>(
                                resolver.as_ref(),
                                scheduler,
                                running,
                                consumed,
                                receipts,
                            )
                        }
                    };
                    return Err(with_settlement_error(death_error, settlement));
                }
            };
            // The exec syscall already released the predecessor's frames (a
            // failed release there killed the process); its tables and root
            // retire here. Only then are its retired root's returns settled.
            let cleanup = binding.retire_detached_exec_predecessor(root_ticket);
            retirement.settle_retired_returns(cleanup.is_ok());
            let root_receipt = match cleanup {
                Ok(receipt) => receipt,
                Err(error) => {
                    let death_error =
                        death.publish(format!("exec detached predecessor cleanup failed: {error}"));
                    let settlement = match settlement_authority {
                        SettlementAuthority::Live => fail_running_and_retire::<F::TaskBinding, _>(
                            resolver.as_ref(),
                            scheduler,
                            running,
                            ExecutionFailure::SnapshotRestoreFailed,
                            receipts,
                        ),
                        SettlementAuthority::PredecessorConsumed(consumed) => {
                            settle_consumed_predecessor_and_retire::<F::TaskBinding, _>(
                                resolver.as_ref(),
                                scheduler,
                                running,
                                consumed,
                                receipts,
                            )
                        }
                    };
                    return Err(with_settlement_error(death_error, settlement));
                }
            };
            if let Err(error) = retirement.complete(root_receipt) {
                let death_error = death.publish(format!(
                    "exec predecessor ASID/root release failed: {error}"
                ));
                let settlement = match settlement_authority {
                    SettlementAuthority::Live => fail_running_and_retire::<F::TaskBinding, _>(
                        resolver.as_ref(),
                        scheduler,
                        running,
                        ExecutionFailure::SnapshotRestoreFailed,
                        receipts,
                    ),
                    SettlementAuthority::PredecessorConsumed(consumed) => {
                        settle_consumed_predecessor_and_retire::<F::TaskBinding, _>(
                            resolver.as_ref(),
                            scheduler,
                            running,
                            consumed,
                            receipts,
                        )
                    }
                };
                return Err(with_settlement_error(death_error, settlement));
            }
            pending_exec_cleanup = false;
        }
        if pending_exec_cleanup {
            match binding.retire_detached_exec_predecessor(None) {
                Ok(None) => {}
                Ok(Some(_)) => {
                    carrick_fatal!(
                        "vcpu_loop::executor_boundary",
                        "kick handle remains bound after settlement transaction: executor_id={:?}",
                        executor_id
                    );
                }
                Err(error) => {
                    let death_error = death.publish(format!(
                        "shared-MM exec detached predecessor cleanup failed: {error}"
                    ));
                    let settlement = match settlement_authority {
                        SettlementAuthority::Live => fail_running_and_retire::<F::TaskBinding, _>(
                            resolver.as_ref(),
                            scheduler,
                            running,
                            ExecutionFailure::SnapshotRestoreFailed,
                            receipts,
                        ),
                        SettlementAuthority::PredecessorConsumed(consumed) => {
                            settle_consumed_predecessor_and_retire::<F::TaskBinding, _>(
                                resolver.as_ref(),
                                scheduler,
                                running,
                                consumed,
                                receipts,
                            )
                        }
                    };
                    return Err(with_settlement_error(death_error, settlement));
                }
            }
        }
        if exec_cleanup_ran {
            // Exec cleanup may drop the last foreign-MM registration after the
            // post-save audit above. Run the named idle maintenance boundary
            // now, while no topology guard or task binding is loaded, so an
            // all-idle executor pool cannot strand its retry request forever.
            if let Err(error) = boundary.audit_runtime(backend) {
                let death_error =
                    death.publish(format!("post-exec-cleanup executor audit failed: {error}"));
                let settlement = match settlement_authority {
                    SettlementAuthority::Live => fail_running_and_retire::<F::TaskBinding, _>(
                        resolver.as_ref(),
                        scheduler,
                        running,
                        ExecutionFailure::SnapshotRestoreFailed,
                        receipts,
                    ),
                    SettlementAuthority::PredecessorConsumed(consumed) => {
                        settle_consumed_predecessor_and_retire::<F::TaskBinding, _>(
                            resolver.as_ref(),
                            scheduler,
                            running,
                            consumed,
                            receipts,
                        )
                    }
                };
                return Err(with_settlement_error(death_error, settlement));
            }
        }
        if let Some(mut retirement) = terminal_retirement {
            tracing::debug!(
                pid = retirement.guest_pid(),
                tid = ?retirement.guest_tid(),
                "terminal address space retirement",
            );
            if let Some(stage1) = retirement.retirement() {
                match control.invalidate_after_exec(
                    stage1,
                    executor_id,
                    backend,
                    boundary,
                    receipts,
                ) {
                    Ok(()) => {}
                    Err(error) => {
                        tracing::error!(
                            executor = ?executor_id,
                            %error,
                            "terminal ASID invalidation failed before detached address-space cleanup"
                        );
                        let death_error =
                            death.publish(format!("terminal ASID retirement failed: {error}"));
                        let settlement = match settlement_authority {
                            SettlementAuthority::Live => {
                                fail_running_and_retire::<F::TaskBinding, _>(
                                    resolver.as_ref(),
                                    scheduler,
                                    running,
                                    ExecutionFailure::SnapshotRestoreFailed,
                                    receipts,
                                )
                            }
                            SettlementAuthority::PredecessorConsumed(consumed) => {
                                settle_consumed_predecessor_and_retire::<F::TaskBinding, _>(
                                    resolver.as_ref(),
                                    scheduler,
                                    running,
                                    consumed,
                                    receipts,
                                )
                            }
                        };
                        return Err(with_settlement_error(death_error, settlement));
                    }
                }
            }
            let root_ticket = match retirement.take_root_retirement_ticket() {
                Ok(ticket) => ticket,
                Err(error) => {
                    let death_error =
                        death.publish(format!("terminal root retirement ticket failed: {error}"));
                    let settlement = match settlement_authority {
                        SettlementAuthority::Live => fail_running_and_retire::<F::TaskBinding, _>(
                            resolver.as_ref(),
                            scheduler,
                            running,
                            ExecutionFailure::SnapshotRestoreFailed,
                            receipts,
                        ),
                        SettlementAuthority::PredecessorConsumed(consumed) => {
                            settle_consumed_predecessor_and_retire::<F::TaskBinding, _>(
                                resolver.as_ref(),
                                scheduler,
                                running,
                                consumed,
                                receipts,
                            )
                        }
                    };
                    return Err(with_settlement_error(death_error, settlement));
                }
            };
            let cleanup = if retirement.retirement().is_some() {
                binding.retire_detached_address_space(root_ticket)
            } else {
                binding.retire_detached_shared_mm_edge().map(|()| None)
            };
            // The detached cleanup released the MM's frames: only then are
            // its retired root's owed returns settled.
            if let Some(stage1) = retirement.retirement() {
                stage1.settle_retired_returns(cleanup.is_ok());
            }
            let root_receipt = match cleanup {
                Ok(receipt) => receipt,
                Err(error) => {
                    let death_error = death.publish(format!(
                        "terminal detached address-space cleanup failed: {error}"
                    ));
                    let settlement = match settlement_authority {
                        SettlementAuthority::Live => fail_running_and_retire::<F::TaskBinding, _>(
                            resolver.as_ref(),
                            scheduler,
                            running,
                            ExecutionFailure::SnapshotRestoreFailed,
                            receipts,
                        ),
                        SettlementAuthority::PredecessorConsumed(consumed) => {
                            settle_consumed_predecessor_and_retire::<F::TaskBinding, _>(
                                resolver.as_ref(),
                                scheduler,
                                running,
                                consumed,
                                receipts,
                            )
                        }
                    };
                    return Err(with_settlement_error(death_error, settlement));
                }
            };
            if let Err(error) = retirement.complete(root_receipt) {
                let death_error =
                    death.publish(format!("terminal ASID/root release failed: {error}"));
                let settlement = match settlement_authority {
                    SettlementAuthority::Live => fail_running_and_retire::<F::TaskBinding, _>(
                        resolver.as_ref(),
                        scheduler,
                        running,
                        ExecutionFailure::SnapshotRestoreFailed,
                        receipts,
                    ),
                    SettlementAuthority::PredecessorConsumed(consumed) => {
                        settle_consumed_predecessor_and_retire::<F::TaskBinding, _>(
                            resolver.as_ref(),
                            scheduler,
                            running,
                            consumed,
                            receipts,
                        )
                    }
                };
                return Err(with_settlement_error(death_error, settlement));
            }
            // `retirement.complete()` can drop the terminal registration while
            // the topology guard is held. Backend maintenance is forbidden in
            // Drop and under that guard, so service its custody-local request
            // immediately after releasing topology authority.
            if let Err(error) = boundary.audit_runtime(backend) {
                let death_error = death.publish(format!(
                    "post-terminal-cleanup executor audit failed: {error}"
                ));
                let settlement = match settlement_authority {
                    SettlementAuthority::Live => fail_running_and_retire::<F::TaskBinding, _>(
                        resolver.as_ref(),
                        scheduler,
                        running,
                        ExecutionFailure::SnapshotRestoreFailed,
                        receipts,
                    ),
                    SettlementAuthority::PredecessorConsumed(consumed) => {
                        settle_consumed_predecessor_and_retire::<F::TaskBinding, _>(
                            resolver.as_ref(),
                            scheduler,
                            running,
                            consumed,
                            receipts,
                        )
                    }
                };
                return Err(with_settlement_error(death_error, settlement));
            }
        }
        if let Some(authority) = submission_authority.take() {
            if let Err(authority) = resolver.restore_submission_authority(authority) {
                drop(authority);
                let death_error = death.publish(
                    "combined task resolver rejected worker-held authority restoration".to_owned(),
                );
                let settlement = match settlement_authority {
                    SettlementAuthority::Live => fail_running_and_retire::<F::TaskBinding, _>(
                        resolver.as_ref(),
                        scheduler,
                        running,
                        ExecutionFailure::SnapshotRestoreFailed,
                        receipts,
                    ),
                    SettlementAuthority::PredecessorConsumed(consumed) => {
                        settle_consumed_predecessor_and_retire::<F::TaskBinding, _>(
                            resolver.as_ref(),
                            scheduler,
                            running,
                            consumed,
                            receipts,
                        )
                    }
                };
                return Err(with_settlement_error(death_error, settlement));
            }
        }
        let settlement_thread = Arc::clone(running.thread());
        // A settlement whose target was reaped in flight leaves this thread
        // with no successor and no other publisher, so its process job is
        // published HERE. Recorded by the arms below and acted on once, after
        // the settlement succeeds.
        let mut reaped_settlement = false;
        let settlement = match settlement_authority {
            SettlementAuthority::PredecessorConsumed(consumed) => {
                drop(submission_authority);
                let settled = scheduler
                    .settle_exec_consumed_exited(running, consumed)
                    .map(|()| ExecutorPoolEvent::SettledExited { thread, generation });
                if settled.is_ok() {
                    resolver.retire(thread, generation);
                }
                settled
            }
            SettlementAuthority::Live => match exit {
                ExecutorExit::Blocked(reason) => {
                    drop(submission_authority);
                    scheduler
                        .settle_blocked(running, reason)
                        .map(|disposition| {
                            reaped_settlement = disposition == SettlementDisposition::TargetReaped;
                            ExecutorPoolEvent::SettledBlocked { thread, generation }
                        })
                }
                ExecutorExit::BlockedContinuation {
                    continuation,
                    vfork_activation,
                } => {
                    let registration = control.wait_service.prepare_registration(&continuation);
                    drop(submission_authority);
                    // A vfork child is the parent's wake source. Its prepared
                    // activation runs only after the parent's seat handoff and
                    // enrolment succeed; when either refuses, the scheduler
                    // drops it unrun and that drop releases the child's job
                    // reservation before the child is ever published.
                    let activate = move |_enrolled| match vfork_activation {
                        Some(activation) => activation
                            .activate()
                            .map_err(|error| death.publish(error.to_string())),
                        None => Ok(()),
                    };
                    match scheduler.settle_blocked_continuation_then(
                        running,
                        *continuation,
                        registration,
                        activate,
                    ) {
                        Ok(disposition) => {
                            reaped_settlement = disposition == SettlementDisposition::TargetReaped;
                            Ok(ExecutorPoolEvent::SettledBlocked { thread, generation })
                        }
                        Err(BlockedHandoffError::Scheduler(error)) => Err(error),
                        Err(BlockedHandoffError::AfterEnrol(death_error)) => {
                            // The scheduler failed the parked parent exactly
                            // once (cancelling its registration); its job
                            // result publishes behind the death verdict.
                            resolver.retire(thread, generation);
                            binding.after_executor_failure_settlement(format!(
                                "{:?}: {death_error}",
                                ExecutionFailure::SnapshotRestoreFailed
                            ));
                            receipts.record(
                                executor_id,
                                ExecutorPoolEvent::Failed { thread, generation },
                            );
                            return Err(death_error);
                        }
                    }
                }
                ExecutorExit::Preempted
                    if kick.is_shutdown_interrupted()
                        // A consumed fairness preemption still drains normally.
                        // The sticky entry latch must not depend on this receipt.
                        && kick.need_resched.load(std::sync::atomic::Ordering::Acquire)
                        && running.thread().affinity().is_allowed(guest_cpu) =>
                {
                    drop(submission_authority);
                    scheduler
                        .settle_blocked(running, BlockedReason::HostWait)
                        .map(|disposition| {
                            reaped_settlement = disposition == SettlementDisposition::TargetReaped;
                            ExecutorPoolEvent::SettledBlocked { thread, generation }
                        })
                }
                ExecutorExit::Yielded | ExecutorExit::Preempted => {
                    let disposition = scheduler
                        .settle_runnable_successor(running)
                        .map_err(|error| error.to_string())?;
                    reaped_settlement = disposition == SettlementDisposition::TargetReaped;
                    Ok(ExecutorPoolEvent::SettledRunnable { thread, generation })
                }
                ExecutorExit::Quiesced => {
                    drop(submission_authority);
                    scheduler
                        .settle_blocked(running, BlockedReason::HostWait)
                        .map(|disposition| {
                            reaped_settlement = disposition == SettlementDisposition::TargetReaped;
                            ExecutorPoolEvent::SettledBlocked { thread, generation }
                        })
                }
                ExecutorExit::Exited => {
                    drop(submission_authority);
                    let settled = scheduler
                        .settle_exited(running)
                        .map(|()| ExecutorPoolEvent::SettledExited { thread, generation });
                    if settled.is_ok() {
                        resolver.retire(thread, generation);
                    }
                    settled
                }
                ExecutorExit::Syscall
                | ExecutorExit::ResumeEl1
                | ExecutorExit::DeferEntry(_)
                | ExecutorExit::InvalidState => {
                    unreachable!()
                }
            },
        };
        // A guest `sched_yield` (or a preemption tick) requeued this task at
        // the TAIL of its own guest CPU, which is the fairness mechanism; the
        // executor then loops and claims whatever is now at the head. Any
        // OTHER boundary is not a fairness event, and yielding the host core
        // there hands it to any equal-priority competitor on the machine —
        // measured as a 1.3x wall and 1.3x CPU-seconds penalty for a
        // single-threaded row under three default-QoS hogs. Fairness between
        // guest CPUs is the run queue and the tick, never `sched_yield`.
        let yielded_or_preempted =
            matches!(settlement, Ok(ExecutorPoolEvent::SettledRunnable { .. }));
        match settlement {
            Ok(event) => {
                if reaped_settlement {
                    // The kernel graph says this thread is terminal: it will
                    // never be claimed again, so the job it owns publishes now
                    // or never. Round 4 withheld the successor AND the result,
                    // and `go_types` then wedged with the guest already at
                    // PASS, eighteen executors parked in `take_row` and main
                    // in `wait_process_jobs`.
                    // The binding record itself was already retired by
                    // `SchedulerGenerationObserver::retire_reaped`, which owns
                    // that half; what was missing is the RESULT.
                    binding.after_reaped_settlement();
                }
                if let Some((pid, tid)) = post_run_event_identity {
                    carrick_kernel::event_ring::rec_hvpatch_executor_settlement(
                        pid,
                        tid,
                        thread_settlement_event_code(settlement_thread.execution_state()),
                    );
                }
                if matches!(event, ExecutorPoolEvent::SettledExited { .. }) {
                    binding.after_terminal_settlement();
                    notify_exit_settled(scheduler, settlement_thread.task_key());
                }
                receipts.record(executor_id, event);
                probe_executor_lifecycle(
                    executor_id,
                    crate::probes::HvpatchExecutorLifecyclePhase::Switch,
                    Some(thread),
                    Some(generation),
                    asid_generation,
                );
            }
            Err(error) => return Err(error.to_string()),
        }
        // All fallible owner/backend checks ran while `running` still carried
        // the predecessor claim. Settlement then unbound the exact kick in the
        // same scheduler transaction. A bound kick here is an internal
        // invariant violation after successor publication; fail-stop instead
        // of retrospectively failing a predecessor that no longer exists.
        if kick.current_binding().is_some() {
            carrick_fatal!(
                "vcpu_loop::executor_boundary",
                "executor kick remains bound after terminal settlement: executor_id={:?}",
                executor_id
            );
        }
        receipts.record(executor_id, ExecutorPoolEvent::AuditPassed);
        if yielded_or_preempted {
            std::thread::yield_now();
        }
    }
}

enum NextError {
    Queue(carrick_kernel::kernel::RunQueueError),
    Fatal(String),
    CarrierClosing,
}

impl NextError {
    fn from_idle_error(error: TrapError) -> Self {
        match error {
            TrapError::CarrierClosing => Self::CarrierClosing,
            other => Self::Fatal(other.to_string()),
        }
    }
}

impl From<carrick_kernel::kernel::RunQueueError> for NextError {
    fn from(error: carrick_kernel::kernel::RunQueueError) -> Self {
        Self::Queue(error)
    }
}

fn adopt_born_record(
    scheduler: &Arc<Scheduler>,
    zone: &carrick_el1_abi::ZoneTables,
    custody: carrick_el1_abi::FirstEntryActivation,
) -> Result<bool, NextError> {
    let record = custody.record();
    let mut custody = Some(custody);
    // Single custody funnel (#4157): every early return or error path that did
    // not retire `custody` via `free_first_entry_activation` releases it back
    // to `Claim::FirstEntryHost` below so the record is never stranded in
    // `Claim::Activating`.
    let outcome = (|| -> Result<bool, NextError> {
        let Some(live) = zone.live(record) else {
            if let Some(remaining) = custody.take() {
                let _ = zone.release_first_entry_activation(remaining);
            }
            return Ok(false);
        };
        if live.identity().generation != 0 {
            return Ok(false);
        }
        // One owner per birth (#1100): `needs_host_first_entry` never hands a
        // native-owned birth to a host executor, so reaching here with one is a
        // broken invariant. Failing closed still releases `Claim::Activating`
        // through the funnel below.
        if live.has_native_execution_owner() {
            return Err(NextError::Fatal(format!(
                "native-owned birth reached host first-entry adoption: record={record:?}"
            )));
        }
        let Some(key) = carrick_kernel::el1_zone::thread_key_of(record) else {
            return Err(NextError::Fatal(format!(
                "host-owned birth has no host thread key: record={record:?}"
            )));
        };
        // The stopped executor owns this record's first-entry activation. A
        // birth EL1 ran in the ring and parked in a wait or owner continuation
        // starts with its call and resume disposition lowered through the one
        // shared ARM host-resume rule (#4099/#4157).
        let frame = {
            let active = custody
                .as_ref()
                .ok_or_else(|| NextError::Fatal("first-entry activation lost custody".into()))?;
            carrier::aarch64::FirstEntryContext::of_activation(zone, active)
                .map_err(NextError::Fatal)?
        };
        let mut retire = || {
            let custody = custody
                .take()
                .ok_or("first-entry retirement invoked twice")?;
            #[cfg(any(test, feature = "test-support"))]
            {
                use carrick_kernel::el1_zone::first_entry_test_control::{Event, emit};
                emit(Event::Adopted(record));
                emit(Event::BeforeRetire(record));
            }
            if !zone.free_first_entry_activation(custody) {
                return Err("first-entry activation lost exclusive record custody".into());
            }
            #[cfg(any(test, feature = "test-support"))]
            carrick_kernel::el1_zone::first_entry_test_control::emit(
                carrick_kernel::el1_zone::first_entry_test_control::Event::Retired(record),
            );
            #[cfg(any(test, feature = "test-support"))]
            carrick_kernel::el1_zone::first_entry_test_control::emit(
                carrick_kernel::el1_zone::first_entry_test_control::Event::ThreadRetired(key),
            );
            Ok(())
        };
        let adoption = scheduler
            .kernel()
            .adopt_born_thread_at_first_entry(key, frame.native(), &mut retire)
            .map_err(NextError::Fatal)?;
        if adoption == carrick_kernel::kernel::FirstEntryAdoption::Adopted {
            if custody.is_some() {
                return Err(NextError::Fatal(
                    "first-entry adoption omitted retirement".into(),
                ));
            }
            return Ok(true);
        }
        // No adoption consumed the record; the terminal owner may have cancelled it.
        if adoption == carrick_kernel::kernel::FirstEntryAdoption::NoHostThread
            && !live.is_cancelled()
        {
            return Err(NextError::Fatal(format!(
                "host-owned birth has no host thread: record={record:?} key={key:?}"
            )));
        }
        if custody.is_none() {
            return Err(NextError::Fatal(
                "unadopted first entry lost custody".into(),
            ));
        }
        Ok(false)
    })();
    if let Some(remaining) = custody {
        let released = zone.release_first_entry_activation(remaining);
        if outcome.is_ok() && !released {
            return Err(NextError::Fatal(
                "first-entry activation could not release custody".into(),
            ));
        }
    }
    outcome
}

/// The next thread this executor runs (EL1 plan 1d), or `None` to go round
/// the loop again (host work arrived, or a claim went stale).
///
/// Where the guest schedules threads, an executor is its vCPU's driver: it
/// claims the thread it took off its vCPU at the last exit, then a queued
/// thread EL1 sent it (a service record at the head of its run queue), then
/// any host run-queue row; with none, it waits in the guest's scheduler,
/// not on a host condvar, until its vCPU leaves for the host again.
/// Elsewhere it parks on the host run queue as before.
fn next_runnable<F: PersistentExecutor>(
    scheduler: &Arc<Scheduler>,
    backend: &mut F,
    registration: &carrick_kernel::kernel::ExecutorRegistration,
    kick: &WorkerKick,
) -> Result<Option<carrick_kernel::kernel::RunnableThread>, NextError> {
    let zone = backend
        .zone_slot()
        .and_then(|slot| Some((carrick_kernel::el1_zone::zone()?, slot)));
    // Consume the stopped slot's producer notification before a task load can
    // reset its retained terminal identity. A released record may have an
    // enrolled host waiter even though it no longer has a service-queue row.
    if let Some((_, slot)) = zone {
        let _ = carrick_kernel::el1_delegation::settle_el1_boundary(
            usize::from(slot.raw()),
            scheduler.kernel(),
        );
    }
    let Some((zone, slot)) = zone.filter(|_| carrick_kernel::el1_zone::schedules_in_guest()) else {
        // The hatch (or no guest scheduler): a thread taken off the vCPU at
        // the last exit goes back to its host continuation.
        if let Some(record) = crate::vcpu_loop::zone::take_pending_adoption() {
            scheduler.publish_zone_handback(record);
        }
        if let Some((_, slot)) = zone {
            carrick_kernel::el1_zone::drain_to_host(slot);
        } else if backend.has_physical_idle_lane() {
            // A backend with a physical in-guest idle lane uses the same
            // publish/recheck/kick handshake as the EL1-zone path below.
            let idle_wait = kick.enter_guest_idle(GuestIdleTarget::Physical);
            if let Err(error) = backend.arm_guest_idle() {
                return Err(NextError::Fatal(error.to_string()));
            }
            match scheduler.try_take(registration) {
                Ok(Some(running)) => {
                    backend.disarm_guest_idle();
                    return Ok(Some(running));
                }
                Ok(None) => {}
                Err(error) => {
                    backend.disarm_guest_idle();
                    return Err(error.into());
                }
            }
            if kick.is_shutdown_interrupted() {
                backend.disarm_guest_idle();
                drop(idle_wait);
                return Ok(Some(scheduler.take(registration)?));
            }
            let waited = backend.wait_in_guest();
            backend.disarm_guest_idle();
            drop(idle_wait);
            let waited = waited.map_err(NextError::from_idle_error)?;
            let waited = settle_owed_guest_idle(backend, kick, waited)?;
            // A ring-owned member running while this seat was idle may have
            // entered Closing (`page.exit_wait().is_some()`); wake every
            // host-blocked member so it can publish its retirement receipt
            // (#4118).
            crate::vcpu_loop::threads::wake_closing_tasks_on_idle_exit(scheduler)
                .map_err(|error| NextError::Fatal(error.to_string()))?;
            match waited {
                GuestIdleExit::DeferEntry(wait) => {
                    return wait_for_idle_admission(wait, kick, || {
                        Ok(match scheduler.try_take(registration)? {
                            Some(running) => ZoneProbe::Consumed(Some(running)),
                            None => ZoneProbe::Empty,
                        })
                    });
                }
                GuestIdleExit::Idle(_settled) => return Ok(None),
                GuestIdleExit::Service(service) => {
                    service
                        .finish(scheduler.kernel())
                        .map_err(|error| NextError::Fatal(error.to_string()))?;
                    return Ok(None);
                }
                GuestIdleExit::RootExit(exit) => {
                    deliver_idle_root_exit(scheduler, &exit)?;
                    return Ok(None);
                }
                GuestIdleExit::NativeMemberForwardUnsupported(refusal) => {
                    return Err(NextError::Fatal(refusal.to_string()));
                }
                GuestIdleExit::Unsupported => {}
                GuestIdleExit::OwedKick(owed) => {
                    return Err(NextError::Fatal(format!(
                        "physical idle lane leaked an owed KICK past reentry: phase={:?}",
                        owed.phase()
                    )));
                }
            }
        }
        // A vCPU with no guest idle entry is out of the guest for this whole
        // wait: its slot lends its timed parks to the CPUs in the guest
        // (#3563).
        if let Some(slot) = backend.carrier_away_slot() {
            scheduler.kernel().lend_carrier_slot_timers(slot);
        }
        return Ok(Some(scheduler.take(registration)?));
    };
    if let ZoneProbe::Consumed(taken) = probe_zone_runnable(scheduler, zone, slot, registration)? {
        return Ok(taken);
    }
    // Publish this lease's mailbox, then look once more: a wake either
    // reaches this wait or published its work before the scan. A worker's
    // creation-time hardware handle may name an already relinquished mailbox.
    let idle_wait = kick.enter_guest_idle(GuestIdleTarget::Zone(slot));
    // Arm the idle entry before the last probe, as the physical idle lane
    // above does: a kick sent after the probe then finds the entry armed. A
    // backend whose zone entry takes no armed kick has nothing to arm.
    if let Err(error) = backend.arm_guest_idle() {
        return Err(NextError::Fatal(error.to_string()));
    }
    match probe_zone_runnable(scheduler, zone, slot, registration) {
        Ok(ZoneProbe::Empty) => {}
        Ok(ZoneProbe::Consumed(taken)) => {
            backend.disarm_guest_idle();
            return Ok(taken);
        }
        Err(error) => {
            backend.disarm_guest_idle();
            return Err(error);
        }
    }
    if kick.is_shutdown_interrupted() {
        backend.disarm_guest_idle();
        drop(idle_wait);
        return Ok(Some(scheduler.take(registration)?));
    }
    backend.note_bound_cpu(registration.bound_cpu().map(|cpu| cpu.as_u32()));
    let waited = backend.wait_in_guest();
    backend.disarm_guest_idle();
    drop(idle_wait);
    let waited = waited.map_err(NextError::from_idle_error)?;
    // A ring-owned member running while this seat was idle may have entered
    // Closing (`page.exit_wait().is_some()`); wake every host-blocked member
    // across Soft A64 and HVF so it can publish its retirement receipt (#4118).
    crate::vcpu_loop::threads::wake_closing_tasks_on_idle_exit(scheduler)
        .map_err(|error| NextError::Fatal(error.to_string()))?;
    match waited {
        GuestIdleExit::DeferEntry(wait) => wait_for_idle_admission(wait, kick, || {
            probe_zone_runnable(scheduler, zone, slot, registration)
        }),
        GuestIdleExit::Idle(_settled) => Ok(None),
        GuestIdleExit::Service(service) => {
            service
                .finish(scheduler.kernel())
                .map_err(|error| NextError::Fatal(error.to_string()))?;
            Ok(None)
        }
        GuestIdleExit::RootExit(exit) => {
            deliver_idle_root_exit(scheduler, &exit)?;
            Ok(None)
        }
        GuestIdleExit::NativeMemberForwardUnsupported(refusal) => {
            Err(NextError::Fatal(refusal.to_string()))
        }
        GuestIdleExit::Unsupported => Ok(Some(scheduler.take(registration)?)),
        GuestIdleExit::OwedKick(owed) => Err(NextError::Fatal(format!(
            "zone idle lane returned a physical owed KICK: phase={:?}",
            owed.phase()
        ))),
    }
}

/// Keep the same physical lease until the CPL0 guest scheduler has cleared
/// both occupancy words. Each iteration performs one armed guest entry and
/// observes one real exit. An occupied slot after a real exit is the guest
/// still owning its CPU (a runnable native thread keeps its switched record
/// across a syscall trap, a doorbell, or a host kick that arrived before the
/// guest took its reschedule vector): the lease re-enters the same guest
/// lane and never probes the host queue until the issuer proves vacancy.
/// Exits that end or park the guest lane leave through the caller's
/// ordinary idle-exit handling.
fn settle_owed_guest_idle<F: PersistentExecutor>(
    backend: &mut F,
    kick: &WorkerKick,
    waited: GuestIdleExit,
) -> Result<GuestIdleExit, NextError> {
    let mut owed = match waited {
        GuestIdleExit::OwedKick(owed) => owed,
        other => return Ok(other),
    };
    loop {
        if kick.is_shutdown_interrupted() {
            return Err(NextError::CarrierClosing);
        }
        let reentry_wait = kick.enter_guest_idle(GuestIdleTarget::Physical);
        backend
            .arm_guest_idle()
            .map_err(NextError::from_idle_error)?;
        tracing::trace!(
            target: "carrick::idle_reentry_armed",
            phase = ?owed.phase(),
            "owed guest idle reentry armed"
        );
        let reentered = backend.wait_in_guest();
        backend.disarm_guest_idle();
        drop(reentry_wait);
        match reentered.map_err(NextError::from_idle_error)? {
            GuestIdleExit::DeferEntry(wait) => {
                // This was an admission refusal, not a guest exit. Retain the
                // owed token and this physical seat until the holder releases.
                // An ordinary runnable kick cannot wake OwedIdle while the
                // guest slot is still occupied.
                let wake = kick.publish_entry_wait(pool::EntryWaitVenue::OwedIdle);
                let released = wait.enroll(&wake.notify);
                if !released && !kick.is_shutdown_interrupted() {
                    wake.wait();
                }
                drop(wake);
                if kick.is_shutdown_interrupted() {
                    return Err(NextError::CarrierClosing);
                }
            }
            GuestIdleExit::OwedKick(next) => owed = next,
            settled => return Ok(settled),
        }
    }
}

fn wait_for_idle_admission(
    wait: carrier::EntryWait,
    kick: &WorkerKick,
    probe: impl FnOnce() -> Result<ZoneProbe, NextError>,
) -> Result<Option<carrick_kernel::kernel::RunnableThread>, NextError> {
    let wake = kick.publish_entry_wait(pool::EntryWaitVenue::Idle);
    let released = wait.enroll(&wake.notify);
    if let ZoneProbe::Consumed(taken) = probe()? {
        return Ok(taken);
    }
    if !released && !kick.is_shutdown_interrupted() {
        wake.wait();
    }
    Ok(None)
}

/// An idle HVF HVPatch executor received the in-ring owner's root exit: it
/// has no task binding to enter the process terminal with, and that
/// terminal is a host job's (`ProductionHvpatchLoopJob`). Retain the status
/// on the exiting thread's task, owed to that exact thread, and
/// control-wake it; its loop top takes the status and owns the terminal
/// (`ProductionHvpatchLoopJob::poll_with_engine`). This executor keeps
/// serving. Treating the crossing as a dead worker instead left every member
/// parked and the run's physical-retirement waiter with no publication.
///
/// A carrier lane (soft A64, x86 CPL0) never returns this crossing: it
/// publishes the ring's verdict itself (`CarrierExecutor::run_idle_lane`),
/// with no host owner (#4123). Here the exiting thread must be a live host
/// thread; a ring-owned member, which has none, is refused
/// (`IdleRootExitRefusal::OwnerGone`) until the HVF terminal can be applied
/// without a host job (#4123's HVF arm).
fn deliver_idle_root_exit(
    scheduler: &Arc<Scheduler>,
    exit: &backend::IdleRootExit,
) -> Result<(), NextError> {
    let owner = scheduler
        .kernel()
        .publish_idle_root_exit(exit.binding(), exit.status())
        .map_err(|refusal| NextError::Fatal(format!("idle-vCPU root exit: {refusal}")))?;
    scheduler.wake_control(owner).map_err(|error| {
        NextError::Fatal(format!(
            "wake root exit owner {owner} for an idle-vCPU root exit: {error}"
        ))
    })?;
    Ok(())
}

enum ZoneProbe {
    Empty,
    Consumed(Option<carrick_kernel::kernel::RunnableThread>),
}

fn probe_zone_runnable(
    scheduler: &Arc<Scheduler>,
    zone: &carrick_el1_abi::ZoneTables,
    slot: carrick_el1_abi::SlotId,
    registration: &carrick_kernel::kernel::ExecutorRegistration,
) -> Result<ZoneProbe, NextError> {
    if scheduler.release_lent_cpu_if_returning(registration) {
        // The CPU this spare borrowed goes back to its returning owner before
        // the spare claims anything more; the thread it owes an adoption
        // goes back to its host continuation for another executor.
        if let Some(record) = crate::vcpu_loop::zone::take_pending_adoption() {
            scheduler.publish_zone_handback(record);
        }
        return Ok(ZoneProbe::Consumed(None));
    }
    if let Some(record) = crate::vcpu_loop::zone::take_pending_adoption() {
        if let Some(custody) = zone.claim_current_first_entry_activation(record)
            && adopt_born_record(scheduler, zone, custody)?
        {
            return Ok(ZoneProbe::Consumed(scheduler.try_take(registration)?));
        }
        if let Some(running) = scheduler.adopt_zone_handback(registration, record)? {
            return Ok(ZoneProbe::Consumed(Some(running)));
        }
        zone.counters
            .lost_adoptions
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    // Kick the idle CPUs this probe's lock releases owe a scan (#3083).
    let passes = carrick_sched_core::OwedPasses::new();
    zone.sweep_cancelled(slot, &passes);
    passes.deliver(carrick_kernel::el1_zone::resched_slot);
    carrick_kernel::el1_zone::hand_back_wanted(slot);
    if registration.is_spare() {
        // No guest CPU runs this vCPU: nothing queued on it is this
        // executor's to claim now. It parks on the run queue until it
        // borrows a CPU, and gives up its slot before it sleeps
        // (`ExecutorKick::parking_spare`), so nothing waits there for it.
        return Ok(ZoneProbe::Consumed(scheduler.try_take(registration)?));
    }
    // Both venues retain their enqueue order in the scheduler. Do not take
    // the service record until older local host work has had its turn: each
    // budget preemption otherwise replaces the compute task as a service
    // ahead of the very fallback row that requested the preemption (#1106).
    if let Some(record) = zone.runnable_head(slot).map(|head| zone.record_ref(head))
        && zone.live(record).and_then(|rec| rec.handback())
            == Some(carrick_el1_abi::Handback::Service)
        && let Some((thread, generation)) = carrick_kernel::el1_zone::service_key(record)
        && let Some(running) =
            scheduler.try_take_before_zone_service(registration, thread, generation)?
    {
        return Ok(ZoneProbe::Consumed(Some(running)));
    }
    let passes = carrick_sched_core::OwedPasses::new();
    let service = zone.take_service_head_for_executor(slot, &passes);
    passes.deliver(carrick_kernel::el1_zone::resched_slot);
    if let Some(service) = service {
        let record = match service {
            carrick_el1_abi::ServiceHead::FirstEntry(custody) => {
                #[cfg(any(test, feature = "test-support"))]
                carrick_kernel::el1_zone::first_entry_test_control::emit(
                    carrick_kernel::el1_zone::first_entry_test_control::Event::ExecutorTaken(
                        custody.record(),
                    ),
                );
                if adopt_born_record(scheduler, zone, custody)? {
                    return Ok(ZoneProbe::Consumed(scheduler.try_take(registration)?));
                }
                return Ok(ZoneProbe::Consumed(None));
            }
            carrick_el1_abi::ServiceHead::Record(record) => record,
        };
        if zone.live(record).and_then(|rec| rec.handback())
            != Some(carrick_el1_abi::Handback::Service)
        {
            // A thread ready at EL0 in another address space: this executor
            // loads it, exactly as the thread it took off its vCPU.
            let taken = scheduler.adopt_zone_handback(registration, record)?;
            if taken.is_none() {
                zone.counters
                    .lost_adoptions
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            return Ok(ZoneProbe::Consumed(taken));
        }
        let key = carrick_kernel::el1_zone::service_key(record);
        let taken = match key {
            Some((thread, generation)) => {
                zone.free_record(record.id);
                scheduler.take_zone(registration, thread, generation)?
            }
            None => None,
        };
        if taken.is_none() {
            zone.counters
                .stale_services
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        return Ok(ZoneProbe::Consumed(taken));
    }
    if let Some(running) = scheduler.try_take(registration)? {
        return Ok(ZoneProbe::Consumed(Some(running)));
    }
    Ok(ZoneProbe::Empty)
}

const fn executor_claim_probe_asid_generation(validated: Option<u64>) -> u64 {
    match validated {
        Some(asid_generation) => asid_generation,
        None => 0,
    }
}

const fn process_leader_event_identity(task_pid: i32, tid: i32) -> Option<(i32, i32)> {
    if task_pid == tid {
        Some((task_pid, tid))
    } else {
        None
    }
}

fn notify_exit_settled(scheduler: &Scheduler, task_key: carrick_kernel::kernel::TaskKey) {
    let (status, owner) = if let Some(zombie) = scheduler
        .kernel()
        .registry()
        .exited_process(task_key.id)
        .filter(|exited| exited.key == task_key)
    {
        (
            zombie.status,
            carrick_kernel::observe::ExitOwner::from(zombie.parent),
        )
    } else {
        (
            carrick_kernel::kernel::LinuxWaitStatus::from_wait_encoding(0),
            carrick_kernel::observe::ExitOwner::Nobody,
        )
    };
    scheduler
        .kernel()
        .auditors()
        .exit_settled(task_key, status, owner);
}

#[cfg(all(test, feature = "loom"))]
mod shutdown_loom;

#[cfg(test)]
pub(crate) mod tests;

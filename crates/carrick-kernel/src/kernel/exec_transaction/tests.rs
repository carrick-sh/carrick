//! A recording venue over the one-task Kernel exec: the driver's step order,
//! and the neutral steps it owns, observed from the hooks that bracket them.

use std::cell::RefCell;
use std::task::{Context, Poll, Waker};

use super::*;
use crate::kernel::PreparedExec;
use crate::kernel::operations::KernelFailpoint;

const ALTSTACK: carrick_abi::LinuxSigaltstack = carrick_abi::LinuxSigaltstack {
    ss_sp: 0x4000,
    ss_flags: 0,
    __pad: 0,
    ss_size: 0x2000,
};

struct RecordingVenue {
    dispatcher: SyscallDispatcher,
    image: AddressSpace,
    context: KernelContext,
    steps: RefCell<Vec<String>>,
    fail_at: Option<&'static str>,
    kernel_failpoint: Option<KernelFailpoint>,
    signal_reset: SignalReset,
}

struct RecordingTransaction<'a> {
    steps: &'a RefCell<Vec<String>>,
    fail_at: Option<&'static str>,
}

impl RecordingVenue {
    fn new(fail_at: Option<&'static str>) -> Self {
        let dispatcher = SyscallDispatcher::new();
        let context = dispatcher
            .capture_one_task_context()
            .expect("one-task context");
        context
            .thread()
            .update_signal_state(|state| state.set_altstack(Some(ALTSTACK)));
        let image = AddressSpace::from_regions(0x1_0000, Vec::new())
            .expect("empty image")
            .with_linux_initial_stack([b"tool".as_slice()], [b"STEP=exec".as_slice()])
            .expect("initial stack");
        Self {
            dispatcher,
            image,
            context,
            steps: RefCell::new(Vec::new()),
            fail_at,
            kernel_failpoint: None,
            signal_reset: SignalReset::Done,
        }
    }

    fn record(&self, step: &str) -> ExecStep<(), String> {
        self.steps.borrow_mut().push(step.to_owned());
        record_failure(self.fail_at, step)
    }

    /// Whether the driver has published the image identity and reset the
    /// caller's per-thread signal state yet.
    fn proc_state_published(&self) -> bool {
        let env_published = self.dispatcher.current_exec_env() == [b"STEP=exec".to_vec()];
        let signals_reset = self.context.thread().altstack().is_none();
        let venue_resets = self.signal_reset == SignalReset::Done;
        assert_eq!(
            env_published && venue_resets,
            signals_reset,
            "proc state publishes as one step, and a ring-owed reset is left to the ring"
        );
        env_published
    }
}

fn record_failure(fail_at: Option<&'static str>, step: &str) -> ExecStep<(), String> {
    if fail_at == Some(step) {
        return Err(ExecTerminal::new(Ok(format!("{step} failed"))));
    }
    Ok(())
}

struct RecordingPreparedExec {
    inner: PreparedExec,
    fail_ack: bool,
}

impl PreparedRootExec for RecordingPreparedExec {
    fn replacement_mm_id(&self) -> MmId {
        self.inner.replacement_mm_id()
    }

    fn old_file_table(&self) -> Arc<FileTable> {
        self.inner.old_file_table()
    }

    fn acknowledge_staged_vma_revision(&mut self) -> Result<(), String> {
        if self.fail_ack {
            return Err("staged revision mismatch".to_owned());
        }
        Ok(())
    }
}

impl ImageReplacement<RecordingVenue> for RecordingTransaction<'_> {
    fn arm_no_return(
        &mut self,
        prepared: RecordingPreparedExec,
        dispatch_mm: Option<&PreparedDispatchMmExec>,
    ) -> ExecStep<PreparedExec, String> {
        assert!(
            dispatch_mm.is_some(),
            "the /proc generation is staged before the arm"
        );
        self.steps.borrow_mut().push("arm_no_return".to_owned());
        record_failure(self.fail_at, "arm_no_return")?;
        Ok(prepared.inner)
    }

    fn install_image(&mut self, armed: PreparedExec) -> ExecStep<PreparedExec, String> {
        self.steps.borrow_mut().push("install_image".to_owned());
        record_failure(self.fail_at, "install_image")?;
        Ok(armed)
    }

    fn publish_mm(&mut self, installed: PreparedExec) -> ExecStep<PreparedExec, String> {
        self.steps.borrow_mut().push("publish_mm".to_owned());
        record_failure(self.fail_at, "publish_mm")?;
        Ok(installed)
    }
}

impl RootExecVenue for RecordingVenue {
    type Outcome = String;
    type Prepared = RecordingPreparedExec;
    type Envelope = ();
    type Armed = PreparedExec;
    type Installed = PreparedExec;
    type Replaced = PreparedExec;
    type Committed = ();
    type Resident = ();
    type Entry = ();

    fn dispatcher(&self) -> &SyscallDispatcher {
        &self.dispatcher
    }

    fn image(&self) -> &AddressSpace {
        &self.image
    }

    fn exec_context(&self) -> &KernelContext {
        &self.context
    }

    fn renames_host_process(&self) -> bool {
        false
    }

    fn record_stage(&self, phase: HvpatchExecRuntimeStagePhase, _started: Instant) {
        self.steps.borrow_mut().push(format!("stage:{phase:?}"));
    }

    fn fail_past_no_return(
        &mut self,
        verdict: ExecPastNoReturn,
        cause: &str,
    ) -> ExecTerminal<String> {
        self.steps
            .borrow_mut()
            .push(format!("fail_past_no_return:{}", verdict.signal().number()));
        ExecTerminal::new(Ok(cause.to_owned()))
    }

    fn reset_exec_signals(&mut self) -> SignalReset {
        if self.signal_reset == SignalReset::Done {
            self.dispatcher
                .reset_signal_handlers_on_execve(&self.context);
        }
        self.signal_reset
    }

    fn prepare_mm(&mut self) -> ExecStep<(RecordingPreparedExec, ()), String> {
        assert!(
            !self.proc_state_published(),
            "Kernel preparation precedes proc-state mutation"
        );
        self.record("prepare_mm")?;
        // The production Kernel preparation; its failpoints are the
        // pre-arm failures under test.
        let prepared = match self
            .context
            .kernel()
            .prepare_exec(&self.context, self.kernel_failpoint)
        {
            Ok(prepared) => prepared,
            Err(error) => {
                return Err(self.fail_past_no_return(
                    ExecPastNoReturn,
                    &format!("prepare authoritative Kernel exec: {error}"),
                ));
            }
        };
        Ok((
            RecordingPreparedExec {
                inner: prepared,
                fail_ack: self.fail_at == Some("acknowledge_staged_vma_revision"),
            },
            (),
        ))
    }

    fn replace_image<R>(
        &mut self,
        prepared: RecordingPreparedExec,
        _topology_lock_started: Instant,
        replace: impl FnOnce(
            &mut dyn ImageReplacement<Self>,
            RecordingPreparedExec,
        ) -> ExecStep<R, String>,
    ) -> ExecStep<R, String> {
        assert!(
            self.proc_state_published(),
            "the signal reset and /proc generation precede the MM transaction"
        );
        self.record("replace_image")?;
        self.record_stage(HvpatchExecRuntimeStagePhase::TopologyLock, Instant::now());
        let mut transaction = RecordingTransaction {
            steps: &self.steps,
            fail_at: self.fail_at,
        };
        let replaced = replace(&mut transaction, prepared)?;
        self.record("settle_inventory")?;
        Ok(replaced)
    }

    fn commit(
        &mut self,
        replaced: PreparedExec,
        dispatch_mm: &mut Option<PreparedDispatchMmExec>,
    ) -> ExecStep<(KernelContext, ()), String> {
        self.record("commit")?;
        let committed = self
            .dispatcher
            .commit_one_task_kernel_exec(replaced)
            .expect("commit one-task exec");
        dispatch_mm
            .take()
            .expect("staged /proc generation")
            .commit();
        Ok((committed, ()))
    }

    fn adopt_successor_context(
        &mut self,
        committed_context: &KernelContext,
    ) -> ExecStep<(), String> {
        self.context = committed_context.retain_exact();
        self.record("adopt_successor_context")
    }

    fn load_successor_mm(&mut self, _: &KernelContext, (): &mut ()) -> ExecStep<(), String> {
        self.record("load_successor_mm")
    }

    fn entry_state(&mut self, _: &KernelContext, (): ()) -> ExecStep<(), String> {
        self.record("entry_state")
    }

    fn bind_successor_memory(&mut self, _: &KernelContext) -> ExecStep<(), String> {
        self.record("bind_successor_memory")
    }

    fn rebind_identity(&mut self, _: &KernelContext) {
        self.steps.borrow_mut().push("rebind_identity".to_owned());
    }

    fn verify_image(&mut self) -> ExecStep<(), String> {
        self.record("verify_image")
    }

    fn stamp_port(&mut self, _: &KernelContext) -> ExecStep<(), String> {
        self.record("stamp_port")
    }

    fn publish_replacement(&mut self, _: &KernelContext, (): (), (): ()) -> ExecStep<(), String> {
        self.record("publish_replacement")
    }
}

fn identity() -> ExecImageIdentity {
    ExecImageIdentity {
        path: "/bin/tool".to_owned(),
        argv: vec!["tool".to_owned()],
        env: vec![b"STEP=exec".to_vec()],
        source: ExecSource::host(
            tempfile::tempfile().expect("executable"),
            "/bin/tool".into(),
        )
        .expect("host exec source"),
        binfmt_argv: None,
        command_line: "tool".to_owned(),
    }
}

fn drive(venue: &mut RecordingVenue) -> Result<Option<String>, RuntimeError> {
    let mut future = Box::pin(drive_root_exec(
        venue,
        Drained::new(Instant::now()),
        identity(),
    ));
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(result) => result,
        Poll::Pending => panic!("the root exec driver never suspends"),
    }
}

fn steps(venue: &RecordingVenue) -> Vec<String> {
    venue.steps.borrow().clone()
}

const HVPATCH_ORDER: [&str; 21] = [
    "stage:SiblingDrain",
    "prepare_mm",
    "stage:ProcState",
    "replace_image",
    "stage:TopologyLock",
    "arm_no_return",
    "install_image",
    "publish_mm",
    "settle_inventory",
    "commit",
    "adopt_successor_context",
    "load_successor_mm",
    "entry_state",
    "bind_successor_memory",
    "stage:EngineReplace",
    "stage:CloseCloexec",
    "rebind_identity",
    "verify_image",
    "stamp_port",
    "stage:Publication",
    "publish_replacement",
];

#[test]
fn driver_runs_the_hvpatch_order_with_neutral_steps_between_venue_hooks() {
    let mut venue = RecordingVenue::new(None);

    assert!(matches!(drive(&mut venue), Ok(None)));

    assert_eq!(steps(&venue), HVPATCH_ORDER);
    assert!(venue.proc_state_published());
}

/// #2142 R1: the four phases, driven one at a time, run exactly the order
/// `drive_root_exec` runs, and the armed exec is an owned value a venue can
/// hold between two crossings (x86: adopt, then settle).
#[test]
fn phases_driven_one_at_a_time_run_the_driver_order_and_the_armed_exec_is_owned() {
    fn hold<T: 'static>(value: T) -> Box<dyn std::any::Any> {
        Box::new(value)
    }
    let mut venue = RecordingVenue::new(None);
    let replacement = {
        let begun = begin(&mut venue, Drained::new(Instant::now())).unwrap_or_else(|_| panic!());
        let replacement = begun.replacement_mm_id();
        let staged = stage(&mut venue, begun, identity()).unwrap_or_else(|_| panic!());
        let armed = arm(&mut venue, staged).unwrap_or_else(|_| panic!());
        assert_eq!(armed.signal_reset(), SignalReset::Done);
        let held = hold(armed);
        assert!(
            !steps(&venue).iter().any(|step| step == "commit"),
            "arm commits nothing"
        );
        let armed = held
            .downcast::<ExecArmed<PreparedExec, ()>>()
            .expect("the held armed exec");
        assert!(settle(&mut venue, *armed).is_ok());
        replacement
    };

    assert_eq!(steps(&venue), HVPATCH_ORDER);
    assert_eq!(venue.context.shared().mm().id(), replacement);
}

#[test]
fn a_failure_past_the_no_return_arm_stops_the_driver_with_the_venue_outcome() {
    let mut venue = RecordingVenue::new(Some("install_image"));

    let outcome = drive(&mut venue).expect("a kill, not a runtime fault");

    assert_eq!(outcome.as_deref(), Some("install_image failed"));
    let steps = steps(&venue);
    assert_eq!(
        steps.last().map(String::as_str),
        Some("install_image"),
        "nothing after the failed hook runs: {steps:?}"
    );
    assert!(!steps.iter().any(|step| step == "commit"));
}

#[test]
fn staged_vma_revision_failure_kills_past_no_return_with_sigsegv() {
    let mut venue = RecordingVenue::new(Some("acknowledge_staged_vma_revision"));

    let outcome = drive(&mut venue).expect("a kill, not a runtime fault");

    assert_eq!(
        outcome.as_deref(),
        Some("acknowledge staged exec VMA revision: staged revision mismatch")
    );
    assert_eq!(
        steps(&venue),
        ["stage:SiblingDrain", "prepare_mm", "fail_past_no_return:11"]
    );
}

/// #2142 R1, P0 3: a Kernel preparation failure after the seal is terminal.
/// The process dies with `ExecPastNoReturn` (SIGSEGV), the identity and
/// `/proc` state are never staged, and the exec reservation is released.
#[test]
fn every_kernel_preparation_failure_kills_past_no_return_and_releases_the_reservation() {
    for point in [
        KernelFailpoint::AfterReserve,
        KernelFailpoint::AfterObjects,
        KernelFailpoint::AfterBackendPrepare,
    ] {
        let mut venue = RecordingVenue::new(None);
        venue.kernel_failpoint = Some(point);
        let revision = venue.context.revision();

        let outcome = drive(&mut venue).expect("a kill, not a runtime fault");

        assert_eq!(
            outcome,
            Some(format!(
                "prepare authoritative Kernel exec: {}",
                crate::kernel::ExecError::Injected(point)
            ))
        );
        assert_eq!(
            steps(&venue),
            ["stage:SiblingDrain", "prepare_mm", "fail_past_no_return:11"],
            "{point:?}"
        );
        assert!(!venue.proc_state_published(), "{point:?}");
        let kernel = venue.context.kernel();
        drop(
            kernel
                .reserve_task_operation(venue.context.task().key().id)
                .unwrap_or_else(|error| panic!("{point:?} left a reservation: {error:?}")),
        );
        let current = kernel
            .context(
                venue.context.task().key().id,
                venue.context.thread().key().tid,
            )
            .expect("caller still published");
        assert_eq!(current.revision(), revision, "{point:?}");
    }
}

/// #2142 R1, P0 2: a ring-owed signal reset that no ring commit receipt
/// discharged stops the exec at `settle`, before the Kernel commit, and the
/// venue never reset the caller's handlers itself.
#[test]
fn settle_refuses_an_undischarged_ring_owed_signal_reset_before_commit() {
    let mut venue = RecordingVenue::new(None);
    venue.signal_reset = SignalReset::RingOwed;

    let outcome = drive(&mut venue).expect("a kill, not a runtime fault");

    assert_eq!(
        outcome.as_deref(),
        Some("exec settle without a ring commit receipt for the owed signal reset")
    );
    let steps = steps(&venue);
    assert_eq!(
        steps[steps.len() - 3..],
        ["publish_mm", "settle_inventory", "fail_past_no_return:11"]
    );
    assert!(!steps.iter().any(|step| step == "commit"));
    assert!(
        venue.context.thread().altstack().is_some(),
        "the venue left the reset to the ring"
    );
}

#[test]
fn proc_maps_projects_linux_initial_stack_vma_not_full_rlimit_backing() {
    for stack_top in [crate::memory::LINUX_STACK_TOP, 0x2000_0000] {
        let image = AddressSpace::from_regions(0x1_0000, Vec::new())
            .expect("empty image")
            .with_linux_initial_stack_at(
                [b"tool".as_slice()],
                [b"KEY=value".as_slice()],
                stack_top,
                crate::memory::LINUX_STACK_SIZE,
            )
            .expect("initial stack");
        let initial_sp = image.initial_stack_pointer().expect("initial SP");
        let maps = proc_maps_from_address_space(&image);
        let stack = maps
            .iter()
            .find(|mapping| mapping.path == "[stack]")
            .expect("Linux-visible stack VMA");
        let expected_start =
            initial_sp.saturating_sub(128 * 1024) & !(crate::linux_abi::LINUX_PAGE_SIZE - 1);

        assert_eq!(
            (stack.start, stack.end),
            (stack_top - crate::memory::LINUX_STACK_SIZE, stack_top),
        );
        assert_eq!(
            super::initial_stack_display_start(&image),
            Some(expected_start),
        );
        assert!(expected_start > stack_top - crate::memory::LINUX_STACK_SIZE);
    }
}

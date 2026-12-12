//! #2420: an executor worker's death on the production KVM pool, driven
//! through `prepare`'s run, its completion enrolment and its pool shutdown.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
#![allow(clippy::expect_used, clippy::panic)]
#[path = "common/kvm_pool_fixture.rs"]
#[allow(dead_code)]
mod kvm_pool_fixture;

use carrick_runtime::prepare::{KvmInjectedExecutorDeath, KvmPoolTestControl};

/// Run `test` in a child bounded by a KILL timeout: a red run parks forever.
fn bounded(test: &str) -> bool {
    bounded_with_env(test, &[])
}

/// [`bounded`], with `env` set in the child before any of its threads start.
fn bounded_with_env(test: &str, env: &[(&str, &str)]) -> bool {
    if std::env::var_os("CARRICK_EXECUTOR_DEATH_CHILD").is_some() {
        return false;
    }
    let output = std::process::Command::new("timeout")
        .args(["--signal=KILL", "60"])
        .arg(std::env::current_exe().expect("test executable"))
        .args(["--exact", test, "--nocapture", "--test-threads=1"])
        .env("CARRICK_EXECUTOR_DEATH_CHILD", "1")
        .envs(env.iter().copied())
        .output()
        .expect("bounded executor-death witness");
    assert!(
        output.status.success(),
        "the run must end with its verdict: {:?}\n{}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    true
}

fn run(
    flags: &[&str],
    death: KvmInjectedExecutorDeath,
) -> Result<
    carrick_runtime::prepare::PreparedKvmPoolOutcome,
    carrick_runtime::prepare::PreparedKvmPoolFailure,
> {
    let elf = kvm_pool_fixture::assemble_fixture("native_executor_death.S", flags);
    kvm_pool_fixture::try_run_pool_fixture_with_test_control(
        &elf,
        256,
        KvmPoolTestControl {
            injected_death: Some(death),
            ..KvmPoolTestControl::default()
        },
    )
}

/// A worker that dies outside any lane, holding no task, while the root is
/// parked in a futex wait nothing wakes: only `prepare`'s enrolment on the
/// scheduler's executor-death verdict ends the run, with the worker's error.
#[test]
fn idle_peer_death_ends_the_run_with_its_verdict() {
    if bounded("idle_peer_death_ends_the_run_with_its_verdict") {
        return;
    }
    let failure = run(
        &["-DPARK_FOREVER"],
        KvmInjectedExecutorDeath::IdlePeerFirstIdle,
    )
    .err()
    .expect("a dead executor's run ends with an error");
    let error = failure.error.to_string();
    assert!(
        error.contains("executor worker died index=")
            && error.contains("injected executor death at the idle peer's first guest idle"),
        "the run's error names the worker and its exact death: {error}"
    );
}

/// #3669: the pool reaches the idle peer's guest wait without arming its
/// kick. The idle lane refuses that entry with its typed refusal instead of
/// entering the guest unarmed (or arming a kick of its own), and the refusal
/// ends the run with that error. The root parks in a futex wait
/// nothing wakes, so a lane that entered anyway would never end the run.
#[test]
fn idle_peer_unarmed_entry_is_refused() {
    if bounded("idle_peer_unarmed_entry_is_refused") {
        return;
    }
    let failure = run(
        &["-DPARK_FOREVER"],
        KvmInjectedExecutorDeath::IdlePeerUnarmedEntry,
    )
    .err()
    .expect("an unarmed idle entry ends the run with an error");
    let error = failure.error.to_string();
    assert!(
        error.contains("armed kick refused: Unarmed"),
        "the run's error names the idle lane's typed refusal: {error}"
    );
}

/// The guest's exit reached the run's completion first; the worker that sent
/// it dies right after. The exit stays the run's result: the death, and the
/// pool shutdown failure it leaves, do not turn a completed run into a
/// carrier error.
#[test]
fn executor_death_after_the_guest_exit_keeps_the_exit() {
    if bounded("executor_death_after_the_guest_exit_keeps_the_exit") {
        return;
    }
    let outcome = run(&[], KvmInjectedExecutorDeath::AfterGuestExit)
        .map_err(|failure| failure.error.to_string())
        .expect("a death after the guest exit keeps the exit");
    assert_eq!(outcome.run.exit_code, 7, "the guest's own exit status");
}

/// #2826: a worker dies after sealing an exec row (before the guest resumes
/// to adopt it), so `run_prepared_kvm_pool_with_debug` returns `Err`. The
/// carrier-exit drain must still run after `pool.shutdown()`, retiring the
/// sealed row (`carrier_exit == 1`, `unretired() == 0`) and rolling back its
/// staged frames to the pre-run baseline.
#[test]
fn exec_sealed_then_executor_death_drains_at_carrier_exit() {
    if bounded("exec_sealed_then_executor_death_drains_at_carrier_exit") {
        return;
    }
    let dir = tempfile::tempdir().expect("exec fixture directory");
    let successor = dir.path().join("successor");
    carrick_test_support::executable::write_executable_mode(
        &successor,
        kvm_pool_fixture::assemble_fixture("native_root_exec_successor.S", &[]),
        0o700,
    );
    let define = format!("-DEXEC_PATH=\"{}\"", successor.display());
    let elf = kvm_pool_fixture::assemble_fixture("native_root_exec.S", &[&define]);
    let mut dispatcher = carrick_kernel::dispatch::SyscallDispatcher::default();
    dispatcher.set_fs_backend(Box::new(
        carrick_vfs::fs_backend::HostFsBackend::from_path(std::path::Path::new("/"))
            .expect("host filesystem"),
    ));
    let authority = std::sync::Arc::new(carrick_kernel::kernel::FrameInventoryAuthority::new());
    let inventory = authority.physical_projection(std::sync::Arc::new(
        carrick_kernel::kernel::ObjectIdRegistry::new(),
    ));
    let baseline_mappings = std::cell::Cell::new(0usize);
    let failure =
        kvm_pool_fixture::try_run_pool_fixture_with_inventory_dispatcher_and_test_control(
            &elf,
            256,
            inventory,
            dispatcher,
            KvmPoolTestControl {
                injected_death: Some(KvmInjectedExecutorDeath::AfterExecSealed),
                ..KvmPoolTestControl::default()
            },
            || baseline_mappings.set(authority.snapshot().mappings.len()),
        )
        .err()
        .expect("injected executor death after exec seal must return Err");
    let error = failure.error.to_string();
    assert!(
        error.contains("injected executor death after exec seal"),
        "expected injected death error, got: {error}"
    );
    let physical = failure
        .physical
        .as_ref()
        .expect("failed KVM pool run returns physical carrier");
    let census = physical.exec_owner_census().expect("exec owner census");
    assert_eq!(
        (
            census.reserved,
            census.sealed,
            census.adopted,
            census.carrier_exit,
            census.unretired(),
        ),
        (1, 1, 0, 1, 0),
        "carrier-exit drain must retire the sealed, unadopted row on Err exit: {census:?}"
    );
    assert_eq!(
        authority.snapshot().mappings.len(),
        baseline_mappings.get(),
        "carrier-exit drain must roll back the sealed exec's staged frames to baseline"
    );
}

/// One `carrick::exec` event of the run's exit service.
#[derive(Clone, Debug, Default)]
struct ExecEvent {
    message: String,
    cause: String,
    wait_status: Option<i64>,
}

impl tracing::field::Visit for ExecEvent {
    fn record_i64(&mut self, field: &tracing::field::Field, value: i64) {
        if field.name() == "wait_status" {
            self.wait_status = Some(value);
        }
    }

    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        match field.name() {
            "message" => self.message = format!("{value:?}"),
            "cause" => self.cause = format!("{value:?}"),
            _ => {}
        }
    }
}

/// Collects the production exit service's `carrick::exec` events.
struct ExecEvents(std::sync::Arc<std::sync::Mutex<Vec<ExecEvent>>>);

impl tracing::Subscriber for ExecEvents {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        metadata.is_event() && metadata.target() == "carrick::exec"
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut recorded = ExecEvent::default();
        event.record(&mut recorded);
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(recorded);
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

/// #3989: the run root's exec is sealed and committed by the ring, then its
/// Kernel half fails past the point of no return (test control fails the
/// venue's image verification, after the Kernel commit). `execve(2)` kills
/// the process with SIGSEGV. No core was published for that death (nothing
/// on this lane writes one, and none appears in the guest's root), so the
/// wait status the exit service publishes must not claim one: it is 11, not
/// `11 | 0x80`.
#[test]
fn root_exec_killed_past_no_return_claims_no_unpublished_core() {
    if bounded_with_env(
        "root_exec_killed_past_no_return_claims_no_unpublished_core",
        &[("CARRICK_TEST_ROOT_EXEC_FAIL_PAST_NO_RETURN", "1")],
    ) {
        return;
    }
    let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    tracing::subscriber::set_global_default(ExecEvents(std::sync::Arc::clone(&events)))
        .expect("install the exec event collector");
    // The guest's root is this directory: a published core would land in it.
    let dir = tempfile::tempdir().expect("guest root directory");
    carrick_test_support::executable::write_executable_mode(
        &dir.path().join("successor"),
        kvm_pool_fixture::assemble_fixture("native_root_exec_successor.S", &[]),
        0o700,
    );
    let elf =
        kvm_pool_fixture::assemble_fixture("native_root_exec.S", &["-DEXEC_PATH=\"/successor\""]);
    let mut dispatcher = carrick_kernel::dispatch::SyscallDispatcher::default();
    dispatcher.set_fs_backend(Box::new(
        carrick_vfs::fs_backend::HostFsBackend::from_path(dir.path()).expect("guest root"),
    ));
    let authority = std::sync::Arc::new(carrick_kernel::kernel::FrameInventoryAuthority::new());
    let inventory = authority.physical_projection(std::sync::Arc::new(
        carrick_kernel::kernel::ObjectIdRegistry::new(),
    ));
    let outcome =
        kvm_pool_fixture::try_run_pool_fixture_with_inventory_dispatcher_and_test_control(
            &elf,
            256,
            inventory,
            dispatcher,
            KvmPoolTestControl::default(),
            || {},
        )
        .map_err(|failure| failure.error.to_string())
        .expect("an exec killed past its point of no return is a guest outcome");
    let stdout = String::from_utf8_lossy(&outcome.run.stdout).into_owned();
    assert_eq!(
        (outcome.run.terminating_signal, outcome.run.exit_code),
        (Some(11), 128 + 11),
        "the root is killed by SIGSEGV, never an exit code; stdout: {stdout}"
    );
    assert!(
        !stdout.contains("root-exec-ok"),
        "the killed successor never runs: {stdout}"
    );
    let census = outcome
        .physical
        .exec_owner_census()
        .expect("exec owner census");
    assert_eq!(
        (census.sealed, census.adopted),
        (1, 1),
        "the failure is past the ring's seal and adoption: {census:?}"
    );
    let killed: Vec<ExecEvent> = events
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .filter(|event| event.message.contains("failed past its point of no return"))
        .cloned()
        .collect();
    assert_eq!(killed.len(), 1, "one past-no-return kill: {killed:?}");
    assert!(
        killed[0].cause.contains("injected root exec failure"),
        "the kill is the injected failure: {killed:?}"
    );
    let mut entries: Vec<String> = std::fs::read_dir(dir.path())
        .expect("guest root")
        .map(|entry| {
            entry
                .expect("guest root entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    entries.sort();
    assert_eq!(
        entries,
        ["successor"],
        "no core file (or core temporary) was published in the guest's root"
    );
    assert_eq!(
        killed[0].wait_status,
        Some(11),
        "no core was published, so the published wait status is SIGSEGV \
         without the core-dumped bit (0x80): {killed:?}"
    );
}

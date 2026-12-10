// Included only by the two integration tests. Their writer must actually unwind.
#![allow(clippy::panic)]

use std::io::{self, Write};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use camino::Utf8PathBuf;
use carrick_kernel::dispatch::{PipedOutput, StdioSink};
use carrick_kernel::kernel::container::LaunchContext;
use carrick_kernel::run_result::RuntimeError;
use carrick_runtime::{CarrierRuntime, Runtime, RuntimeExtensions, prepare_on};
use carrick_spec::{Mount, PidMode, RunSpec, StdioMode};
use wait_timeout::ChildExt;

struct PanickingWriter(Arc<AtomicUsize>);

impl Write for PanickingWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        assert_eq!(data, b"panic witness\n");
        self.0.fetch_add(1, Ordering::SeqCst);
        panic!("injected panic in guest write(2) service");
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(super) fn service_panic_ends_run(mut spec: RunSpec) {
    const CHILD: &str = "CARRICK_SERVICE_PANIC_CHILD";
    if std::env::var(CHILD).as_deref() != Ok("1") {
        let current = std::thread::current();
        let name = current.name().expect("named test thread");
        let mut child = Command::new(std::env::current_exe().expect("test executable"))
            .args(["--exact", name, "--nocapture"])
            .env(CHILD, "1")
            .env("RUST_TEST_THREADS", "1")
            .env("CARRICK_EXPOSED_CPUS", "1")
            .env("CARRICK_RUN_ID", "3880-guest-service-panic")
            .spawn()
            .expect("start isolated witness");
        let status = child
            .wait_timeout(Duration::from_secs(60))
            .expect("wait for witness")
            .unwrap_or_else(|| {
                child.kill().expect("terminate timed-out witness");
                child.wait().expect("reap timed-out witness");
                panic!("service panic witness timed out");
            });
        assert!(status.success(), "guest service panic witness: {status}");
        return;
    }

    let dir = tempfile::tempdir().expect("fixture directory");
    let source = dir.path().join("service-panic.c");
    let elf = dir.path().join("service-panic");
    std::fs::write(
        &source,
        r#"#include <unistd.h>
int main(void) {
    static const char message[] = "panic witness\n";
    return write(1, message, sizeof(message) - 1) == sizeof(message) - 1 ? 37 : 38;
}
"#,
    )
    .expect("write fixture");
    let compile = Command::new("cc")
        .args(["-static", "-O2", "-o"])
        .arg(&elf)
        .arg(&source)
        .output()
        .expect("compile static witness");
    assert!(
        compile.status.success(),
        "fixture compiler: {}",
        String::from_utf8_lossy(&compile.stderr)
    );

    spec.mounts.mounts.push(Mount {
        source: Utf8PathBuf::from_path_buf(dir.path().to_path_buf()).expect("UTF-8 fixture path"),
        target: Utf8PathBuf::from("/fixture"),
        readonly: true,
    });
    spec.process.executable = "/fixture/service-panic".into();
    spec.process.argv = vec![spec.process.executable.clone()];
    spec.process.pid = PidMode::Private;
    spec.process.stdio = StdioMode::Piped;
    let carrier = CarrierRuntime::new_explicit().expect("allocate carrier");
    let launch = LaunchContext::from_process_env().expect("foreground launch context");
    let lease = carrier.reserve(launch).expect("reserve panic witness");
    let writes = Arc::new(AtomicUsize::new(0));
    let extensions = RuntimeExtensions::default().stdio(StdioSink::Piped {
        stdout: PipedOutput::memory(Box::new(PanickingWriter(Arc::clone(&writes)))),
        stderr: PipedOutput::memory(Box::new(io::sink())),
    });
    let outcome = prepare_on(&carrier, &spec, lease, extensions)
        .expect("prepare panic witness")
        .execute();
    assert_eq!(writes.load(Ordering::SeqCst), 1, "guest reached the writer");
    if let Err(error) = &outcome {
        assert!(
            !error.to_string().contains("physical custody poisoned"),
            "host stdout panic escaped through the stopped CPU custody guard: {error}"
        );
    }
    let result = outcome.expect("carrier panic is a signaled guest exit");
    assert_eq!(result.terminating_signal, Some(6));
    assert_eq!(result.exit_code, 134);
    let launch = LaunchContext::from_process_env().expect("foreground launch context");
    assert!(
        matches!(
            carrier.reserve(launch),
            Err(RuntimeError::CarrierClosing
                | RuntimeError::CarrierClosed
                | RuntimeError::CarrierFailed(_))
        ),
        "panic terminal must close carrier admission"
    );
    carrier.shutdown_wait().expect("join the panicking carrier");
    drop(carrier);

    spec.process.stdio = StdioMode::Captured;
    let healthy = CarrierRuntime::new_explicit().expect("allocate a fresh carrier");
    let launch = LaunchContext::from_process_env().expect("foreground launch context");
    let result = Runtime::execute_on(&healthy, &spec, launch).expect("run the healthy guest");
    assert_eq!(result.exit_code, 37);
    assert_eq!(result.stdout, b"panic witness\n");
    healthy.shutdown_wait().expect("join the healthy carrier");
}

//! Cross-CPU forward progress while one CPU is inside the stdio sink (#4034).
//!
//! Included only by the KVM and soft x86 topology targets. Guest thread A
//! writes stdout; its embedder writer blocks until guest thread B has
//! completed two stderr forwards on another CPU. B's first stderr writer in
//! turn waits until A is inside the stdout writer, so the row only passes when
//! both CPUs are inside their sinks at once: no host custody or dispatcher
//! guard may be held across a sink. The waits are bounded so a serialized
//! carrier turns the row red instead of hanging it.

use std::io::{self, Write};
use std::process::Command;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use camino::Utf8PathBuf;
use carrick_kernel::dispatch::{PipedOutput, StdioSink};
use carrick_kernel::kernel::container::LaunchContext;
use carrick_runtime::{CarrierRuntime, RuntimeExtensions, prepare_on};
use carrick_spec::{Mount, PidMode, RunSpec, StdioMode};
use wait_timeout::ChildExt;

/// How long one writer waits for the other CPU before recording the carrier
/// as serialized. A bound on the witness, not on the code under test.
const PEER_BOUND: Duration = Duration::from_secs(15);

#[derive(Default)]
struct Progress {
    a_in_sink: bool,
    b_writes: usize,
    a_saw_b_complete: Option<bool>,
    b_writes_seen_by_a: usize,
    b_saw_a_in_sink: Option<bool>,
}

#[derive(Default)]
struct Shared {
    state: Mutex<Progress>,
    changed: Condvar,
}

impl Shared {
    /// Wait until `ready` holds, bounded by [`PEER_BOUND`].
    fn wait_for(
        &self,
        ready: impl Fn(&Progress) -> bool,
    ) -> (std::sync::MutexGuard<'_, Progress>, bool) {
        let deadline = Instant::now() + PEER_BOUND;
        let mut state = self.state.lock().expect("progress lock");
        while !ready(&state) {
            let now = Instant::now();
            if now >= deadline {
                return (state, false);
            }
            state = self
                .changed
                .wait_timeout(state, deadline - now)
                .expect("progress lock")
                .0;
        }
        (state, true)
    }
}

/// CPU A's stdout writer: announce entry, then stay in the sink until B has
/// completed both of its stderr forwards.
struct StdoutWriter(Arc<Shared>);

impl Write for StdoutWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        {
            let mut state = self.0.state.lock().expect("progress lock");
            state.a_in_sink = true;
        }
        self.0.changed.notify_all();
        let (mut state, ok) = self.0.wait_for(|state| state.b_writes >= 2);
        state.a_saw_b_complete = Some(ok);
        state.b_writes_seen_by_a = state.b_writes;
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// CPU B's stderr writer: the first write proves A is inside its sink; each
/// write records one completed forward.
struct StderrWriter(Arc<Shared>);

impl Write for StderrWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let first = self.0.state.lock().expect("progress lock").b_writes == 0;
        if first {
            let (mut state, ok) = self.0.wait_for(|state| state.a_in_sink);
            state.b_saw_a_in_sink = Some(ok);
        }
        self.0.state.lock().expect("progress lock").b_writes += 1;
        self.0.changed.notify_all();
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

const FIXTURE: &str = r#"#include <pthread.h>
#include <string.h>
#include <sys/uio.h>
#include <unistd.h>
static void *peer(void *unused) {
    (void)unused;
    if (write(2, "B1\n", 3) != 3) return (void *)1;
    if (write(2, "B2\n", 3) != 3) return (void *)1;
    return 0;
}
int main(int argc, char **argv) {
    pthread_t thread;
    void *peer_status = (void *)1;
    int vectored = argc > 1 && strcmp(argv[1], "writev") == 0;
    /* A duplicate of fd 1 is a different number for the same host object,
       so its write crosses as the host-object doorbell, not as write(1). */
    int out = argc > 1 && !vectored ? dup(1) : 1;
    if (out < 0) return 39;
    if (pthread_create(&thread, 0, peer, 0) != 0) return 40;
    long written;
    if (vectored) {
        /* Two iovecs: one guest writev owes the sink one contiguous write. */
        struct iovec iov[2] = {{(void *)"A", 1}, {(void *)"\n", 1}};
        written = writev(out, iov, 2);
    } else {
        written = write(out, "A\n", 2);
    }
    if (pthread_join(thread, &peer_status) != 0) return 41;
    if (peer_status != 0) return 42;
    return written == 2 ? 37 : 38;
}
"#;

/// How CPU A's stdout write leaves the ring.
#[derive(Clone, Copy)]
pub(super) enum StdoutCrossing {
    /// `write(1)`: the normalized syscall dispatch.
    Syscall,
    /// `write(dup(1))`: the host-object write doorbell.
    Doorbell,
    /// `writev(1, ["A", "\n"])`: the ring stages it as a native host-file
    /// `Write` record, served by the carrier's host-file service.
    Writev,
}

/// The initial-site row: A blocks in the stdout sink reached by its first
/// dispatch while B completes two forwards on another CPU.
pub(super) fn initial_sink_admits_peer_forward(
    mut spec: RunSpec,
    crossing: StdoutCrossing,
    run_id: &str,
) {
    const CHILD: &str = "CARRICK_FORWARD_PROGRESS_CHILD";
    if std::env::var(CHILD).as_deref() != Ok("1") {
        let current = std::thread::current();
        let name = current.name().expect("named test thread");
        let mut child = Command::new(std::env::current_exe().expect("test executable"))
            .args(["--exact", name, "--nocapture"])
            .env(CHILD, "1")
            .env("RUST_TEST_THREADS", "1")
            .env("CARRICK_EXPOSED_CPUS", "2")
            .env("CARRICK_RUN_ID", run_id)
            // The child's verdict is its exit status, and its panic goes to
            // stderr. Its libtest summary would be a second `test result:`
            // line in the parent's output, which a one-test witness harness
            // counts as a second test.
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("start isolated witness");
        let finished = child
            .wait_timeout(PEER_BOUND * 4)
            .expect("wait for witness");
        if finished.is_none() {
            child.kill().expect("terminate timed-out witness");
            child.wait().expect("reap timed-out witness");
        }
        let status = finished.expect("cross-CPU forward progress witness timed out");
        assert!(
            status.success(),
            "cross-CPU forward progress witness: {status}"
        );
        return;
    }

    let dir = tempfile::tempdir().expect("fixture directory");
    let source = dir.path().join("forward-progress.c");
    let elf = dir.path().join("forward-progress");
    std::fs::write(&source, FIXTURE).expect("write fixture");
    let compile = Command::new("cc")
        .args(["-static", "-O2", "-pthread", "-o"])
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
    spec.process.executable = "/fixture/forward-progress".into();
    spec.process.argv = vec![spec.process.executable.clone()];
    match crossing {
        StdoutCrossing::Syscall => {}
        StdoutCrossing::Doorbell => spec.process.argv.push("dup".into()),
        StdoutCrossing::Writev => spec.process.argv.push("writev".into()),
    }
    spec.process.pid = PidMode::Private;
    spec.process.stdio = StdioMode::Piped;
    let carrier = CarrierRuntime::new_explicit().expect("allocate carrier");
    assert_eq!(carrier.guest_cpu_count(), 2, "the row needs two guest CPUs");
    let launch = LaunchContext::from_process_env().expect("foreground launch context");
    let lease = carrier.reserve(launch).expect("reserve progress witness");
    let shared = Arc::new(Shared::default());
    let extensions = RuntimeExtensions::default().stdio(StdioSink::Piped {
        stdout: PipedOutput::memory(Box::new(StdoutWriter(Arc::clone(&shared)))),
        stderr: PipedOutput::memory(Box::new(StderrWriter(Arc::clone(&shared)))),
    });
    let result = prepare_on(&carrier, &spec, lease, extensions)
        .expect("prepare progress witness")
        .execute()
        .expect("run progress witness");
    let state = shared.state.lock().expect("progress lock");
    assert_eq!(
        state.b_saw_a_in_sink,
        Some(true),
        "CPU B's forward could not reach its sink while CPU A was in the stdout sink"
    );
    assert_eq!(
        state.a_saw_b_complete,
        Some(true),
        "CPU B completed {} of 2 forwards while CPU A was in the stdout sink",
        state.b_writes_seen_by_a
    );
    assert_eq!(state.b_writes, 2);
    assert_eq!(result.exit_code, 37, "guest status");
    drop(state);
    carrier.shutdown_wait().expect("join the carrier");
}

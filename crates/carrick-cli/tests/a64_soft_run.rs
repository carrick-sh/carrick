//! Production CLI witnesses for the soft AArch64 CPU on a Linux arm64 host
//! (#3711): the `carrick` binary's `debug soft-run` runs one static AArch64
//! process through the production EL1 image and the production kernel
//! dispatcher, and exits with the guest's status.
//!
//! Lane `soft-a64`: `just test-soft-a64-runtime` on a Linux arm64 host
//! (GitHub's hosted runner through `soft-a64-dispatch.yml`, `suite: runtime`).
//! The recipe builds the production EL1 image, exports `CARRICK_A64_ELF`, and
//! builds the `soft-a64` lane targets and `carrick` binary with `--release`
//! (full debuginfo and overflow-checks on; #4189 owner decision 2026-12-21);
//! a run without `CARRICK_A64_ELF` fails rather than skips.
#![cfg(all(
    target_os = "linux",
    target_arch = "aarch64",
    feature = "platform-linux"
))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use assert_cmd::Command;

fn el1_elf() -> PathBuf {
    let path = std::env::var_os("CARRICK_A64_ELF")
        .map(PathBuf::from)
        .expect(
            "CARRICK_A64_ELF must name the production EL1 ELF (run `just test-soft-a64-runtime`)",
        );
    assert!(
        path.is_file(),
        "CARRICK_A64_ELF {} is not a file",
        path.display()
    );
    path
}

/// A rootfs holding the static `a64_hello.S` fixture at `/hello`.
fn hello_rootfs() -> tempfile::TempDir {
    fixture_rootfs("a64_hello.S", "hello")
}

/// A rootfs holding the static fixture `source` compiled to `/name`.
fn fixture_rootfs(source: &str, name: &str) -> tempfile::TempDir {
    fixture_rootfs_with_flags(source, name, &[])
}

fn fixture_rootfs_with_flags(source: &str, name: &str, flags: &[&str]) -> tempfile::TempDir {
    let rootfs = tempfile::tempdir().unwrap();
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(source);
    let elf = rootfs.path().join(name);
    let compile = Command::from_std(carrick_test_support::static_fixture_cc_command(
        &source, &elf,
    ))
    .timeout(Duration::from_secs(30))
    .args(flags)
    .output()
    .expect("run cc");
    assert!(
        compile.status.success(),
        "compile {}: {}; stderr: {}",
        source.display(),
        compile.status,
        String::from_utf8_lossy(&compile.stderr)
    );
    rootfs
}

/// Run `command` with a `--summary-out` record: its output, the record and
/// the run's wall time.
fn soft_run_recorded(
    rootfs: &Path,
    command: &str,
) -> (std::process::Output, serde_json::Value, Duration) {
    let dir = tempfile::tempdir().unwrap();
    let summary = dir.path().join("summary.json");
    let started = std::time::Instant::now();
    let mut run = Command::cargo_bin("carrick").unwrap();
    run.timeout(Duration::from_secs(120))
        .args(["debug", "soft-run", "--rootfs"])
        .arg(rootfs)
        .arg("--el1-elf")
        .arg(el1_elf())
        .arg("--summary-out")
        .arg(&summary);
    // The summary is written on exit. Keep the driver's last two snapshots
    // in the hosted artifacts even if the bounded child never exits.
    if let Some(log_dir) = std::env::var_os("CARRICK_SOFT_A64_LOG_DIR") {
        let name = Path::new(command).file_name().expect("fixture name");
        run.arg("--stall-report").arg(
            PathBuf::from(log_dir)
                .join(name)
                .with_extension("stall.txt"),
        );
    }
    let out = run
        .args(["--", command])
        .output()
        .expect("run carrick debug soft-run");
    let elapsed = started.elapsed();
    let record = std::fs::read(&summary)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or(serde_json::Value::Null);
    (out, record, elapsed)
}

/// The guest entries the run's shared executor lanes made, from its record.
fn executor_entries(record: &serde_json::Value) -> u64 {
    record["executor_entries"].as_u64().unwrap_or(0)
}

/// The `ZoneWaitEnding::Custody` IPC resumes counted in this run's record.
fn ipc_custody_resumes(record: &serde_json::Value) -> u64 {
    record
        .get("ipc_custody_resumes")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or_else(|| panic!("summary missing ipc_custody_resumes counter: {record}"))
}

/// One cause of the EL1 adapter's ring IPC wait census (`ipc_ring_waits`:
/// `parked`, `woke_in_ring`, `woke_deferred`, `leaves`), from its own
/// counter. A record without the census (EL1 counters unavailable) fails,
/// so a zero cannot pass vacuously (#4118).
fn ipc_ring_wait(record: &serde_json::Value, cause: &str) -> u64 {
    record
        .get("ipc_ring_waits")
        .and_then(|waits| waits.get(cause))
        .and_then(serde_json::Value::as_u64)
        .unwrap_or_else(|| panic!("summary missing ipc_ring_waits.{cause}: {record}"))
}

/// The root's own IPC wait stayed in the ring (#4258 L7b.4): it parked there
/// on its registered record and no host zone wait resumed it.
fn assert_root_waited_resident_in_ring(record: &serde_json::Value, row: &str) {
    assert!(
        ipc_ring_wait(record, "parked") >= 1,
        "{row}: no IPC wait enrolled and parked in the ring: {record}"
    );
    assert_eq!(
        ipc_custody_resumes(record),
        0,
        "{row}: a host zone wait resumed the root's IPC operation: {record}"
    );
    assert_root_stayed_resident(record, row);
}

/// The ring path really waits: no pipe, eventfd or epoll call left the ring
/// for the host (`ipc_ring_waits.leaves`, the host-pipe counter), no ring
/// wake was left to the host (`woke_deferred`), and no read, poll or epoll
/// wait was forwarded (#4118, ruling condition 2). The program's one
/// `write(1)` to the CLI's stdout is a real host crossing, not a pipe.
fn assert_no_host_pipe_or_poll(record: &serde_json::Value, row: &str) {
    assert_eq!(
        ipc_ring_wait(record, "leaves"),
        0,
        "{row}: a pipe/epoll call left the ring for the host: {record}"
    );
    assert_eq!(
        ipc_ring_wait(record, "woke_deferred"),
        0,
        "{row}: a ring wake was left to the host: {record}"
    );
    for (nr, name) in [
        (63, "read"),
        (22, "epoll_pwait"),
        (72, "pselect6"),
        (73, "ppoll"),
    ] {
        assert_eq!(
            forwarded_syscall_count(record, nr),
            0,
            "{row}: {name}({nr}) was forwarded to the host instead of waiting in ring: {record}"
        );
    }
}

fn ipc_handbacks(record: &serde_json::Value) -> u64 {
    record
        .get("ipc_handbacks")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or_else(|| panic!("summary missing ipc_handbacks counter: {record}"))
}

/// Forwarded-syscall count for AArch64 syscall `nr` from a `--summary-out`
/// record, asserting that the `forwarded_syscalls` array itself is present and
/// non-empty (so a missing EL1 counter block cannot pass vacuously).
fn forwarded_syscall_count(record: &serde_json::Value, nr: u64) -> u64 {
    let forwarded = record
        .get("forwarded_syscalls")
        .and_then(serde_json::Value::as_array)
        .unwrap_or_else(|| {
            panic!("summary missing forwarded_syscalls array (el1 counters unavailable?): {record}")
        });
    assert!(
        !forwarded.is_empty(),
        "forwarded_syscalls array is unexpectedly empty: {record}"
    );
    forwarded
        .iter()
        .find_map(|entry| {
            let pair = entry.as_array()?;
            (pair.first()?.as_u64() == Some(nr)).then(|| pair.get(1)?.as_u64())?
        })
        .unwrap_or(0)
}

fn soft_run(rootfs: &Path, command: &str) -> std::process::Output {
    Command::cargo_bin("carrick")
        .unwrap()
        .timeout(Duration::from_secs(120))
        .args(["debug", "soft-run", "--rootfs"])
        .arg(rootfs)
        .arg("--el1-elf")
        .arg(el1_elf())
        .args(["--", command])
        .output()
        .expect("run carrick debug soft-run")
}

#[test]
fn soft_run_hello_exits_with_the_guest_status_and_stdout() {
    let rootfs = hello_rootfs();
    let out = soft_run(rootfs.path(), "/hello");
    assert_eq!(
        (out.status.code(), out.stdout.as_slice()),
        (Some(42), b"soft a64 hello\n".as_slice()),
        "carrick debug soft-run /hello; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// #3631 L2b-2: the guest's `exit_group` status is the run's, settled by
/// the shared executor pool: the root ran through `CarrierExecutor` lanes,
/// not a backend loop. On main the root runs in `drive_single_process_syscalls`
/// and the record names no executor entry.
#[test]
fn soft_run_exit_group_status_settles_through_the_executor_pool() {
    let rootfs = hello_rootfs();
    let (out, record, _) = soft_run_recorded(rootfs.path(), "/hello");
    assert_eq!(
        (out.status.code(), out.stdout.as_slice()),
        (Some(42), b"soft a64 hello\n".as_slice()),
        "carrick debug soft-run /hello; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        executor_entries(&record) > 0,
        "the soft root did not run in the shared executor pool: {record}"
    );
}

/// #3631 L2b-2: a `clock_nanosleep` parks the soft root on its owned
/// continuation through the shared executor and resumes it twice, with an
/// idle-peer entry between each load: exit 42 after at least 40 ms. On main the
/// single-process loop has no wait, so the run is a carrier error (125,
/// `unsupported single-process DispatchOutcome WaitOnSleep`).
#[test]
fn soft_run_clock_nanosleep_parks_and_resumes_in_the_executor_pool() {
    let rootfs = fixture_rootfs("a64_sleep.S", "sleep");
    let (out, record, elapsed) = soft_run_recorded(rootfs.path(), "/sleep");
    assert_eq!(
        out.status.code(),
        Some(42),
        "the soft root's sleep did not park and resume to its exit: {record}; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        elapsed >= Duration::from_millis(40),
        "the soft root exited after {elapsed:?}, before its two 20 ms sleeps: both parks did not complete"
    );
    assert!(
        executor_entries(&record) > 0,
        "the soft root did not run in the shared executor pool: {record}"
    );
}

/// #3631 L2b-2: one task waits on its own empty pipe (`ppoll`, 20 ms) and
/// the wait completes, then a blocking-mode read of the byte it writes
/// completes: stdout `p`, exit 42. A pipe read that truly blocks needs a
/// second live writer (a thread or a fork, #3631 L4) or a caught timer
/// signal, which the soft carrier's profile refuses. On main the wait is a
/// carrier error.
#[test]
fn soft_run_pipe_wait_completes_in_one_task_in_the_executor_pool() {
    let rootfs = fixture_rootfs("a64_pipe_wait.S", "pipe_wait");
    let (out, record, elapsed) = soft_run_recorded(rootfs.path(), "/pipe_wait");
    assert_eq!(
        (out.status.code(), out.stdout.as_slice()),
        (Some(42), b"p".as_slice()),
        "the soft root's pipe wait did not complete (91..95 name the failed step): {record}; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        elapsed >= Duration::from_millis(20),
        "the soft root's 20 ms pipe wait returned after {elapsed:?}"
    );
    assert!(
        executor_entries(&record) > 0,
        "the soft root did not run in the shared executor pool: {record}"
    );
}

/// What each host thread of a stalled `carrick` is doing, read from
/// `/proc`: its name, scheduler state, the syscall it is blocked in (number
/// and first argument) and the CPU ticks it used across `window`. A vCPU
/// thread parked in the guest's WFI shows as a futex wait with no ticks; a
/// lane that spins shows ticks.
fn stalled_threads(pid: u32, window: Duration) -> String {
    let tasks = || -> Vec<(String, String, String, u64)> {
        let Ok(entries) = std::fs::read_dir(format!("/proc/{pid}/task")) else {
            return Vec::new();
        };
        let mut rows: Vec<_> = entries
            .flatten()
            .map(|entry| {
                let read = |name: &str| {
                    std::fs::read_to_string(entry.path().join(name))
                        .unwrap_or_default()
                        .trim()
                        .to_owned()
                };
                let stat = read("stat");
                // Fields after the parenthesised name: state is the first,
                // utime and stime the 12th and 13th.
                let after: Vec<&str> = stat
                    .rsplit_once(") ")
                    .map_or(Vec::new(), |(_, rest)| rest.split(' ').collect());
                let ticks = [11, 12]
                    .iter()
                    .filter_map(|&index| after.get(index)?.parse::<u64>().ok())
                    .sum();
                let syscall: Vec<String> = read("syscall")
                    .split(' ')
                    .take(2)
                    .map(str::to_owned)
                    .collect();
                (
                    entry.file_name().to_string_lossy().into_owned(),
                    read("comm"),
                    format!(
                        "{} syscall [{}]",
                        after.first().copied().unwrap_or("?"),
                        syscall.join(" ")
                    ),
                    ticks,
                )
            })
            .collect();
        rows.sort();
        rows
    };
    let before = tasks();
    std::thread::sleep(window);
    tasks()
        .into_iter()
        .map(|(tid, comm, state, ticks)| {
            let used = before
                .iter()
                .find(|row| row.0 == tid)
                .map_or(ticks, |row| ticks.saturating_sub(row.3));
            format!("  tid {tid} {comm}: {state}, {used} ticks in {window:?}\n")
        })
        .collect()
}

/// Run `command` with a `--summary-out` record, bounded by `bound`. A run
/// still going at the bound is a hang: it is diagnosed read-only
/// ([`stalled_threads`]), asked to end with `SIGTERM` (a responsive carrier
/// delivers the guest's default action and still writes its record), and
/// killed if it does not. Returns the exit status (`None`: killed or
/// signalled), stdout, stderr, the record and the stall's diagnosis.
fn soft_run_bounded(
    rootfs: &Path,
    command: &str,
    bound: Duration,
) -> (
    Option<i32>,
    Vec<u8>,
    String,
    serde_json::Value,
    Option<String>,
) {
    soft_run_bounded_with_release(rootfs, command, bound, false)
}

fn soft_run_bounded_with_upper(
    rootfs: &Path,
    upper: &Path,
    command: &str,
    bound: Duration,
) -> (
    Option<i32>,
    Vec<u8>,
    String,
    serde_json::Value,
    Option<String>,
) {
    soft_run_bounded_inner(rootfs, Some(upper), &[command], bound, false)
}

/// [`soft_run_bounded`] for a command with arguments (`argv[0]` first).
fn soft_run_bounded_argv(
    rootfs: &Path,
    argv: &[&str],
    bound: Duration,
) -> (
    Option<i32>,
    Vec<u8>,
    String,
    serde_json::Value,
    Option<String>,
) {
    soft_run_bounded_inner(rootfs, None, argv, bound, false)
}

fn soft_run_bounded_with_release(
    rootfs: &Path,
    command: &str,
    bound: Duration,
    release_after_host_wait: bool,
) -> (
    Option<i32>,
    Vec<u8>,
    String,
    serde_json::Value,
    Option<String>,
) {
    soft_run_bounded_inner(rootfs, None, &[command], bound, release_after_host_wait)
}

fn soft_run_bounded_inner(
    rootfs: &Path,
    upper: Option<&Path>,
    argv: &[&str],
    bound: Duration,
    release_after_host_wait: bool,
) -> (
    Option<i32>,
    Vec<u8>,
    String,
    serde_json::Value,
    Option<String>,
) {
    let dir = tempfile::tempdir().unwrap();
    let summary = dir.path().join("summary.json");
    let (stdout, stderr) = (dir.path().join("stdout"), dir.path().join("stderr"));
    let stall_report = dir.path().join("stall");
    let watch = release_after_host_wait.then(|| {
        carrick_test_support::report_watch::ReportWatch::new(&stall_report)
            .expect("watch the root settlement report before starting the run")
    });
    let mut cmd = std::process::Command::new(assert_cmd::cargo::cargo_bin("carrick"));
    cmd.args(["debug", "soft-run", "--rootfs"]).arg(rootfs);
    if let Some(upper) = upper {
        cmd.arg("--upper").arg(upper);
    }
    let mut child = cmd
        .arg("--el1-elf")
        .arg(el1_elf())
        .arg("--summary-out")
        .arg(&summary)
        .arg("--stall-report")
        .arg(&stall_report)
        .env(
            "CARRICK_RUN_ID",
            format!(
                "4014-cli-{}-{}",
                std::process::id(),
                dir.path().file_name().unwrap().to_string_lossy()
            ),
        )
        .arg("--")
        .args(argv)
        .stdin(if release_after_host_wait {
            std::process::Stdio::piped()
        } else {
            std::process::Stdio::null()
        })
        .stdout(std::fs::File::create(&stdout).unwrap())
        .stderr(std::fs::File::create(&stderr).unwrap())
        .spawn()
        .expect("run carrick debug soft-run");
    if let Some(watch) = watch {
        let settled_report = match watch.wait_for(
            bound,
            carrick_test_support::report_watch::soft_root_has_host_wait,
        ) {
            Ok(report) => report,
            Err(error) => {
                let report = std::fs::read_to_string(&stall_report)
                    .unwrap_or_else(|read| format!("no stall report: {read}"));
                let child_state = child.try_wait().expect("inspect the CLI child");
                let host_threads = stalled_threads(child.id(), Duration::from_millis(500));
                let _ = child.kill();
                let _ = child.wait();
                let stderr = std::fs::read_to_string(&stderr)
                    .unwrap_or_else(|read| format!("no stderr: {read}"));
                panic!(
                    "SIGKILL fixture never established the root host wait: {error}; child: {child_state:?}; host threads: {host_threads}; report: {report}; stderr: {stderr}"
                );
            }
        };
        if !carrick_test_support::report_watch::soft_root_has_host_wait(&settled_report) {
            let _ = child.kill();
            let _ = child.wait();
            panic!("release requires a report of the root's settled host wait");
        }
        use std::io::Write as _;
        child
            .stdin
            .take()
            .expect("release pipe")
            .write_all(b"K")
            .expect("release the guest worker after the root's host wait");
    }
    let wait = |child: &mut std::process::Child, bound: Duration| {
        let started = std::time::Instant::now();
        loop {
            match child.try_wait().expect("wait for carrick") {
                Some(status) => return Some(status),
                None if started.elapsed() >= bound => return None,
                None => std::thread::sleep(Duration::from_millis(20)),
            }
        }
    };
    let (status, stall) = match wait(&mut child, bound) {
        Some(status) => (status.code(), None),
        None => {
            let threads = stalled_threads(child.id(), Duration::from_millis(500));
            let _ = std::process::Command::new("kill")
                .args(["-TERM", &child.id().to_string()])
                .status();
            let ended = wait(&mut child, Duration::from_secs(10));
            if ended.is_none() {
                child.kill().expect("kill the stalled carrick");
                child.wait().expect("reap the stalled carrick");
            }
            (
                None,
                Some(format!(
                    "still running after {bound:?}; SIGTERM {}; host threads:\n{threads}carrier:\n{}",
                    match ended {
                        Some(status) => format!("ended it ({status})"),
                        None => "did not end it (killed)".to_owned(),
                    },
                    std::fs::read_to_string(&stall_report)
                        .unwrap_or_else(|error| format!("  no stall report ({error})\n")),
                )),
            )
        }
    };
    let record = std::fs::read(&summary)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or(serde_json::Value::Null);
    (
        status,
        std::fs::read(&stdout).unwrap_or_default(),
        String::from_utf8_lossy(&std::fs::read(&stderr).unwrap_or_default()).into_owned(),
        record,
        stall,
    )
}

/// The bound on a thread witness: each completes in well under a second, so
/// a run still going is a hang, which fails with its diagnosis instead of
/// holding the lane. It never decides a pass.
const THREAD_RUN_BOUND: Duration = Duration::from_secs(30);

/// One static thread fixture through `carrick debug soft-run`: its exit
/// status and stdout, returning the run's summary record for further assertions.
fn assert_thread_fixture(
    source: &str,
    name: &str,
    stdout: &[u8],
    claim: &str,
) -> serde_json::Value {
    assert_thread_fixture_with_flags(source, name, &[], stdout, claim)
}

/// [`assert_thread_fixture`] with extra compiler `flags` for the fixture.
fn assert_thread_fixture_with_flags(
    source: &str,
    name: &str,
    flags: &[&str],
    stdout: &[u8],
    claim: &str,
) -> serde_json::Value {
    let rootfs = fixture_rootfs_with_flags(source, name, flags);
    let (status, out, stderr, record, stall) =
        soft_run_bounded(rootfs.path(), &format!("/{name}"), THREAD_RUN_BOUND);
    assert_eq!(
        (status, out.as_slice()),
        (Some(42), stdout),
        "{claim} (the fixture's header names its 91..97 exits): {record}; stall: {stall:?}; stderr: {stderr}"
    );
    assert!(
        executor_entries(&record) > 0,
        "the soft threads did not run in the shared executor pool: {record}"
    );
    record
}

/// #3981 / #4258 L7b.3a witness (b): a ring thread's raw `exit(0)` with both a
/// private blocked `SIGUSR1` (`tgkill`) and a group-directed blocked `SIGUSR2`
/// (`kill`) beside a running sibling. The private signal is discarded, the
/// group signal stays pending for the root, and unblocking `SIGUSR2` terminates
/// the group with signal 12 (status 140). Runs with `CARRICK_EL1_CENSUS` so a
/// failure records the exact `ExitPending` / `MemberTerminal` evidence.
#[test]
fn soft_run_member_raw_exit_with_pending_signals_leaves_its_siblings_running() {
    let rootfs = fixture_rootfs("a64_member_raw_exit_pending.S", "member_raw_exit_pending");
    let dir = tempfile::tempdir().unwrap();
    let census_dir = dir.path().join("census");
    std::fs::create_dir_all(&census_dir).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        // `vm_lifecycle::publish_artifact_bytes` rejects group/other-writable
        // parent dirs (`mode & 0o022 != 0`), so force 0700 regardless of umask.
        std::fs::set_permissions(&census_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let summary = dir.path().join("summary.json");
    let mut cmd = std::process::Command::new(assert_cmd::cargo::cargo_bin("carrick"));
    cmd.args(["debug", "soft-run", "--rootfs"])
        .arg(rootfs.path())
        .arg("--el1-elf")
        .arg(el1_elf())
        .arg("--summary-out")
        .arg(&summary)
        .env("CARRICK_EL1_CENSUS", &census_dir)
        .env("CARRICK_RUN_ID", format!("3981-m7-{}", std::process::id()))
        .args(["--", "/member_raw_exit_pending"])
        .stdin(std::process::Stdio::null());
    let out = Command::from_std(cmd)
        .timeout(THREAD_RUN_BOUND)
        .output()
        .expect("run carrick debug soft-run");
    let status = out.status.code();
    let stdout = out.stdout;
    let stderr = String::from_utf8_lossy(&out.stderr);
    let record: serde_json::Value = std::fs::read(&summary)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or(serde_json::Value::Null);
    let census: Vec<String> = std::fs::read_dir(&census_dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| std::fs::read_to_string(entry.path()).ok())
        .collect();
    assert_eq!(
        (status, stdout.as_slice()),
        (Some(140), b"P\n".as_slice()),
        "ring thread raw exit with pending signals diverged: record={record}; census={census:?}; stderr={stderr}"
    );
    assert!(
        executor_entries(&record) > 0,
        "the soft threads did not run in the shared executor pool: {record}"
    );
}

/// #3981 / PR #4273 review P0 (soft A64 guest witness): soft A64 advertises
/// `SignalDelivery::DefaultActionOnly` and `TimerDelivery::Refused`, so a
/// non-init child sleeps an unblocked sibling in `futex_wait`, a leaver sends
/// default-action `SIGALRM` via `kill` and raw-exits, and the parent observes
/// `WTERMSIG == 14` (stdout `S\n`, exit 142).
#[test]
fn soft_run_member_raw_exit_with_default_sigalrm_ends_group() {
    let rootfs = fixture_rootfs(
        "a64_member_raw_exit_default_sigalrm.S",
        "member_raw_exit_default_sigalrm",
    );
    let dir = tempfile::tempdir().unwrap();
    let summary = dir.path().join("summary.json");
    let mut cmd = std::process::Command::new(assert_cmd::cargo::cargo_bin("carrick"));
    cmd.args(["debug", "soft-run", "--rootfs"])
        .arg(rootfs.path())
        .arg("--el1-elf")
        .arg(el1_elf())
        .arg("--summary-out")
        .arg(&summary)
        .env(
            "CARRICK_RUN_ID",
            format!("3981-alrm-{}", std::process::id()),
        )
        .args(["--", "/member_raw_exit_default_sigalrm"])
        .stdin(std::process::Stdio::null());
    let out = Command::from_std(cmd)
        .timeout(THREAD_RUN_BOUND)
        .output()
        .expect("run carrick debug soft-run");
    let status = out.status.code();
    let stdout = out.stdout;
    let stderr = String::from_utf8_lossy(&out.stderr);
    let record: serde_json::Value = std::fs::read(&summary)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or(serde_json::Value::Null);
    assert_eq!(
        (status, stdout.as_slice()),
        (Some(142), b"S\n".as_slice()),
        "default-action SIGALRM on ring thread raw exit diverged: record={record}; stderr={stderr}"
    );
    assert!(
        executor_entries(&record) > 0,
        "the soft threads did not run in the shared executor pool: {record}"
    );
}

/// #4258 L7b.3a witness (c): a forked child leaves by raw `exit(5)` and the
/// parent's `wait4` reads status 5.
#[test]
fn soft_run_forked_child_raw_exit_reports_its_status() {
    assert_thread_fixture(
        "a64_forked_child_raw_exit.S",
        "forked_child_raw_exit",
        b"C\n",
        "a forked soft A64 child's raw exit(5) did not report status 5 to wait4",
    );
}

/// #3901: two live threads hand a futex word back and forth 16 times, then
/// the worker leaves by a raw `exit` and the root joins it on its cleared
/// tid word: stdout `P`, exit 42. On main the soft carrier is
/// `ThreadExecutors::RootOnly`, the thread `clone` is a counted `EAGAIN`
/// and the fixture exits 91.
#[test]
fn soft_run_two_threads_futex_ping_pong() {
    assert_thread_fixture(
        "a64_thread_ping_pong.S",
        "ping_pong",
        b"P\n",
        "two soft A64 threads did not futex ping-pong to their join",
    );
}

/// #3901: a non-last thread's raw `exit` ends that thread only. A runner
/// keeps ticking beside it, the root joins the leaver on its cleared tid
/// word and then sees the runner tick again: stdout `X`, exit 42. Exit 91
/// on main (the first thread `clone` is refused).
#[test]
fn soft_run_non_last_thread_raw_exit_leaves_its_siblings_running() {
    assert_thread_fixture(
        "a64_thread_raw_exit.S",
        "raw_exit",
        b"X\n",
        "a non-last soft A64 thread's raw exit did not leave its siblings running",
    );
}

/// #4099: 4 live thread births, within the initial host stock
/// (`DEFAULT_THREAD_POOL_DEPTH`). EL1 runs each leaf in the ring, where it
/// parks in a timed `FUTEX_WAIT` on the gate; the root's wake hands a leaf
/// to the host, whose first entry must start it with the wait ended (`x0`
/// the wake's result). On main the first entry started it from its saved
/// arguments: the wait "returned" `&gate` and the leaf exited 92. The root
/// joins every leaf: stdout `S`, exit 42, as on Linux.
#[test]
fn soft_run_live_thread_births_within_the_initial_stock() {
    assert_thread_fixture_with_flags(
        "a64_live_thread_births.c",
        "live_births_4",
        &["-DLEAVES=4"],
        b"S\n",
        "4 live soft A64 thread births did not all run and join",
    );
}

/// #4114: 24 live thread births, past the root's lifecycle page. Every
/// leaf stays alive on the gate, so the births cannot reuse an entry: the
/// pool must grow past the page's own `THREAD_POOL_ENTRIES` and the root
/// joins all 24: stdout `S`, exit 42, as on Linux. Red on main: the ARM
/// root's page is stocked by the host ledger, which never links a segment
/// (#2751), so the first clone past the page finds it `Unstockable`, its
/// rerun is a host-issued Forward, and the soft venue counts it ENOSYS
/// (exit 91; stdout names the clone, `C008`, and its errno, `E038`).
#[test]
fn soft_run_live_thread_births_restock_the_pool() {
    assert_thread_fixture(
        "a64_live_thread_births.c",
        "live_births",
        b"S\n",
        "24 live soft A64 thread births did not all run and join",
    );
}

/// #4114: 40 live thread births, past the root's page and its first
/// segment: the 25th and later leaves are born only into a second segment
/// the ring's stock links through the first segment's guest link. Every
/// leaf stays alive, then the root joins all 40: stdout `S`, exit 42, as on
/// Linux. On this PR's red commit the 9th clone is a counted ENOSYS.
#[test]
fn soft_run_live_thread_births_link_a_second_segment() {
    assert_thread_fixture_with_flags(
        "a64_live_thread_births.c",
        "live_births_40",
        &["-DLEAVES=40"],
        b"S\n",
        "40 live soft A64 thread births did not all run and join",
    );
}

/// #3901: `exit_group` ends the process beside a worker that spins in user
/// code and never parks: stdout `G`, exit 42. Exit 91 on main (the thread
/// `clone` is refused).
#[test]
fn soft_run_exit_group_ends_a_running_worker() {
    assert_thread_fixture(
        "a64_exit_group_running_worker.S",
        "exit_group_worker",
        b"G\n",
        "exit_group beside a running soft A64 worker did not end the process",
    );
}

/// Run a #3988 terminal fixture through `carrick debug soft-run`.
fn assert_terminal_status(source: &str, name: &str, expected: i32) -> serde_json::Value {
    let rootfs = fixture_rootfs(source, name);
    let command = format!("/{name}");
    let (status, out, stderr, record, stall) =
        soft_run_bounded(rootfs.path(), &command, THREAD_RUN_BOUND);
    assert_eq!(
        (status, out.as_slice(), stall.as_deref()),
        (Some(expected), &b""[..], None),
        "{command} did not finish with status {expected}: {record}; stderr: {stderr}"
    );
    assert!(
        executor_entries(&record) > 0,
        "the soft threads did not run in the shared executor pool: {record}"
    );
    record
}

// The runtime's typed receipt witness distinguishes signal death from exit 137.
#[test]
fn soft_run_terminal_owner_sigkill_beside_a_blocked_reader_is_signal_9() {
    let rootfs = fixture_rootfs("a64_terminal_owner_sigkill.c", "terminal_sigkill");
    let (status, out, stderr, record, stall) =
        soft_run_bounded_with_release(rootfs.path(), "/terminal_sigkill", THREAD_RUN_BOUND, true);
    assert_eq!(
        (status, out.as_slice(), stall.as_deref()),
        (Some(128 + 9), &b"K"[..], None),
        "SIGKILL fixture failed after the observed root wait: {record}; stderr: {stderr}"
    );
    assert!(
        executor_entries(&record) > 0,
        "no shared executor entry: {record}"
    );
    assert_eq!(
        record["terminal_owner"].as_str(),
        Some("loaded_root_exit"),
        "SIGKILL root exit must publish its settlement receipt: {record}"
    );
}

#[test]
fn soft_run_terminal_owner_refuses_a_root_on_a_futex_wait() {
    let rootfs = fixture_rootfs("a64_terminal_owner_non_object.c", "terminal_non_object");
    let refusal = std::panic::catch_unwind(|| {
        soft_run_bounded_with_release(
            rootfs.path(),
            "/terminal_non_object",
            THREAD_RUN_BOUND,
            true,
        )
    })
    .expect_err("a root futex park must not release the SIGKILL worker");
    let message = refusal
        .downcast_ref::<String>()
        .expect("the refusal includes its diagnostic report");
    assert!(
        message.contains("root read wait evidence: ZoneParkedFutexWait")
            && message.contains("root thread")
            && message.contains("Parked"),
        "the refusal must observe the root parked on a futex: {message}"
    );
}

#[test]
fn soft_run_terminal_owner_exit_group_beside_a_blocked_reader_is_its_code() {
    let _ = assert_terminal_status("a64_terminal_owner_exit_group.c", "terminal_exit_group", 42);
}

#[test]
fn soft_run_terminal_owner_last_member_exit_group_is_its_nonzero_code() {
    let _ = assert_terminal_status(
        "a64_terminal_owner_last_member.c",
        "terminal_last_member",
        77,
    );
}

/// #4006 W status control: the sibling's `exit_group(61)` closes a process
/// whose root is parked on a futex. This schedule does not reach the idle
/// root-exit settlement; it compares native Linux and Carrick status only.
#[test]
fn soft_run_l2a_exit_group_61_matches_native() {
    let rootfs = tempfile::tempdir().expect("create idle terminal rootfs");
    let source =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/a64_terminal_custody.S");
    let binary = rootfs.path().join("idle_root");
    let compile = Command::from_std(carrick_test_support::static_fixture_cc_command(
        &source, &binary,
    ))
    .timeout(Duration::from_secs(30))
    .arg("-Wl,-e,idle_root")
    .output()
    .expect("compile idle terminal fixture");
    assert!(
        compile.status.success(),
        "compile idle terminal fixture: {}; stderr: {}",
        compile.status,
        String::from_utf8_lossy(&compile.stderr)
    );
    let native = Command::new(&binary)
        .timeout(THREAD_RUN_BOUND)
        .output()
        .expect("run idle terminal fixture on native Linux");
    assert_eq!(native.status.code(), Some(61), "native status: {native:?}");
    assert!(native.stdout.is_empty(), "native output: {native:?}");

    let (status, out, stderr, record, stall) =
        soft_run_bounded(rootfs.path(), "/idle_root", THREAD_RUN_BOUND);
    assert_eq!(
        (status, out.as_slice(), stall.as_deref()),
        (Some(61), &b""[..], None),
        "idle terminal did not finish with 61: {record}; stderr: {stderr}"
    );
    assert_eq!(record["exit_code"].as_i64(), Some(61), "summary: {record}");
    assert!(executor_entries(&record) > 0, "summary: {record}");
}

/// #4005: a non-last member takes raw `exit(7)` and clears its child-tid
/// word. Once joined, the root takes raw `exit(79)` as the last member, with
/// no exit-group reservation. The task must report the last member's status.
#[test]
fn soft_run_last_member_raw_exit_reports_its_status() {
    let rootfs = fixture_rootfs("a64_last_raw_exit.S", "last_raw_exit");
    let (out, record, _) = soft_run_recorded(rootfs.path(), "/last_raw_exit");
    assert_eq!(
        out.status.code(),
        Some(79),
        "last raw exit did not report status 79: {record}; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(record["exit_code"].as_i64(), Some(79), "{record}");
    assert!(executor_entries(&record) > 0, "{record}");
}

/// #4005: reverse the membership order. The root's raw `exit(7)` is
/// non-last; the sibling joins its clear-tid word and then takes the final
/// raw `exit(79)`. This is the host-loaded sibling variant of the row.
#[test]
fn soft_run_last_sibling_raw_exit_reports_its_status() {
    let rootfs = fixture_rootfs("a64_last_sibling_raw_exit.S", "last_sibling_raw_exit");
    let (status, out, stderr, record, stall) =
        soft_run_bounded(rootfs.path(), "/last_sibling_raw_exit", THREAD_RUN_BOUND);
    assert_eq!(
        (status, out.as_slice(), stall.as_deref()),
        (Some(79), b"S\n".as_slice(), None),
        "last sibling raw exit did not report status 79: {record}; stderr: {stderr}; stall: {stall:?}",
    );
    assert_eq!(record["exit_code"].as_i64(), Some(79), "{record}");
    assert!(executor_entries(&record) > 0, "{record}");
}

/// #3901 Runtime P0-1: zero-sleep three-thread protocol (`root` -> `worker1` ->
/// `worker2`) where each writer forces a host crossing (`mmap`+`munmap`) while
/// its peer is parked in blocking ring `read(pipe)`, writes the pipe, and exits
/// (stdout `PIPE\n`, exit 42).
///
/// #4118 (director ruling, 2026-12-15) and #4258 L7b.4: the siblings and the
/// root are the ring's, so no host zone wait resumes any of them. Each cause
/// is asserted from its own counter: the root waited on its registered record
/// ([`assert_root_waited_resident_in_ring`]); the ring writer's wake of a
/// parked read, queued in the ring (`woke_in_ring >= 1`, none deferred); and
/// no host-pipe leave and no forwarded read or poll.
#[test]
fn soft_run_two_threads_pipe_wait_resumes_in_ring() {
    let record = assert_thread_fixture(
        "a64_thread_pipe_wait.c",
        "thread_pipe_wait",
        b"PIPE\n",
        "soft A64 threads did not resume blocking ring pipe reads",
    );
    assert_root_waited_resident_in_ring(&record, "pipe wait row");
    assert!(
        ipc_ring_wait(&record, "woke_in_ring") >= 1,
        "pipe wait row: the writer did not wake the parked reader in ring: {record}"
    );
    assert_no_host_pipe_or_poll(&record, "pipe wait row");
}

/// #3901 Runtime P0-1 (`epoll_pwait` Custody): zero-sleep two-thread protocol
/// where `root` blocks in ring `epoll_pwait(epfd, ..., -1)` on a pipe while
/// `worker` forces a host crossing (`mmap`+`munmap`), writes the pipe, and
/// exits, resuming `root`'s `epoll_pwait` in the ring on its registered record
/// (stdout `EPOLL\n`, exit 42, zero forwarded `epoll_pwait`).
///
/// #4118 (director ruling, 2026-12-15) and #4258 L7b.4: each cause from its
/// own counter: the root waited on its registered record
/// ([`assert_root_waited_resident_in_ring`]), the ring writer woke it in the
/// ring (`woke_in_ring >= 1`, none deferred), and no host-pipe leave and no
/// forwarded read or poll.
#[test]
fn soft_run_two_threads_epoll_pwait_resumes_in_ring() {
    let rootfs = fixture_rootfs("a64_thread_epoll_wait.c", "thread_epoll_wait");
    let (status, out, stderr, record, stall) =
        soft_run_bounded_with_release(rootfs.path(), "/thread_epoll_wait", THREAD_RUN_BOUND, true);
    assert_eq!(
        (status, out.as_slice(), stall.as_deref()),
        (Some(42), b"EPOLL\n".as_slice(), None),
        "two soft A64 threads did not resume blocking ring epoll_pwait: {record}; stderr: {stderr}"
    );
    assert!(
        executor_entries(&record) > 0,
        "the soft threads did not run in the shared executor pool: {record}"
    );
    assert_root_waited_resident_in_ring(&record, "epoll_pwait row");
    assert!(
        ipc_ring_wait(&record, "woke_in_ring") >= 1,
        "epoll_pwait row: the writer did not wake the epoll waiter in ring: {record}"
    );
    assert_eq!(
        ipc_ring_wait(&record, "leaves"),
        0,
        "epoll_pwait row: a pipe/epoll call left the ring for the host: {record}"
    );
    assert_eq!(
        ipc_ring_wait(&record, "woke_deferred"),
        0,
        "epoll_pwait row: a ring wake was left to the host: {record}"
    );
    // Exactly 1 forwarded read(63): the worker's single-byte host stdin
    // release barrier after ReportWatch observed root's ZoneParkedObjectWait.
    // Root's ring pipe read must never leave the ring (leaves == 0 above).
    assert_eq!(
        forwarded_syscall_count(&record, 63),
        1,
        "epoll_pwait row: expected exactly 1 forwarded read(63) for the stdin release barrier: {record}"
    );
    for (nr, name) in [(22, "epoll_pwait"), (72, "pselect6"), (73, "ppoll")] {
        assert_eq!(
            forwarded_syscall_count(&record, nr),
            0,
            "epoll_pwait row: {name}({nr}) was forwarded to the host instead of waiting in ring: {record}"
        );
    }
}

/// #3901 N1 / IPC convergence: zero-sleep three-thread protocol reading from
/// ring pipes into fresh untouched anonymous `mmap` pages (blocking reads plus
/// a ready read across a non-inlined frame, stdout `MMAPPAGE\n`, exit 42), the
/// root waiting in the ring on its registered record (#4258 L7b.4).
#[test]
fn soft_run_two_threads_pipe_read_into_untouched_mmap_page() {
    let record = assert_thread_fixture(
        "a64_thread_pipe_mmap.c",
        "thread_pipe_mmap",
        b"MMAPPAGE\n",
        "two soft A64 threads did not read from ring pipes into untouched mmap pages",
    );
    assert_root_waited_resident_in_ring(&record, "pipe-read-into-untouched-mmap row");
}

/// #3918 N1: a pipe read parked in EL1 whose resumed copy targets an
/// untouched `MAP_PRIVATE` file page, then a read into an untouched
/// anonymous page, both complete in ring with the right bytes (stdout
/// `HANDBACK\n`, exit 42, zero forwarded `read`).
///
/// A production soft task has a native process service, so EL1's pipe and
/// splice handbacks take their native branch (`native_signals` guards each
/// handback site in `carrick-el1-linux` `ipc.rs` and `ipc/splice.rs`): the
/// seat's `HostTrap` handback arm stays at zero on this row. Hosted arm64
/// run 48916856925 read `ipc_handbacks == 0`. The arm is not dead for a
/// native task: `ipc/epoll.rs` `pin_epoll`'s `restart` still hands back
/// `IpcHandback::Restart` when another thread replaces the epoll fd between
/// the snapshot and the pin. A mailbox-only image reaches the arm
/// deterministically
/// (`soft_a64_ipc_handback_route_completes_via_complete_forward_and_preserves_el0_state`).
#[test]
fn soft_run_pipe_read_into_non_resident_pages_completes_in_ring_without_handback() {
    let record = assert_thread_fixture(
        "a64_thread_pipe_handback.c",
        "pipe_handback",
        b"HANDBACK\n",
        "a soft A64 pipe read into non-resident pages did not complete with the written bytes",
    );
    assert_eq!(
        forwarded_syscall_count(&record, 63),
        0,
        "a ring pipe read(63) into a non-resident page was forwarded to the host: {record}"
    );
    assert_eq!(
        ipc_handbacks(&record),
        0,
        "a native soft task used the host-only IPC_HANDBACK_NR ABI: {record}"
    );
}

/// #3901 (Go netpoller end-to-end): a static Go program whose goroutines
/// round-trip bytes across two non-blocking `os.Pipe()` pairs through Go's
/// epoll netpoller exits 0 with stdout `pipe=netpoller\n`, keeping `epoll_pwait`
/// / `epoll_pwait2` in ring (`forwarded == 0`).
///
/// Note: on a single-seat vCPU (`GOMAXPROCS=1`), Go's runtime parks and wakes
/// netpoller waiters in-guest (non-blocking `os.Pipe` reads return `EAGAIN`,
/// `epoll_pwait` runs inside `runtime.findrunnable` with no user barrier, and
/// `sysmon`/scheduler futex parks let EL1 switch the woken M in-guest before
/// any host-forwarded `SYS_exit` vacates seat 0). Deterministic coverage of a
/// root's blocking `epoll_pwait` lives in
/// `soft_run_two_threads_epoll_pwait_resumes_in_ring` above.
#[test]
fn soft_run_static_go_os_pipe_netpoller_roundtrip_exits_zero() {
    let rootfs = go_fixture_rootfs("a64_go_netpoller_pipe", "go_netpoller_pipe");
    let (status, out, stderr, record, stall) =
        soft_run_bounded(rootfs.path(), "/go_netpoller_pipe", Duration::from_secs(90));
    assert_eq!(
        (status, out.as_slice()),
        (Some(0), b"pipe=netpoller\n".as_slice()),
        "static Go os.Pipe netpoller round-trip did not exit 0 on soft A64: {record}; stall: {stall:?}; stderr: {stderr}"
    );
    assert!(
        executor_entries(&record) > 0,
        "the Go netpoller threads did not run in the shared executor pool: {record}"
    );
    assert_eq!(
        forwarded_syscall_count(&record, 22),
        0,
        "ring-first epoll_pwait(22) forwarded calls to the host: {record}"
    );
    assert_eq!(
        forwarded_syscall_count(&record, 441),
        0,
        "ring-first epoll_pwait2(441) forwarded calls to the host: {record}"
    );
}

/// #4172 P0-1: a static Go `main` parsing math/big TestIssue45910's
/// huge-exponent rationals exits 0 with every case's verdict. On #4172's
/// 5aed4caf2b the soft A64 go-math_big row stopped making progress at that
/// test for 332 s (run 49965650247) while its earlier 191 tests passed.
#[test]
fn soft_run_static_go_big_rat_huge_exponents_exit_zero() {
    let rootfs = go_fixture_rootfs("a64_go_big_rat_exponent", "big_rat_exponent");
    let (status, out, stderr, record, stall) =
        soft_run_bounded(rootfs.path(), "/big_rat_exponent", Duration::from_secs(180));
    let expected = "1e-1000001 ok=false\n1e-1000000 ok=true\n1e+1000000 ok=true\n\
                    1e+1000001 ok=false\n0p1000000000000 ok=true\n1p-10000001 ok=false\n\
                    1p-10000000 ok=true\n1p+10000000 ok=true\n1p+10000001 ok=false\n\
                    1.770p02041010010011001001 ok=false\nrat exponents done\n";
    assert_eq!(
        (status, String::from_utf8_lossy(&out).as_ref()),
        (Some(0), expected),
        "static Go math/big huge-exponent parse did not exit 0 on soft A64: {record}; stall: {stall:?}; stderr: {stderr}"
    );
}

/// #4172 P0-1, the row's own shape: the host toolchain's static math/big
/// test binary, run as the go-math_big language row runs it (`-test.short
/// -test.run Test`), passes. On #4172's 5aed4caf2b the row passed 191 tests
/// in about 27 s and then made no progress in TestIssue45910 for 332 s
/// (run 49965650247); its parent passed all 231 in 31 s.
///
/// Unoptimized `dev` builds still hang in `TestAddVV` (#4171); this lane runs
/// `carrick` optimized (`--release`) per the #4189 owner decision (2026-12-21).
#[test]
fn soft_run_static_go_math_big_short_tests_pass() {
    let rootfs = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let build = Command::new(go_tool())
        .timeout(Duration::from_secs(600))
        .env("CGO_ENABLED", "0")
        .env("GOOS", "linux")
        .env("GOARCH", "arm64")
        .env("GOCACHE", cache.path())
        .args(["test", "-c", "-trimpath", "-o"])
        .arg(rootfs.path().join("math_big.test"))
        .arg("math/big")
        .output()
        .expect("run go test -c math/big (the hosted arm64 runner image carries Go)");
    assert!(
        build.status.success(),
        "go test -c math/big: {}; stderr: {}",
        build.status,
        String::from_utf8_lossy(&build.stderr)
    );
    let (status, out, stderr, record, stall) = soft_run_bounded_argv(
        rootfs.path(),
        &[
            "/math_big.test",
            "-test.short",
            "-test.run",
            "Test",
            "-test.v",
        ],
        Duration::from_secs(300),
    );
    let out = String::from_utf8_lossy(&out);
    let last = out.lines().rev().take(4).collect::<Vec<_>>();
    assert_eq!(
        (status, out.lines().last()),
        (Some(0), Some("PASS")),
        "math/big -test.short did not pass on soft A64; last lines {last:?}; \
         record: {record}; stall: {stall:?}; stderr: {stderr}"
    );
}

/// A rootfs holding the static Go program in fixture directory `source`,
/// built with the host's Go toolchain (no cgo) to `/name`.
fn go_fixture_rootfs(source: &str, name: &str) -> tempfile::TempDir {
    let rootfs = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(source);
    let build = Command::new(go_tool())
        .timeout(Duration::from_secs(300))
        .current_dir(&source)
        .env("CGO_ENABLED", "0")
        .env("GOOS", "linux")
        .env("GOARCH", "arm64")
        .env("GOFLAGS", "-mod=mod")
        .env("GOCACHE", cache.path())
        .args(["build", "-trimpath", "-o"])
        .arg(rootfs.path().join(name))
        .arg(".")
        .output()
        .expect("run go build (the hosted arm64 runner image carries Go)");
    assert!(
        build.status.success(),
        "go build {}: {}; stderr: {}",
        source.display(),
        build.status,
        String::from_utf8_lossy(&build.stderr)
    );
    rootfs
}

/// #3901 acceptance: a static Go `main` whose four goroutines `time.Sleep`
/// and report through a channel exits 0 with their sum. On main the Go
/// runtime's first thread `clone` is refused and it exits 2 at `newosproc`
/// (#3897).
#[test]
fn soft_run_static_go_goroutines_and_sleep_exit_zero() {
    let rootfs = go_fixture_rootfs("a64_go_goroutines", "goroutines");
    let (status, out, stderr, record, stall) =
        soft_run_bounded(rootfs.path(), "/goroutines", Duration::from_secs(90));
    assert_eq!(
        (status, out.as_slice()),
        (Some(0), b"goroutines sum=10\n".as_slice()),
        "a static Go main with goroutines did not exit 0 on soft A64: {record}; stall: {stall:?}; stderr: {stderr}"
    );
    assert!(
        executor_entries(&record) > 0,
        "the Go threads did not run in the shared executor pool: {record}"
    );
    let forwarded_nanosleep = forwarded_syscall_count(&record, 101);
    assert_eq!(
        forwarded_nanosleep, 0,
        "ring-first nanosleep(101) forwarded {forwarded_nanosleep} calls to the host instead of serving in ring: {record}"
    );
}

/// #4141 (director ruling (a) on #4125): two live threads, a host-loaded
/// leader that never yields (it spins with no syscall) and a ring member that
/// sleeps eight times in `nanosleep`. Each of the member's entries (its birth
/// and every expired sleep) queues it on the zone queue of the slot the
/// leader holds; only a fairness preemption of the leader runs it. The host
/// preemption driver must count that zone-queued member as demand on the
/// leader's CPU at each placement, so the member runs and ends the group with
/// 42 and stdout "R". Without it the member never runs again and the row
/// stalls at its bound.
#[test]
fn soft_run_ring_member_runs_beside_a_spinning_host_leader() {
    let rootfs = fixture_rootfs(
        "a64_ring_member_beside_spinning_leader.c",
        "ring_member_spin",
    );
    let (status, out, stderr, record, stall) =
        soft_run_bounded(rootfs.path(), "/ring_member_spin", THREAD_RUN_BOUND);
    assert_eq!(
        (status, out.as_slice(), stall.as_deref()),
        (Some(42), b"R\n".as_slice(), None),
        "the ring member did not run beside the spinning host leader: {record}; stderr: {stderr}; stall: {stall:?}",
    );
    assert!(executor_entries(&record) > 0, "{record}");
}

/// The refusal side: a command the rootfs lacks never reaches the soft CPU,
/// and exits as a shell's lookup would (127), with no guest output.
#[test]
fn soft_run_refuses_a_missing_command_with_127() {
    let rootfs = hello_rootfs();
    let out = soft_run(rootfs.path(), "/absent");
    assert_eq!(
        (out.status.code(), out.stdout.as_slice()),
        (Some(127), b"".as_slice()),
        "carrick debug soft-run /absent; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The soft CPU work counters of one `--summary-out` record.
#[derive(Debug, Clone, Copy)]
struct SoftCpuWork {
    retired_instructions: u64,
    dispatches: u64,
    executed_blocks: u64,
    decoded_blocks: u64,
    emitted_blocks: u64,
    stage1_walks: u64,
    code_flushes: u64,
    tlb_invalidations: u64,
}

/// Run the static `a64_first_touch.S` fixture with `mode` (`bss`, `anon`,
/// `half` or `none`) and return its soft CPU work and wall time.
fn first_touch_work(rootfs: &Path, mode: &str) -> (SoftCpuWork, Duration) {
    let started = std::time::Instant::now();
    let summary = rootfs.join(format!("summary-{mode}.json"));
    let out = Command::cargo_bin("carrick")
        .unwrap()
        .timeout(Duration::from_secs(120))
        .args(["debug", "soft-run", "--rootfs"])
        .arg(rootfs)
        .arg("--el1-elf")
        .arg(el1_elf())
        .arg("--summary-out")
        .arg(&summary)
        .args(["--", "/touch", mode])
        .output()
        .expect("run carrick debug soft-run");
    let elapsed = started.elapsed();
    assert_eq!(
        out.status.code(),
        Some(0),
        "carrick debug soft-run /touch {mode}; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let record: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&summary).unwrap()).unwrap();
    let work = &record["soft_cpu"];
    let field = |name: &str| {
        work[name]
            .as_u64()
            .unwrap_or_else(|| panic!("summary soft_cpu.{name} in {record}"))
    };
    let work = SoftCpuWork {
        retired_instructions: field("retired_instructions"),
        dispatches: field("dispatches"),
        executed_blocks: field("executed_blocks"),
        decoded_blocks: field("decoded_blocks"),
        emitted_blocks: field("emitted_blocks"),
        stage1_walks: field("stage1_walks"),
        code_flushes: field("code_flushes"),
        tlb_invalidations: field("tlb_invalidations"),
    };
    (work, elapsed)
}

/// A rootfs holding the static `a64_first_touch.S` fixture at `/touch`.
fn first_touch_rootfs() -> tempfile::TempDir {
    let rootfs = tempfile::tempdir().unwrap();
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/a64_first_touch.S");
    let compile = Command::new("cc")
        .timeout(Duration::from_secs(30))
        .args(["-nostdlib", "-static", "-no-pie", "-o"])
        .arg(rootfs.path().join("touch"))
        .arg(&source)
        .output()
        .expect("run cc");
    assert!(
        compile.status.success(),
        "compile a64_first_touch.S: {}; stderr: {}",
        compile.status,
        String::from_utf8_lossy(&compile.stderr)
    );
    rootfs
}

/// Pages `a64_first_touch.S` touches in `anon` mode; `half` touches half.
const FIRST_TOUCH_PAGES: u64 = 64;

/// The soft CPU work one EL0 first touch of a fresh anonymous page may cost
/// (#3787), counted, never timed: `anon` minus `half` is the work of
/// `FIRST_TOUCH_PAGES / 2` first touches alone, with boot, the mmap and every
/// one-time translation cancelled out.
///
/// A first touch is a stage-1 translation fault served by the EL1 image's
/// frame-grant path: it must translate no code (the fault path is resident
/// after the first one), discard no resident code and take no TLB-wide
/// invalidation, and its EL1 work stays inside the per-fault dispatch budget.
/// BSS pages are populated at exec, so `bss` shows the same stores with no
/// fault at all.
#[test]
fn soft_run_anonymous_first_touch_costs_a_bounded_count_per_fault() {
    let rootfs = first_touch_rootfs();
    let runs: Vec<(&str, SoftCpuWork, Duration)> = ["none", "bss", "half", "anon"]
        .into_iter()
        .map(|mode| {
            let (work, elapsed) = first_touch_work(rootfs.path(), mode);
            (mode, work, elapsed)
        })
        .collect();
    for (mode, work, elapsed) in &runs {
        println!("first-touch {mode}: {elapsed:?} {work:?}");
    }
    let work = |mode: &str| runs.iter().find(|(m, ..)| *m == mode).unwrap().1;
    let (half, anon) = (work("half"), work("anon"));
    let faults = FIRST_TOUCH_PAGES / 2;
    let per_fault =
        |f: fn(&SoftCpuWork) -> u64| (f(&anon).saturating_sub(f(&half))) as f64 / faults as f64;
    println!(
        "first-touch per fault: retired={:.1} dispatches={:.1} executed={:.1} decoded={:.2} \
         emitted={:.2} walks={:.1} code_flushes={:.2} tlbi={:.2}",
        per_fault(|w| w.retired_instructions),
        per_fault(|w| w.dispatches),
        per_fault(|w| w.executed_blocks),
        per_fault(|w| w.decoded_blocks),
        per_fault(|w| w.emitted_blocks),
        per_fault(|w| w.stage1_walks),
        per_fault(|w| w.code_flushes),
        per_fault(|w| w.tlb_invalidations),
    );
    // The budget below compares differences: a counter left at zero, or an
    // `anon` run that took no fault, would pass it vacuously.
    assert!(
        half.dispatches > 0 && half.retired_instructions > 0,
        "the summary carries the root vCPU's work: half {half:?}"
    );
    assert!(
        anon.retired_instructions > half.retired_instructions && anon.dispatches > half.dispatches,
        "the anonymous first touches ran EL1 fault work: half {half:?}, anon {anon:?}"
    );
    assert_eq!(
        (anon.code_flushes, anon.tlb_invalidations),
        (half.code_flushes, half.tlb_invalidations),
        "a first touch discarded resident code or invalidated the whole TLB: half {half:?}, anon {anon:?}"
    );
    assert!(
        anon.emitted_blocks.saturating_sub(half.emitted_blocks)
            <= FIRST_TOUCH_PAGES_TRANSLATION_SLACK,
        "first touches translated code per fault: half {half:?}, anon {anon:?}"
    );
    assert!(
        per_fault(|w| w.dispatches) <= FIRST_TOUCH_DISPATCH_BUDGET as f64,
        "a first touch dispatched more than {FIRST_TOUCH_DISPATCH_BUDGET} blocks: half {half:?}, anon {anon:?}"
    );
}

/// Blocks `anon` may translate beyond `half`: its last touches and read-back
/// iterations reach no new code, so only a block split at a different loop
/// exit may differ.
const FIRST_TOUCH_PAGES_TRANSLATION_SLACK: u64 = 8;

/// Host launches one first touch may take. The EL1 frame-grant path retires
/// ~14.5k instructions per fault; with register pairs exiting to their
/// handler it took 4358 launches, with them inline 3249 (#3787). The
/// pending-refusal summary removed the scan of every peer frame-grant
/// mailbox from each served fault: hosted arm64 measured 2745.9 (#3797, run
/// 48074956583). The bound is that measurement plus 2%.
const FIRST_TOUCH_DISPATCH_BUDGET: u64 = 2800;

/// Run `/frames` (with `args`) and return its memory exits.
fn frames_memory_exits(rootfs: &Path, args: &[&str]) -> u64 {
    let dir = tempfile::tempdir().unwrap();
    let summary = dir.path().join("summary.json");
    let out = Command::cargo_bin("carrick")
        .unwrap()
        .timeout(Duration::from_secs(120))
        .args(["debug", "soft-run", "--rootfs"])
        .arg(rootfs)
        .arg("--el1-elf")
        .arg(el1_elf())
        .arg("--summary-out")
        .arg(&summary)
        .args(["--", "/frames"])
        .args(args)
        .output()
        .expect("run carrick debug soft-run");
    let record: serde_json::Value = std::fs::read(&summary)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or(serde_json::Value::Null);
    assert_eq!(
        out.status.code(),
        Some(0),
        "/frames {args:?}: a Go-shaped frame access returned the wrong value: {record}; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    record["soft_cpu"]["memory_exits"]
        .as_u64()
        .unwrap_or_else(|| panic!("summary soft_cpu.memory_exits in {record}"))
}

/// #3897: Go-shaped frames run inline on the soft CPU. `a64_go_frames.S`
/// makes 10000 calls (20000 with an argument) whose prologue (`str x30,
/// [sp, #-48]!`, `stur x29, [sp, #-8]`), body (register-offset LSL and
/// negative SXTW indexes, sign-extending loads) and epilogue (`ldur`, `ldr
/// x30, [sp], #48`) all stay on the frame's one page, checking every loaded
/// value. The 10000 extra calls' memory exits are the per-call cost: on
/// main each call's nine scalar accesses left the block for the memory
/// handler (an empty Go main made 2.2 M such exits, run 48701211112);
/// inline, only a page change exits.
#[test]
fn soft_run_go_shaped_frames_run_inline_without_memory_exits() {
    let rootfs = fixture_rootfs("a64_go_frames.S", "frames");
    let short = frames_memory_exits(rootfs.path(), &[]);
    let long = frames_memory_exits(rootfs.path(), &["twice"]);
    let per_thousand_calls = long.saturating_sub(short) / 10;
    assert!(
        per_thousand_calls < 100,
        "10000 more Go-shaped calls made {} more memory exits ({short} -> {long}): their \
         frame accesses left the block for the handler",
        long.saturating_sub(short)
    );
}

/// The host's Go toolchain, for the minimal static Go row (#3897): `go` on
/// `PATH`, a `GOROOT_*` the hosted runner exports, or its tool cache. A run
/// without one fails rather than skips.
fn go_tool() -> PathBuf {
    if std::process::Command::new("go")
        .arg("version")
        .output()
        .is_ok_and(|out| out.status.success())
    {
        return PathBuf::from("go");
    }
    let exported = std::env::vars_os()
        .filter(|(key, _)| key.to_string_lossy().starts_with("GOROOT_"))
        .map(|(_, root)| PathBuf::from(root).join("bin/go"));
    let cached = std::fs::read_dir("/opt/hostedtoolcache/go")
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path().join("arm64/bin/go"));
    exported.chain(cached).find(|go| go.is_file()).expect(
        "the minimal Go row needs a Go toolchain: go on PATH, GOROOT_*, or /opt/hostedtoolcache/go",
    )
}

/// #3897 / #3901: an empty static Go main (`package main; func main() {}`) on
/// soft A64 spawns its runtime OS threads through the shared executor pool
/// and exits 0 at a bounded soft CPU cost.
///
/// The cost is counted, not timed: before inline scalar admission the
/// translator sent Go's every prologue and epilogue and its indexed loads to
/// the memory handler, 2.2 M memory exits for 16.5 M retired instructions
/// (one per 7.5, hosted run 48701211112); inline, 0.77 M (one per 21.6, run
/// 48705966577).
#[test]
fn soft_run_empty_go_main_exits_zero_at_a_bounded_cost() {
    let rootfs = tempfile::tempdir().unwrap();
    let work = tempfile::tempdir().unwrap();
    std::fs::write(
        work.path().join("main.go"),
        "package main\n\nfunc main() {}\n",
    )
    .unwrap();
    std::fs::write(work.path().join("go.mod"), "module empty\n\ngo 1.21\n").unwrap();
    let build = std::process::Command::new(go_tool())
        .current_dir(work.path())
        .env("CGO_ENABLED", "0")
        .env("GOOS", "linux")
        .env("GOARCH", "arm64")
        .env("GOCACHE", work.path().join("gocache"))
        .args(["build", "-o"])
        .arg(rootfs.path().join("empty"))
        .arg(".")
        .output()
        .expect("run go build");
    assert!(
        build.status.success(),
        "go build: {}",
        String::from_utf8_lossy(&build.stderr)
    );
    let (out, record, elapsed) = soft_run_recorded(rootfs.path(), "/empty");
    if let Some(log_dir) = std::env::var_os("CARRICK_SOFT_A64_LOG_DIR") {
        let _ = std::fs::write(
            PathBuf::from(log_dir).join("empty-go-summary.json"),
            serde_json::to_vec_pretty(&record).unwrap_or_default(),
        );
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "the empty Go main did not exit 0 after {elapsed:?}: \
         {record}; stderr: {stderr}"
    );
    let work = &record["soft_cpu"];
    let field = |name: &str| {
        work[name]
            .as_u64()
            .unwrap_or_else(|| panic!("summary soft_cpu.{name} in {record}"))
    };
    let (retired, memory_exits) = (field("retired_instructions"), field("memory_exits"));
    assert!(
        retired > 1_000_000,
        "the Go runtime ran no real work before its exit: {record}"
    );
    assert!(
        memory_exits * 15 < retired,
        "the empty Go main left its blocks for the memory handler once per {:.1} retired \
         instructions ({memory_exits} of {retired}): Go's frame accesses are not inline; work={work}",
        retired as f64 / memory_exits.max(1) as f64
    );
}

/// #3935: a production soft AArch64 vCPU dropped at the end of `carrick
/// debug soft-run` appends its memory-exit census to the file
/// `CARRICK_SOFT_CENSUS` names (the `Drop for SoftAarch64Vcpu` sink): the
/// run's work counters, its classes and their sites, in records `carrick
/// debug soft-census` ranks. Without the sink the file is never created.
#[test]
fn soft_run_dropped_vcpu_writes_its_slow_path_census() {
    let rootfs = hello_rootfs();
    let dir = tempfile::tempdir().unwrap();
    let census = dir.path().join("census.records");
    let out = Command::cargo_bin("carrick")
        .unwrap()
        .timeout(Duration::from_secs(120))
        .env("CARRICK_SOFT_CENSUS", &census)
        .args(["debug", "soft-run", "--rootfs"])
        .arg(rootfs.path())
        .arg("--el1-elf")
        .arg(el1_elf())
        .args(["--", "/hello"])
        .output()
        .expect("run carrick debug soft-run");
    assert_eq!(
        out.status.code(),
        Some(42),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let text = std::fs::read_to_string(&census).expect("the dropped vCPU wrote its census");
    let records: Vec<_> = text
        .lines()
        .map(|line| {
            carrick_softcpu_aarch64::slow_path::Record::parse(line)
                .unwrap_or_else(|e| panic!("{e:?}: {line}"))
        })
        .collect();
    assert!(records.iter().all(|r| r.isa == "a64"), "{text}");
    use carrick_softcpu_aarch64::slow_path::RecordEntry;
    // Summed over every vCPU the run dropped.
    let work = |name: &str| -> u64 {
        records
            .iter()
            .filter_map(|r| match r.entry {
                RecordEntry::Work { name: n, count } if n == name => Some(count),
                _ => None,
            })
            .sum()
    };
    let retired = work("retired_instructions");
    let exits = work("memory_exits");
    assert!(retired > 0 && exits > 0, "{text}");
    // #3863 slice 1: shared chaining/target-table work counters are emitted on
    // soft A64 alongside the existing work counters.
    for required in [
        "table_hits",
        "table_misses",
        "links_written",
        "link_drops",
        "link_drops{code}",
        "link_drops{tlb}",
        "link_drops{mode}",
    ] {
        assert!(
            records
                .iter()
                .any(|r| matches!(r.entry, RecordEntry::Work { name, .. } if name == required)),
            "missing shared work counter {required}: {text}"
        );
    }
    assert!(work("table_hits") > 0, "expected A64 table hits: {text}");
    assert!(
        work("table_misses") > 0,
        "expected A64 table misses: {text}"
    );
    assert!(
        work("links_written") > 0,
        "expected A64 links_written: {text}"
    );
    assert!(work("link_drops") > 0, "expected A64 link_drops: {text}");
    // The census counts exactly the exits the work counters do.
    let classes: u64 = records
        .iter()
        .filter_map(|r| match r.entry {
            RecordEntry::Class { count, .. } => Some(count),
            _ => None,
        })
        .sum();
    assert_eq!(classes, exits, "{text}");
    assert!(
        records
            .iter()
            .any(|r| matches!(r.entry, RecordEntry::Site { count, .. } if count > 0)),
        "no site records: {text}"
    );

    let ranked = Command::cargo_bin("carrick")
        .unwrap()
        .timeout(Duration::from_secs(10))
        .args(["debug", "soft-census"])
        .arg(&census)
        .output()
        .expect("run carrick debug soft-census");
    assert!(
        ranked.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ranked.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&ranked.stdout).expect("census JSON");
    assert_eq!(report["isas"][0]["isa"], "a64", "{report}");
    assert_eq!(report["isas"][0]["slow_path_total"], exits, "{report}");
}

fn append_tar_entry(builder: &mut tar::Builder<&mut Vec<u8>>, name: &str, bytes: &[u8], mode: u32) {
    let mut header = tar::Header::new_gnu();
    header.set_size(bytes.len() as u64);
    header.set_mode(mode);
    header.set_cksum();
    builder.append_data(&mut header, name, bytes).unwrap();
}

/// Build a pinned local Docker-archive tar (`architecture: "arm64"`,
/// `os: "linux"`) with `files` baked directly into its OCI layer.
fn a64_image_archive(tag: &str, cmd: &[&str], files: &[(&str, &[u8], u32)]) -> Vec<u8> {
    let mut layer = Vec::new();
    {
        let mut tar = tar::Builder::new(&mut layer);
        append_tar_entry(&mut tar, ".keep", b"", 0o644);
        for &(name, bytes, mode) in files {
            append_tar_entry(&mut tar, name, bytes, mode);
        }
        tar.finish().unwrap();
    }
    let config = serde_json::json!({
        "architecture": "arm64",
        "os": "linux",
        "config": {
            "Cmd": cmd,
        },
    });
    let manifest = serde_json::json!([{
        "Config": "config.json",
        "RepoTags": [tag],
        "Layers": ["layer.tar"],
    }]);
    let config_bytes = serde_json::to_vec(&config).unwrap();
    let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
    let mut archive = Vec::new();
    {
        let mut tar = tar::Builder::new(&mut archive);
        append_tar_entry(&mut tar, "manifest.json", &manifest_bytes, 0o644);
        append_tar_entry(&mut tar, "config.json", &config_bytes, 0o644);
        append_tar_entry(&mut tar, "layer.tar", &layer, 0o644);
        tar.finish().unwrap();
    }
    archive
}

fn compile_a64_fixture(source: &str, elf: &Path, extra_flags: &[&str]) {
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(source);
    let compile = Command::new("cc")
        .timeout(Duration::from_secs(30))
        .args(["-nostdlib", "-static", "-no-pie"])
        .args(extra_flags)
        .arg("-o")
        .arg(elf)
        .arg(&source)
        .output()
        .expect("compile aarch64 fixture");
    assert!(
        compile.status.success(),
        "compile {}: {}; stderr: {}",
        source.display(),
        compile.status,
        String::from_utf8_lossy(&compile.stderr)
    );
}

fn load_local_a64_image(home: &Path, archive: &Path) {
    let load = Command::cargo_bin("carrick")
        .unwrap()
        .timeout(Duration::from_secs(15))
        .env("CARRICK_HOME", home)
        .args(["load", "--platform", "linux/arm64", "--input"])
        .arg(archive)
        .output()
        .expect("carrick load local arm64 image");
    assert!(
        load.status.success(),
        "carrick load failed: status {:?}; stderr: {}",
        load.status,
        String::from_utf8_lossy(&load.stderr)
    );
}

/// Any per-run tree or trash payload left inside `<CARRICK_HOME>/scratch`.
/// `HostFsBackend` keeps persistent scratch-root housekeeping entries
/// (`.carrick.sweep.lock`, `.carrick.lock`, content-addressed
/// `.carrick-layer-cache`, and an empty `.carrick-trash` directory); every
/// per-run scratch directory and every entry inside `.carrick-trash` must be
/// reclaimed before `carrick run` exits.
fn leftover_scratch_entries(home: &Path) -> Vec<PathBuf> {
    let scratch = home.join("scratch");
    let Ok(entries) = std::fs::read_dir(&scratch) else {
        return Vec::new();
    };
    let mut leaked = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        match path.file_name().and_then(|n| n.to_str()) {
            Some(".carrick.lock" | ".carrick.sweep.lock" | ".carrick-layer-cache") => {}
            Some(".carrick-trash") => {
                if let Ok(children) = std::fs::read_dir(&path) {
                    for child in children.flatten() {
                        leaked.push(child.path());
                    }
                }
            }
            _ => leaked.push(path),
        }
    }
    leaked
}

fn run_launch_identity_image(
    dir: &Path,
    cmd: &[&str],
    files: &[(&str, &[u8], u32)],
) -> std::process::Output {
    let tag = "a64-launch-identity:latest";
    let archive = dir.join("launch-identity.tar");
    std::fs::write(&archive, a64_image_archive(tag, cmd, files)).unwrap();
    let home = dir.join("home");
    load_local_a64_image(&home, &archive);

    Command::cargo_bin("carrick")
        .unwrap()
        .current_dir(dir)
        .timeout(Duration::from_secs(60))
        .env_remove("CARRICK_A64_ELF")
        .env("CARRICK_HOME", &home)
        .env("CARRICK_RUN_ID", "a64-launch-identity-test")
        .args([
            "run",
            "--platform",
            "linux/arm64",
            "--vcpu",
            "soft",
            "--fs",
            "host",
            "--pull",
            "never",
            tag,
        ])
        .output()
        .expect("carrick run launch identity image")
}

#[test]
fn carrick_run_soft_a64_opens_proc_exe_after_unlink() {
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("launch-identity");
    compile_a64_fixture("a64_proc_launch_identity.S", &elf, &["-DUNLINK_EXEC"]);
    let bytes = std::fs::read(elf).unwrap();
    let out = run_launch_identity_image(
        dir.path(),
        &["/launch-identity"],
        &[("launch-identity", &bytes, 0o755)],
    );
    assert_eq!(
        (out.status.code(), out.stdout.as_slice()),
        (Some(0), b"\x7fELF".as_slice()),
        "expected the retained /proc/self/exe after unlink (91: unlink, 92: proc open, 93: read/write); stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn carrick_run_soft_a64_preserves_prepared_shebang_cmdline() {
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("show-cmdline");
    compile_a64_fixture("a64_proc_launch_identity.S", &elf, &[]);
    let bytes = std::fs::read(elf).unwrap();
    let out = run_launch_identity_image(
        dir.path(),
        &["/script", "two words", ""],
        &[
            ("show-cmdline", &bytes, 0o755),
            ("script", b"#!/show-cmdline interpreter-option\n", 0o755),
        ],
    );
    assert_eq!(
        (out.status.code(), out.stdout.as_slice()),
        (Some(0), b"/script\0two words\0\0".as_slice()),
        "expected prepared shebang cmdline with original argv; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn soft_run_initializes_fresh_dispatcher_cmdline() {
    let rootfs = fixture_rootfs("a64_proc_launch_identity.S", "show-cmdline");
    let out = soft_run(rootfs.path(), "/show-cmdline");
    assert_eq!(
        (out.status.code(), out.stdout.as_slice()),
        (Some(0), b"/show-cmdline\0".as_slice()),
        "expected debug soft-run to install the fresh dispatcher cmdline; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// #3953 (L8a): `carrick run` selects soft A64 on Linux arm64 — both
/// explicitly (`--vcpu soft`) and automatically (when `/dev/kvm` is absent),
/// never silently falling back after a hardware error or under `--vcpu hardware`,
/// matches the native arm64 oracle on a pinned local OCI image (both layer
/// rootfs and `--volume`), emits a `soft-a64` JSON receipt, and cleans up
/// `<CARRICK_HOME>/scratch` after every run.
#[test]
fn carrick_run_soft_a64_explicit_and_auto_selection_match_oracle_and_clean_up() {
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("hello");
    compile_a64_fixture("a64_hello.S", &elf, &[]);
    let elf_bytes = std::fs::read(&elf).unwrap();

    let native = Command::new(&elf)
        .timeout(Duration::from_secs(10))
        .output()
        .expect("run native arm64 oracle");
    assert_eq!(native.stdout, b"soft a64 hello\n");
    assert!(native.stderr.is_empty());
    assert_eq!(native.status.code(), Some(42));

    let archive = dir.path().join("a64-hello.tar");
    std::fs::write(
        &archive,
        a64_image_archive(
            "a64-soft-hello:latest",
            &["/hello"],
            &[("hello", &elf_bytes, 0o755)],
        ),
    )
    .unwrap();
    let home = dir.path().join("home");
    load_local_a64_image(&home, &archive);

    // 1. Explicit `--vcpu soft` with JSON receipt, no `CARRICK_A64_ELF` or
    // `CARRICK_VCPU` needed (embedded EL1 image).
    let explicit = Command::cargo_bin("carrick")
        .unwrap()
        .current_dir(dir.path())
        .timeout(Duration::from_secs(60))
        .env_remove("CARRICK_EL1_CENSUS")
        .env_remove("CARRICK_VCPU")
        .env_remove("CARRICK_A64_ELF")
        .env("CARRICK_HOME", &home)
        .env("CARRICK_RUN_ID", "a64-soft-run-explicit-test")
        .args([
            "run",
            "--json",
            "--platform",
            "linux/arm64",
            "--vcpu",
            "soft",
            "--pull",
            "never",
            "a64-soft-hello:latest",
        ])
        .output()
        .expect("carrick run --vcpu soft");
    assert_eq!(
        explicit.status.code(),
        native.status.code(),
        "explicit --vcpu soft failed; stdout: {}; stderr: {}",
        String::from_utf8_lossy(&explicit.stdout),
        String::from_utf8_lossy(&explicit.stderr)
    );
    assert!(
        explicit.stderr.is_empty(),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&explicit.stderr)
    );
    let envelope = explicit
        .stdout
        .strip_prefix(b"soft a64 hello\n")
        .unwrap_or_else(|| {
            panic!(
                "missing guest stdout prefix before JSON receipt; stdout: {}",
                String::from_utf8_lossy(&explicit.stdout)
            )
        });
    let json: serde_json::Value = serde_json::from_slice(envelope).expect("run JSON receipt");
    let witness = &json["report"]["execution_witness"];
    assert_eq!(witness["backend"], "soft-a64", "report: {json}");
    // The write leaves the ring as its host-file service and the guest enters
    // again after it; the resident root's calls never take host dispatch.
    assert!(
        witness["guest_entries"].as_u64().is_some_and(|n| n >= 2),
        "the guest's write must leave the ring and return: {json}"
    );
    assert_eq!(
        witness["host_forwards"], 0,
        "the ring serves the resident root's calls: {json}"
    );
    assert!(
        leftover_scratch_entries(&home).is_empty(),
        "scratch dir leaked after explicit soft run: {:?}",
        leftover_scratch_entries(&home)
    );

    // 2. Bind-mount (`--volume`) rootfs contract through `carrick run`.
    let mounted = Command::cargo_bin("carrick")
        .unwrap()
        .current_dir(dir.path())
        .timeout(Duration::from_secs(60))
        .env_remove("CARRICK_EL1_CENSUS")
        .env_remove("CARRICK_VCPU")
        .env_remove("CARRICK_A64_ELF")
        .env("CARRICK_HOME", &home)
        .env("CARRICK_RUN_ID", "a64-soft-run-volume-test")
        .args([
            "run",
            "--platform",
            "linux/arm64",
            "--vcpu",
            "soft",
            "--pull",
            "never",
            "--volume",
            &format!("{}:/mounted-hello:ro", elf.display()),
            "a64-soft-hello:latest",
            "/mounted-hello",
        ])
        .output()
        .expect("carrick run --vcpu soft --volume");
    assert_eq!(
        (mounted.status.code(), mounted.stdout.as_slice()),
        (native.status.code(), native.stdout.as_slice()),
        "bind-mounted entrypoint failed; stderr: {}",
        String::from_utf8_lossy(&mounted.stderr)
    );
    assert!(
        mounted.stderr.is_empty(),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&mounted.stderr)
    );
    assert!(
        leftover_scratch_entries(&home).is_empty(),
        "scratch dir leaked after volume run: {:?}",
        leftover_scratch_entries(&home)
    );

    // 3. Automatic selection (`--vcpu` omitted and `CARRICK_VCPU` unset).
    let kvm_absent = matches!(
        std::fs::metadata("/dev/kvm"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound
    );
    let auto_run = Command::cargo_bin("carrick")
        .unwrap()
        .current_dir(dir.path())
        .timeout(Duration::from_secs(60))
        .env_remove("CARRICK_EL1_CENSUS")
        .env_remove("CARRICK_VCPU")
        .env_remove("CARRICK_A64_ELF")
        .env("CARRICK_HOME", &home)
        .env("CARRICK_RUN_ID", "a64-soft-run-auto-test")
        .args([
            "run",
            "--json",
            "--platform",
            "linux/arm64",
            "--pull",
            "never",
            "a64-soft-hello:latest",
        ])
        .output()
        .expect("carrick run auto");
    if kvm_absent {
        assert_eq!(
            auto_run.status.code(),
            native.status.code(),
            "auto selection without /dev/kvm failed; stdout: {}; stderr: {}",
            String::from_utf8_lossy(&auto_run.stdout),
            String::from_utf8_lossy(&auto_run.stderr)
        );
        assert!(
            auto_run.stderr.is_empty(),
            "unexpected stderr: {}",
            String::from_utf8_lossy(&auto_run.stderr)
        );
        let auto_envelope = auto_run
            .stdout
            .strip_prefix(b"soft a64 hello\n")
            .expect("guest stdout prefix before JSON receipt on auto run");
        let auto_json: serde_json::Value =
            serde_json::from_slice(auto_envelope).expect("auto run JSON receipt");
        assert_eq!(
            auto_json["report"]["execution_witness"]["backend"], "soft-a64",
            "auto report: {auto_json}"
        );
        assert!(
            auto_json["report"]["execution_witness"]["guest_entries"]
                .as_u64()
                .is_some_and(|n| n >= 1),
            "auto soft A64 run must record guest entries: {auto_json}"
        );
    } else {
        assert_eq!(
            auto_run.status.code(),
            Some(125),
            "auto must refuse silent fallback when /dev/kvm is present or errored; stdout: {}; stderr: {}",
            String::from_utf8_lossy(&auto_run.stdout),
            String::from_utf8_lossy(&auto_run.stderr)
        );
    }
    assert!(
        leftover_scratch_entries(&home).is_empty(),
        "scratch dir leaked after auto run: {:?}",
        leftover_scratch_entries(&home)
    );

    // 4. Explicit `--vcpu hardware` must refuse cleanly (never fall back to soft).
    let hardware = Command::cargo_bin("carrick")
        .unwrap()
        .current_dir(dir.path())
        .timeout(Duration::from_secs(30))
        .env_remove("CARRICK_EL1_CENSUS")
        .env_remove("CARRICK_VCPU")
        .env_remove("CARRICK_A64_ELF")
        .env("CARRICK_HOME", &home)
        .env("CARRICK_RUN_ID", "a64-soft-run-hardware-refusal-test")
        .args([
            "run",
            "--platform",
            "linux/arm64",
            "--vcpu",
            "hardware",
            "--pull",
            "never",
            "a64-soft-hello:latest",
        ])
        .output()
        .expect("carrick run --vcpu hardware");
    assert_eq!(
        hardware.status.code(),
        Some(125),
        "explicit --vcpu hardware must refuse on Linux/AArch64; stdout: {}; stderr: {}",
        String::from_utf8_lossy(&hardware.stdout),
        String::from_utf8_lossy(&hardware.stderr)
    );
    assert!(hardware.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&hardware.stderr)
            .to_lowercase()
            .contains("unsupported"),
        "expected unsupported error on stderr: {}",
        String::from_utf8_lossy(&hardware.stderr)
    );
    assert!(
        leftover_scratch_entries(&home).is_empty(),
        "scratch dir leaked after hardware refusal: {:?}",
        leftover_scratch_entries(&home)
    );
}

/// #3953 (L8a): boot failures through `carrick run --vcpu soft` (malformed ELF
/// -> 126, missing entrypoint -> 127, and EL1-region-overlapping ELF failing
/// image finalization -> 125) leave `<CARRICK_HOME>/scratch` clean and allow a
/// subsequent valid run to succeed.
#[test]
fn carrick_run_soft_a64_boot_failure_cleans_up_scratch_and_subsequent_run_succeeds() {
    let dir = tempfile::tempdir().unwrap();
    let hello = dir.path().join("hello");
    compile_a64_fixture("a64_hello.S", &hello, &[]);
    let hello_bytes = std::fs::read(&hello).unwrap();

    // Link a valid AArch64 ELF directly at `EL1_REGION_BASE` so ELF parsing
    // succeeds and soft-root boot fails during image finalization (exit 125).
    let overlap = dir.path().join("overlap");
    let ttext = format!("-Wl,-Ttext={:#x}", carrick_el1_abi::EL1_REGION_BASE);
    compile_a64_fixture("a64_hello.S", &overlap, &[&ttext]);
    let overlap_bytes = std::fs::read(&overlap).unwrap();

    let archive = dir.path().join("a64-bootfail.tar");
    std::fs::write(
        &archive,
        a64_image_archive(
            "a64-soft-bootfail:latest",
            &["/hello"],
            &[
                ("hello", &hello_bytes, 0o755),
                ("not-an-elf", b"not an elf\n", 0o755),
                ("el1-overlap", &overlap_bytes, 0o755),
            ],
        ),
    )
    .unwrap();
    let home = dir.path().join("home");
    load_local_a64_image(&home, &archive);

    let run_cmd = |cmd: &str, run_id: &str| {
        Command::cargo_bin("carrick")
            .unwrap()
            .current_dir(dir.path())
            .timeout(Duration::from_secs(60))
            .env_remove("CARRICK_EL1_CENSUS")
            .env_remove("CARRICK_VCPU")
            .env_remove("CARRICK_A64_ELF")
            .env("CARRICK_HOME", &home)
            .env("CARRICK_RUN_ID", run_id)
            .args([
                "run",
                "--platform",
                "linux/arm64",
                "--vcpu",
                "soft",
                "--pull",
                "never",
                "a64-soft-bootfail:latest",
                cmd,
            ])
            .output()
            .expect("carrick run")
    };

    // 1. Non-ELF entrypoint -> 126 (runc/shell convention) + clean scratch.
    let bad_elf = run_cmd("/not-an-elf", "a64-soft-bootfail-not-elf");
    assert_eq!(
        bad_elf.status.code(),
        Some(126),
        "malformed ELF must exit 126; stdout: {}; stderr: {}",
        String::from_utf8_lossy(&bad_elf.stdout),
        String::from_utf8_lossy(&bad_elf.stderr)
    );
    assert!(
        leftover_scratch_entries(&home).is_empty(),
        "scratch dir leaked after 126 failure: {:?}",
        leftover_scratch_entries(&home)
    );

    // 2. Missing entrypoint -> 127 + clean scratch.
    let missing = run_cmd("/no-such-binary", "a64-soft-bootfail-missing");
    assert_eq!(
        missing.status.code(),
        Some(127),
        "missing entrypoint must exit 127; stdout: {}; stderr: {}",
        String::from_utf8_lossy(&missing.stdout),
        String::from_utf8_lossy(&missing.stderr)
    );
    assert!(
        leftover_scratch_entries(&home).is_empty(),
        "scratch dir leaked after 127 failure: {:?}",
        leftover_scratch_entries(&home)
    );

    // 3. Boot-time image finalization failure -> 125 + clean scratch.
    let overlap_run = run_cmd("/el1-overlap", "a64-soft-bootfail-overlap");
    assert_eq!(
        overlap_run.status.code(),
        Some(125),
        "EL1-overlapping ELF must fail boot with 125; stdout: {}; stderr: {}",
        String::from_utf8_lossy(&overlap_run.stdout),
        String::from_utf8_lossy(&overlap_run.stderr)
    );
    assert!(
        leftover_scratch_entries(&home).is_empty(),
        "scratch dir leaked after 125 boot failure: {:?}",
        leftover_scratch_entries(&home)
    );

    // 4. Subsequent valid run in the same CARRICK_HOME succeeds cleanly.
    let recovered = run_cmd("/hello", "a64-soft-bootfail-recovered");
    assert_eq!(
        (recovered.status.code(), recovered.stdout.as_slice()),
        (Some(42), b"soft a64 hello\n".as_slice()),
        "subsequent valid run after boot failure failed; stderr: {}",
        String::from_utf8_lossy(&recovered.stderr)
    );
    assert!(
        leftover_scratch_entries(&home).is_empty(),
        "scratch dir leaked after recovery run: {:?}",
        leftover_scratch_entries(&home)
    );
}

/// #3953 (L8a): signal-ingress contract through `carrick run --vcpu soft`.
/// Under `--pid host`, a host `SIGTERM` sent after the guest prints `"R\n"`
/// must be caught by the carrier signal pump, delivered into the soft A64
/// guest (default action -> exit 143 with a JSON receipt naming `soft-a64`),
/// and leave `<CARRICK_HOME>/scratch` clean — never killing the carrier with
/// raw host signal 15.
#[test]
fn carrick_run_soft_a64_forwards_host_sigterm_and_cleans_up() {
    use std::io::Read as _;
    use wait_timeout::ChildExt as _;

    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("sigwait");
    compile_a64_fixture("a64_sigterm_wait.S", &elf, &[]);
    let elf_bytes = std::fs::read(&elf).unwrap();

    let archive = dir.path().join("a64-sigwait.tar");
    std::fs::write(
        &archive,
        a64_image_archive(
            "a64-soft-sigwait:latest",
            &["/sigwait"],
            &[("sigwait", &elf_bytes, 0o755)],
        ),
    )
    .unwrap();
    let home = dir.path().join("home");
    load_local_a64_image(&home, &archive);

    let mut child = std::process::Command::new(assert_cmd::cargo::cargo_bin("carrick"))
        .current_dir(dir.path())
        .env_remove("CARRICK_EL1_CENSUS")
        .env_remove("CARRICK_VCPU")
        .env_remove("CARRICK_A64_ELF")
        .env("CARRICK_HOME", &home)
        .env("CARRICK_RUN_ID", "a64-soft-run-sigterm-test")
        .args([
            "run",
            "--json",
            "--platform",
            "linux/arm64",
            "--vcpu",
            "soft",
            "--pid",
            "host",
            "--pull",
            "never",
            "a64-soft-sigwait:latest",
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn carrick run --vcpu soft");

    let mut stdout = child.stdout.take().unwrap();
    let mut stderr = child.stderr.take().unwrap();

    // Synchronize on the guest's ready marker "R\n" (no sleep).
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        let mut ready = [0u8; 2];
        let ready_res = stdout.read_exact(&mut ready);
        let _ = ready_tx.send(ready_res.map(|()| ready));
        let mut rest = Vec::new();
        let _ = stdout.read_to_end(&mut rest);
        rest
    });

    let ready = ready_rx
        .recv_timeout(Duration::from_secs(30))
        .expect("timed out waiting for guest ready marker R\\n")
        .expect("guest exited before writing R\\n");
    assert_eq!(&ready, b"R\n");

    // SAFETY: `child.id()` is our live child process; send SIGTERM.
    let rc = unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
    assert_eq!(rc, 0, "kill(SIGTERM) failed");

    let status = child
        .wait_timeout(Duration::from_secs(30))
        .expect("wait_timeout")
        .unwrap_or_else(|| {
            let _ = child.kill();
            let _ = child.wait();
            panic!("carrick run did not exit after host SIGTERM");
        });
    let rest_stdout = reader.join().expect("join stdout reader");
    let mut stderr_bytes = Vec::new();
    let _ = stderr.read_to_end(&mut stderr_bytes);

    assert_eq!(
        status.code(),
        Some(143),
        "host SIGTERM must be delivered to guest (exit 143, not host signal death); status={status:?}; stdout={}; stderr={}",
        String::from_utf8_lossy(&rest_stdout),
        String::from_utf8_lossy(&stderr_bytes)
    );
    let json: serde_json::Value =
        serde_json::from_slice(&rest_stdout).expect("JSON receipt after guest SIGTERM");
    assert_eq!(json["exit_code"], 143, "report: {json}");
    assert_eq!(
        json["report"]["execution_witness"]["backend"], "soft-a64",
        "report: {json}"
    );
    assert!(
        leftover_scratch_entries(&home).is_empty(),
        "scratch dir leaked after SIGTERM exit: {:?}",
        leftover_scratch_entries(&home)
    );
}
/// Host-side identity of one lower file: mode, uid, gid, mtime and its
/// sorted xattr names. The shared image-layer cache must never change.
type LowerFileIdentity = (u32, u32, u32, i64, i64, Vec<String>);

fn lower_file_identity(path: &Path) -> LowerFileIdentity {
    use std::os::unix::fs::MetadataExt as _;
    let meta = std::fs::symlink_metadata(path).unwrap();
    let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
    let mut names = vec![0u8; 4096];
    // SAFETY: `c` is NUL-terminated; `names` is writable for its length.
    let len = unsafe { libc::llistxattr(c.as_ptr(), names.as_mut_ptr().cast(), names.len()) };
    assert!(len >= 0, "llistxattr: {}", std::io::Error::last_os_error());
    names.truncate(len as usize);
    let mut list: Vec<String> = names
        .split(|&b| b == 0)
        .filter(|n| !n.is_empty())
        .map(|n| String::from_utf8_lossy(n).into_owned())
        .collect();
    list.sort();
    (
        meta.mode(),
        meta.uid(),
        meta.gid(),
        meta.mtime(),
        meta.mtime_nsec(),
        list,
    )
}

/// #3963, soft A64 over a layered root (immutable host lower, writable
/// host upper, as a cached image runs): `fchmod`, `fchown`, `futimens` and
/// `fsetxattr` through an `O_RDONLY` descriptor of a lower file answer 0
/// and land as Docker's overlay2 copy-up does (`a64_lower_fd_meta.S` checks
/// `fstat(fd)`, `stat(path)`, `fgetxattr(fd)` and the fd's nonzero file
/// position), while the lower file's host mode, owner, mtime, xattr list
/// and bytes stay exactly as they were.
#[test]
fn soft_run_fd_metadata_on_a_lower_file_copies_up_and_keeps_the_lower() {
    const PASSWD: &[u8] = b"root:x:0:0:root:/root:/bin/sh\n";
    let lower = fixture_rootfs("a64_lower_fd_meta.S", "fdmeta");
    std::fs::create_dir_all(lower.path().join("etc")).unwrap();
    let passwd = lower.path().join("etc/passwd");
    std::fs::write(&passwd, PASSWD).unwrap();
    std::fs::set_permissions(&passwd, std::os::unix::fs::PermissionsExt::from_mode(0o644)).unwrap();
    let before = lower_file_identity(&passwd);
    let upper = tempfile::tempdir().unwrap();
    let out = Command::cargo_bin("carrick")
        .unwrap()
        .timeout(Duration::from_secs(120))
        .args(["debug", "soft-run", "--rootfs"])
        .arg(lower.path())
        .arg("--upper")
        .arg(upper.path())
        .arg("--el1-elf")
        .arg(el1_elf())
        .args(["--", "/fdmeta"])
        .output()
        .expect("run carrick debug soft-run");
    // The shared lower first: a guest row can pass only by rewriting it.
    assert_eq!(
        lower_file_identity(&passwd),
        before,
        "the immutable lower's mode, owner, mtime or xattrs changed"
    );
    assert_eq!(std::fs::read(&passwd).unwrap(), PASSWD);
    // A failed step exits with its number after writing its 8-byte result
    // first on stderr (the run's summary line follows).
    let failed = out
        .stderr
        .get(..8)
        .map(|raw| i64::from_le_bytes(raw.try_into().unwrap()));
    assert_eq!(
        out.status.code(),
        Some(0),
        "failed step (exit status) with result {failed:?}; stdout: {} stderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

enum L2aTerminal {
    Exited(i32),
    Signaled(i32),
}

fn assert_l2a_terminal(entry: &str, marker: &[u8], terminal: L2aTerminal) -> serde_json::Value {
    let rootfs = fixture_rootfs_with_flags(
        "a64_l2a_status_controls.S",
        entry,
        &[&format!("-Wl,-e,{entry}")],
    );
    let native = Command::new(rootfs.path().join(entry))
        .timeout(THREAD_RUN_BOUND)
        .output()
        .expect("run the Linux/arm64 oracle");
    let (native_status, code) = match terminal {
        L2aTerminal::Exited(code) => ((Some(code), None), code),
        L2aTerminal::Signaled(signal) => ((None, Some(signal)), 128 + signal),
    };
    assert_eq!(
        (
            native.status.code(),
            native.status.signal(),
            native.stdout.as_slice()
        ),
        (native_status.0, native_status.1, marker),
        "{entry}: native Linux terminal status and boundary marker"
    );
    let (status, out, stderr, record, stall) =
        soft_run_bounded(rootfs.path(), &format!("/{entry}"), THREAD_RUN_BOUND);
    assert_eq!(
        (status, out.as_slice()),
        (Some(code), marker),
        "{entry}: guest terminal status and boundary marker; summary: {record}; stall: {stall:?}; stderr: {stderr}"
    );
    assert_eq!(
        record["exit_code"].as_i64(),
        Some(i64::from(code)),
        "{entry}: run summary must publish the guest terminal status: {record}"
    );
    assert!(executor_entries(&record) > 0, "{entry}: {record}");
    record
}

#[test]
#[ignore = "status control for #3988 (L2a)"]
fn soft_run_l2a_sigkill_beside_untouched_pipe_read() {
    // signal(7): SIGKILL terminates the whole process. soft-run encodes
    // asynchronous guest death in the shell-compatible exit code (128+9).
    assert_l2a_terminal("kill_reader", b"T", L2aTerminal::Signaled(9));
}

#[test]
#[ignore = "status control for #3988 (L2a)"]
fn soft_run_l2a_exit_group_beside_untouched_pipe_read() {
    // exit_group(2): the status of the closing process is 42.
    assert_l2a_terminal("exit_group_with_reader", b"T", L2aTerminal::Exited(42));
}

#[test]
#[ignore = "status control for #3988 (L2a)"]
fn soft_run_l2a_last_member_publishes_nonzero_group_status() {
    // The sibling observes the root's clear_child_tid before exit_group(43).
    assert_l2a_terminal("last_member", b"L", L2aTerminal::Exited(43));
}

/// Run the `passed` rows that `rows` selects from this binary, ten times over,
/// while `load` host threads consume execution capacity. The load threads are
/// test-only: they cannot change the guest-visible path or satisfy any row's
/// assertion.
fn assert_rows_hold_under_load(run_id: &str, rows: &[&str], passed: usize, load: usize) {
    let spinning = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let workers: Vec<_> = (0..load)
        .map(|_| {
            let spinning = spinning.clone();
            std::thread::spawn(move || {
                while spinning.load(std::sync::atomic::Ordering::Relaxed) {
                    std::hint::spin_loop();
                }
            })
        })
        .collect();
    for population in 0..10 {
        let output = Command::new(std::env::current_exe().unwrap())
            .env("CARRICK_ALLOW_LOAD", "1")
            .env(
                "CARRICK_RUN_ID",
                format!("{run_id}-{}-{population}", std::process::id()),
            )
            .timeout(Duration::from_secs(300))
            .args(rows)
            .args(["--nocapture", "--test-threads=1"])
            .output()
            .expect("run the rows under load");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success()
                && stdout.contains(&format!("test result: ok. {passed} passed;")),
            "{rows:?} under load, population {population} ({}):\n{stdout}\n{stderr}",
            output.status
        );
    }
    spinning.store(false, std::sync::atomic::Ordering::Relaxed);
    for worker in workers {
        worker.join().expect("join deliberate load worker");
    }
}

/// The hosted runtime recipe passes a name filter to libtest and has no
/// ignored-test switch. An explicit filter selects this launcher, which
/// runs the same ignored rows that a direct libtest invocation selects.
/// Unfiltered CI does not opt into the red rows.
#[test]
fn dispatch_l2a_ignored_witnesses() {
    if !std::env::args_os().any(|arg| arg == "dispatch_l2a_ignored_witnesses") {
        return;
    }
    assert_rows_hold_under_load("w3990-soft-a64", &["soft_run_l2a_", "--ignored"], 3, 1);
}

/// #4258 L7b.4: the resident root's rows race its worker, its child and the
/// host's stdin, so they are also run as a population, with every host CPU
/// busy. An explicit filter selects this launcher.
#[test]
fn dispatch_root_resident_rows_under_load() {
    if !std::env::args_os().any(|arg| arg == "dispatch_root_resident_rows_under_load") {
        return;
    }
    let cpus = std::thread::available_parallelism().map_or(1, usize::from);
    assert_rows_hold_under_load("l7b4-soft-a64", &["soft_run_root_resident_"], 9, cpus);
}

/// #4078 C3: `carrick debug soft-run` must stream guest stdout and stderr live
/// before the guest exits (using `StdioMode::Inherit`, matching `carrick run`),
/// rather than buffering all output until exit.
#[test]
fn soft_run_streams_stdout_and_stderr_before_guest_exit() {
    use std::io::{Read as _, Write as _};
    use wait_timeout::ChildExt as _;

    let rootfs = fixture_rootfs("a64_stream_stdout_before_exit.S", "stream_stdout");
    let diag = tempfile::tempdir().unwrap();
    let stall_report = diag.path().join("stall");
    let summary = diag.path().join("summary.json");
    let bin = assert_cmd::cargo::cargo_bin("carrick");
    let mut child = std::process::Command::new(bin)
        .args(["debug", "soft-run", "--rootfs"])
        .arg(rootfs.path())
        .arg("--el1-elf")
        .arg(el1_elf())
        .arg("--summary-out")
        .arg(&summary)
        .arg("--stall-report")
        .arg(&stall_report)
        .args(["--", "/stream_stdout"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn carrick debug soft-run");

    let dump_stall = |child: &mut std::process::Child| -> String {
        let threads = stalled_threads(child.id(), Duration::from_millis(500));
        let report = std::fs::read_to_string(&stall_report)
            .unwrap_or_else(|error| format!("  no stall report ({error})\n"));
        let _ = std::process::Command::new("kill")
            .args(["-TERM", &child.id().to_string()])
            .status();
        let ended = child.wait_timeout(Duration::from_secs(5)).ok().flatten();
        if ended.is_none() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let record = std::fs::read_to_string(&summary)
            .unwrap_or_else(|error| format!("no summary ({error})"));
        format!(
            "SIGTERM {}; host threads:\n{threads}carrier:\n{report}\nsummary:\n{record}",
            match ended {
                Some(status) => format!("ended it ({status})"),
                None => "did not end it (killed)".to_owned(),
            }
        )
    };

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let mut stderr = child.stderr.take().unwrap();

    let (out_tx, out_rx) = std::sync::mpsc::channel();
    let mut out_reader = Some(std::thread::spawn(move || {
        let mut live = [0u8; 5];
        let res = stdout.read_exact(&mut live);
        let _ = out_tx.send(res.map(|()| live));
        let mut rest = Vec::new();
        let _ = stdout.read_to_end(&mut rest);
        rest
    }));

    let (err_tx, err_rx) = std::sync::mpsc::channel();
    let mut err_reader = Some(std::thread::spawn(move || {
        let mut live = [0u8; 5];
        let res = stderr.read_exact(&mut live);
        let _ = err_tx.send(res.map(|()| live));
        let mut rest = Vec::new();
        let _ = stderr.read_to_end(&mut rest);
        rest
    }));

    let live_out = match out_rx.recv_timeout(Duration::from_secs(15)) {
        Ok(Ok(bytes)) => bytes,
        other => {
            let stall = dump_stall(&mut child);
            let rest_err = err_reader
                .take()
                .and_then(|reader| reader.join().ok())
                .unwrap_or_default();
            panic!(
                "stdout did not stream LIVE\\n before guest exit (buffered until exit?): {other:?}\n{stall}\nrest_err={:?}",
                String::from_utf8_lossy(&rest_err)
            );
        }
    };
    assert_eq!(&live_out, b"LIVE\n");

    let live_err = match err_rx.recv_timeout(Duration::from_secs(15)) {
        Ok(Ok(bytes)) => bytes,
        other => {
            let stall = dump_stall(&mut child);
            let rest_out = out_reader
                .take()
                .and_then(|reader| reader.join().ok())
                .unwrap_or_default();
            panic!(
                "stderr did not stream ERR!\\n before guest exit (buffered until exit?): {other:?}\n{stall}\nrest_out={:?}",
                String::from_utf8_lossy(&rest_out)
            );
        }
    };
    assert_eq!(&live_err, b"ERR!\n");

    // Prove the guest is still running when both LIVE\n and ERR!\n arrived.
    assert!(
        child.try_wait().expect("try_wait").is_none(),
        "guest must still be alive when streamed stdout/stderr markers arrive"
    );

    // Release the guest over stdin (never by mutating the private --upper
    // overlay dir, whose negative dentry cache persists across external host
    // writes, #4294) and assert clean exit 42 with DONE\n and zero duplicate output.
    stdin.write_all(b"K").expect("write release byte to stdin");
    drop(stdin);
    let status = match child
        .wait_timeout(Duration::from_secs(30))
        .expect("wait_timeout")
    {
        Some(status) => status,
        None => {
            let stall = dump_stall(&mut child);
            let rest_out = out_reader
                .take()
                .and_then(|reader| reader.join().ok())
                .unwrap_or_default();
            let rest_err = err_reader
                .take()
                .and_then(|reader| reader.join().ok())
                .unwrap_or_default();
            panic!(
                "carrick debug soft-run did not exit after stdin release byte\n{stall}\nrest_out={:?}\nrest_err={:?}",
                String::from_utf8_lossy(&rest_out),
                String::from_utf8_lossy(&rest_err)
            );
        }
    };
    let rest_out = out_reader
        .take()
        .unwrap()
        .join()
        .expect("join stdout reader");
    let rest_err = err_reader
        .take()
        .unwrap()
        .join()
        .expect("join stderr reader");
    assert_eq!(
        status.code(),
        Some(42),
        "expected guest exit 42; rest_out={:?} rest_err={:?}",
        String::from_utf8_lossy(&rest_out),
        String::from_utf8_lossy(&rest_err)
    );
    assert_eq!(
        rest_out.as_slice(),
        b"DONE\n",
        "remaining stdout must be DONE\\n only (no duplicate buffered replay at exit)"
    );
    assert!(
        !String::from_utf8_lossy(&rest_err).contains("ERR!\n"),
        "stderr must not replay ERR!\\n at exit; rest_err={:?}",
        String::from_utf8_lossy(&rest_err)
    );
}

/// #4151: a ring-owned worker thread calling `clock_nanosleep` (relative and
/// `TIMER_ABSTIME`, `CLOCK_MONOTONIC` and `CLOCK_REALTIME`, plus an absolute
/// `CLOCK_MONOTONIC` deadline taken from host-dispatched
/// `CLOCK_MONOTONIC_COARSE`) while every other thread is parked on an untimed
/// futex must wake at its deadline and finish cleanly (stdout `T\n`, exit 42).
/// Under `--features syscall-shim`, `clock_gettime(CLOCK_MONOTONIC)` is served
/// by the EL1 `el1_clock` fast path from `CNTVCT_EL0`, while
/// `CLOCK_MONOTONIC_COARSE` forwards to `SyscallDispatcher` (host monotonic
/// uptime). On `origin/main` (or under removal mutants M1/M2), soft A64 zeroes
/// `CNTVCT_EL0` at VM boot, so taking an absolute deadline from host monotonic
/// time (as CPython's host-dispatched `time.sleep` does) parks in ring for
/// +host_uptime (~hours) and stalls until killed.
#[test]
fn soft_run_clock_nanosleep_wakes_with_every_other_thread_parked() {
    let started = std::time::Instant::now();
    let record = assert_thread_fixture(
        "a64_clock_nanosleep_parked.c",
        "clock_nanosleep_parked",
        b"T\n",
        "ring-served clock_nanosleep (rel/abs MONOTONIC/REALTIME) with root parked did not wake",
    );
    println!("clock_nanosleep_parked summary: {record}");
    let forwarded_clock_nanosleep = forwarded_syscall_count(&record, 115);
    assert_eq!(
        forwarded_clock_nanosleep, 0,
        "all five clock_nanosleep(115) cases (relative and TIMER_ABSTIME \
         MONOTONIC/REALTIME) must be served in ring now that calibrated \
         CLOCK_REALTIME TIMER_ABSTIME is in ring (#4118): {record}"
    );
    let forwarded_clock_gettime = forwarded_syscall_count(&record, 113);
    assert!(
        forwarded_clock_gettime >= 6,
        "expected >= 6 forwarded clock_gettime(113) calls (4 CLOCK_REALTIME + 2 host-dispatched CLOCK_MONOTONIC_COARSE), got {forwarded_clock_gettime}: {record}"
    );
    assert!(
        started.elapsed() >= Duration::from_millis(80),
        "five 20 ms clock_nanosleep cases finished too early: {:?}",
        started.elapsed()
    );
}

/// #4174: multi-threaded hashing-shaped guest workload (root + 3 concurrent
/// workers) exercising demand-paged anonymous `mmap`/`munmap` churn,
/// `clock_nanosleep(CLOCK_REALTIME, TIMER_ABSTIME, &req, fresh_rem)` into a
/// freshly `mmap`'d untouched page, `getrandom` / `clock_getres` into fresh
/// untouched pages (`OwnerMemorySupply`), and `pipe2` + `write` + `read` into
/// fresh pages while siblings synchronize via `FUTEX_WAIT_PRIVATE` /
/// `FUTEX_WAKE_PRIVATE`.
///
/// Before #4174's shared-layer fix, `forward.rs` routed `OutputSuspended` and
/// other non-blocking owner-memory outcomes straight into
/// `block_on_continuation`, killing worker 0 with `SnapshotRestoreFailed` /
/// `"dispatch outcome is not blocking"`. The root's sleeps were the last to
/// reach that path: since #4258 L7b.4 the ring schedules the root too, so
/// every thread sleeps in ring and none is forwarded. The host path keeps its
/// own witness in `forward/tests.rs`.
#[test]
fn soft_run_threaded_hashing_owner_wait_and_output_suspended() {
    let record = assert_thread_fixture(
        "a64_threaded_hashing_owner_wait.c",
        "threaded_hashing_owner_wait",
        b"H\n",
        "multi-threaded hashing-shaped workload with OutputSuspended / OwnerMemorySupply failed",
    );
    println!("threaded_hashing_owner_wait summary: {record}");
    let forwarded_clock_nanosleep = forwarded_syscall_count(&record, 115);
    assert_eq!(
        forwarded_clock_nanosleep, 0,
        "every TIMER_ABSTIME CLOCK_REALTIME sleep, the root's included, is served in ring: {record}"
    );
    let forwarded_getrandom = forwarded_syscall_count(&record, 278);
    assert!(
        forwarded_getrandom >= 4,
        "expected >= 4 forwarded getrandom(278) calls into fresh pages, got {forwarded_getrandom}: {record}"
    );
}

/// #4118 Bug (a): ARM root leader and a ring-born CLONE_FILES sibling share
/// one host FileTable owner across 16 openat/fstat/read/close reuse rounds
/// with zero -EBUSY and zero counted ENOSYS.
#[test]
fn soft_run_root_sibling_fd_reuse_has_no_ebusy_or_enosys() {
    let record = assert_thread_fixture(
        "a64_root_sibling_fd_reuse.c",
        "root_sibling_fd_reuse",
        b"R\n",
        "ARM root and ring-born sibling fd reuse hit -EBUSY or -ENOSYS",
    );
    assert_eq!(
        record["counted_enosys"].as_array().map(Vec::len),
        Some(0),
        "root/sibling file operations must have zero counted ENOSYS: {record}"
    );
}

/// #4118 Bug (b): ring-born sibling calling exit_group(42) while the root
/// leader is parked on a host-forwarded non-private FUTEX_WAIT (Enrolled host
/// BlockedContinuation, zone_wait == None) retires cleanly without fatal
/// `carrier wake event: MissingContinuation`.
#[test]
fn soft_run_closing_wakes_host_futex_leader_without_missing_continuation() {
    let record = assert_thread_fixture(
        "a64_closing_host_futex_exit_group.c",
        "closing_host_futex_exit_group",
        b"C\n",
        "Closing wake_control on host-blocked FUTEX_WAIT leader failed with MissingContinuation",
    );
    assert!(
        record["carrier_error"].is_null(),
        "Closing wake_control must produce zero carrier_error: {record}"
    );
}

/// #4118 Go arena high-VA MAP_FIXED + MADV_DONTNEED + ring-born sibling
/// getrandom witness: Go's `sysReserveOS` (64 MiB PROT_NONE at 0x14000000000)
/// followed by `sysMapOS` (4 MiB MAP_FIXED RW) and `sysUnusedOS`
/// (`MADV_DONTNEED`) must keep the high-VA sub-range root-owned so a ring-born
/// `CLONE_THREAD` sibling calling `getrandom(278)` or `mmap(MAP_FIXED)` on
/// discarded/untouched pages resolves first-touch backing rather than failing
/// with `-EFAULT` (`Refusal::ForeignMapping`) or `SeatUnserved(HostAlias)`.
#[test]
fn soft_run_sibling_high_va_go_arena_getrandom_succeeds() {
    let record = assert_thread_fixture(
        "a64_sibling_high_va_getrandom.c",
        "sibling_high_va_getrandom",
        b"G\n",
        "ring-born sibling getrandom/mmap on high-VA Go arena failed with -EFAULT or carrier error",
    );
    assert!(
        record["carrier_error"].is_null(),
        "sibling high-VA Go arena witness must have zero carrier_error: {record}"
    );
    assert_eq!(
        record["counted_enosys"].as_array().map(Vec::len),
        Some(0),
        "sibling high-VA Go arena witness must have zero counted ENOSYS: {record}"
    );
}

/// Compile one static AArch64 fixture into an existing rootfs directory at `/name`.
fn compile_fixture_into(rootfs: &Path, source: &str, name: &str) {
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(source);
    let elf = rootfs.join(name);
    let compile = Command::from_std(carrick_test_support::static_fixture_cc_command(
        &source, &elf,
    ))
    .timeout(Duration::from_secs(30))
    .output()
    .expect("run cc");
    assert!(
        compile.status.success(),
        "compile {}: {}; stderr: {}",
        source.display(),
        compile.status,
        String::from_utf8_lossy(&compile.stderr)
    );
}

fn soft_root_has_child_wait(report: &str) -> bool {
    report
        .lines()
        .any(|line| line.trim() == "root read wait evidence: ZoneParkedChildWait")
}

fn soft_root_has_futex_wait(report: &str) -> bool {
    report
        .lines()
        .any(|line| line.trim() == "root read wait evidence: ZoneParkedFutexWait")
}

/// Run `command` under `carrick debug soft-run --stall-report`, wait until the
/// carrier's live stall report satisfies `wait_predicate` (observing genuine
/// kernel wait enrollment without any `sched_yield` or guest sleeps), write
/// `release_bytes` to stdin, and collect the run's exit status, output, and
/// summary record. Returns `(status, stdout, stderr, record, stall, observed_wait)`.
fn soft_run_bounded_with_wait_release(
    rootfs: &Path,
    command: &str,
    bound: Duration,
    wait_predicate: fn(&str) -> bool,
    release_bytes: &[u8],
) -> (
    Option<i32>,
    Vec<u8>,
    String,
    serde_json::Value,
    Option<String>,
    bool,
) {
    let dir = tempfile::tempdir().unwrap();
    let summary = dir.path().join("summary.json");
    let (stdout, stderr) = (dir.path().join("stdout"), dir.path().join("stderr"));
    let stall_report = dir.path().join("stall");
    let watch = carrick_test_support::report_watch::ReportWatch::new(&stall_report)
        .expect("watch stall report before starting run");
    let mut child = std::process::Command::new(assert_cmd::cargo::cargo_bin("carrick"))
        .args(["debug", "soft-run", "--rootfs"])
        .arg(rootfs)
        .arg("--el1-elf")
        .arg(el1_elf())
        .arg("--summary-out")
        .arg(&summary)
        .arg("--stall-report")
        .arg(&stall_report)
        .env(
            "CARRICK_RUN_ID",
            format!(
                "4102-cli-{}-{}",
                std::process::id(),
                dir.path().file_name().unwrap().to_string_lossy()
            ),
        )
        .args(["--", command])
        .stdin(std::process::Stdio::piped())
        .stdout(std::fs::File::create(&stdout).unwrap())
        .stderr(std::fs::File::create(&stderr).unwrap())
        .spawn()
        .expect("run carrick debug soft-run");

    let mut observed_wait = false;
    let wait_deadline = std::time::Instant::now() + bound;
    let mut exited_early = None;
    loop {
        if let Some(status) = child.try_wait().expect("poll carrick") {
            exited_early = Some(status);
            break;
        }
        let remaining = wait_deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        let slice = remaining.min(Duration::from_millis(250));
        if let Ok(report) = watch.wait_for(slice, wait_predicate)
            && wait_predicate(&report)
        {
            observed_wait = true;
            use std::io::Write as _;
            child
                .stdin
                .take()
                .expect("release pipe")
                .write_all(release_bytes)
                .expect("write wait-release byte to guest stdin");
            break;
        }
    }

    let wait_exit = |child: &mut std::process::Child, bound: Duration| {
        let started = std::time::Instant::now();
        loop {
            match child.try_wait().expect("wait for carrick") {
                Some(status) => return Some(status),
                None if started.elapsed() >= bound => return None,
                None => std::thread::sleep(Duration::from_millis(20)),
            }
        }
    };
    let (status, stall) = if let Some(status) = exited_early {
        (status.code(), None)
    } else {
        match wait_exit(&mut child, bound) {
            Some(status) => (status.code(), None),
            None => {
                let threads = stalled_threads(child.id(), Duration::from_millis(500));
                let _ = std::process::Command::new("kill")
                    .args(["-TERM", &child.id().to_string()])
                    .status();
                let ended = wait_exit(&mut child, Duration::from_secs(10));
                if ended.is_none() {
                    child.kill().expect("kill the stalled carrick");
                    child.wait().expect("reap the stalled carrick");
                }
                (
                    None,
                    Some(format!(
                        "still running after {bound:?}; SIGTERM {}; host threads:\n{threads}carrier:\n{}",
                        match ended {
                            Some(status) => format!("ended it ({status})"),
                            None => "did not end it (killed)".to_owned(),
                        },
                        std::fs::read_to_string(&stall_report)
                            .unwrap_or_else(|error| format!("  no stall report ({error})\n")),
                    )),
                )
            }
        }
    };
    let record = std::fs::read(&summary)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or(serde_json::Value::Null);
    (
        status,
        std::fs::read(&stdout).unwrap_or_default(),
        String::from_utf8_lossy(&std::fs::read(&stderr).unwrap_or_default()).into_owned(),
        record,
        stall,
        observed_wait,
    )
}

/// #4102 L6a-2 slice 3: root `vfork` + `execve` + `wait4` (CPython libregrtest
/// shape) through `carrick debug soft-run`. Three rounds: `posix_spawn`-shaped
/// (`child_stack != 0`) and raw shared-stack (`child_stack == 0`) vfork from a
/// single-threaded root, then a `posix_spawn`-shaped vfork from a
/// multi-threaded root. Each child does HostFile `openat`/`read`/`close` before
/// `execve`; the successor edits its tables through
/// `AARCH64_STAGE1_TABLES_ALIAS_BASE` (`mmap`/`mprotect`/`munmap`/`brk`), sees
/// an isolated `LINUX_IDENTITY_PAGE_BASE` (`getpid() != parent_pid`), reads the
/// realtime clock, `getrandom` and `uname`, and writes to a pipe the parent
/// drains before its `wait4` reaps exit 55. CLONE_VM store visibility is
/// reported per round and not claimed (#1393).
#[test]
fn soft_run_vfork_exec_wait_libregrtest_shape() {
    let rootfs = fixture_rootfs("a64_vfork_exec_wait.c", "vfork_exec_wait");
    compile_fixture_into(
        rootfs.path(),
        "a64_vfork_exec_helper.c",
        "vfork_exec_helper",
    );
    std::fs::write(rootfs.path().join("vfork_probe"), b"VFORK_PROBE_OK\n")
        .expect("write /vfork_probe in rootfs");
    let (status, out, stderr, record, stall) =
        soft_run_bounded(rootfs.path(), "/vfork_exec_wait", THREAD_RUN_BOUND);
    let stdout = String::from_utf8_lossy(&out);
    assert_eq!(
        status,
        Some(0),
        "soft_run_vfork_exec_wait_libregrtest_shape failed: status={status:?}\nstdout={stdout}\nstderr={stderr}\nrecord={record}\nstall={stall:?}"
    );
    assert!(
        stdout.contains("VFORK_PARENT_OK\n"),
        "expected VFORK_PARENT_OK marker; stdout={stdout:?}\nstderr={stderr}\nrecord={record}"
    );
    assert!(
        executor_entries(&record) > 0,
        "must execute through the shared executor pool: {record}"
    );
    // Every round reached its clone return and reported whether the child's
    // store was visible. On ARM the root's vfork child is a copy-on-write
    // child today (the root is host-loaded, so `fork_answer` serves vfork as
    // fork), so visibility is reported, not asserted, until #1393 admits the
    // ARM root as a native task.
    for round in 1..=3 {
        let prefix = format!("VFORK_DIAG share_round {round} ");
        assert!(
            stderr.lines().any(|line| line.starts_with(&prefix)),
            "round {round} never returned from its vfork clone; stderr={stderr}\nrecord={record}"
        );
    }
}

/// #4102 L6a-2 slice 3: two live processes on soft AArch64 — two-page two-way
/// live COW (including parent-first write on a still-shared untouched page),
/// exit-before-wait (`p_exit` EOF), kernel-observed wait-before-exit
/// (`ZoneParkedChildWait` before stdin release, zero `sched_yield`), and
/// `SIGCHLD` delivery count.
#[test]
fn soft_run_fork_child_writes_cow_and_parent_waits() {
    let rootfs = fixture_rootfs("a64_fork_wait.c", "fork_wait");
    let (status, out, stderr, record, stall, observed_wait) = soft_run_bounded_with_wait_release(
        rootfs.path(),
        "/fork_wait",
        THREAD_RUN_BOUND,
        soft_root_has_child_wait,
        b"G",
    );
    let stdout = String::from_utf8_lossy(&out);
    assert_eq!(
        status,
        Some(0),
        "soft_run_fork_child_writes_cow_and_parent_waits failed: status={status:?} observed_wait={observed_wait}\nstdout={stdout}\nstderr={stderr}\nrecord={record}\nstall={stall:?}"
    );
    assert!(
        observed_wait,
        "Child 2 must not be released before host observes parent enrolled in ZoneParkedChildWait"
    );
    assert!(
        stdout.contains("CHILD_COW\n")
            && stdout.contains("CHILD2_OK\n")
            && stdout.contains("PARENT_OK\n"),
        "expected CHILD_COW, CHILD2_OK, and PARENT_OK markers; stdout={stdout:?}\nstderr={stderr}\nrecord={record}"
    );
    assert!(
        executor_entries(&record) > 0,
        "must execute through the shared executor pool: {record}"
    );
}

/// #4102 L6a-2 slice 3: two live processes on soft AArch64 — `fork` + child
/// `execve("/vfork_exec_helper")` + `wait4` + `SIGCHLD`, covering both
/// exit-before-wait and kernel-observed wait-before-exit (`ZoneParkedChildWait`).
#[test]
fn soft_run_fork_child_execs_helper_and_parent_waits() {
    let rootfs = fixture_rootfs("a64_fork_exec_wait.c", "fork_exec_wait");
    compile_fixture_into(
        rootfs.path(),
        "a64_vfork_exec_helper.c",
        "vfork_exec_helper",
    );
    let (status, out, stderr, record, stall, observed_wait) = soft_run_bounded_with_wait_release(
        rootfs.path(),
        "/fork_exec_wait",
        THREAD_RUN_BOUND,
        soft_root_has_child_wait,
        b"G",
    );
    let stdout = String::from_utf8_lossy(&out);
    assert_eq!(
        status,
        Some(0),
        "soft_run_fork_child_execs_helper_and_parent_waits failed: status={status:?} observed_wait={observed_wait}\nstdout={stdout}\nstderr={stderr}\nrecord={record}\nstall={stall:?}"
    );
    assert!(
        observed_wait,
        "Child 2 must not be released before host observes parent enrolled in ZoneParkedChildWait"
    );
    assert!(
        stdout.matches("VFORK_EXEC_OK\n").count() == 2 && stdout.contains("PARENT_EXEC_OK\n"),
        "expected two VFORK_EXEC_OK markers and PARENT_EXEC_OK; stdout={stdout:?}\nstderr={stderr}\nrecord={record}"
    );
    assert!(
        executor_entries(&record) > 0,
        "must execute through the shared executor pool: {record}"
    );
}

/// #4102 L6a-2 slice 3: non-last thread's raw `SYS_exit(0)` during a fork
/// beside a live sibling thread and a live forked child (checking single-thread
/// child membership via `tgkill == -ESRCH`, child `exit_group(37)`, and
/// kernel-observed `ZoneParkedFutexWait` join of the surviving sibling).
#[test]
fn soft_run_non_last_thread_raw_exit_during_fork() {
    let rootfs = fixture_rootfs("a64_fork_live_thread.c", "fork_live_thread");
    let mut page = [0u8; 4096];
    page[..8].copy_from_slice(&0xc3a5_9e37_0f1e_2d4b_u64.to_le_bytes());
    std::fs::write(rootfs.path().join("shared-page"), page).expect("write shared fork mapping");
    let (status, out, stderr, record, stall, observed_wait) = soft_run_bounded_with_wait_release(
        rootfs.path(),
        "/fork_live_thread",
        THREAD_RUN_BOUND,
        soft_root_has_futex_wait,
        b"G",
    );
    let stdout = String::from_utf8_lossy(&out);
    assert_eq!(
        status,
        Some(0),
        "soft_run_non_last_thread_raw_exit_during_fork failed: status={status:?} observed_wait={observed_wait}\nstdout={stdout}\nstderr={stderr}\nrecord={record}\nstall={stall:?}"
    );
    assert!(
        observed_wait,
        "Worker A must not be released before host observes parent enrolled in ZoneParkedFutexWait"
    );
    assert!(
        stdout.contains("FORK_CHILD\n")
            && stdout.contains("WORKER_A_DONE\n")
            && stdout.contains("FORK_THREAD_OK\n"),
        "expected FORK_CHILD, WORKER_A_DONE, and FORK_THREAD_OK markers; stdout={stdout:?}\nstderr={stderr}\nrecord={record}"
    );
    assert!(
        executor_entries(&record) > 0,
        "must execute through the shared executor pool: {record}"
    );
}

/// A run root's host-routed `MAP_FIXED` anonymous mmap of a free page maps
/// it (mmap(2)): the root writes the page and goes on. The predecessor of
/// the #4225 root exec witnesses (`a64_root_exec.c`, mode
/// `root_exec_release`) maps 0x5a000000 this way before its exec. Red on
/// main at 9f8875b1d4 if soft A64's host alias for that page cannot sync
/// its stage-1 tables (the `aarch64::alias_cleanup` fatal with
/// `UnresolvedArena(0x5a000000)`, canary runs 50419895676 and 50419910956).
/// The exec after it is not this witness's: only the marker after the
/// page's first write and the absence of a carrier fatal are asserted.
#[test]
fn soft_run_root_fixed_anonymous_mmap_of_a_free_page_maps_it() {
    let rootfs = fixture_rootfs("a64_root_exec.c", "root_exec_release");
    compile_fixture_into(
        rootfs.path(),
        "a64_root_exec_successor.c",
        "root_exec_successor",
    );
    let (status, out, stderr, record, stall) =
        soft_run_bounded(rootfs.path(), "/root_exec_release", THREAD_RUN_BOUND);
    let stdout = String::from_utf8_lossy(&out);
    assert!(
        stderr.contains("MARK release_page_touched") && !stderr.contains("carrick fatal"),
        "the root's MAP_FIXED page at 0x5a000000 must map and take a write: \
         status={status:?}\nstdout={stdout}\nstderr={stderr}\nrecord={record}\nstall={stall:?}"
    );
}

/// #4189 / #4271: production soft A64 witness for the bulk ARM64 user copy
/// (`AT S1E0{R,W}` probe + `PAN=0` `LDP`/`STP` + fixup, chunks > 16 bytes) and
/// small `LDTR`/`STTR` path (chunks <= 16 bytes), modeled on
/// `x86_kvm_run.rs::mounted_static_x86_bad_write_returns_efault_and_continues`.
///
/// Covers `write()` to pipes across unmapped / `PROT_NONE` page boundaries
/// (and 1st-page faults, plus a valid unaligned crossing), `read()` from a pipe
/// into `PROT_READ` / unmapped / `PROT_NONE` pages (and `[RW][RO]`), aligned
/// and unaligned starts, bulk (> 16) and small (<= 16) lengths, and 4,720-byte
/// ARM64 signal frame setup/return on an 8 KiB `sigaltstack` (valid control,
/// lower page unmapped -> SIGSEGV, upper page `PROT_NONE` -> SIGSEGV, and
/// `rt_sigreturn` with upper page `PROT_NONE` -> SIGSEGV, which kills dropping
/// the page-boundary `AT S1E0R` re-probe because `PROT_NONE` leaves stay
/// `AP_PRIV_RO`). Host-forwarded regular-file write across an unmapped
/// delegated-arena page bypasses EL1 user copy and is tracked in #4281.
#[test]
fn soft_run_user_copy_fault_paths_match_native() {
    let rootfs = fixture_rootfs("a64_user_copy_faults.c", "user_copy_faults");
    let (status, out, stderr, record, stall) =
        soft_run_bounded(rootfs.path(), "/user_copy_faults", THREAD_RUN_BOUND);
    assert_eq!(
        (status, out.as_slice(), stall.as_deref()),
        (Some(42), b"UCF_OK\n".as_slice(), None),
        "user copy fault paths diverged on soft A64: {record}; stall: {stall:?}; stderr: {stderr}"
    );
    assert!(
        executor_entries(&record) > 0,
        "the soft root did not run in the shared executor pool: {record}"
    );
}

/// #4269: `/proc/<pid>/task/<tid>/syscall` reports the blocked syscall
/// number, six argument words, SP, and PC in proc(5) format for two live
/// AArch64 threads (one parked in `futex`, one parked in `read` on a pipe).
#[test]
fn soft_a64_proc_syscall_reports_futex_and_pipe_read_threads() {
    let rootfs = fixture_rootfs("a64_proc_syscall_two_threads.c", "proc_syscall_two_threads");
    let (status, out, stderr, record, stall) =
        soft_run_bounded(rootfs.path(), "/proc_syscall_two_threads", THREAD_RUN_BOUND);
    let stdout = String::from_utf8_lossy(&out);
    assert_eq!(
        (status, stdout.as_ref()),
        (Some(7), "proc_syscall=ok\n"),
        "soft_a64_proc_syscall_reports_futex_and_pipe_read_threads failed: \
         status={status:?}\nstdout={stdout}\nstderr={stderr}\nrecord={record}\nstall={stall:?}"
    );
}

/// #4269 P0-1: `/proc/<pid>/syscall` enforces ptrace-attach realcreds access
/// (`EACCES` across uid boundaries, same-uid sibling allowed) and reports
/// mode `0o400` owned by the target's `euid:egid`.
#[test]
fn soft_a64_proc_syscall_access_enforces_realcreds_and_mode_0400() {
    let rootfs = fixture_rootfs("a64_proc_syscall_access.c", "proc_syscall_access");
    let (status, out, stderr, record, stall) =
        soft_run_bounded(rootfs.path(), "/proc_syscall_access", THREAD_RUN_BOUND);
    let stdout = String::from_utf8_lossy(&out);
    assert_eq!(
        (status, stdout.as_ref()),
        (Some(7), "proc_syscall_access=ok\n"),
        "soft_a64_proc_syscall_access_enforces_realcreds_and_mode_0400 failed: \
         status={status:?}\nstdout={stdout}\nstderr={stderr}\nrecord={record}\nstall={stall:?}"
    );
}

/// #3948 L7b.3b / #4261 (ARM soft ISA witness): a multi-threaded child stops
/// in ring via `GroupJobControl`, reports `CLD_STOPPED` (`WNOWAIT` does not
/// consume) and `CLD_CONTINUED` via `waitid` without `WEXITED`, resumes both
/// threads after `SIGCONT`, and retires cleanly on `SIGKILL` while stopped
/// without emitting `WCONTINUED`.
#[test]
fn soft_run_group_stop_threads_matches_native() {
    let rootfs = fixture_rootfs_with_flags(
        "group_stop_threads.c",
        "group_stop_threads",
        &[
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O1",
        ],
    );
    let (status, out, stderr, record, stall) =
        soft_run_bounded(rootfs.path(), "/group_stop_threads", THREAD_RUN_BOUND);
    assert_eq!(
        (status, out.as_slice(), stall.as_deref()),
        (Some(42), b"GST_OK\n".as_slice(), None),
        "group stop/continue diverged on soft A64: {record}; stall: {stall:?}; stderr: {stderr}"
    );
    assert!(
        executor_entries(&record) > 0,
        "the soft root did not run in the shared executor pool: {record}"
    );
}

/// #4281: host-forwarded write/writev/pwrite/read must fail closed on absent
/// (`munmap`) and `PROT_NONE` leaves even after `return_to_root` cleared the
/// host `unmapped` mark, return Linux's exact short count, preserve untouched
/// anonymous pages as zero, and isolate a forked child's unmapped page from
/// memory reused by its live parent.
#[test]
fn soft_run_host_write_faults_short_count_and_fork_reuse() {
    let rootfs = fixture_rootfs("host_write_faults.c", "host_write_faults");
    let (status, out, stderr, record, stall) =
        soft_run_bounded(rootfs.path(), "/host_write_faults", THREAD_RUN_BOUND);
    let stdout = String::from_utf8_lossy(&out);
    assert_eq!(
        status,
        Some(0),
        "host_write_faults failed: status={status:?}\nstdout={stdout}\nstderr={stderr}\nrecord={record}\nstall={stall:?}"
    );
    assert!(
        stdout.contains("HOST_WRITE_FAULTS_OK\n"),
        "expected HOST_WRITE_FAULTS_OK; stdout={stdout:?}\nstderr={stderr}\nrecord={record}"
    );
    assert!(
        executor_entries(&record) > 0,
        "must execute through the shared executor pool: {record}"
    );
}

/// #4275: two live processes (root and forked native child) synchronize
/// through non-private `MAP_SHARED` futexes in the shared `ZoneTables` queue
/// on soft A64 (`MAP_SHARED|MAP_ANONYMOUS` and file-backed at distinct VAs).
#[test]
fn soft_run_shared_futex_two_proc_matches_native() {
    let rootfs = tempfile::tempdir().unwrap();
    let upper = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(rootfs.path().join("tmp")).unwrap();
    std::fs::create_dir_all(upper.path().join("tmp")).unwrap();
    let source =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/shared_futex_two_proc.c");
    let elf = rootfs.path().join("shared_futex_two_proc");
    let compile = Command::new("cc")
        .timeout(Duration::from_secs(30))
        .args([
            "-nostdlib",
            "-static",
            "-no-pie",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-o",
        ])
        .arg(&elf)
        .arg(&source)
        .output()
        .expect("compile shared_futex_two_proc.c");
    assert!(
        compile.status.success(),
        "compile {}: {}; stderr: {}",
        source.display(),
        compile.status,
        String::from_utf8_lossy(&compile.stderr)
    );
    let (status, out, stderr, record, stall) = soft_run_bounded_with_upper(
        rootfs.path(),
        upper.path(),
        "/shared_futex_two_proc",
        THREAD_RUN_BOUND,
    );
    let stdout = String::from_utf8_lossy(&out);
    assert_eq!(
        (status, stall.as_deref()),
        (Some(7), None),
        "shared futex two-proc diverged on soft A64: {record}; stall: {stall:?}; stdout:\n{stdout}\nstderr: {stderr}"
    );
    for expected in [
        "anon_child_wait_parent_wake=1",
        "anon_parent_wait_child_wake=1",
        "file_diff_va_child_wait_parent_wake=1",
        "file_diff_va_parent_wait_child_wake=1",
        "anon_diff_offset_no_wake=1",
        "diff_object_same_va_no_wake=1",
        "private_wait_shared_wake_disjoint=1",
        "shared_wait_private_wake_disjoint=1",
        "anon_timed_rel_etimedout=1",
        "bitset_mono_abs_past_etimedout=1",
        "bitset_mono_abs_wake=1",
        "bitset_real_abs_past_etimedout=1",
        "bitset_real_abs_wake=1",
    ] {
        assert!(
            stdout.contains(expected),
            "missing {expected} in soft A64 stdout:\n{stdout}\nrecord: {record}"
        );
    }
    assert!(
        executor_entries(&record) > 0,
        "the soft root did not run in the shared executor pool: {record}"
    );
}

/// #4275 review P0: a read-only `MAP_SHARED` file mapping in a forked native
/// child is private copied custody (`SHARED_READ_ONLY`), not a live window.
/// After the root stores 1 and wakes, the child's `FUTEX_WAIT(w, 0)` must
/// never block (returning `-ENOSYS` when unrouted, or `-EAGAIN` if read-only
/// shared maps become live windows — never `ETIMEDOUT` or `0`).
#[test]
fn soft_run_shared_ro_file_futex_never_blocks() {
    let rootfs = tempfile::tempdir().unwrap();
    let upper = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(rootfs.path().join("tmp")).unwrap();
    std::fs::create_dir_all(upper.path().join("tmp")).unwrap();
    let source =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/shared_ro_file_futex.c");
    let elf = rootfs.path().join("shared_ro_file_futex");
    let compile = Command::new("cc")
        .timeout(Duration::from_secs(30))
        .args([
            "-nostdlib",
            "-static",
            "-no-pie",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-o",
        ])
        .arg(&elf)
        .arg(&source)
        .output()
        .expect("compile shared_ro_file_futex.c");
    assert!(
        compile.status.success(),
        "compile {}: {}; stderr: {}",
        source.display(),
        compile.status,
        String::from_utf8_lossy(&compile.stderr)
    );
    let (status, out, stderr, record, stall) = soft_run_bounded_with_upper(
        rootfs.path(),
        upper.path(),
        "/shared_ro_file_futex",
        THREAD_RUN_BOUND,
    );
    let stdout = String::from_utf8_lossy(&out);
    assert_eq!(
        (status, stall.as_deref()),
        (Some(7), None),
        "shared ro file futex failed on soft A64: {record}; stall: {stall:?}; stdout:\n{stdout}\nstderr: {stderr}"
    );
    let line = stdout.trim();
    assert!(
        line == "ro_wait_ret=-1 ro_wait_err=38" || line == "ro_wait_ret=-1 ro_wait_err=11",
        "read-only MAP_SHARED FUTEX_WAIT must return ENOSYS (unrouted) or EAGAIN (live window), never block: got {line:?}\nrecord: {record}"
    );
    if line == "ro_wait_ret=-1 ro_wait_err=38" {
        let counted_futex = record["counted_enosys"]
            .as_array()
            .is_some_and(|rows| rows.iter().any(|row| row[0].as_u64() == Some(98)));
        assert!(
            counted_futex,
            "unrouted read-only MAP_SHARED futex must be counted in counted_enosys: {record}"
        );
    }
}

/// #4324: host interrupts land while a forked child, in its own address
/// space, computes at EL0 on the slot its waiting parent was loaded on. The
/// child must resume with its state intact and finish. On main the first one
/// killed the carrier: the seat refused the exit because the slot held the
/// child's address space and not the root's.
///
/// The interrupt is the carrier's own: a host SIGTERM makes the signal pump
/// kick the root's vCPU, and the guest ignores SIGTERM. Each is sent only
/// after the child's ready marker, which its syscall-free loop follows, so the
/// first already stops the CPU in the child's EL0 code; the rest stop it again
/// after the parent left the seat for its own wait. The parent holds its exit
/// until stdin closes, which happens after the last SIGTERM.
#[test]
fn soft_run_host_kicks_at_a_forked_childs_el0_only_pause_it() {
    use std::io::Read as _;
    use std::sync::mpsc::RecvTimeoutError;

    const KICK_PERIOD: Duration = Duration::from_millis(2);

    let rootfs = fixture_rootfs_with_flags(
        "a64_forked_child_el0_kick.c",
        "forked_child_el0_kick",
        &["-fno-stack-protector"],
    );
    let diag = tempfile::tempdir().unwrap();
    let (summary, stderr, stall_report) = (
        diag.path().join("summary.json"),
        diag.path().join("stderr"),
        diag.path().join("stall"),
    );
    let mut child = std::process::Command::new(assert_cmd::cargo::cargo_bin("carrick"))
        .args(["debug", "soft-run", "--rootfs"])
        .arg(rootfs.path())
        .arg("--el1-elf")
        .arg(el1_elf())
        .arg("--summary-out")
        .arg(&summary)
        .arg("--stall-report")
        .arg(&stall_report)
        .env("CARRICK_RUN_ID", format!("4324-cli-{}", std::process::id()))
        .args(["--", "/forked_child_el0_kick"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::fs::File::create(&stderr).unwrap())
        .spawn()
        .expect("spawn carrick debug soft-run");

    let release = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let (marker_tx, marker_rx) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        let mut out = Vec::new();
        // "R\n", then "P\n": one message per marker, then the rest.
        for _ in 0..2 {
            let mut marker = [0u8; 2];
            if stdout.read_exact(&mut marker).is_err() {
                return out;
            }
            out.extend_from_slice(&marker);
            let _ = marker_tx.send(());
        }
        let _ = stdout.read_to_end(&mut out);
        out
    });
    let started = std::time::Instant::now();
    let mut kicks = 0u32;
    if marker_rx.recv_timeout(THREAD_RUN_BOUND).is_ok() {
        // Until "P\n", or the end of an output that never had it.
        while marker_rx.recv_timeout(KICK_PERIOD) == Err(RecvTimeoutError::Timeout)
            && started.elapsed() < THREAD_RUN_BOUND
        {
            // SAFETY: `child` is our live, unreaped child process.
            let rc = unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
            assert_eq!(rc, 0, "kill(SIGTERM): {}", std::io::Error::last_os_error());
            kicks += 1;
        }
    }
    // No signal is sent from here on, so none can reach a carrier that has no
    // guest left to take it.
    drop(release);
    let status = loop {
        if let Some(status) = child.try_wait().expect("wait for carrick") {
            break Some(status);
        }
        if started.elapsed() >= THREAD_RUN_BOUND {
            break None;
        }
        std::thread::sleep(KICK_PERIOD);
    };
    let stall = status.is_none().then(|| {
        let threads = stalled_threads(child.id(), Duration::from_millis(500));
        child.kill().expect("kill the stalled carrick");
        child.wait().expect("reap the stalled carrick");
        format!(
            "host threads:\n{threads}carrier:\n{}",
            std::fs::read_to_string(&stall_report).unwrap_or_default()
        )
    });
    let out = reader.join().expect("join stdout reader");
    let stderr = std::fs::read_to_string(&stderr).unwrap_or_default();
    let record = std::fs::read_to_string(&summary).unwrap_or_default();
    assert_eq!(
        (status.and_then(|status| status.code()), out.as_slice()),
        (Some(0), b"R\nP\n".as_slice()),
        "a kick at the forked child's EL0 did not just pause it: kicks={kicks} \
         status={status:?}\nstderr={stderr}\nrecord={record}\nstall={stall:?}"
    );
    assert!(
        kicks > 0,
        "the run ended before any host interrupt: {record}"
    );
}

/// #3415: fork(2) with anonymous pages neither process has touched. A
/// private page is each process's own on its first store (the child's store
/// into a page the parent never touched SIGSEGVed the native child), and a
/// shared page is one object both see. Both processes stay live across
/// every store the fixture checks; each case names its failing stage.
#[test]
fn soft_run_fork_untouched_anonymous_pages_are_private_and_shared() {
    let rootfs = fixture_rootfs_with_flags(
        "fork_untouched_anon.c",
        "fork_untouched_anon",
        &["-fno-stack-protector"],
    );
    let (status, out, stderr, record, stall) =
        soft_run_bounded(rootfs.path(), "/fork_untouched_anon", THREAD_RUN_BOUND);
    let stdout = String::from_utf8_lossy(&out);
    // The native output, except that this lane still refuses to hand the
    // child a page that may hold the parent's bytes and is absent at the
    // fork (#4317). Wrong bytes print `FAIL` and match nothing here; a
    // refusal that starts being served changes this list.
    let expected = [
        "CASE w12_child_write OK",
        "CASE both_write_private OK",
        "CASE parent_first OK",
        "CASE mixed_pages OK",
        "CASE copyout_before_fork OK",
        "CASE host_copyout_before_fork OK",
        "CASE host_copyout_reused OK",
        "CASE host_copyout_reused_none OK",
        "CASE shared_anon OK",
        "CASE shared_parent_first OK",
        "CASE shared_parent_unmaps OK",
        "CASE shared_fixed OK",
        "CASE shared_hinted OK",
        "REFUSED shared_prot_none child mprotect_rw got=-38",
        "REFUSED shared_fixed_none child mprotect_rw got=-38",
        "REFUSED shared_hinted_none child mprotect_rw got=-38",
        "REFUSED shared_data_none child mprotect_rw got=-38",
        "REFUSED shared_fixed_data_none child mprotect_rw got=-38",
        "CASE prot_none_untouched OK",
        "CASE prot_none_rw_untouched OK",
        "REFUSED prot_none_data child mprotect_rw got=-38",
        "REFUSED prot_none_image_data child mprotect_rw got=-38",
        "REFUSED prot_none_toggled child mprotect_rw got=-38",
        "REFUSED prot_none_copyout child mprotect_rw got=-38",
        "REFUSED prot_none_arena child mprotect_rw got=-38",
        "CASE prot_none_child_data OK",
        "FORK_UNTOUCHED_OK",
        "",
    ]
    .join("\n");
    // First, so that a truncated log still says what went wrong.
    let failed: Vec<_> = stderr.lines().filter(|l| l.starts_with("FAIL")).collect();
    let unexpected: Vec<_> = stdout.lines().filter(|l| !expected.contains(l)).collect();
    assert!(
        status == Some(0) && stdout == expected,
        "fork_untouched_anon: status={status:?} failed={failed:?} unexpected={unexpected:?}\nstdout={stdout}\nexpected={expected}\nstderr={stderr}\nrecord={record}\nstall={stall:?}"
    );
    assert!(
        executor_entries(&record) > 0,
        "must execute through the shared executor pool: {record}"
    );
}

/// #4350: signals another thread sends in ring reach a root blocked in a host
/// read. `tgkill`, `kill` and a child's stop, continue and exit each run the
/// root's handler and restart the read; a blocked and an ignored signal end
/// nothing; `SIGTERM` without `SA_RESTART` ends it with `EINTR`. On main the
/// first signal stayed queued until stdin closed, so the run hung with no
/// output. Compared with the same binary run on the host.
#[test]
fn soft_run_ring_signals_end_the_roots_host_read() {
    use std::io::Read as _;

    let rootfs = fixture_rootfs_with_flags(
        "host_read_signals.c",
        "host_read_signals",
        &["-ffreestanding", "-O2", "-fno-stack-protector"],
    );
    let dir = tempfile::tempdir().unwrap();
    let summary = dir.path().join("summary.json");
    let stall_report = dir.path().join("stall");
    let stderr = dir.path().join("stderr");
    // Stdin is a pipe held open and never written, for both runs.
    let run = |mut command: std::process::Command| {
        let mut child = command
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::fs::File::create(&stderr).unwrap())
            .spawn()
            .expect("start host_read_signals");
        let mut stdout = child.stdout.take().expect("piped stdout");
        let reader = std::thread::spawn(move || {
            let mut out = Vec::new();
            stdout.read_to_end(&mut out).expect("read stdout");
            out
        });
        let started = std::time::Instant::now();
        let status = loop {
            match child.try_wait().expect("wait for host_read_signals") {
                Some(status) => break status.code(),
                None if started.elapsed() >= THREAD_RUN_BOUND => {
                    child.kill().expect("kill the hung run");
                    child.wait().expect("reap the hung run");
                    break None;
                }
                None => std::thread::sleep(Duration::from_millis(20)),
            }
        };
        (status, reader.join().expect("join stdout reader"))
    };

    let native = run(std::process::Command::new(
        rootfs.path().join("host_read_signals"),
    ));
    assert_eq!(
        (native.0, native.1.as_slice()),
        (
            Some(0),
            b"poll\npoll-blocked\nepoll\nepoll-blocked\n\
              thread\nprocess\njob\nheld\nchild\ninterrupt\n"
                .as_slice()
        ),
        "native oracle"
    );

    let mut command = std::process::Command::new(assert_cmd::cargo::cargo_bin("carrick"));
    command
        .args(["debug", "soft-run", "--rootfs"])
        .arg(rootfs.path())
        .arg("--el1-elf")
        .arg(el1_elf())
        .arg("--summary-out")
        .arg(&summary)
        .arg("--stall-report")
        .arg(&stall_report)
        .env(
            "CARRICK_RUN_ID",
            format!("4350-signals-{}", std::process::id()),
        )
        .args(["--", "/host_read_signals"]);
    let guest = run(command);
    assert_eq!(
        (guest.0, String::from_utf8_lossy(&guest.1)),
        (native.0, String::from_utf8_lossy(&native.1)),
        "a ring signal did not end the root's host read (None: hung): record={}; stderr={}; \
         carrier:\n{}",
        std::fs::read_to_string(&summary).unwrap_or_default(),
        std::fs::read_to_string(&stderr).unwrap_or_default(),
        std::fs::read_to_string(&stall_report).unwrap_or_default(),
    );
}

/// #4362: a child's exit interrupts its parent's pipe read and futex wait. The
/// read and the wait return `EINTR`, or restart under `SA_RESTART`; a default,
/// ignored or blocked `SIGCHLD` ends neither; and one of two waiting threads
/// takes it. On main `SIGCHLD` was queued and the wait went on. Compared with
/// the same binary run on the host. The last case is the root's own read, which
/// the host holds for it (#4366).
#[test]
fn soft_run_a_childs_exit_interrupts_its_parents_waits() {
    const NAME: &str = "child_exit_interrupts_waits";
    let rootfs = fixture_rootfs_with_flags(
        "child_exit_interrupts_waits.c",
        NAME,
        &[
            "-ffreestanding",
            "-O2",
            "-fno-stack-protector",
            "-mno-outline-atomics",
        ],
    );
    let native = Command::new(rootfs.path().join(NAME))
        .timeout(THREAD_RUN_BOUND)
        .output()
        .expect("run the native oracle");
    assert_eq!(
        (
            native.status.code(),
            String::from_utf8_lossy(&native.stdout).as_ref()
        ),
        (
            Some(0),
            "read-eintr\nread-restart\nfutex-eintr\nfutex-restart\nrace\n\
             default\nignored\nblocked\none\nhanded-on\nawaited\n\
             futex-timed-sibling\n\
             timed-stop-futex\ntimed-stop-nanosleep\ntimed-stop-ppoll\n\
             timed-stop-ppoll-const\ntimed-stop-pselect6\ntimed-stop-eintr\n\
             root\n"
        ),
        "native oracle"
    );
    let (status, out, stderr, record, stall) =
        soft_run_bounded(rootfs.path(), &format!("/{NAME}"), THREAD_RUN_BOUND);
    assert_eq!(
        (status, String::from_utf8_lossy(&out)),
        (
            native.status.code(),
            String::from_utf8_lossy(&native.stdout)
        ),
        "the case after the last line failed (exits named in the fixture; None: hung): \
         stderr={stderr}\nrecord={record}\nstall={stall:?}"
    );
}

/// One of the run root's residency counts (`root_residency`). A record
/// without them fails, so a zero cannot pass vacuously.
fn root_residency(record: &serde_json::Value, count: &str) -> u64 {
    record
        .get("root_residency")
        .and_then(|counts| counts.get(count))
        .and_then(serde_json::Value::as_u64)
        .unwrap_or_else(|| panic!("summary missing root_residency.{count}: {record}"))
}

/// #4258 L7b.4: the run root stayed on the ring record it registered. It was
/// never moved onto another lane record, never put in a host zone wait,
/// never refused its home, and its seat never met a run-queue head it could
/// not serve; no thread of its process was born outside the ring's stock. Its
/// process never ended while the host had it.
fn assert_root_stayed_resident(record: &serde_json::Value, row: &str) {
    assert_root_resident_until_retired(record, row, 0);
}

/// [`assert_root_stayed_resident`] for a root whose process ended while the
/// host had it: `retired_loads` times it came back only to retire.
fn assert_root_resident_until_retired(record: &serde_json::Value, row: &str, retired_loads: u64) {
    assert_eq!(
        root_residency(record, "retained_home_terminals"),
        retired_loads,
        "{row}: loads of a root whose process was ending: {record}"
    );
    for count in [
        "leader_rehomes",
        "resident_host_parks",
        "resident_unmanaged_births",
        "resident_head_refusals",
        "retained_home_refusals",
    ] {
        assert_eq!(
            root_residency(record, count),
            0,
            "{row}: the root left its registered ring record ({count}): {record}"
        );
    }
}

/// Run one `a64_root_resident.c` mode to its `(status, stdout)`, with the
/// root on its registered record throughout.
fn assert_root_resident_row(mode: &str, expected: (Option<i32>, &str)) -> serde_json::Value {
    let rootfs = fixture_rootfs("a64_root_resident.c", mode);
    let (status, out, stderr, record, stall) =
        soft_run_bounded(rootfs.path(), &format!("/{mode}"), THREAD_RUN_BOUND);
    assert_eq!(
        (status, String::from_utf8_lossy(&out).as_ref()),
        expected,
        "{mode} (exits named in a64_root_resident.c): stderr={stderr}\nrecord={record}\nstall={stall:?}"
    );
    assert_root_stayed_resident(&record, mode);
    record
}

/// #4258 L7b.4 (#4225): the root parks 16 times in the ring while its worker
/// runs, and keeps its registered record. Before the root was resident, each
/// wait beside a live worker settled it into a host zone wait, and its
/// reload moved it onto a fresh, host-owned record.
#[test]
fn soft_run_root_resident_wait_keeps_its_registered_record() {
    assert_root_resident_row("root_resident_wait", (Some(0), "RESIDENT_WAIT_OK\n"));
}

/// #4258 L7b.4: a non-last thread's raw `exit` wakes the root from its wait
/// on the cleared tid word; the process continues on the root's own record.
#[test]
fn soft_run_root_resident_survives_a_workers_raw_exit() {
    assert_root_resident_row("root_resident_exit", (Some(0), "RESIDENT_EXIT_OK\n"));
}

/// #4258 L7b.4: `exit_group` from the running worker while the root is
/// parked in the ring. The process ends with the worker's status, and the
/// ring retires the root itself: the run ends as the loaded root's own exit,
/// with no call and no cancelled record handed to the host.
#[test]
fn soft_run_root_resident_exit_group_from_a_running_worker() {
    let record = assert_root_resident_row("root_resident_exit_group", (Some(7), ""));
    assert_eq!(
        (
            &record["terminal_owner"],
            &record["forwarded_syscalls"],
            root_residency(&record, "resident_head_drains"),
        ),
        (
            &serde_json::json!("loaded_root_exit"),
            &serde_json::json!([]),
            0
        ),
        "the ring retires the resident root of a closing group: {record}"
    );
}

/// #4258 L7b.4 edge 5: the leader leaves by raw `exit` while its worker
/// lives. The worker runs on and its `exit_group` status is the process's.
#[test]
fn soft_run_root_resident_survives_a_leaders_raw_exit() {
    assert_root_resident_row(
        "root_resident_leader_exit",
        (Some(11), "RESIDENT_LEADER_EXIT_OK\n"),
    );
}

/// Run one host-read mode of `a64_root_resident.c` with stdin held open;
/// `release` is written once `ready` holds of the carrier's report.
fn assert_root_resident_host_read(
    mode: &str,
    ready: fn(&str) -> bool,
    release: &[u8],
    expected: (Option<i32>, &str),
) -> serde_json::Value {
    let record = run_root_host_read(mode, ready, release, expected);
    assert_root_stayed_resident(&record, mode);
    record
}

/// Run one host-read mode to its `(status, stdout)`.
fn run_root_host_read(
    mode: &str,
    ready: fn(&str) -> bool,
    release: &[u8],
    expected: (Option<i32>, &str),
) -> serde_json::Value {
    let rootfs = fixture_rootfs("a64_root_resident.c", mode);
    let (status, out, stderr, record, stall, _) = soft_run_bounded_with_wait_release(
        rootfs.path(),
        &format!("/{mode}"),
        THREAD_RUN_BOUND,
        ready,
        release,
    );
    assert_eq!(
        (status, String::from_utf8_lossy(&out).as_ref()),
        expected,
        "{mode} (exits named in a64_root_resident.c): stderr={stderr}\nrecord={record}\nstall={stall:?}"
    );
    record
}

/// #4258 L7b.4 edge 1: the worker's `exit_group` while the root is blocked in
/// a real host read, which the worker first sees in the root's
/// `/proc/self/task/<tid>/syscall`. The read is cancelled and the process ends
/// with the worker's status; nothing waits for the root to come back. The
/// root is off its seat, so the idle lane settles this exit, and the root's
/// one load after it retires the thread instead of seating it.
#[test]
fn soft_run_root_resident_host_read_beside_a_workers_exit_group() {
    const MODE: &str = "root_resident_read_exit";
    let record = run_root_host_read(MODE, |_| false, b"", (Some(9), ""));
    assert_root_resident_until_retired(&record, MODE, 1);
    assert_eq!(
        record["terminal_owner"].as_str(),
        Some("idle_root_exit"),
        "idle root exit must publish its settlement receipt: {record}"
    );
}

/// #4258 L7b.4 edge 6 and M4: the root blocks in a host read, gives up its
/// seat, and comes back onto its registered record. Its first entry after
/// the reload is a fault on an untouched page, not a call.
#[test]
fn soft_run_root_resident_host_read_returns_to_its_registered_record() {
    let record = assert_root_resident_host_read(
        "root_resident_read",
        carrick_test_support::report_watch::soft_root_is_host_blocked,
        b"R",
        (Some(0), "RESIDENT_READ_OK\n"),
    );
    assert_eq!(
        forwarded_syscall_count(&record, 63),
        1,
        "the root's read is the run's one host read: {record}"
    );
}

/// What this host's own Linux gives the same binary: the stop rows' oracle.
fn native_row(mode: &str, rootfs: &Path) -> (Option<i32>, String) {
    let run = Command::new(rootfs.join(mode))
        .timeout(THREAD_RUN_BOUND)
        .output()
        .expect("run the fixture on the host's Linux");
    (
        run.status.code(),
        String::from_utf8_lossy(&run.stdout).into_owned(),
    )
}

fn assert_root_resident_row_matches_native(mode: &str, expected: &str) {
    let rootfs = fixture_rootfs("a64_root_resident.c", mode);
    assert_eq!(
        native_row(mode, rootfs.path()),
        (Some(0), expected.to_owned()),
        "{mode} on the host's Linux (exits named in a64_root_resident.c)"
    );
    assert_root_resident_row(mode, (Some(0), expected));
}

/// #4258 L7b.4 on L7b.3b's ring job control: the resident root stops and
/// continues its child and waits for both, beside its live worker. Its waits
/// end by child events, and it keeps its registered record.
#[test]
fn soft_run_root_resident_group_stop_and_continue() {
    assert_root_resident_row_matches_native("root_resident_stop", "RESIDENT_STOP_OK\n");
}

/// #4258 L7b.4 edge 4: the resident root kills its child while the child is
/// stopped in the ring, and reaps it by signal 9.
#[test]
fn soft_run_root_resident_sigkill_while_stopped() {
    assert_root_resident_row_matches_native("root_resident_stop_kill", "RESIDENT_STOP_KILL_OK\n");
}

/// Run `root_resident_read_stop` under `command`: the byte its root reads is
/// written only after its `C`, so no earlier pass of the read can return it.
fn run_read_stop(mut command: std::process::Command) -> (Option<i32>, String) {
    use std::io::{Read as _, Write as _};

    let mut child = command
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("spawn the read-stop row");
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    // `timeout`'s kill closes stdout, so neither read can outlive the bound.
    let mut out = vec![0u8; 2];
    if stdout.read_exact(&mut out).is_ok() && out == b"C\n" {
        stdin.write_all(b"R").expect("release the restarted read");
    }
    stdout
        .read_to_end(&mut out)
        .expect("read the guest's output");
    let status = child.wait().expect("reap the run").code();
    (status, String::from_utf8_lossy(&out).into_owned())
}

/// #4258 L7b.4 edge 2: the root is off its seat in a host read when its child
/// stops, and again when it continues. Each `SIGCHLD` interrupts the read,
/// brings the root back onto its registered record for its `SA_RESTART`
/// handler, and the read restarts and returns the harness's byte.
#[test]
fn soft_run_root_resident_host_read_survives_stop_and_continue() {
    const MODE: &str = "root_resident_read_stop";
    let bounded = || {
        let mut command = std::process::Command::new("timeout");
        command.args(["--signal=KILL", &THREAD_RUN_BOUND.as_secs().to_string()]);
        command
    };
    let expected = (Some(0), "C\nRESIDENT_READ_STOP_OK\n".to_owned());
    let rootfs = fixture_rootfs("a64_root_resident.c", MODE);

    let mut native = bounded();
    native.arg(rootfs.path().join(MODE));
    assert_eq!(
        run_read_stop(native),
        expected,
        "{MODE} on the host's Linux (exits named in a64_root_resident.c)"
    );

    let diag = tempfile::tempdir().unwrap();
    let (summary, stderr) = (diag.path().join("summary.json"), diag.path().join("stderr"));
    let mut soft = bounded();
    soft.arg(assert_cmd::cargo::cargo_bin("carrick"))
        .args(["debug", "soft-run", "--rootfs"])
        .arg(rootfs.path())
        .arg("--el1-elf")
        .arg(el1_elf())
        .arg("--summary-out")
        .arg(&summary)
        .env(
            "CARRICK_RUN_ID",
            format!("3948-stop-{}", std::process::id()),
        )
        .args(["--", "/root_resident_read_stop"])
        .stderr(std::fs::File::create(&stderr).unwrap());
    let ran = run_read_stop(soft);
    let stderr = std::fs::read_to_string(&stderr).unwrap_or_default();
    let record = std::fs::read_to_string(&summary).unwrap_or_default();
    assert_eq!(
        ran, expected,
        "{MODE} (exits named in a64_root_resident.c): stderr={stderr}\nrecord={record}"
    );
    let record = serde_json::from_str(&record).expect("a finished run writes its summary");
    assert_root_stayed_resident(&record, MODE);
}

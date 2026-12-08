//! Red-first witnesses for #3675 slice 3: soft A64 serves `fork` and
//! `wait4`. Every row runs a real guest through the production entry
//! [`carrick_softcpu_aarch64_host::run_single_process`] (the one
//! `carrick debug soft-run` uses) with the production EL1 image, and asserts
//! what Linux prints.
//!
//! On main the soft carrier's record says `ProcessFork::Refused`, so every
//! fork row is red there: the guest sees a counted `ENOSYS` on `clone`
//! (#3676). The rows turn green only when the soft carrier serves the fork
//! and the child really runs. They are `#[ignore]`d until then so the
//! soft suite stays green, and run on the hosted arm64 runner through
//! `soft-a64-dispatch.yml` (`suite: soft`, `ignored: true`,
//! `filter: soft_a64_fork_wait`).
//!
//! The last row is the #1100 side question: the `sock-pingpong` workload
//! that `smoke_signed` runs on HVF, on soft A64.
//!
//! Needs a Linux arm64 host (the soft block runner), `CARRICK_A64_ELF` (the
//! production EL1 ELF) and `CARRICK_A64_PYTHON_ROOT` (the pinned
//! `python:3.12-slim` arm64 rootfs, whose `/bin/sh` is dash), as
//! `soft-a64-dispatch.yml` provides.
#![cfg(all(target_arch = "aarch64", target_os = "linux"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use carrick_softcpu_aarch64_host::rootfs_command::{env_path, resolve_command};
use carrick_softcpu_aarch64_host::{SoftProcessRun, SoftSingleProcessConfig};

const NR_CLONE: u64 = 220;
const NR_WAIT4: u64 = 260;

/// One soft carrier per host process: the EL1 aperture is process-global.
static SOFT_CARRIER: Mutex<()> = Mutex::new(());

fn carrier_lock() -> MutexGuard<'static, ()> {
    SOFT_CARRIER
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn el1_elf() -> Vec<u8> {
    std::fs::read(std::env::var_os("CARRICK_A64_ELF").expect("set CARRICK_A64_ELF"))
        .expect("read the production EL1 ELF")
}

fn python_root() -> PathBuf {
    PathBuf::from(std::env::var_os("CARRICK_A64_PYTHON_ROOT").expect("set CARRICK_A64_PYTHON_ROOT"))
}

/// Run `argv` from `root_dir` as the soft root, through the production entry.
fn run_rootfs(root_dir: &Path, argv: &[&str]) -> SoftProcessRun {
    let el1_elf = el1_elf();
    let env = [
        "PATH=/usr/local/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin".to_owned(),
        "HOME=/root".to_owned(),
    ];
    let argv: Vec<String> = argv.iter().map(|w| (*w).to_owned()).collect();
    let resolved = resolve_command(root_dir, &argv, env_path(&env)).expect("resolve the probe");
    let elf_bytes = std::fs::read(resolved.host_executable(root_dir)).expect("read executable");
    let config = SoftSingleProcessConfig {
        elf_bytes: &elf_bytes,
        executable_path: &resolved.executable,
        argv: resolved
            .argv
            .iter()
            .map(|a| a.as_bytes().to_vec())
            .collect(),
        envp: env.iter().map(|e| e.as_bytes().to_vec()).collect(),
        rootfs_dir: Some(root_dir),
        workdir: Some("/tmp"),
        el1_elf_override: Some(&el1_elf),
        max_syscalls: 2_000_000,
    };
    carrick_softcpu_aarch64_host::run_single_process(&config).expect("the soft run completes")
}

/// Print the run's guest result and its refusal census, so a red run names
/// the site that answered.
fn report(name: &str, run: &SoftProcessRun) {
    println!(
        "FORK-WAIT probe={name} exit={} fault={:?} census={:?} counted_enosys={:?} \
         lifecycle_declines={:?} stdout={:?} stderr={:?}",
        run.exit_code,
        run.terminating_fault,
        run.reply_census,
        run.counted_enosys,
        carrick_softcpu_aarch64_host::sample_el1_lifecycle_declines(&run.engine),
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr),
    );
}

/// The run neither refused `clone` nor `wait4`: both were served.
fn assert_fork_and_wait_served(name: &str, run: &SoftProcessRun) {
    let refused: Vec<_> = run
        .counted_enosys
        .iter()
        .filter(|(nr, _, _)| *nr == NR_CLONE || *nr == NR_WAIT4)
        .collect();
    assert!(
        refused.is_empty(),
        "{name}: clone and wait4 must be served, not refused: {refused:?}"
    );
}

/// dash forks a subshell (`( … )` forks without an exec, so this is slice 3
/// alone, not the exec rebuild of slice 4), and waits for it with `wait4`.
/// The parent prints the child's status, which only the child's own `exit`
/// can have set.
#[test]
#[ignore = "red until #3675 slice 3 serves fork on soft A64; needs Linux arm64, CARRICK_A64_ELF, CARRICK_A64_PYTHON_ROOT"]
fn soft_a64_fork_wait_dash_subshell_status_reaches_the_parent() {
    let _carrier = carrier_lock();
    let run = run_rootfs(&python_root(), &["/bin/sh", "-c", "(exit 7); echo rc=$?"]);
    report("dash_subshell", &run);
    assert_eq!(
        (
            run.exit_code,
            String::from_utf8_lossy(&run.stdout).as_ref(),
            String::from_utf8_lossy(&run.stderr).as_ref(),
        ),
        (0, "rc=7\n", ""),
        "dash_subshell: Linux prints the subshell's status 7"
    );
    assert_fork_and_wait_served("dash_subshell", &run);
}

/// Two live processes. The child writes `c` and then blocks until the
/// parent answers `p`; the parent blocks until the child's byte arrives.
/// Neither can finish unless both run, and the parent reads the child's
/// exit status (5, which only the child sets) through `wait4`.
#[test]
#[ignore = "red until #3675 slice 3 serves fork on soft A64; needs Linux arm64, CARRICK_A64_ELF, CARRICK_A64_PYTHON_ROOT"]
fn soft_a64_fork_wait_two_live_processes_meet_and_the_parent_reaps_the_child() {
    let _carrier = carrier_lock();
    let script = "\
import os
up_r, up_w = os.pipe()
down_r, down_w = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(up_r); os.close(down_w)
    os.write(up_w, b'c')
    got = os.read(down_r, 1)
    os._exit(5 if got == b'p' else 9)
os.close(up_w); os.close(down_r)
got = os.read(up_r, 1)
os.write(down_w, b'p')
reaped, status = os.waitpid(pid, 0)
print('child=%s same_pid=%s exited=%s status=%d' % (
    got.decode(), reaped == pid, os.WIFEXITED(status), os.WEXITSTATUS(status)))
";
    let run = run_rootfs(&python_root(), &["/usr/local/bin/python3", "-c", script]);
    report("py_two_live", &run);
    assert_eq!(
        (run.exit_code, String::from_utf8_lossy(&run.stdout).as_ref(),),
        (0, "child=c same_pid=True exited=True status=5\n"),
        "py_two_live: both processes ran and the parent reaped the child's status; stderr {:?}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert_fork_and_wait_served("py_two_live", &run);
}

/// CPython's `os.fork()` then `os.waitpid`, the shape of the `py_fork`
/// conformance probe: the child exits 3 at once and the parent reaps it.
#[test]
#[ignore = "red until #3675 slice 3 serves fork on soft A64; needs Linux arm64, CARRICK_A64_ELF, CARRICK_A64_PYTHON_ROOT"]
fn soft_a64_fork_wait_python_fork_child_status() {
    let _carrier = carrier_lock();
    let script = "\
import os
pid = os.fork()
if pid == 0:
    os._exit(3)
_, status = os.waitpid(pid, 0)
print('status', os.WEXITSTATUS(status))
";
    let run = run_rootfs(&python_root(), &["/usr/local/bin/python3", "-c", script]);
    report("py_fork", &run);
    assert_eq!(
        (run.exit_code, String::from_utf8_lossy(&run.stdout).as_ref(),),
        (0, "status 3\n"),
        "py_fork: Linux prints the child's status; stderr {:?}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert_fork_and_wait_served("py_fork", &run);
}

/// The #1100 side question: `smoke_signed`'s `sock-pingpong 1000` on soft
/// A64. The workload spawns a partner thread, so it can only pass once soft
/// A64 runs guest threads (the #3631 layer plan's L4). Until then it shows
/// the counted thread refusal, which does not reproduce #1100's HVF EAGAIN
/// as a shared-path defect.
#[test]
#[ignore = "red until soft A64 runs guest threads (#3631 L4); needs Linux arm64, CARRICK_A64_ELF and the aarch64 musl target"]
fn soft_a64_fork_wait_side_sock_pingpong() {
    let _carrier = carrier_lock();
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let fixture = repo.join("target/embed-fixtures/el1-sched-aarch64");
    if !fixture.is_file() {
        let status = std::process::Command::new(repo.join("scripts/build-embed-el1-sched.sh"))
            .current_dir(&repo)
            .status()
            .expect("run scripts/build-embed-el1-sched.sh");
        assert!(status.success(), "build the el1-sched fixture: {status}");
    }
    let root = tempfile::tempdir().expect("sock-pingpong rootfs");
    carrick_test_support::executable::write_executable_mode(
        root.path().join("el1-sched"),
        std::fs::read(&fixture).expect("read the el1-sched fixture"),
        0o755,
    );
    let run = run_rootfs(root.path(), &["/el1-sched", "sock-pingpong", "1000"]);
    report("sock_pingpong", &run);
    assert!(
        String::from_utf8_lossy(&run.stdout).contains("sock-pingpong iters=1000"),
        "sock_pingpong: exit={} stdout={:?} stderr={:?}",
        run.exit_code,
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}

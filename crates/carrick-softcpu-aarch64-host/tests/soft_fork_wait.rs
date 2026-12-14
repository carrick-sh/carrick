//! Red-first witnesses for #4102 (#3948 L6a): soft AArch64 serves `fork`
//! and `wait4`. Every row runs a real guest through the production entry
//! `run_soft_a64_root` (the shared executor pool entry `carrick debug
//! soft-run` uses) with the production EL1 image, and asserts what Linux
//! prints. Ported from closed #3786, whose rows drove the retired
//! `run_single_process` runner.
//!
//! On main the soft carrier's record says `ProcessFork::Refused`
//! (`carrick-aarch64/src/vmm.rs`) and the soft host serves no ARM child-MM
//! venue, so every row is red there: `clone` is a counted `ENOSYS` and no
//! child exists. The rows turn green only when the soft carrier serves the
//! fork and the child really runs beside its parent. They stay `#[ignore]`d
//! until then so the soft suite stays green, and run on the hosted arm64
//! runner through `soft-a64-dispatch.yml` (`ignored: true`, `filter:
//! soft_a64_fork_wait`).
//!
//! Needs a Linux arm64 host (the soft block runner), `CARRICK_A64_ELF` (the
//! production EL1 ELF) and `CARRICK_A64_PYTHON_ROOT` (the pinned
//! `python:3.12-slim` arm64 rootfs, whose `/bin/sh` is dash), as
//! `soft-a64-dispatch.yml` provides.
#![cfg(all(target_arch = "aarch64", target_os = "linux"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::{Mutex, MutexGuard};

use carrick_softcpu_aarch64_host::SoftProcessRun;
use carrick_softcpu_aarch64_host::SoftSingleProcessConfig;
use carrick_softcpu_aarch64_host::rootfs_command::{env_path, resolve_command};

const NR_CLONE: u64 = 220;
const NR_WAIT4: u64 = 260;
const PY: &str = "/usr/local/bin/python3";

/// One soft carrier per host process: the EL1 aperture is process-global.
static SOFT_CARRIER: Mutex<()> = Mutex::new(());

fn carrier_lock() -> MutexGuard<'static, ()> {
    SOFT_CARRIER
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Run `argv` from the pinned Python rootfs as the soft root, through the
/// production pool entry.
fn run_rootfs(argv: &[&str]) -> SoftProcessRun {
    let el1_elf = std::fs::read(std::env::var_os("CARRICK_A64_ELF").expect("set CARRICK_A64_ELF"))
        .expect("read the production EL1 ELF");
    let root_dir = std::path::PathBuf::from(
        std::env::var_os("CARRICK_A64_PYTHON_ROOT").expect("set CARRICK_A64_PYTHON_ROOT"),
    );
    let env = [
        "PATH=/usr/local/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin".to_owned(),
        "HOME=/root".to_owned(),
    ];
    let argv: Vec<String> = argv.iter().map(|w| (*w).to_owned()).collect();
    let resolved = resolve_command(&root_dir, &argv, env_path(&env)).expect("resolve the probe");
    let elf_bytes = std::fs::read(resolved.host_executable(&root_dir)).expect("read executable");
    let config = SoftSingleProcessConfig {
        elf_bytes: &elf_bytes,
        executable_path: &resolved.executable,
        argv: resolved
            .argv
            .iter()
            .map(|a| a.as_bytes().to_vec())
            .collect(),
        envp: env.iter().map(|e| e.as_bytes().to_vec()).collect(),
        rootfs_dir: Some(&root_dir),
        upper_dir: None,
        workdir: Some("/tmp"),
        el1_elf_override: Some(&el1_elf),
        max_syscalls: 2_000_000,
    };
    let (run, metrics) =
        carrick_runtime::vcpu_loop::executor::carrier::soft_a64::run_soft_a64_root(&config, None)
            .expect("the soft run completes");
    assert!(
        metrics.executor_entries > 0,
        "soft_fork_wait must execute through the shared executor pool"
    );
    run
}

/// Print the run's guest result and its refusal census, so a red run names
/// the site that answered.
fn report(name: &str, run: &SoftProcessRun) {
    println!(
        "FORK-WAIT probe={name} exit={} census={:?} counted_enosys={:?} \
         lifecycle_declines={:?} stdout={:?} stderr={:?}",
        run.exit_code,
        run.reply_census,
        run.counted_enosys,
        carrick_softcpu_aarch64_host::sample_el1_lifecycle_declines(&run.engine),
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr),
    );
}

/// The run refused neither `clone` nor `wait4`: both were served. Checked
/// first, so a red run names the refusal rather than its symptom.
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

/// Two live processes. The child writes `c` and then blocks until the
/// parent answers `p`; the parent blocks until the child's byte arrives.
/// Neither can finish unless both run at once, and the parent reads the
/// child's exit status (5, which only the child sets) through `wait4`.
#[test]
#[ignore = "red until #4102 serves fork on soft A64; needs Linux arm64, CARRICK_A64_ELF, CARRICK_A64_PYTHON_ROOT"]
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
    let run = run_rootfs(&[PY, "-c", script]);
    report("py_two_live", &run);
    assert_fork_and_wait_served("py_two_live", &run);
    assert_eq!(
        (run.exit_code, String::from_utf8_lossy(&run.stdout).as_ref()),
        (0, "child=c same_pid=True exited=True status=5\n"),
        "py_two_live: both processes ran and the parent reaped the child's status; stderr {:?}",
        String::from_utf8_lossy(&run.stderr)
    );
}

/// dash forks a subshell (`( … )` forks without an exec) and waits for it
/// with `wait4`. The parent prints the child's status, which only the
/// child's own `exit` can have set.
#[test]
#[ignore = "red until #4102 serves fork on soft A64; needs Linux arm64, CARRICK_A64_ELF, CARRICK_A64_PYTHON_ROOT"]
fn soft_a64_fork_wait_dash_subshell_status_reaches_the_parent() {
    let _carrier = carrier_lock();
    let run = run_rootfs(&["/bin/sh", "-c", "(exit 7); echo rc=$?"]);
    report("dash_subshell", &run);
    assert_fork_and_wait_served("dash_subshell", &run);
    assert_eq!(
        (
            run.exit_code,
            String::from_utf8_lossy(&run.stdout).as_ref(),
            String::from_utf8_lossy(&run.stderr).as_ref(),
        ),
        (0, "rc=7\n", ""),
        "dash_subshell: Linux prints the subshell's status 7"
    );
}

/// CPython's `os.fork()` then `os.waitpid`, the shape of the `py_fork`
/// conformance probe: the child exits 3 at once and the parent reaps it.
#[test]
#[ignore = "red until #4102 serves fork on soft A64; needs Linux arm64, CARRICK_A64_ELF, CARRICK_A64_PYTHON_ROOT"]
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
    let run = run_rootfs(&[PY, "-c", script]);
    report("py_fork", &run);
    assert_fork_and_wait_served("py_fork", &run);
    assert_eq!(
        (run.exit_code, String::from_utf8_lossy(&run.stdout).as_ref()),
        (0, "status 3\n"),
        "py_fork: Linux prints the child's status; stderr {:?}",
        String::from_utf8_lossy(&run.stderr)
    );
}

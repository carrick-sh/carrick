//! Diagnostics only (#3631), not a witness and not for landing: run the
//! first operations the Go, Node and CPython suite rows perform on the soft
//! AArch64 carrier, each through the production entry `run_single_process`
//! that `carrick debug soft-run` uses, and print what happens. Nothing is
//! asserted; the output is read by a person.
//!
//! Each probe runs in a child process (this binary re-run with
//! `DIAG_3631_PROBE` set) because the soft carrier is process-global and a
//! probe may hang or abort. The parent bounds each child.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use carrick_softcpu_aarch64_host::rootfs_command::{env_path, resolve_command};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const TEST_NAME: &str = "diag_3631_suite_first_operations";
const PROBE_ENV: &str = "DIAG_3631_PROBE";
const CHILD_BOUND: Duration = Duration::from_secs(90);

const PY: &str = "/usr/local/bin/python3";

fn probes() -> Vec<(&'static str, Vec<&'static str>)> {
    vec![
        ("sh_builtin", vec!["/bin/sh", "-c", "echo one"]),
        (
            "sh_fork_exec",
            vec!["/bin/sh", "-c", "/bin/true; echo after=$?"],
        ),
        (
            "sh_subshell",
            vec!["/bin/sh", "-c", "(echo sub); echo parent=$?"],
        ),
        (
            "bash_fork_exec",
            vec!["/bin/bash", "-c", "/bin/true && echo ok=$?"],
        ),
        (
            "env_bash",
            vec!["/usr/bin/env", "bash", "-c", "echo via-env"],
        ),
        (
            "py_affinity",
            vec![
                PY,
                "-c",
                "import os;print(os.cpu_count(), os.sched_getaffinity(0))",
            ],
        ),
        (
            "py_sleep",
            vec![PY, "-c", "import time;time.sleep(0.01);print('slept')"],
        ),
        (
            "py_select_timeout",
            vec![
                PY,
                "-c",
                "import select,os;r,w=os.pipe();print(select.select([r],[],[],0.01))",
            ],
        ),
        (
            "py_thread",
            vec![
                PY,
                "-c",
                "import threading\ntry:\n t=threading.Thread(target=lambda:print('in-thread'));t.start();t.join();print('joined')\nexcept Exception as e: print('thread-error', repr(e))",
            ],
        ),
        (
            "py_fork",
            vec![
                PY,
                "-c",
                "import os\np=os.fork()\nif p==0: os._exit(7)\nprint('waited', os.waitpid(p,0))",
            ],
        ),
        (
            "py_subprocess",
            vec![
                PY,
                "-c",
                "import subprocess;print('rc', subprocess.run(['/bin/true']).returncode)",
            ],
        ),
        (
            "py_regrtest_short",
            vec![PY, "-u", "-m", "test", "-v", "--randseed", "0", "test_bool"],
        ),
    ]
}

fn run_probe(name: &str) {
    let el1_elf = std::fs::read(std::env::var_os("CARRICK_A64_ELF").expect("set CARRICK_A64_ELF"))
        .expect("read the production EL1 ELF");
    let root_dir = std::path::PathBuf::from(
        std::env::var_os("CARRICK_A64_PYTHON_ROOT").expect("set CARRICK_A64_PYTHON_ROOT"),
    );
    let (_, words) = probes()
        .into_iter()
        .find(|(n, _)| *n == name)
        .expect("known probe");
    let env = [
        "PATH=/usr/local/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin".to_owned(),
        "HOME=/root".to_owned(),
    ];
    let argv: Vec<String> = words.iter().map(|w| (*w).to_owned()).collect();
    let resolved = match resolve_command(&root_dir, &argv, env_path(&env)) {
        Ok(r) => r,
        Err(e) => {
            println!("DIAG3631 probe={name} resolve-error={e:?}");
            return;
        }
    };
    let elf_bytes = std::fs::read(resolved.host_executable(&root_dir)).expect("read executable");
    let config = carrick_softcpu_aarch64_host::SoftSingleProcessConfig {
        elf_bytes: &elf_bytes,
        executable_path: &resolved.executable,
        argv: resolved
            .argv
            .iter()
            .map(|a| a.as_bytes().to_vec())
            .collect(),
        envp: env.iter().map(|e| e.as_bytes().to_vec()).collect(),
        rootfs_dir: Some(&root_dir),
        workdir: Some("/tmp"),
        el1_elf_override: Some(&el1_elf),
        max_syscalls: 2_000_000,
    };
    let started = Instant::now();
    match carrick_softcpu_aarch64_host::run_single_process(&config) {
        Ok(run) => {
            let declines = carrick_softcpu_aarch64_host::sample_el1_lifecycle_declines(&run.engine);
            println!(
                "DIAG3631 probe={name} OK exit={} elapsed={:.2}s syscalls={} census={:?} \
                 fault={:?} counted_enosys={:?} lifecycle_declines={declines:?} \
                 stdout={:?} stderr={:?}",
                run.exit_code,
                started.elapsed().as_secs_f64(),
                run.syscalls_dispatched,
                run.reply_census,
                run.terminating_fault,
                run.counted_enosys,
                String::from_utf8_lossy(&run.stdout),
                String::from_utf8_lossy(&run.stderr),
            );
        }
        Err(e) => println!(
            "DIAG3631 probe={name} CARRIER-ERR elapsed={:.2}s err={e}",
            started.elapsed().as_secs_f64()
        ),
    }
}

#[test]
#[ignore = "diagnostics (#3631): requires CARRICK_A64_PYTHON_ROOT and CARRICK_A64_ELF"]
fn diag_3631_suite_first_operations() {
    if let Ok(name) = std::env::var(PROBE_ENV) {
        run_probe(&name);
        return;
    }
    let exe = std::env::current_exe().expect("test binary path");
    for (name, _) in probes() {
        let mut child = Command::new(&exe)
            .args([
                "--exact",
                TEST_NAME,
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(PROBE_ENV, name)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn probe child");
        let started = Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait().expect("try_wait") {
                break Some(status);
            }
            if started.elapsed() > CHILD_BOUND {
                let _ = child.kill();
                break None;
            }
            std::thread::sleep(Duration::from_millis(100));
        };
        let out = child.wait_with_output().expect("collect child output");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        match status {
            None => println!("DIAG3631 probe={name} HUNG past {CHILD_BOUND:?}"),
            Some(s) => println!("DIAG3631 probe={name} child-status={s:?}"),
        }
        for line in stdout.lines().filter(|l| l.contains("DIAG3631")) {
            println!("  {line}");
        }
        let tail: Vec<&str> = stderr.lines().rev().take(25).collect();
        for line in tail.into_iter().rev() {
            println!("  stderr| {line}");
        }
    }
}

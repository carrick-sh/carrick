//! An unsupported fork on the soft AArch64 carrier is a counted refusal
//! (#3675 slice 1), never an uncounted errno.
//!
//! The soft carrier's capability record says `ProcessFork::Refused`
//! (`carrick-aarch64/src/vmm.rs`). Each probe runs a real guest that forks,
//! through the production entry `run_soft_a64_root` (the shared executor pool
//! entry `carrick debug soft-run` uses), with the production EL1 image, and
//! reads the guest's own errno plus the counted-refusal census.
//!
//! The witness also prints the EL1 fork refusal census (stage, cause and
//! errno of every fork the ring answered), so a red run names the site
//! that answered.
//!
//! Needs a Linux arm64 host (the soft block runner), `CARRICK_A64_ELF` (the
//! production EL1 ELF) and `CARRICK_A64_PYTHON_ROOT` (the pinned
//! `python:3.12-slim` arm64 rootfs), as `soft-a64-dispatch.yml` provides.
#![cfg(all(target_arch = "aarch64", target_os = "linux"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use carrick_el1_abi::{
    Counters, EL1_COUNTERS_BASE, FORK_REFUSAL_SAMPLE_BYTES, FORK_REFUSAL_SAMPLES,
    ForkRefusalCensus, ForkRefusalOutcome,
};
use carrick_softcpu_aarch64_host::rootfs_command::{env_path, resolve_command};
use carrick_softcpu_aarch64_host::{SoftProcessRun, SoftSingleProcessConfig};

const NR_CLONE: u64 = 220;
const PY: &str = "/usr/local/bin/python3";

struct ForkCensus {
    finals: [u64; ForkRefusalOutcome::COUNT],
    untyped: [u64; ForkRefusalOutcome::COUNT],
    completed: u64,
    samples: Vec<String>,
}

/// Copy the ring's fork refusal census out of the carrier's counters page.
fn fork_census(run: &SoftProcessRun) -> ForkCensus {
    use carrick_aarch64::Aarch64Vmm as _;
    let offset = core::mem::offset_of!(Counters, capacity)
        + core::mem::offset_of!(carrick_el1_abi::CapacityCensus, fork_refusals);
    let size = core::mem::size_of::<ForkRefusalCensus>();
    let bytes = run
        .engine
        .backend()
        .read_gpa(EL1_COUNTERS_BASE + offset as u64, size)
        .expect("read the EL1 fork refusal census");
    let census = Box::new(ForkRefusalCensus::new());
    // SAFETY: `ForkRefusalCensus` is `repr(C)` atomics over plain words; the
    // guest page holds exactly `size` bytes of one, copied into an owned,
    // unshared value.
    unsafe {
        core::ptr::copy_nonoverlapping(
            bytes.as_ptr(),
            (&*census as *const ForkRefusalCensus)
                .cast_mut()
                .cast::<u8>(),
            size,
        );
    }
    let load =
        |word: &core::sync::atomic::AtomicU64| word.load(core::sync::atomic::Ordering::Relaxed);
    let mut samples = Vec::new();
    for index in 0..FORK_REFUSAL_SAMPLES {
        let mut out = [0u8; FORK_REFUSAL_SAMPLE_BYTES];
        if let Some(text) = census.sample(index, &mut out) {
            samples.push(String::from_utf8_lossy(text).into_owned());
        }
    }
    ForkCensus {
        finals: census.finals.each_ref().map(load),
        untyped: census.untyped.each_ref().map(load),
        completed: load(&census.completed),
        samples,
    }
}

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
        stdio: carrick_kernel::dispatch::StdioMode::Captured,
    };
    let (run, metrics) =
        carrick_runtime::vcpu_loop::executor::carrier::soft_a64::run_soft_a64_root(&config, None)
            .expect("the soft run completes");
    assert!(
        metrics.executor_entries > 0,
        "soft_fork_refusal must execute through the shared executor pool"
    );
    run
}

fn report(name: &str, run: &SoftProcessRun) -> ForkCensus {
    let census = fork_census(run);
    println!(
        "FORK-REFUSAL probe={name} exit={} census={:?} counted_enosys={:?} \
         lifecycle_declines={:?} fork_finals={:?} fork_untyped={:?} fork_completed={} \
         fork_samples={:?} stdout={:?} stderr={:?}",
        run.exit_code,
        run.reply_census,
        run.counted_enosys,
        carrick_softcpu_aarch64_host::sample_el1_lifecycle_declines(&run.engine),
        census.finals,
        census.untyped,
        census.completed,
        census.samples,
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr),
    );
    census
}

fn assert_counted_fork_refusal(name: &str, run: &SoftProcessRun, census: &ForkCensus) {
    let clone_refusals = run
        .counted_enosys
        .iter()
        .find(|(nr, _, _)| *nr == NR_CLONE)
        .map_or(0, |(_, _, count)| *count);
    assert!(
        clone_refusals >= 1,
        "{name}: the refused fork must be a counted ENOSYS on clone: {:?}",
        run.counted_enosys
    );
    assert_eq!(
        census.finals,
        [0; ForkRefusalOutcome::COUNT],
        "{name}: the ring must not answer a carrier-refused fork with an errno: samples {:?}",
        census.samples
    );
    assert_eq!(census.completed, 0, "{name}: no fork may be served");
}

#[test]
#[ignore = "needs a Linux arm64 host, CARRICK_A64_ELF and CARRICK_A64_PYTHON_ROOT"]
fn soft_a64_refused_fork_is_a_counted_refusal_on_the_production_entry() {
    // CPython's `os.fork()` (glibc `fork`: clone with CLONE_CHILD_SETTID |
    // CLONE_CHILD_CLEARTID | SIGCHLD) reports the guest-visible errno.
    let python = run_rootfs(&[
        PY,
        "-c",
        "import os\ntry:\n os.fork()\n print('forked')\nexcept OSError as e:\n print('errno', e.errno)",
    ]);
    let python_census = report("py_fork", &python);
    // bash's `$(...)`-style fork for a command: the Node suite entry's
    // first fork.
    let bash = run_rootfs(&["/bin/bash", "-c", "/bin/true && echo ok=$?"]);
    let bash_census = report("bash_fork_exec", &bash);

    assert_eq!(
        String::from_utf8_lossy(&python.stdout),
        "errno 38\n",
        "py_fork: a carrier-refused fork answers ENOSYS (counted), never EINVAL"
    );
    assert_counted_fork_refusal("py_fork", &python, &python_census);
    assert!(
        String::from_utf8_lossy(&bash.stderr).contains("fork: Function not implemented"),
        "bash_fork_exec: stderr {:?}",
        String::from_utf8_lossy(&bash.stderr)
    );
    assert_counted_fork_refusal("bash_fork_exec", &bash, &bash_census);
}

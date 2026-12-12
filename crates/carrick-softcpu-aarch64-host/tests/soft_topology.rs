//! Production-entry witness that the soft AArch64 carrier publishes the CPU
//! topology it stamped, as a guest sees it (#3592).
//!
//! The guest is a static musl root that calls `sched_getaffinity(0, ...)`.
//! It runs through
//! `carrick_runtime::vcpu_loop::executor::carrier::soft_a64::run_soft_a64_root`,
//! the shared executor pool entry `carrick debug soft-run` uses, over the
//! production EL1 image and the host block runner, so the mask it prints is
//! the one production boot published.
//!
//! This file holds one test on purpose. The guest CPU count is published once
//! per host process, so the witness needs a process no other soft boot shares,
//! and it needs `CARRICK_EXPOSED_CPUS` set before the carrier samples it. The
//! test re-runs its own binary as a child with that variable set.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use carrick_hal::GuestVmBackend as _;
use std::process::Command;

/// What the host asks the carrier to expose. The soft carrier has one
/// execution seat, so its topology clamps this to one CPU.
const EXPOSED_CPUS: &str = "3";

/// Set only in the child process that boots the carrier.
const CHILD_MARKER: &str = "CARRICK_SOFT_TOPOLOGY_WITNESS_CHILD";

const TEST_NAME: &str = "soft_guest_affinity_is_the_stamped_carrier_topology";

/// Build `tests/fixtures/affinity_mask.rs` as a static aarch64 musl binary.
fn compile_affinity_fixture() -> Vec<u8> {
    let fixture =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/affinity_mask.rs");
    let out = tempfile::tempdir().expect("fixture build directory");
    let binary = out.path().join("affinity-mask");
    let mut rustc = Command::new("rustc");
    rustc.args([
        "--edition",
        "2024",
        "--target",
        "aarch64-unknown-linux-musl",
        "-C",
        "relocation-model=static",
    ]);
    if let Some(linker) = std::env::var_os("CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER")
        .or_else(|| std::env::var_os("CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER"))
    {
        let mut arg = std::ffi::OsString::from("linker=");
        arg.push(linker);
        rustc.arg("-C").arg(arg);
    }
    let status = rustc
        .arg("-o")
        .arg(&binary)
        .arg(&fixture)
        .status()
        .expect("compile the affinity fixture with the pinned toolchain");
    assert!(status.success(), "affinity fixture must compile");
    std::fs::read(&binary).expect("read the affinity fixture")
}

/// The line the fixture prints for a guest whose affinity is CPUs `0..count`.
fn expected_line(count: usize) -> String {
    let cpus: Vec<usize> = (0..count).collect();
    format!("sched_getaffinity ret=0 errno=0 cpus={cpus:?} available_parallelism={count}\n")
}

fn run_production_soft_root(
    config: &carrick_softcpu_aarch64_host::SoftSingleProcessConfig<'_>,
) -> Result<carrick_softcpu_aarch64_host::SoftProcessRun, String> {
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        let (run, metrics) =
            carrick_runtime::vcpu_loop::executor::carrier::soft_a64::run_soft_a64_root(
                config, None,
            )?;
        assert!(
            metrics.executor_entries > 0,
            "soft_topology must execute through the shared executor pool"
        );
        Ok(run)
    }
    #[cfg(not(all(target_os = "linux", target_arch = "aarch64")))]
    {
        let _ = config;
        Err("run_soft_a64_root requires a Linux arm64 host (HostError::UnsupportedHost)".to_owned())
    }
}

/// Boot the carrier in this process and check what the guest saw.
fn boot_and_check() {
    let el1_elf = std::fs::read(std::env::var_os("CARRICK_A64_ELF").expect("set CARRICK_A64_ELF"))
        .expect("read the production EL1 ELF");
    let user_elf = compile_affinity_fixture();
    let mut config =
        carrick_softcpu_aarch64_host::SoftSingleProcessConfig::new(&user_elf, "/affinity-mask");
    config.el1_elf_override = Some(&el1_elf);

    let run = run_production_soft_root(&config)
        .expect("the affinity fixture must run to exit on the soft carrier");
    let stdout = String::from_utf8_lossy(&run.stdout).into_owned();
    println!(
        "affinity fixture exit={} stdout={stdout:?} counted_enosys={:?}",
        run.exit_code, run.counted_enosys
    );

    // The stamp the booted carrier retains is the expected answer; the guest
    // must agree with it. The host kernel's count is the guest's own answer
    // above (`nproc` and `sched_getaffinity` read it, #3635).
    let pointer = run
        .engine
        .backend()
        .host_ptr(
            carrick_el1_abi::EL1_ZONE_BASE,
            core::mem::size_of::<carrick_el1_abi::ZoneTables>(),
        )
        .expect("the booted soft carrier retains its zone");
    // SAFETY: `run.engine` owns the retained zone mapping and outlives `zone`.
    let zone = unsafe { &*pointer.cast::<carrick_el1_abi::ZoneTables>() };
    let stamped = zone
        .carrier_capabilities()
        .expect("production boot stamps the carrier record");
    let stamped_count = usize::from(stamped.cpu_count().get().get());

    assert_eq!(run.exit_code, 0);
    assert!(
        run.counted_enosys
            .iter()
            .all(|(nr, _, _)| *nr != 123 && *nr != 122),
        "an unpublished topology refuses the affinity calls: {:?}",
        run.counted_enosys
    );
    assert_eq!(
        stdout,
        expected_line(stamped_count),
        "the guest's affinity is the stamped topology"
    );
    assert_eq!(zone.carrier_cpu_count(), Some(stamped_count));

    // The soft carrier has one seat. Three exposed CPUs on a multi-CPU host
    // clamp to that seat, so neither the exposure nor the host's own CPU
    // count reaches the guest.
    assert_eq!(stamped_count, 1, "the one-seat soft carrier stamps one CPU");
    assert_eq!(stdout, expected_line(1));
}

#[test]
#[ignore = "requires production CARRICK_A64_ELF and the pinned arm64 musl rust-std target"]
fn soft_guest_affinity_is_the_stamped_carrier_topology() {
    if std::env::var_os(CHILD_MARKER).is_some() {
        assert_eq!(
            std::env::var("CARRICK_EXPOSED_CPUS").as_deref(),
            Ok(EXPOSED_CPUS)
        );
        boot_and_check();
        return;
    }
    // The bound never decides a pass: a passing child ends in seconds. It
    // turns a hung guest into this test's failure instead of the job's.
    let output = Command::new("timeout")
        .arg("600")
        .arg(std::env::current_exe().expect("this test binary"))
        .args(["--exact", TEST_NAME, "--ignored", "--nocapture"])
        .env(CHILD_MARKER, "1")
        .env("CARRICK_EXPOSED_CPUS", EXPOSED_CPUS)
        .output()
        .expect("re-run this witness with the exposure set");
    println!(
        "child stdout:\n{}\nchild stderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.status.success(),
        "the soft topology witness failed in its own process: {}",
        output.status
    );
}

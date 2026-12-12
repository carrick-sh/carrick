//! Production-entry witness for #3668 on the soft AArch64 carrier: a
//! `pselect6` or `ppoll` with a timeout over an in-zone pipe answers what
//! Linux answers, never `EBADF` for a descriptor that is open.
//!
//! The guest is a static musl root (`tests/fixtures/pipe_readiness_timeout.rs`)
//! that holds both ends of a fresh pipe. It runs through
//! `carrick_runtime::vcpu_loop::executor::carrier::soft_a64::run_soft_a64_root`,
//! the shared executor pool entry `carrick debug soft-run` uses, over the
//! production EL1 image and the host block runner. The oracle is the same ELF
//! run natively on this Linux arm64 host, and its answers are pinned here as
//! well, so a drifted oracle cannot carry a drifted run with it.
//!
//! This file holds one test: the soft carrier is process-global.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::process::Command;

/// What native Linux prints (arm64 and amd64 agree; `-9` is `EBADF`,
/// `0x20` `POLLNVAL`, `0x10` `POLLHUP`).
const ORACLE: &str = "pipe 0\n\
freshbad.pselect6 -9 r= w=\n\
freshbadtmo.pselect6 -9 r= w=\n\
dup.rd 20\n\
dup.wr 21\n\
empty.pselect6 0 r= w=\n\
empty.ppoll 0 20:0x0\n\
zero.pselect6 0 r= w=\n\
zero.ppoll 0 20:0x0\n\
writable.pselect6 1 r= w=21,\n\
write 1\n\
ready.pselect6 1 r=20, w=\n\
ready.ppoll 1 20:0x1\n\
read 1\n\
drained.pselect6 0 r= w=\n\
drained.ppoll 0 20:0x0\n\
bad.pselect6 -9 r= w=\n\
bad.ppoll 1 23:0x20\n\
badbeside.pselect6 -9 r= w=\n\
badbeside.ppoll 1 20:0x0 23:0x20\n\
badhigh.pselect6 -9 r= w=\n\
badhigh.ppoll 1 20:0x0 40:0x20\n\
after.pselect6 0 r= w=\n\
after.ppoll 0 20:0x0\n\
close.wr 0\n\
hup.pselect6 1 r=20, w=\n\
hup.ppoll 1 20:0x10\n\
closedend.pselect6 -9 r= w=\n";

/// Build `tests/fixtures/pipe_readiness_timeout.rs` as a static aarch64 musl
/// binary, kept in `dir` so the native oracle can run it.
fn compile_fixture(dir: &std::path::Path) -> std::path::PathBuf {
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/pipe_readiness_timeout.rs");
    let binary = dir.join("pipe-readiness-timeout");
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
        .expect("compile the pipe readiness fixture with the pinned toolchain");
    assert!(status.success(), "pipe readiness fixture must compile");
    binary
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
            "soft_pipe_readiness must execute through the shared executor pool"
        );
        Ok(run)
    }
    #[cfg(not(all(target_os = "linux", target_arch = "aarch64")))]
    {
        let _ = config;
        Err("run_soft_a64_root requires a Linux arm64 host (HostError::UnsupportedHost)".to_owned())
    }
}

#[test]
#[ignore = "requires production CARRICK_A64_ELF and the pinned arm64 musl rust-std target"]
fn soft_root_pipe_readiness_timeouts_match_the_native_oracle() {
    let el1_elf = std::fs::read(std::env::var_os("CARRICK_A64_ELF").expect("set CARRICK_A64_ELF"))
        .expect("read the production EL1 ELF");
    let dir = tempfile::tempdir().expect("fixture build directory");
    let binary = compile_fixture(dir.path());

    // The native arm64 oracle: the same ELF on this host's Linux kernel.
    // The bound never decides a pass; the fixture's longest wait is 10 ms.
    let native = Command::new("timeout")
        .arg("30")
        .arg(&binary)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run the native arm64 oracle");
    let native_out = String::from_utf8_lossy(&native.stdout).into_owned();
    println!(
        "native oracle status={:?} stdout={native_out:?} stderr={:?}",
        native.status,
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.status.code(), Some(0));
    assert_eq!(native_out, ORACLE, "the native arm64 oracle's own answers");

    let user_elf = std::fs::read(&binary).expect("read the pipe readiness fixture");
    let mut config = carrick_softcpu_aarch64_host::SoftSingleProcessConfig::new(
        &user_elf,
        "/pipe-readiness-timeout",
    );
    config.el1_elf_override = Some(&el1_elf);
    let run = run_production_soft_root(&config);
    let run = match run {
        Ok(run) => run,
        Err(error) => panic!("the fixture must run to exit on the soft carrier: {error}"),
    };
    let stdout = String::from_utf8_lossy(&run.stdout).into_owned();
    println!(
        "soft run exit={} census={:?} counted_enosys={:?} fault={:?} stdout={stdout:?} stderr={:?}",
        run.exit_code,
        run.reply_census,
        run.counted_enosys,
        run.terminating_fault,
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(
        stdout, ORACLE,
        "each line is `row.call result`, a failure as -errno (-9 EBADF); \
         left is the soft run, right the oracle"
    );
    assert_eq!(run.exit_code, 0);
    // pselect6 (72) and ppoll (73) over an in-zone pipe are the ring's.
    assert!(
        run.counted_enosys
            .iter()
            .all(|(nr, _, _)| *nr != 72 && *nr != 73),
        "a readiness wait over an in-zone pipe must not be refused: {:?}",
        run.counted_enosys
    );
}

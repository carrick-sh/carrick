//! The shared `carrick-bare` tests on Apple's hypervisor.
#![cfg(all(target_os = "macos", target_arch = "aarch64"))]

use carrick_bare::{End, passes};
use carrick_hvf::Hvf;
use std::{
    path::PathBuf,
    process::Command,
    sync::{Mutex, OnceLock},
};

fn guest() -> &'static [u8] {
    static GUEST: OnceLock<Vec<u8>> = OnceLock::new();
    GUEST.get_or_init(|| {
        let path = match std::env::var_os("CARRICK_BARE_GUEST") {
            Some(path) => PathBuf::from(path),
            None => {
                let status = Command::new(env!("CARGO"))
                    .args([
                        "build",
                        "--locked",
                        "--release",
                        "--target",
                        "aarch64-unknown-none-softfloat",
                        "-p",
                        "carrick-bare",
                        "--bin",
                        "guest",
                    ])
                    .status()
                    .expect("run cargo build for bare guest");
                assert!(status.success(), "building carrick-bare guest failed");
                let target = std::env::var_os("CARGO_TARGET_DIR")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| {
                        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target")
                    });
                target.join("aarch64-unknown-none-softfloat/release/guest")
            }
        };
        std::fs::read(&path).unwrap_or_else(|why| panic!("read {}: {why}", path.display()))
    })
}

fn run(test: &str, cpus: u32, rounds: u32) -> End {
    // macOS allows one machine per process, and tests share a process.
    static ONE: Mutex<()> = Mutex::new(());
    let _alone = ONE.lock().unwrap_or_else(|failed| failed.into_inner());
    passes::<Hvf>(guest(), (), test, cpus, rounds)
}

#[test]
fn user_registers_survive_a_trap() {
    for cpus in [1, 2, 4] {
        let end = run("user_registers_survive_a_trap", cpus, 2_000);
        assert!(end.out[0] >= 2_000, "{cpus} CPUs: {end:?}");
    }
}

#[test]
fn kernel_switch_keeps_registers() {
    for cpus in [1, 2, 4] {
        run("kernel_switch_keeps_registers", cpus, 5_000);
    }
}

#[test]
fn copy_stops_at_a_hole() {
    for cpus in [1, 2, 4] {
        run("copy_stops_at_a_hole", cpus, 5_000);
    }
}

//! The shared `carrick-bare` tests on Apple's hypervisor.
#![cfg(all(target_os = "macos", target_arch = "aarch64"))]

use carrick_bare::{End, passes, run as run_raw};
use carrick_hvf::Hvf;
use carrick_wire::{CpuId, HaltCode};
use std::{
    path::PathBuf,
    process::Command,
    sync::{Mutex, OnceLock},
};

fn find_guest_executable(stdout: &str) -> Option<PathBuf> {
    for line in stdout.lines() {
        if !line.contains("\"reason\":\"compiler-artifact\"")
            || !line.contains("\"name\":\"guest\"")
            || line.contains("\"executable\":null")
        {
            continue;
        }
        let rest = line.split_once("\"executable\":\"")?.1;
        let mut path = String::new();
        let mut chars = rest.chars();
        while let Some(c) = chars.next() {
            match c {
                '"' => return Some(PathBuf::from(path)),
                '\\' => path.push(chars.next()?),
                other => path.push(other),
            }
        }
    }
    None
}

fn guest() -> &'static [u8] {
    static GUEST: OnceLock<Vec<u8>> = OnceLock::new();
    GUEST.get_or_init(|| {
        let path = match std::env::var_os("CARRICK_BARE_GUEST") {
            Some(path) => PathBuf::from(path),
            None => {
                let output = Command::new(env!("CARGO"))
                    .args([
                        "build",
                        "--locked",
                        "--release",
                        "--message-format=json",
                        "--target",
                        "aarch64-unknown-none-softfloat",
                        "-p",
                        "carrick-bare",
                        "--bin",
                        "guest",
                    ])
                    .output()
                    .expect("run cargo build for bare guest");
                assert!(
                    output.status.success(),
                    "building carrick-bare guest failed: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
                let stdout = String::from_utf8(output.stdout).expect("utf-8 cargo json output");
                find_guest_executable(&stdout)
                    .expect("cargo json output did not name the built guest executable")
            }
        };
        std::fs::read(&path).unwrap_or_else(|why| panic!("read {}: {why}", path.display()))
    })
}

fn alone<T>(f: impl FnOnce() -> T) -> T {
    // macOS allows one machine per process, and tests share a process.
    static ONE: Mutex<()> = Mutex::new(());
    let _alone = ONE.lock().unwrap_or_else(|failed| failed.into_inner());
    f()
}

fn run(test: &str, cpus: u32, rounds: u32) -> End {
    alone(|| passes::<Hvf>(guest(), (), test, cpus, rounds))
}

fn run_expecting_fatal(test: &str, cpus: u32, rounds: u32) -> End {
    alone(|| run_raw::<Hvf>(guest(), (), test, cpus, rounds))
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

#[test]
fn a_forged_frame_cannot_raise_privilege() {
    for cpus in [1, 2, 4] {
        run("a_forged_frame_cannot_raise_privilege", cpus, 2_000);
    }
}

#[test]
fn stack_overflow_is_caught() {
    for cpus in [1, 2, 4] {
        let end = run_expecting_fatal("stack_overflow_is_caught", cpus, 1);
        assert_eq!(end.halt, HaltCode::FATAL, "{cpus} CPUs: {end}");
        assert_eq!(end.crashes.len(), 1, "{cpus} CPUs: {end}");
        let crash = &end.crashes[0];
        assert_eq!(crash.cpu, CpuId(0), "{cpus} CPUs: {end}");
        assert_eq!(crash.thread, 0xdead_beef_cafe_babe, "{cpus} CPUs: {end}");
        assert!(
            crash.why.contains("a kernel stack overflowed"),
            "{cpus} CPUs: {end}"
        );
        let lowest = end.out[1];
        let far = crash.site[4];
        assert!(
            (lowest - 4 * 4096..lowest).contains(&far),
            "{cpus} CPUs: fault address {far:#x} not in guard below {lowest:#x}: {end}"
        );
    }
}

#[test]
fn user_access_before_any_space_is_refused() {
    for cpus in [1, 2, 4] {
        run("user_access_before_any_space_is_refused", cpus, 1_000);
    }
}

#[test]
fn null_write_before_any_space_faults() {
    for cpus in [1, 2, 4] {
        let end = run_expecting_fatal("null_write_before_any_space_faults", cpus, 1);
        assert_eq!(end.halt, HaltCode::FATAL, "{cpus} CPUs: {end}");
        assert_eq!(end.crashes.len(), 1, "{cpus} CPUs: {end}");
        let crash = &end.crashes[0];
        assert_eq!(crash.cpu, CpuId(0), "{cpus} CPUs: {end}");
        assert_eq!(crash.thread, 0x0bad_c0de_0000_0001, "{cpus} CPUs: {end}");
        assert!(
            crash.why.contains("a fault in the kernel"),
            "{cpus} CPUs: {end}"
        );
        assert_eq!(crash.site[4], 0, "{cpus} CPUs: {end}");
    }
}

#[test]
fn concurrent_map_stack_loses_no_table() {
    for cpus in [2, 4] {
        run("concurrent_map_stack_loses_no_table", cpus, 100);
    }
}

#[test]
fn wake_reaches_the_target() {
    for cpus in [2, 4] {
        run("wake_reaches_the_target", cpus, 500);
    }
}

#[test]
fn idle_never_misses_a_wake() {
    for cpus in [2, 4] {
        run("idle_never_misses_a_wake", cpus, 500);
    }
}

#[test]
fn flush_never_late() {
    for cpus in [2, 4] {
        run("flush_never_late", cpus, 1_000);
    }
}

#[test]
fn control_flush_without_flush() {
    for cpus in [2, 4] {
        let end = run_expecting_fatal("control_flush_without_flush", cpus, 500);
        assert_eq!(end.halt, HaltCode::FATAL, "{cpus} CPUs: {end}");
        assert!(end.crashes.is_empty(), "{cpus} CPUs: {end}");
        assert!(
            end.words.contains("stale translation"),
            "{cpus} CPUs: {end}"
        );
    }
}

#[test]
fn space_switch_drops_old_mapping() {
    for cpus in [1, 2, 4] {
        run("space_switch_drops_old_mapping", cpus, 1_000);
    }
}

#[test]
fn rewritten_code_runs_new() {
    for cpus in [1, 2, 4] {
        run("rewritten_code_runs_new", cpus, 1_000);
    }
}

#[test]
fn control_code_without_publish() {
    for cpus in [2, 4] {
        let end = run_expecting_fatal("control_code_without_publish", cpus, 20_000);
        assert_eq!(end.halt, HaltCode::FATAL, "{cpus} CPUs: {end}");
        assert!(end.crashes.is_empty(), "{cpus} CPUs: {end}");
        assert!(end.words.contains("old code"), "{cpus} CPUs: {end}");
    }
}

// ---- review probes for #4433 --------------------------------------------------------------------

#[test]
fn stack_at_is_where_map_stack_put_it() {
    run("stack_at_is_where_map_stack_put_it", 1, 1);
}

#[test]
fn below_a_stack_is_nothing() {
    for (which, why) in [
        (1, "a kernel stack overflowed"),
        (2, "a kernel stack overflowed"),
        (3, "a fault in the kernel"),
    ] {
        let end = run_expecting_fatal("below_a_stack_is_nothing", 1, which);
        assert_eq!(end.crashes.len(), 1, "{end}");
        assert_eq!(end.crashes[0].site[4], end.out[0], "{end}");
        assert_eq!(end.crashes[0].why, why, "{end}");
    }
}

#[test]
fn a_cpu_flushes_its_own_range() {
    run("a_cpu_flushes_its_own_range", 1, 100);
}

#[test]
fn control_own_range_not_flushed() {
    let end = run_expecting_fatal("control_own_range_not_flushed", 1, 100);
    assert!(end.words.contains("stale"), "{end}");
}

#[test]
fn a_broken_law_reaches_the_host() {
    for (how, law) in [
        (1, "R1: a law of its own"),
        (2, "R2: something is there"),
        (3, "R3: it stops"),
    ] {
        let end = run_expecting_fatal("a_broken_law_reaches_the_host", 1, how);
        println!(
            "used {} of the stack before, {} after",
            end.out[6], end.out[7]
        );
        assert!(end.words.ends_with(law), "{end}");
        assert!(end.words.contains("guest/review.rs:"), "{end}");
    }
}

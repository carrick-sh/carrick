//! The shared `carrick-bare` tests on arm64: on Apple's hypervisor, and on the soft CPU where Linux is the host.
#![cfg(all(any(target_os = "macos", target_os = "linux"), target_arch = "aarch64"))]

use carrick_bare::{
    End, GUEST_PROFILE, ODD_PARTS, TESTS, TestKernel, passes, run as run_raw, run_told,
    switch_cost::{self, SwitchCost},
};
#[cfg(target_os = "macos")]
use carrick_hvf::Hvf as Vm;
#[cfg(target_os = "linux")]
use carrick_soft_arm64::Soft as Vm;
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

fn guest() -> &'static TestKernel {
    static GUEST: OnceLock<TestKernel> = OnceLock::new();
    GUEST.get_or_init(|| {
        let path = match std::env::var_os("CARRICK_BARE_GUEST") {
            Some(path) => PathBuf::from(path),
            None => {
                let output = Command::new(env!("CARGO"))
                    .args([
                        "build",
                        "--locked",
                        "--profile",
                        GUEST_PROFILE,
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
        let file =
            std::fs::read(&path).unwrap_or_else(|why| panic!("read {}: {why}", path.display()));
        TestKernel {
            file,
            tests: TESTS,
            image: None,
        }
    })
}

fn alone<T>(f: impl FnOnce() -> T) -> T {
    // macOS allows one machine per process, and tests share a process.
    static ONE: Mutex<()> = Mutex::new(());
    let _alone = ONE.lock().unwrap_or_else(|failed| failed.into_inner());
    f()
}

fn run(test: &str, cpus: u32, rounds: u32) -> End {
    alone(|| passes::<Vm>(guest(), (), test, cpus, rounds))
}

fn run_expecting_fatal(test: &str, cpus: u32, rounds: u32) -> End {
    alone(|| run_raw::<Vm>(guest(), (), test, cpus, rounds))
}

#[test]
fn user_registers_survive_a_trap() {
    for cpus in [1, 2, 4] {
        let end = run("user_registers_survive_a_trap", cpus, 200);
        let [rounds, early, late, aim, alarm_hits, wake_hits, ..] = end.out;
        let hit = end.done[0];
        let rate = hit as f64 * 100.0 / rounds.max(1) as f64;
        println!(
            "user_registers_survive_a_trap: cpus={cpus} hit={hit}/{rounds} ({rate:.2}%) early={early} late={late} aim={aim} alarm_hits={alarm_hits} wake_hits={wake_hits}"
        );
        assert!(rounds >= 200, "{cpus} CPUs: {end:?}");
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
fn bytes_go_as_one_by_one() {
    for cpus in [1, 4] {
        run("bytes_go_as_one_by_one", cpus, 256);
    }
}

#[test]
fn cleared_frames_are_zeros() {
    for cpus in [1, 4] {
        run("cleared_frames_are_zeros", cpus, 20);
    }
}

#[test]
fn a_forged_frame_cannot_raise_privilege() {
    for cpus in [1, 2, 4] {
        run("a_forged_frame_cannot_raise_privilege", cpus, 2_000);
    }
}

/// Not every one that there is, but whole groups: the system instructions, with all registers that `MRS` and `MSR` can
/// name; Apple's own; and those that raise an exception. And eight more: `ERET` and its like, `DRPS`, and the loads and
/// stores of 64 bytes.
#[test]
fn every_instruction_ends_in_the_kernel() {
    for cpus in [1, 4] {
        let end = run("every_instruction_ends_in_the_kernel", cpus, ODD_PARTS);
        assert_eq!(end.rings, 0, "a program rang the host's bell: {end}");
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
        let used = end.trap_stack.expect("the test says where it is");
        assert!(
            used.deepest > 0 && used.leaves_a_quarter(),
            "{cpus} CPUs: STACK: {used:?}: {end}"
        );
    }
}

#[test]
fn a_stack_that_has_gone_is_named() {
    for cpus in [1, 2, 4] {
        let end = run_expecting_fatal("a_stack_that_has_gone_is_named", cpus, 1);
        assert_eq!(end.halt, HaltCode::FATAL, "{cpus} CPUs: {end}");
        assert_eq!(end.crashes.len(), 1, "{cpus} CPUs: {end}");
        let crash = &end.crashes[0];
        assert!(
            crash
                .why
                .contains("a kernel stack was used that isn't there"),
            "{cpus} CPUs: {end}"
        );
        assert_eq!(crash.site[4], end.out[1], "{cpus} CPUs: {end}");
    }
}

/// The boot record wants a mistake, and the kernel was built without any. If it went on, the test would pass, and look as if it didn't
/// notice the mistake.
#[test]
fn a_kernel_without_mistakes_says_so() {
    let test = "user_access_before_any_space_is_refused";
    let end = alone(|| run_told::<Vm>(guest(), (), test, 1, |record| record.planted = 1));
    let says = end.crashes.first().map(|crash| crash.why.as_str());
    // A planted build's kernel has mistakes, though none with this number.
    let wants = (!cfg!(carrick_planted))
        .then_some("a mistake is planted, and this kernel was built without any");
    assert_eq!(says, wants, "{end}");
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
fn a_stack_takes_anothers_place() {
    for cpus in [2, 4] {
        run("a_stack_takes_anothers_place", cpus, 500);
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
fn a_leafs_own_stacks_are_measured() {
    for cpus in [1, 2, 4] {
        run("a_leafs_own_stacks_are_measured", cpus, 200);
    }
}

#[test]
fn control_a_stack_too_full() {
    for cpus in [1, 2, 4] {
        let end = run_expecting_fatal("control_a_stack_too_full", cpus, 1);
        assert_eq!(end.halt, HaltCode::FATAL, "{end}");
        let words = format!("STACK: cpu {} is too deep", cpus - 1);
        assert!(end.words.contains(&words), "{cpus} CPUs: {end}");
    }
}

#[test]
fn a_cpu_flushes_its_own_range() {
    run("a_cpu_flushes_its_own_range", 1, 200);
}

#[test]
fn control_own_range_not_flushed() {
    let end = run_expecting_fatal("control_own_range_not_flushed", 1, 200);
    assert_eq!(end.halt, HaltCode::FATAL, "{end}");
    assert!(end.crashes.is_empty(), "{end}");
    assert!(end.words.contains("stale translation"), "{end}");
}

#[test]
fn the_fault_path_answers_a_flush() {
    for cpus in [2, 4] {
        run("the_fault_path_answers_a_flush", cpus, 1_000);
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

#[test]
fn flush_waits_for_readers() {
    // Ten machines and not one with more rounds: without the barrier, most show it within 100 rounds,
    // but now and then one never does (#4457).
    for (cpus, rounds) in [(2, 1000), (4, 1000)].repeat(10) {
        let end = run("flush_waits_for_readers", cpus, rounds);
        let meetings = u64::from(rounds) * u64::from(cpus - 1);
        assert!(
            end.out[1] >= meetings,
            "each reader copies the pages as they go, in each of {rounds} rounds on {cpus} CPUs, and that's {meetings} times, not {}",
            end.out[1]
        );
        println!(
            "{rounds} unmaps on {cpus} CPUs cut {} copies short",
            end.out[2]
        );
        assert!(
            end.out[2] > 0,
            "no copy was in the middle of a page as it went, on {cpus} CPUs"
        );
    }
}

/// Only a machine that does nothing else gives numbers that mean something. Here it
/// just has to run. `CARRICK_SWITCH_ROUNDS=1000` with `--nocapture` measures.
#[test]
fn what_a_switch_costs() {
    let end = run("what_a_switch_costs", 1, switch_cost::rounds());
    for cost in SwitchCost::all(&end) {
        println!("what_a_switch_costs: {cost}");
    }
}

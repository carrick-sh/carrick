//! Builds one of the ladder's own kernel files, and starts machines with it.
use carrick_bare::{
    End, Shared, TestKernel, TestSpec, build_kernel, passes_on_bell as bell_on, run_told,
};
#[cfg(target_os = "macos")]
use carrick_hvf::Hvf as Machine;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use carrick_kvm::{Kvm as Machine, KvmOptions};
use carrick_machine::{Backend, Crash, GuestRam, HaltCode};
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
use carrick_soft_arm64::Soft as Machine;
use carrick_wire::BootRecord;
use std::sync::{Mutex, PoisonError};

pub fn kernel(bin: &str, tests: &'static [TestSpec]) -> TestKernel {
    TestKernel {
        file: build_kernel("carrick-ladder", bin),
        tests,
        image: None,
    }
}

#[cfg(target_arch = "x86_64")]
const OPTIONS: <Machine as Backend>::Options = KvmOptions {
    kick_signal: libc::SIGUSR1,
};
#[cfg(target_arch = "aarch64")]
const OPTIONS: <Machine as Backend>::Options = ();

/// One machine at a time: a Mac has one for each process, and each test wants its CPUs to itself.
fn alone<R>(f: impl FnOnce() -> R) -> R {
    static ONE: Mutex<()> = Mutex::new(());
    let _guard = ONE.lock().unwrap_or_else(PoisonError::into_inner);
    f()
}
pub fn passes(kernel: &TestKernel, test: &str, rounds: u32) -> End {
    passes_with(kernel, test, 2, rounds)
}
pub fn passes_with(kernel: &TestKernel, test: &str, cpus: u32, rounds: u32) -> End {
    passes_on_bell(kernel, test, cpus, rounds, |_, _| {})
}
pub fn passes_on_bell(
    kernel: &TestKernel,
    test: &str,
    cpus: u32,
    rounds: u32,
    on_bell: impl Fn(&GuestRam, &Shared) + Send + Sync + 'static,
) -> End {
    let end = alone(|| bell_on::<Machine>(kernel, OPTIONS, test, cpus, rounds, on_bell));
    println!("{test}: {end}");
    end
}
/// Runs a test with a modified boot record and asserts that it halts cleanly with `HaltCode::DONE`.
pub fn passes_told(kernel: &TestKernel, test: &str, cpus: u32, change: fn(&mut BootRecord)) -> End {
    let end = alone(|| run_told::<Machine>(kernel, OPTIONS, test, cpus, change));
    println!("{test}: {end}");
    assert_eq!(end.halt, HaltCode::DONE, "{end}");
    end
}
/// The guest itself stops the machine. Returns what the CPU that did so has left.
pub fn stops(kernel: &TestKernel, test: &str, cpus: u32) -> Crash {
    let mut crashes = stops_with(kernel, test, cpus, |_| {});
    assert_eq!(crashes.len(), 1, "one CPU stops: {crashes:?}");
    crashes.remove(0)
}
/// The same, with a boot record that the test has changed. Several CPUs may stop at once.
pub fn stops_with(
    kernel: &TestKernel,
    test: &str,
    cpus: u32,
    change: fn(&mut BootRecord),
) -> Vec<Crash> {
    let end = alone(|| run_told::<Machine>(kernel, OPTIONS, test, cpus, change));
    assert_eq!(end.halt, HaltCode::FATAL, "{end}");
    end.crashes
}

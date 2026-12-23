//! Builds one of the ladder's own kernel files, and starts machines with it.
use carrick_bare::{
    End, TestKernel, TestSpec, build_kernel, passes as passes_on, run as run_on, run_told,
};
#[cfg(target_os = "macos")]
use carrick_hvf::Hvf as Machine;
#[cfg(target_os = "linux")]
use carrick_kvm::{Kvm as Machine, KvmOptions};
use carrick_machine::{Backend, Crash, HaltCode};
use carrick_wire::BootRecord;
use std::sync::{Mutex, PoisonError};

pub fn kernel(bin: &str, tests: &'static [TestSpec]) -> TestKernel {
    TestKernel {
        file: build_kernel("carrick-ladder", bin),
        tests,
    }
}

#[cfg(target_os = "linux")]
const OPTIONS: <Machine as Backend>::Options = KvmOptions {
    kick_signal: libc::SIGUSR1,
};
#[cfg(target_os = "macos")]
const OPTIONS: <Machine as Backend>::Options = ();

/// One machine at a time: a Mac has one for each process, and each test wants its CPUs to itself.
fn alone<R>(f: impl FnOnce() -> R) -> R {
    static ONE: Mutex<()> = Mutex::new(());
    let _guard = ONE.lock().unwrap_or_else(PoisonError::into_inner);
    f()
}
pub fn passes(kernel: &TestKernel, test: &str, rounds: u32) -> End {
    let end = alone(|| passes_on::<Machine>(kernel, OPTIONS, test, 2, rounds));
    println!("{test}: {end}");
    end
}
/// The guest itself stops the machine. Returns what the CPU that did so has left.
pub fn stops(kernel: &TestKernel, test: &str, cpus: u32) -> Crash {
    let mut end = alone(|| run_on::<Machine>(kernel, OPTIONS, test, cpus, 1));
    assert_eq!(end.halt, HaltCode::FATAL, "{end}");
    assert_eq!(end.crashes.len(), 1, "one CPU stops: {end}");
    end.crashes.remove(0)
}
/// The guest stops the machine, because its boot record can't be true. Returns what each CPU says about it.
pub fn refuses(kernel: &TestKernel, cpus: u32, change: fn(&mut BootRecord)) -> Vec<String> {
    // It doesn't get as far as a test.
    let test = kernel.tests[0].name;
    let end = alone(|| run_told::<Machine>(kernel, OPTIONS, test, cpus, change));
    assert_eq!(end.halt, HaltCode::FATAL, "{end}");
    assert!(!end.crashes.is_empty(), "nobody says why: {end}");
    end.crashes.into_iter().map(|crash| crash.why).collect()
}

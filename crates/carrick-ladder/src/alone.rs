//! A process for each test. A fake machine is never freed, its threads never end, and a kernel that
//! stops takes its process with it. So one process has one machine.
use std::{env, process::Command, time::Duration};

/// Runs `test` in a child of this process, and passes if the child does. `name` is the test's own full
/// name. Under Miri, which can't start processes, it runs here: ask for one test at a time.
pub fn alone(name: &str, test: impl FnOnce()) {
    let _ = run_alone(name, test, None);
}
/// The same for a test that must stop the kernel. Passes only if the child's last words contain `why`.
pub fn stops(name: &str, why: &str, test: impl FnOnce()) {
    let _ = run_alone(name, test, Some(why));
}
fn run_alone(name: &str, test: impl FnOnce(), why: Option<&str>) -> Option<Duration> {
    todo!()
}

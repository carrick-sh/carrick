//! A process for each test that starts a kernel.
//!
//! A kernel hands out `&'static` references into its machine, so the machine is never freed, and its host
//! threads never end. And a kernel that stops ends its process. In a process of its own, none of that can
//! hurt another test, and no test sees another's counts.
//!
//! Miri can't start a process. There [`alone`] runs the test itself, so ask for one test at a time.
use crate::plant::{How, Ran, watch};
use std::{env, process::Command, time::Duration};

/// Tells the child which test it is.
const ALONE: &str = "CARRICK_ALONE";
/// Far longer than any test takes.
pub(crate) const LIMIT: Duration = Duration::from_secs(120);

/// Runs `test` in a child of this process, and passes if the child does. `name` is the whole name of the
/// `#[test]` that calls this, which does nothing else.
pub fn alone(name: &str, test: impl FnOnce()) {
    if let Some(Ran { how, said, .. }) = in_a_child(name, test) {
        assert!(how == How::Passed, "{name} {how}:\n{}", indented(&said))
    }
}
/// The same for a test that must stop its kernel, or its own thread, and say `why`.
pub fn stops(name: &str, why: &str, test: impl FnOnce()) {
    if cfg!(miri) {
        panic!("Miri can't start a process, and this one stops")
    }
    if let Some(Ran { how, said, .. }) = in_a_child(name, test) {
        // The first panic's own. Another CPU's may follow before the process has ended.
        let last_words = said.split("panicked at").nth(1).unwrap_or_default();
        assert!(
            matches!(how, How::Failed | How::NoVerdict) && last_words.contains(why),
            "{name} {how}, and should stop with {why:?}:\n{}",
            indented(&said)
        )
    }
}

/// What the child did. `None` if this is the child, and has done it.
fn in_a_child(name: &str, test: impl FnOnce()) -> Option<Ran> {
    if cfg!(miri) || env::var(ALONE).is_ok_and(|asked| asked == name) {
        test();
        return None;
    }
    let mut child = Command::new(env::current_exe().expect("a test has a file"));
    child
        .args([name, "--exact", "--include-ignored", "--nocapture"])
        .env(ALONE, name);
    Some(watch(child, LIMIT))
}
/// So that nobody takes the child's lines for this process's own.
fn indented(said: &str) -> String {
    said.lines().map(|line| format!("    {line}\n")).collect()
}

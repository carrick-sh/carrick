//! A process for each test that starts a kernel.
//!
//! A kernel hands out `&'static` references into its machine, so the machine is never freed, and its host
//! threads never end. And a kernel that stops ends its process. In a process of its own, none of that can
//! hurt another test, and no test sees another's counts.
//!
//! Miri can't start a process. There [`alone`] runs the test itself, so ask for one test at a time.
use crate::plant::{How, Ran, watch, who_is_close};
use std::{
    env,
    io::{self, Write},
    process::Command,
    time::Duration,
};

/// Tells the child which test it is.
const ALONE: &str = "CARRICK_ALONE";
/// Far longer than any test takes. One that comes close to it says so.
pub(crate) const LIMIT: Duration = Duration::from_secs(120);

/// Runs `test` in a child of this process, and passes if the child does. `name` is the whole name of the
/// `#[test]` that calls this, which does nothing else.
pub fn alone(name: &str, test: impl FnOnce()) {
    if let Some(Ran { how, said, .. }) = in_a_child(name, LIMIT, test) {
        assert!(how == How::Passed, "{name} {how}:\n{}", indented(&said))
    }
}
/// The same for a test that must stop its kernel, or its own thread, and say `why`.
pub fn stops(name: &str, why: &str, test: impl FnOnce()) {
    if cfg!(miri) {
        panic!("Miri can't start a process, and this one stops")
    }
    if let Some(Ran { how, said, .. }) = in_a_child(name, LIMIT, test) {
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
fn in_a_child(name: &str, limit: Duration, test: impl FnOnce()) -> Option<Ran> {
    if cfg!(miri) || env::var(ALONE).is_ok_and(|asked| asked == name) {
        test();
        return None;
    }
    let mut child = Command::new(env::current_exe().expect("a test has a file"));
    child
        .args([name, "--exact", "--include-ignored", "--nocapture"])
        .env(ALONE, name);
    let ran = watch(child, limit);
    says_if_close(&mut io::stdout(), name, &ran, limit);
    Some(ran)
}
/// `out` is this process's own, because nobody sees what a test prints if it passes. The name of the test may stand there already, and
/// GitHub wants a line for itself.
fn says_if_close(out: &mut impl Write, name: &str, ran: &Ran, limit: Duration) {
    for line in who_is_close(name, ran, limit) {
        writeln!(out, "\n{line}").expect("our own output")
    }
}
/// So that nobody takes the child's lines for this process's own.
fn indented(said: &str) -> String {
    said.lines().map(|line| format!("    {line}\n")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn a_test_close_to_its_limit_is_named() {
        let says = |secs| {
            let ran = Ran {
                how: How::Passed,
                said: "test a::b ... ok\n".to_owned(),
                took: Duration::from_secs(secs),
            };
            let mut out = Vec::new();
            says_if_close(&mut out, "a::b", &ran, LIMIT);
            String::from_utf8(out).expect("text")
        };
        // 60% of 120 seconds.
        assert_eq!(says(72), "");
        assert_eq!(
            says(73),
            "\n::warning title=Close to its limit::a::b took 73.0 s, and its limit is 120 s\n",
            "who is close"
        );
    }
    #[test]
    #[ignore = "a stand-in, for the test below"]
    fn hangs() {
        let name = "alone::tests::hangs";
        let ran = in_a_child(name, Duration::from_millis(200), || {
            loop {
                thread::park()
            }
        });
        let how = ran.expect("the child never ends").how;
        assert!(matches!(how, How::NeverEnded(_)), "{how}");
    }
    /// One that hangs has used all of its time, whatever machine this is. The test around it passes, and still somebody hears of it.
    #[test]
    fn a_test_that_passes_can_warn() {
        let mut test = Command::new(env::current_exe().expect("this program"));
        // Without `--nocapture`, as on GitHub.
        test.args(["--include-ignored", "--exact", "alone::tests::hangs"]);
        let ran = watch(test, LIMIT);
        assert_eq!(ran.how, How::Passed, "{}", ran.said);
        let warning = "::warning title=Close to its limit::alone::tests::hangs took ";
        let has = ran.said.lines().any(|line| line.starts_with(warning));
        assert!(has, "nobody hears who is close: {:?}", ran.said);
    }
}

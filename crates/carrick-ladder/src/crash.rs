//! What a machine does when a program crashes. If the kernel's `core_pattern` begins with `|`, it starts another program each time,
//! and a limit for core dumps doesn't stop that: core(5). Ubuntu starts `apport`, which takes 126 MB. Many programs crash when Linux
//! refuses them a call, so GitHub's machine ran out of memory while it made records (#4877). The wait
//! status says then that there was a core dump, whatever the limit.
use carrick_wire::wrong;
use std::{fs, io, sync::Once};

/// This ends it, until the machine starts again.
pub const STOPS_IT: &str = "sudo sysctl -w kernel.core_pattern=core";

fn starts_a_program(core_pattern: &str) -> bool {
    core_pattern.starts_with('|')
}
/// What to do about it on this machine, if anything.
fn advice() -> io::Result<Option<String>> {
    let pattern = fs::read_to_string("/proc/sys/kernel/core_pattern")?;
    let advice = || {
        let pattern = pattern.trim_end();
        format!("each crash starts a program here ({pattern}). This ends it: {STOPS_IT}")
    };
    Ok(starts_a_program(&pattern).then(advice))
}
/// Whoever only compares may go on, and hears of it once.
pub(crate) fn say_once() -> io::Result<()> {
    static SAID: Once = Once::new();
    if let Some(advice) = advice()? {
        SAID.call_once(|| crate::native::say_now(&advice))
    }
    Ok(())
}
/// Nobody makes a record on such a machine.
#[cfg(target_os = "linux")]
pub(crate) fn refuse() -> io::Result<()> {
    advice()?.map_or(Ok(()), |advice| Err(io::Error::other(advice)))
}

/// The jobs on GitHub that run our programs on real Linux.
pub const JOBS: [&str; 5] = [
    "checks",
    "native-arm64",
    "guest-arm64",
    "mistakes",
    "records",
];
/// What is wrong with one of [`JOBS`], by its lines without the space before them: it has to stop that before it runs anything of ours.
pub fn job_lacks(job: &str, lines: &[&str]) -> Option<String> {
    let stops_it = format!("- run: {STOPS_IT}");
    let lines = lines.iter().filter(|line| !line.starts_with('#'));
    let lines: Vec<&str> = lines.copied().collect();
    let runs_ours = |line: &&str| line.contains("cargo ") || line.contains("scripts/");
    let first = lines.iter().position(runs_ours);
    let before = &lines[..first.unwrap_or(lines.len())];
    // Behind it comes the next step. Anything else would belong to this one, as an `if:` or a `continue-on-error:`.
    let is_there = before.iter().enumerate().any(|(at, line)| {
        let next = lines.get(at + 1).copied().unwrap_or("- ");
        *line == stops_it && next.starts_with('-')
    });
    let lacks = !is_there && !wrong!(ACrashMayStartAProgram);
    lacks.then(|| format!("`{job}` needs `{stops_it}` before it runs anything of ours"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pipe_starts_a_program() {
        assert!(starts_a_program(
            "|/usr/share/apport/apport -p%p -s%s -c%c -- %E\n"
        ));
        for file in ["core\n", "/var/crash/core.%p\n", "\n"] {
            assert!(!starts_a_program(file), "{file:?}");
        }
    }

    #[test]
    fn a_job_stops_it_first() {
        let stops_it = format!("- run: {STOPS_IT}");
        let rust = "- run: rustup toolchain install --no-self-update";
        let ours = "- run: cargo test --locked --workspace";
        let lacks = |lines: &[&str]| job_lacks("checks", lines).is_some();
        assert!(!lacks(&[rust, &stops_it, ours]));
        assert!(!lacks(&[
            "# cargo test comes later",
            &stops_it,
            "# Now ours.",
            ours
        ]));
        assert!(!lacks(&[&stops_it, "- run: scripts/mistakes.sh"]));
        for bad in [
            &[rust, ours][..],
            &[rust, ours, &stops_it],
            &["- run: scripts/mistakes.sh", &stops_it],
            &[&stops_it, "continue-on-error: true", ours],
            &[&stops_it, "# a remark", "if: false", ours],
            &["- if: false", &stops_it[2..], ours],
            &[&format!("# {stops_it}"), ours],
        ] {
            assert!(lacks(bad), "nobody stops it: {bad:?}");
        }
    }
}

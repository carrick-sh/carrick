//! Plants the mistakes that our crates list, one at a time, and sees whether their tests notice.
//!
//! If a test doesn't, then it can't fail, or the hook has gone. Either way it's an error, and so is
//! whatever else keeps a mistake from being tried. A test that fails for a reason of its own has noticed
//! nothing, so each says which words to look for.
use carrick_wire::{Planted, Witness};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    io::{Read, pipe},
    os::unix::process::CommandExt,
    process::{Command, Stdio},
    sync::mpsc::channel,
    thread,
    time::Duration,
};

/// How a test ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum How {
    Passed,
    Failed,
    /// This many tests ran, and not one.
    NotOne(u32),
    /// It didn't build, or its whole process died.
    NoVerdict,
    /// It was still running after this long, and has been killed.
    NeverEnded(Duration),
}
impl fmt::Display for How {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            How::Passed => f.write_str("passes"),
            How::Failed => f.write_str("fails"),
            How::NotOne(0) => f.write_str("isn't there, or is ignored"),
            How::NotOne(n) => write!(f, "is {n} tests"),
            How::NoVerdict => f.write_str("ends without a verdict"),
            How::NeverEnded(limit) => write!(f, "is still running after {limit:?}"),
        }
    }
}
/// One run of a test, and all that it printed.
#[derive(Clone, Debug)]
pub struct Ran {
    pub how: How,
    pub said: String,
}

impl Ran {
    /// What it means under Miri, which ends the whole process where it finds undefined behaviour.
    #[must_use]
    pub fn under_miri(mut self) -> Ran {
        if self.how == How::NoVerdict && self.said.contains("error: Undefined Behavior: ") {
            self.how = How::Failed
        }
        self
    }
}

/// Runs what runs a single test, and kills it with all that it has started if it takes too long.
///
/// # Panics
/// If it can't be started or killed.
pub fn watch(mut command: Command, limit: Duration) -> Ran {
    let (mut from, to) = pipe().expect("a pipe");
    let too = to.try_clone().expect("its other end again");
    command.stdin(Stdio::null()).stdout(to).stderr(too);
    let mut child = command
        .process_group(0)
        .spawn()
        .unwrap_or_else(|why| panic!("start {command:?}: {why}"));
    // It would keep the pipe open.
    drop(command);
    let (tell, news) = channel();
    let reader = thread::spawn(move || {
        let mut said = Vec::new();
        let read = from.read_to_end(&mut said);
        // If it took too long, nobody listens any more.
        let _ = tell.send(());
        read.expect("read what it says");
        String::from_utf8_lossy(&said).into_owned()
    });
    let ended = news.recv_timeout(limit).is_ok();
    if !ended {
        let group = i32::try_from(child.id()).expect("a process number");
        // SAFETY: only sends a signal. Nobody has waited for the child, so the number is still its own.
        let killed = unsafe { libc::killpg(group, libc::SIGKILL) } == 0;
        let gone = matches!(child.try_wait(), Ok(Some(_)));
        assert!(killed || gone, "can't kill process group {group}");
    }
    let status = child.wait().expect("our own child");
    let said = reader.join().expect("a reader that doesn't panic");
    let how = if ended {
        verdict(&said, status.success())
    } else {
        How::NeverEnded(limit)
    };
    Ran { how, said }
}
/// From the line in which each test program sums up. A package has several, and all but one find no test
/// of that name.
fn verdict(said: &str, well: bool) -> How {
    let count = |what: &str| -> u32 {
        let sums = said
            .lines()
            .filter(|line| line.starts_with("test result: "));
        let parts = sums.flat_map(|line| line.split([';', '.']));
        parts
            .filter_map(|part| part.trim().strip_suffix(what)?.parse::<u32>().ok())
            .sum()
    };
    match (count(" passed"), count(" failed"), well) {
        (1, 0, true) => How::Passed,
        (0, 1, false) => How::Failed,
        (0, 0, false) => How::NoVerdict,
        (passed, failed, _) if passed + failed != 1 => How::NotOne(passed + failed),
        // The test and the process don't agree.
        _ => How::NoVerdict,
    }
}

/// What came of it.
#[derive(Debug, Default)]
pub struct Report {
    /// The mistakes that all of their tests noticed.
    pub noticed: Vec<&'static str>,
    /// Those that show only on another CPU, or under Miri, and where that is.
    pub left_out: Vec<(&'static str, &'static str)>,
    pub errors: Vec<String>,
}
impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (noticed, left_out) = (self.noticed.len(), self.left_out.len());
        write!(f, "{noticed} mistakes noticed, {left_out} left out")?;
        let mut only = BTreeMap::new();
        for (_, on) in &self.left_out {
            *only.entry(on).or_insert(0) += 1
        }
        for (on, n) in only {
            write!(f, ", {n} of them only for {on}")?
        }
        write!(f, ", {} errors", self.errors.len())
    }
}

/// Tries every mistake that can show on `cpu`. Its tests must pass with nothing planted, and with it they
/// must fail and say so.
/// `run` gets a test, as `package test::path`, and the name of what to plant.
pub fn check(all: &[Planted], cpu: &str, run: &dyn Fn(&str, Option<&str>) -> Ran) -> Report {
    let mut report = Report::default();
    if all.is_empty() {
        report.errors.push("there is nothing to plant".into())
    }
    let mut numbers = BTreeMap::new();
    for mistake in all {
        if let Some(other) = numbers.insert(mistake.number(), mistake.name) {
            let both = format!("{} and {other} have the same number", mistake.name);
            report.errors.push(both);
        }
    }
    let mut healthy = BTreeMap::new();
    for mistake in all {
        let name = mistake.name;
        if let Some(only) = mistake.only_on.filter(|only| *only != cpu) {
            println!("left out  {name}, only for {only}");
            report.left_out.push((name, only));
            continue;
        }
        let mut errors = Vec::new();
        let mut words = Vec::new();
        for witness in mistake.tests {
            match notices(witness, name, &mut healthy, run) {
                Ok(line) => words.push(line),
                Err(why) => errors.push(format!("{name}: {why}")),
            }
        }
        if errors.is_empty() {
            println!("noticed   {name}\n    {}", words.join("\n    "));
            report.noticed.push(name);
        } else {
            println!("ERROR     {name}");
            report.errors.append(&mut errors);
        }
    }
    report
}

/// The line in which the test says that it has noticed the mistake `name`, or what is wrong instead.
fn notices(
    &Witness { test, says }: &Witness,
    name: &str,
    healthy: &mut BTreeMap<&'static str, Ran>,
    run: &dyn Fn(&str, Option<&str>) -> Ran,
) -> Result<String, String> {
    let line = |ran: &Ran| {
        let line = ran.said.lines().find(|line| line.contains(says));
        line.map(|line| line.trim().to_owned())
    };
    let wrong = |what: String, ran: &Ran| {
        let said: String = ran.said.lines().map(|l| format!("    {l}\n")).collect();
        Err(format!("{what}\n{said}"))
    };
    let before = healthy.entry(test).or_insert_with(|| run(test, None));
    if before.how != How::Passed {
        let what = format!("with nothing planted, `{test}` {}", before.how);
        return wrong(what, before);
    }
    if line(before).is_some() {
        let what = format!("with nothing planted, `{test}` says {says:?} too");
        return wrong(what, before);
    }
    let with = run(test, Some(name));
    if with.how != How::Failed {
        let what = format!("with it planted, `{test}` {}", with.how);
        return wrong(what, &with);
    }
    line(&with).map_or_else(
        || {
            let what = format!("with it planted, `{test}` fails, but doesn't say {says:?}");
            wrong(what, &with)
        },
        Ok,
    )
}

/// The crates that have a list which isn't among `all`, so that nobody would try their mistakes.
pub fn forgotten(have_a_list: &BTreeSet<String>, all: &[Planted]) -> Vec<String> {
    let known: BTreeSet<_> = all.iter().filter_map(|m| m.name.split_once("::")).collect();
    let is_known = |krate: &str| known.iter().any(|(of, _)| *of == krate.replace('-', "_"));
    have_a_list
        .iter()
        .filter(|krate| !is_known(krate))
        .map(|krate| format!("nobody tries the mistakes of {krate}"))
        .collect()
}

/// What shows only under Miri needs a step of its own in `steps`, which is `checks.yml`. Without one, everybody
/// leaves it out, and nobody notices.
pub fn left_to_nobody(all: &[Planted], steps: &str) -> Option<String> {
    const STEP: &str = "run: scripts/mistakes.sh miri";
    let needs_it = all.iter().any(|mistake| mistake.only_on == Some("miri"));
    let mut steps = steps
        .lines()
        .map(|line| line.trim().trim_start_matches("- "));
    (needs_it && !steps.any(|step| step == STEP))
        .then(|| format!("checks.yml has no step `{STEP}`, so nobody tries what shows only there"))
}

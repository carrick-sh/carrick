//! Is a piece ready for its review? `scripts/ready.sh` asks that, and prints a short text for the mail to whoever reviews it.
//!
//! **Each point is something that a review would find first.** More than half of the first reviews said "not yet", and mostly for one of
//! these. A machine finds them sooner (#4994). So a review can begin where this ends.
//!
//! **The cheap points come first,** and take seconds. Once something is wrong, what takes minutes isn't tried any more: it would have to
//! run once more anyway.
//!
//! **Nothing here is a second way to test something.** `cargo test`, `scripts/lint.sh`, `scripts/mistakes.sh` and `scripts/ask-linux.sh` do
//! what they always do. What this can't check stands near the end of its text.
//!
//! **It speaks for one commit.** Whoever goes on working meanwhile gives the tests other files than the review will see. So it looks once more
//! at its end.
use crate::{
    early::SLICES,
    folder::Folder,
    named::{CASE, LEFT_OUT},
    native::{Linux, RecordError, early_record_of, record_of},
    plant::{How, Ran},
    programs::{Case, TargetArch, recorded},
    reach::git,
    sources::{Test, tests_in},
};
use carrick_wire::{Planted, wrong};
use std::{
    collections::BTreeSet,
    fmt, io,
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

/// A commit, with all its digits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Commit(String);
impl Commit {
    /// # Errors
    /// If the repository in this folder has no commit of that name.
    pub fn named(root: &Path, name: &str) -> Result<Commit, String> {
        let name = format!("{name}^{{commit}}");
        let its = git(root, &["rev-parse", "--verify", "--end-of-options", &name])?;
        Ok(Commit(its.trim().to_owned()))
    }
}
impl fmt::Display for Commit {
    fn fmt(&self, to: &mut fmt::Formatter<'_>) -> fmt::Result {
        to.write_str(&self.0)
    }
}

/// What has come of a point.
#[derive(Debug, PartialEq, Eq)]
enum Found {
    Right,
    Wrong(Vec<String>),
    NotTried,
}
#[derive(Debug)]
struct Point {
    what: &'static str,
    found: Found,
    took: Duration,
}
/// All points, and what nobody has checked.
#[derive(Debug)]
pub struct Report {
    head: Commit,
    /// Its name, and the commit that this is now.
    base: (String, Commit),
    points: Vec<Point>,
    pub not_checked: Vec<String>,
}
impl Report {
    pub fn new(head: Commit, base: &str, is: Commit) -> Report {
        Report {
            head,
            base: (base.to_owned(), is),
            points: Vec::new(),
            not_checked: Vec::new(),
        }
    }
    /// Asks this now, and says at once what has come of it. `ask` gives back all that is wrong.
    pub fn asks(&mut self, what: &'static str, ask: impl FnOnce() -> Vec<String>) {
        let begins = Instant::now();
        let wrong = ask();
        let point = Point {
            what,
            found: match wrong.is_empty() {
                true => Found::Right,
                false => Found::Wrong(wrong),
            },
            took: begins.elapsed(),
        };
        println!("{point}");
        self.points.push(point)
    }
    /// The same for one that takes minutes. It has to wait until nothing else is wrong.
    pub fn asks_slowly(&mut self, what: &'static str, ask: impl FnOnce() -> Vec<String>) {
        if self.is_right() || wrong!(ASlowPointIsTriedAnyway) {
            println!("now: {what}");
            return self.asks(what, ask);
        }
        self.points.push(Point {
            what,
            found: Found::NotTried,
            took: Duration::ZERO,
        })
    }
    pub fn is_right(&self) -> bool {
        self.points.iter().all(|point| point.found == Found::Right)
    }
}
impl fmt::Display for Point {
    fn fmt(&self, to: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (found, wrong) = match &self.found {
            Found::Right => ("right", &[][..]),
            Found::Wrong(all) => ("WRONG", &all[..]),
            Found::NotTried => return write!(to, "- not tried: {}", self.what),
        };
        write!(
            to,
            "- {found}, {:.1} s: {}",
            self.took.as_secs_f64(),
            self.what
        )?;
        /// More of them help nobody.
        const MOST: usize = 30;
        for one in wrong.iter().take(MOST) {
            write!(to, "\n  - {one}")?
        }
        match wrong.len().checked_sub(MOST) {
            None | Some(0) => Ok(()),
            Some(more) => write!(to, "\n  - and {more} more"),
        }
    }
}
/// The text for the mail.
impl fmt::Display for Report {
    fn fmt(&self, to: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Report {
            head,
            base: (name, base),
            points,
            not_checked,
        } = self;
        let is = match self.is_right() {
            true => "is ready for its review",
            false => "ISN'T READY for a review",
        };
        writeln!(to, "{head} {is}, says scripts/ready.sh.")?;
        writeln!(to, "Its base is {name}, {base}.")?;
        for point in points {
            writeln!(to, "{point}")?
        }
        writeln!(to, "Not checked:")?;
        for one in not_checked {
            writeln!(to, "- {one}")?
        }
        write!(to, "All of this is about {head}.")
    }
}

/// What is wrong with the tree: its head hasn't the base in it, or something isn't committed.
///
/// # Errors
/// If git can't say it.
pub fn tree(root: &Path, base: &str) -> Result<Vec<String>, String> {
    let mut wrong = Vec::new();
    let Commit(is) = Commit::named(root, base)?;
    let left = git(root, &["rev-list", "--count", &format!("HEAD..{is}")])?;
    let left = left.trim();
    if left != "0" && !wrong!(AnOldBaseWillDo) {
        wrong.push(format!(
            "the head lacks {left} commits of {base}. Bring them in: git merge {base}"
        ))
    }
    wrong.append(&mut uncommitted(root)?);
    Ok(wrong)
}
fn uncommitted(root: &Path) -> Result<Vec<String>, String> {
    let changes = git(root, &["status", "--porcelain"])?;
    let changes = changes.lines().filter(|_| !wrong!(TheRestIsForgotten));
    let changes = changes.map(|line| format!("this isn't committed: {}", line.trim()));
    Ok(changes.collect())
}
/// What is otherwise than when all of this began, with this head and nothing uncommitted.
///
/// # Errors
/// If git can't say it.
pub fn since_then(root: &Path, head: &Commit) -> Result<Vec<String>, String> {
    let mut wrong = uncommitted(root)?;
    let now = Commit::named(root, "HEAD")?;
    if now != *head {
        wrong.push(format!("the head is {now} now"))
    }
    wrong.retain(|_| !wrong!(OnlyTheBeginningCounts));
    Ok(wrong)
}

/// The cases without a record of what Linux says to them now, on either CPU.
pub fn records() -> Vec<String> {
    let mut all = Vec::new();
    for arch in TargetArch::ALL {
        all.extend(recorded(arch).map(|case| (case, arch, record_of(&case, arch).err())));
        for early in SLICES.iter() {
            // Each image has its own files, and a record rests on them.
            let now = match Linux::taken(arch, early.image) {
                Ok(now) => now,
                Err(why) => {
                    return vec![format!("the files of the image {:?}: {why}", early.image)];
                }
            };
            let later = early.cases(arch);
            all.extend(later.map(|case| (*case, arch, early_record_of(case, arch, &now).err())))
        }
    }
    without_record(all)
}
fn without_record(all: Vec<(Case, TargetArch, Option<RecordError>)>) -> Vec<String> {
    let why = |(case, arch, why): (Case, TargetArch, Option<RecordError>)| {
        let why = why.filter(|_| !wrong!(ARecordMayBeMissing))?;
        Some(format!(
            "{} on {}: {}",
            case.name,
            arch.name(),
            why.in_words()
        ))
    };
    all.into_iter().filter_map(why).collect()
}

/// All our tests at another commit.
///
/// # Errors
/// If git doesn't have it, or its files can't be read.
pub fn tests_of(root: &Path, commit: &Commit) -> Result<Vec<Test>, String> {
    let folder = Folder::new("base").map_err(|why| why.to_string())?;
    let archive = folder.join("all.tar");
    let (archive, into) = (archive.to_string_lossy(), folder.to_string_lossy());
    let output = format!("--output={archive}");
    git(root, &["archive", "--format=tar", &output, &commit.0])?;
    let tar = Command::new("tar")
        .args(["--extract", "--file", &archive, "--directory", &into])
        .status();
    match tar {
        Ok(status) if status.success() => {}
        other => return Err(format!("tar: {other:?}")),
    }
    tests_in(&folder).map_err(|why| why.to_string())
}
/// The tests that the base hasn't, and those that it has with other lines.
#[derive(Debug)]
pub struct Since<'a> {
    pub new: Vec<&'a Test>,
    pub changed: Vec<&'a Test>,
}
impl<'a> Since<'a> {
    pub fn of(here: &'a [Test], base: &[Test]) -> Since<'a> {
        let mut since = Since {
            new: Vec::new(),
            changed: Vec::new(),
        };
        for test in here {
            let mut its = base.iter();
            match its.find(|old| old.name == test.name && old.of == test.of) {
                None => since.new.push(test),
                Some(old) if old.code != test.code && !wrong!(AChangeIsntSeen) => {
                    since.changed.push(test)
                }
                Some(_) => {}
            }
        }
        since
    }
}
/// The new tests that no planted mistake names, and that don't say why. Nobody has seen them fail.
pub fn unnamed(new: &[&Test], all: &[Planted]) -> Vec<String> {
    let named: BTreeSet<_> = (all.iter())
        .flat_map(|mistake| mistake.tests)
        .map(|witness| witness.test)
        .collect();
    let is_open = |test: &&&Test| {
        test.runs_somewhere() && test.no_mistake.is_none() && !named.contains(&test.name[..])
    };
    let open = new.iter().filter(is_open);
    open.filter(|_| !wrong!(NobodyAsksForItsMistake))
        .map(|Test { at, name, .. }| {
            format!(
                "{at}: no planted mistake names `{name}`. Plant one that it notices, or write the reason above it: `/// No mistake: ...`"
            )
        })
        .collect()
}

/// How many tests need another machine than this one, and which ones.
pub fn elsewhere(tests: &[Test]) -> Option<String> {
    let its = tests
        .iter()
        .filter(|test| !test.runs_here() && test.runs_somewhere());
    let its: BTreeSet<_> = its.map(|test| &test.name[..]).collect();
    let its: Vec<_> = its
        .into_iter()
        .filter(|_| !wrong!(NobodyMissesATest))
        .collect();
    (!its.is_empty()).then(|| {
        format!(
            "{} tests that don't run here: {}",
            its.len(),
            its.join(", ")
        )
    })
}
/// What the runs have said that they left out: [`LEFT_OUT`]. Where that is nothing, one line is enough for all.
pub fn left_out(said: &[String]) -> Vec<String> {
    let its = said.iter().filter_map(|line| line.strip_prefix(LEFT_OUT));
    let (nothing, mut some): (Vec<_>, Vec<_>) = its.partition(|its| its.starts_with("0 of "));
    let nothing = nothing.join("; ");
    if !nothing.is_empty() {
        some.push(&nothing)
    }
    some.retain(|_| !wrong!(AllOfItWasTried));
    some.into_iter().map(str::to_owned).collect()
}
/// More planted mistakes than this take longer than anybody waits for. Then only those are tried here that the change is about, and the
/// others in the full set on GitHub.
///
/// Bare: a count of mistakes.
pub const MANY: usize = 300;
/// So long they take, roughly. 1,734 took 49 minutes on 8 CPUs, and two took 4 with everything that is built before.
pub fn minutes(mistakes: usize) -> usize {
    4 + mistakes / 35
}

/// Processes that only compute, so that all others wait for a CPU. They end when this goes. On Linux they also end if whoever has
/// started them is killed.
#[derive(Debug)]
pub struct Busy(Vec<Child>);
impl Busy {
    /// The rule in AGENTS.md wants 16.
    ///
    /// Bare: a count of processes.
    pub fn new(count: usize) -> io::Result<Busy> {
        let mut busy = Busy(Vec::new());
        for _ in 0..count {
            let mut command = Command::new("sh");
            command.args(["-c", "while :; do :; done"]);
            command.stdin(Stdio::null());
            // With our output in its hands, one that is left behind would keep whoever reads that waiting.
            command.stdout(Stdio::null()).stderr(Stdio::null());
            #[cfg(target_os = "linux")]
            {
                use std::os::unix::process::CommandExt;
                let ends_with_us = || {
                    // SAFETY: it only says which signal comes when our thread has gone.
                    match unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) } {
                        0 => Ok(()),
                        _ => Err(io::Error::last_os_error()),
                    }
                };
                // SAFETY: between `fork` and `exec` it makes one call, and takes no lock and no memory.
                unsafe { command.pre_exec(ends_with_us) };
            }
            busy.0.push(command.spawn()?)
        }
        Ok(busy)
    }
}
impl Drop for Busy {
    fn drop(&mut self) {
        for one in &mut self.0 {
            if !wrong!(TheyStayBusy) {
                // One that has ended already is no problem, and neither is one that somebody else has waited for.
                let (Ok(()) | Err(_)) = one.kill();
                let (Ok(_) | Err(_)) = one.wait();
            }
        }
    }
}
/// A test, or one of its cases alone.
pub type OneTest<'a> = (&'a str, Option<&'a str>);
/// Runs each of these so often, one run after the other. The first one that doesn't pass is the last one of its test.
pub fn again_and_again(
    tests: &[OneTest<'_>],
    often: u32,
    run: impl Fn(OneTest<'_>) -> Ran,
) -> Vec<String> {
    let mut wrong = Vec::new();
    for &(test, case) in tests {
        let its = case.map_or(String::new(), |case| format!(" with {CASE}={case}"));
        let mut took = Duration::ZERO;
        let often = if wrong!(OneGoodRunIsEnough) { 1 } else { often };
        let bad = (1..=often).find_map(|round| {
            let ran = run((test, case));
            took += ran.took;
            (ran.how != How::Passed).then_some((round, ran))
        });
        println!("          {test}{its}  ({:.2}s)", took.as_secs_f64());
        if let Some((round, ran)) = bad {
            println!("{}", ran.said);
            wrong.push(format!(
                "`{test}`{its} {} in run {round} of {often}. Its words are above",
                ran.how
            ))
        }
    }
    wrong
}

#[cfg(test)]
mod tests {
    use super::*;
    use carrick_wire::Witness;
    use std::{cell::Cell, fs, path::PathBuf, thread};

    /// A repository of its own. The base is `main`, and the head is one commit further.
    struct Repository(Folder);
    impl Repository {
        fn new() -> Repository {
            let its = Repository(Folder::new("ready").expect("a folder"));
            its.git(&["init", "-q", "-b", "main"]);
            its.write(
                "crates/carrick-ladder/tests/uses.rs",
                &(test("old", "1") + &test("same", "1")),
            );
            its.commit("one");
            its.git(&["checkout", "-q", "-b", "piece"]);
            its.write("more.txt", "");
            its.commit("two");
            its
        }
        fn git(&self, args: &[&str]) {
            let as_somebody = ["-c", "user.name=x", "-c", "user.email=x"];
            let args: Vec<_> = as_somebody.iter().chain(args).copied().collect();
            git(&self.0, &args).expect("git");
        }
        fn commit(&self, words: &str) {
            self.git(&["add", "."]);
            self.git(&["commit", "-q", "-m", words])
        }
        fn write(&self, name: &str, text: &str) -> PathBuf {
            let file = self.0.join(name);
            fs::create_dir_all(file.parent().expect("a folder")).expect("our own");
            fs::write(&file, text).expect("our own");
            file
        }
        fn tree(&self) -> Vec<String> {
            tree(&self.0, "main").expect("git knows both")
        }
    }
    /// The source of one.
    fn test(name: &str, does: &str) -> String {
        format!("#[test]\nfn {name}() {{\n    // {does} times\n    assert_eq!({does}, 1)\n}}\n")
    }

    #[test]
    fn a_head_without_its_base_isnt_ready() {
        let its = Repository::new();
        assert_eq!(its.tree(), [""; 0]);
        its.git(&["checkout", "-q", "main"]);
        its.write("theirs.txt", "");
        its.commit("three");
        its.git(&["checkout", "-q", "piece"]);
        let lacks = "the head lacks 1 commits of main. Bring them in: git merge main";
        assert_eq!(its.tree(), [lacks], "an old base");
        its.git(&["merge", "-q", "main"]);
        assert_eq!(its.tree(), [""; 0]);
        its.write("more.txt", "words");
        its.write("new.txt", "");
        let left = [
            "this isn't committed: M more.txt",
            "this isn't committed: ?? new.txt",
        ];
        assert_eq!(its.tree(), left, "what nobody has committed");
        assert!(tree(&its.0, "nobody").is_err());
    }

    /// The tests take minutes, and a builder doesn't wait for them.
    #[test]
    fn whoever_goes_on_working_hears_of_it() {
        let its = Repository::new();
        let head = Commit::named(&its.0, "HEAD").expect("it is there");
        let since = || since_then(&its.0, &head).expect("git knows it");
        assert_eq!(since(), [""; 0]);
        its.write("more.txt", "words");
        let left = "this isn't committed: M more.txt";
        assert_eq!(since(), [left], "somebody has gone on");
        its.commit("three");
        let now = Commit::named(&its.0, "HEAD").expect("it is there");
        assert_eq!(since(), [format!("the head is {now} now")]);
    }

    #[test]
    fn what_nobody_has_run_is_named() {
        let its = Repository::new();
        let text = test("old", "1")
            + "#[cfg(all(target_os = \"macos\", target_os = \"linux\"))]\n"
            + &test("nowhere", "1")
            + "#[cfg(target_arch = \"x86_64\")]\n"
            + &test("on_x86", "1")
            + "#[cfg(target_arch = \"aarch64\")]\n"
            + &test("on_arm", "1");
        its.write("crates/carrick-ladder/tests/uses.rs", &text);
        let tests = tests_in(&its.0).expect("they can be read");
        let other = match TargetArch::host() {
            Some(TargetArch::X86_64) => "on_arm",
            _ => "on_x86",
        };
        let named = format!("1 tests that don't run here: carrick-ladder {other}");
        assert_eq!(elsewhere(&tests), Some(named), "a test for another machine");
        assert_eq!(elsewhere(&[]), None);

        let said = [
            "healthy   carrick-ladder one",
            "left out: 0 of 9 places of a, without memory on 1 CPUs",
            "left out: 3 of 9 places of a, without memory on 2 CPUs",
            "left out: 0 of 7 places of b, without memory on 1 CPUs",
        ];
        let left = [
            "3 of 9 places of a, without memory on 2 CPUs",
            "0 of 9 places of a, without memory on 1 CPUs; 0 of 7 places of b, without memory on 1 CPUs",
        ];
        assert_eq!(
            left_out(&said.map(str::to_owned)),
            left,
            "a place that nobody got to"
        );
    }

    #[test]
    fn a_case_without_its_record_is_named() {
        let arch = TargetArch::X86_64;
        let ask = "ask-linux.sh".to_owned();
        let all = vec![
            (Case::plain("hello"), arch, None),
            (
                Case::plain("forks"),
                arch,
                Some(RecordError::NoRecordYet { ask }),
            ),
        ];
        let missing = "forks on x86_64: nobody has asked Linux yet";
        assert_eq!(without_record(all), [missing], "a record that has gone");
    }

    /// Three tests are new, and one has changed.
    #[test]
    fn a_new_test_needs_a_mistake_or_a_reason() {
        let its = Repository::new();
        let text = test("same", "1").replace("1 times", "how often doesn't matter")
            + &test("old", "2")
            + &test("named", "1")
            + "/// It asks for much.\n/// No mistake: nobody could make one here\n"
            + &test("excused", "1")
            + "/// No mistake:\n"
            + &test("open", "1")
            + "#[ignore = \"a stand-in\"]\n"
            + &test("never", "1");
        its.write("crates/carrick-ladder/tests/uses.rs", &text);
        let here = tests_in(&its.0).expect("they can be read");
        let base = Commit::named(&its.0, "main").expect("it is there");
        let base = tests_of(&its.0, &base).expect("they can be read");
        let since = Since::of(&here, &base);
        let paths = |tests: &[&Test]| {
            tests
                .iter()
                .map(|test| test.path().to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(paths(&since.new), ["named", "excused", "open", "never"]);
        assert_eq!(paths(&since.changed), ["old"], "a test that has changed");
        const TESTS: &[Witness] = &[Witness {
            test: "carrick-ladder named",
            says: "",
            only_on: None,
        }];
        const ALL: [Planted; 1] = [Planted {
            name: "a::Mistake",
            tests: TESTS,
            only_on: None,
            only_waits: None,
            list: "",
        }];
        let open = unnamed(&since.new, &ALL);
        let open: Vec<_> = open
            .iter()
            .filter_map(|why| why.split('`').nth(1))
            .collect();
        assert_eq!(open, ["carrick-ladder open"], "whom no mistake names");
    }

    #[test]
    fn one_bad_run_of_ten_is_enough() {
        let runs = Cell::new(0);
        let run = |(_, case): OneTest<'_>| {
            runs.set(runs.get() + 1);
            Ran {
                how: match case == Some("bad") && runs.get() == 10 {
                    true => How::Failed,
                    false => How::Passed,
                },
                said: String::new(),
                took: Duration::ZERO,
            }
        };
        let wrong = again_and_again(&[("a", Some("bad")), ("a", None)], 10, run);
        let why = "`a` with CARRICK_CASE=bad fails in run 10 of 10. Its words are above";
        assert_eq!(wrong, [why], "the last run");
        assert_eq!(runs.get(), 20);
    }

    /// Whether there is such a process, and it hasn't ended.
    fn is_there(process: &str) -> bool {
        let said = Command::new("ps")
            .args(["-o", "stat=", "-p", process])
            .output();
        let said = said.expect("ps").stdout;
        !said.is_empty() && !said.starts_with(b"Z")
    }
    #[test]
    fn nobody_stays_busy() {
        let busy = Busy::new(2).expect("two processes");
        let all: Vec<_> = busy.0.iter().map(|one| one.id().to_string()).collect();
        assert!(all.iter().all(|one| is_there(one)));
        drop(busy);
        let left: Vec<_> = all.iter().filter(|one| is_there(one)).collect();
        // Only a mistake leaves any, and nobody else would end them on a Mac.
        for one in &left {
            let ended = Command::new("kill").args(["-9", one]).status();
            assert!(ended.expect("kill").success(), "{one} doesn't end")
        }
        assert!(left.is_empty(), "they stay busy");
    }
    #[test]
    #[ignore = "a stand-in, for the test below"]
    fn starts_a_busy_one() {
        let busy = Busy::new(1).expect("a process");
        println!("\nbusy: {}", busy.0[0].id());
        loop {
            thread::park()
        }
    }
    /// No mistake: without its call it would leave a busy process on the machine of whoever tries that
    #[test]
    #[cfg(target_os = "linux")]
    fn nobody_stays_busy_when_we_are_killed() {
        use std::{
            env,
            io::{BufRead, BufReader},
            os::fd::{AsRawFd, FromRawFd, OwnedFd},
        };

        let mut starter = Command::new(env::current_exe().expect("this program"))
            .args([
                "--exact",
                "ready::tests::starts_a_busy_one",
                "--ignored",
                "--nocapture",
            ])
            .stdout(Stdio::piped())
            .spawn()
            .expect("it starts");
        let said = BufReader::new(starter.stdout.take().expect("a pipe"));
        let mut lines = said.lines().map(|line| line.expect("words"));
        let busy = lines.find_map(|line| Some(line.strip_prefix("busy: ")?.to_owned()));
        let busy = busy.expect("it says who that is");
        assert!(is_there(&busy));
        let number: i32 = busy.parse().expect("a number");
        // SAFETY: it takes two numbers, and gives back a new descriptor: pidfd_open(2).
        let its = unsafe { libc::syscall(libc::SYS_pidfd_open, number, 0) };
        assert!(its >= 0, "{}", io::Error::last_os_error());
        // SAFETY: it is new, so nobody else has it.
        let its = unsafe { OwnedFd::from_raw_fd(its as i32) };
        starter.kill().expect("our own child");
        starter.wait().expect("our own child");
        // Linux says there when it has ended.
        let mut ended = libc::pollfd {
            fd: its.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: it is one `pollfd`, and it outlives the call.
        let ended = unsafe { libc::poll(&raw mut ended, 1, 60_000) };
        assert_eq!(ended, 1, "{busy} stays busy");
    }

    #[test]
    fn what_takes_minutes_waits_for_the_rest() {
        let commit = |digit: &str| Commit(digit.repeat(40));
        let mut report = Report::new(commit("a"), "main", commit("b"));
        report.asks("cheap", Vec::new);
        report.asks_slowly("slow", Vec::new);
        assert!(report.is_right());
        let all = |report: &Report| {
            let text = report.to_string();
            let lines = text.lines().map(|line| match line.split_once(" s: ") {
                // Its time is another one each time.
                Some((found, what)) => {
                    format!("{} {what}", found.split(',').next().unwrap_or(found))
                }
                None => line.to_owned(),
            });
            lines.collect::<Vec<_>>()
        };
        report.not_checked.push("a Mac".into());
        let (a, b) = (commit("a"), commit("b"));
        let base = format!("Its base is main, {b}.");
        let ready = format!("{a} is ready for its review, says scripts/ready.sh.");
        let about = format!("All of this is about {a}.");
        let right = [
            &ready,
            &base,
            "- right cheap",
            "- right slow",
            "Not checked:",
            "- a Mac",
            &about,
        ];
        assert_eq!(all(&report), right);

        report.asks("another", || vec!["this".into(), "and that".into()]);
        report.asks_slowly("much", || panic!("it takes minutes, and nobody needs it"));
        let isnt = format!("{a} ISN'T READY for a review, says scripts/ready.sh.");
        let wrong = [
            &isnt,
            &base,
            "- right cheap",
            "- right slow",
            "- WRONG another",
            "  - this",
            "  - and that",
            "- not tried: much",
            "Not checked:",
            "- a Mac",
            &about,
        ];
        assert_eq!(all(&report), wrong);
        assert!(!report.is_right());
    }
}

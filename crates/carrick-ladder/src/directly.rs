//! Real Linux without a container. **A program that asks real Linux runs on it directly, and Docker is for those whose answer depends on
//! the container** (owner, 2026-12-28, #5143). [`needs_a_container`] says which those are and why, and `Linux::run_in` in
//! [`native`](crate::native) starts each case the one way or the other.
//!
//! **Only GitHub's machines do that,** because the programs are root there: [`is_possible`]. Everywhere else, also on a Mac, all cases run in
//! Docker. Both ways are compared with the same records, so a case that says something else in one of them is red there.
//!
//! **A case is a child of `runs_it`, in either way that it runs here.** So it isn't process 1, and the few that ask about that one stay in
//! Docker. `runs_it` leaves much behind before it becomes the case, and an `execve` has to clear that.
//!
//! **What it finds is what it finds in Docker:** the files of the same image, for reading only, a session of its own, three descriptors, no
//! handler, the same limits and capabilities, and only its own environment. A test compares all of that:
//! `without_a_container_a_program_finds_the_same`. The programs' numbers differ, and a filter refuses it some signals: [`REFUSED`].
//!
//! **Nobody is left behind.** Each run has a cgroup of its own. All of it is killed when the starter ends, and the run is only over once nobody
//! is in there.
//!
//! `src/bin/on-linux.rs` does the part that needs root.
use crate::{
    facts::{self, Container, Facts, Files, Form, Image, Mounted, Tasks},
    folder::Folder,
    programs::{self, Case, TargetArch},
};
use carrick_wire::wrong;
use std::{
    env,
    ffi::OsStr,
    fs::File,
    io,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

/// How the name of each folder begins that `on-linux` may fill and remove.
pub const FOLDER: &str = "carrick-ladder-unpacked";
/// The starter, in a folder of its own that `lists` leaves out. No image has it.
pub const RUNS_IT: &str = "/carrick/runs_it";
/// Where a program finds the socket of whoever listens to it, in either way. `programs/refuses.rs` knows it too.
pub const LISTENER: &str = "/listener";
/// As many bytes as a container may have: `MEMORY` in `src/native.rs`.
pub const MEMORY: &str = "1G";
/// More than any case has at once. `thousand` has the most.
pub const PROCESSES: &str = "8000";
/// The capabilities that Docker leaves to root: `programs/surroundings.rs` says them, and capabilities(7) has the names. Nobody with these can
/// mount, reboot, load a module, or set a clock or the host's name.
pub const CAPABILITIES: u64 = 2_818_844_155;
/// No call of Linux says that. A signal to number 1 or to everybody answers it here.
pub const REFUSED: u32 = 4000;
/// `on-linux` ends with this if the memory of the run was used up. No program of ours ends so.
pub const NO_MEMORY: u8 = 126;
/// And with this if something went wrong with the run itself.
pub const FAILED: u8 = 125;
/// So long everybody has to go who has been killed.
pub const GONE_BY: Duration = Duration::from_secs(30);

/// Whether this is a machine of GitHub's that is there for one job. GitHub sets both, and its documentation says so.
pub fn is_possible() -> bool {
    let is = |name: &str, value: &str| env::var(name).as_deref() == Ok(value);
    cfg!(target_os = "linux") && GITHUBS.iter().all(|(name, value)| is(name, value))
}
const GITHUBS: [(&str, &str); 2] = [
    ("GITHUB_ACTIONS", "true"),
    ("RUNNER_ENVIRONMENT", "github-hosted"),
];

fn its_facts(case: &Case) -> Option<&'static Facts> {
    facts::cases().find(|its| its.case.program == case.program && its.case.args == case.args)
}
/// Why real Linux runs this case in Docker, or None if it needs no container. **There is one list,** and it's in the facts of each program:
/// [`Facts::container`](facts::Facts::container). Two sorts of cases are on it without a word of their own.
pub fn needs_a_container(case: &Case) -> Option<Container> {
    let Some(its) = its_facts(case) else {
        return Some(Container::Otherwise(NO_FACTS));
    };
    match its.case.files {
        Files::Of(Image::Official(_)) if its.container.is_none() => {
            return Some(Container::Official);
        }
        Files::NotAsked | Files::Of(Image::Small | Image::Yardstick | Image::Official(_)) => {}
    }
    if case.form == Form::Child
        && its.container.is_none()
        && !wrong!(NobodyAsksWithoutAnExecve)
        && let Some(what) = its.asks_at_its_start
    {
        return Some(Container::Otherwise(what));
    }
    // What such a case says as a child has a record of its own.
    let as_process_1 = (its.otherwise_in_a_child)
        .filter(|_| case.form == Form::First && !wrong!(ProcessOneIsNothingSpecial));
    its.container.or(as_process_1.map(Container::Otherwise))
}
/// Whether this case has a root on which it may write.
pub fn may_write_its_root(case: &Case) -> bool {
    if wrong!(EverybodyMayWriteTheRoot) {
        return true;
    }
    match needs_a_container(case) {
        Some(Container::WithARootToWrite(_)) => true,
        Some(
            Container::Never(_)
            | Container::Otherwise(_)
            | Container::WithMounts(..)
            | Container::WithAtMost(..)
            | Container::Official,
        )
        | None => false,
    }
}
/// The trees in memory that this case finds beside its root. Most have none.
pub fn its_mounts(case: &Case) -> &'static [Mounted] {
    match needs_a_container(case) {
        Some(Container::WithMounts(all, _)) => all,
        Some(
            Container::Never(_)
            | Container::Otherwise(_)
            | Container::WithARootToWrite(_)
            | Container::WithAtMost(..)
            | Container::Official,
        )
        | None => &[],
    }
}
/// How many threads and processes this case's container may have, if that is for it alone.
pub fn its_limit(case: &Case) -> Option<Tasks> {
    match needs_a_container(case) {
        Some(Container::WithAtMost(most, _)) => Some(most),
        Some(
            Container::Never(_)
            | Container::Otherwise(_)
            | Container::WithARootToWrite(_)
            | Container::WithMounts(..)
            | Container::Official,
        )
        | None => None,
    }
}
/// Every case that has a container on every machine, and why. This is the whole list, wherever each of them stands in the facts.
pub fn who_needs_a_container() -> impl Iterator<Item = (&'static str, Container)> {
    facts::cases().filter_map(|its| {
        let why = needs_a_container(&its.case.as_a(Form::First))?;
        Some((its.case.name, why))
    })
}
/// Whether the answer of this very case says if its facts have [`Container::Otherwise`] for nothing. Without that word all its forms would
/// be one program, and compared with the record of a child if there is such a one.
pub fn shows_whether_it_needs_one(case: &Case) -> bool {
    its_facts(case).is_some_and(|its| match its.container {
        None
        | Some(
            Container::Never(_)
            | Container::WithARootToWrite(_)
            | Container::WithMounts(..)
            | Container::WithAtMost(..)
            | Container::Official,
        ) => false,
        Some(Container::Otherwise(_)) => match its.otherwise_in_a_child {
            Some(_) => case.form == Form::Child,
            None => case.form == Form::First,
        },
    })
}
/// A program that only checks the runner. Its test says itself how it runs.
const NO_FACTS: &str = "it has no facts, so nobody has looked at what it does";
/// This would ask the same question once more. A case that runs directly is a child, and has become its program by an `execve`, in whatever
/// form it is asked for. Only those that [ask what they find at their start](Facts::asks_at_its_start) are also asked without one.
pub fn is_asked_already(case: &Case) -> bool {
    let first = case.as_a(Form::First);
    let has_none = |case| needs_a_container(case).is_none();
    is_possible() && case.form != Form::First && has_none(&first) && has_none(case)
}

/// Each limit, soft and hard, from the strings that Docker gets.
pub fn limits() -> impl Iterator<Item = (&'static str, u64, u64)> {
    crate::native::LIMITS.iter().map(|limit| {
        let (name, both) = limit.split_once('=').expect("NAME=VALUE");
        let (soft, hard) = both.split_once(':').unwrap_or((both, both));
        // -1 is no limit, and that is the largest number: getrlimit(2).
        let number = |text: &str| text.parse::<i64>().expect("a number") as u64;
        (name, number(soft), number(hard))
    })
}
/// What Docker writes into a container's files when it starts one.
pub fn added() -> [(&'static str, String); 3] {
    use crate::early::{DNS, HOSTNAME, HOSTS};
    let (name, address) = HOSTS.split_once(':').expect("NAME:ADDRESS");
    [
        ("etc/hostname", format!("{HOSTNAME}\n")),
        (
            "etc/hosts",
            format!("127.0.0.1\tlocalhost\n{address}\t{name}\n"),
        ),
        ("etc/resolv.conf", format!("nameserver {DNS}\n")),
    ]
}

/// `on-linux`, as root.
/// Has somebody written into the file of a run that it is over? The starter's child asks once it is in the cgroup.
pub fn is_ended(paper: &File) -> io::Result<bool> {
    Ok(paper.metadata()?.len() != 0 && !wrong!(NobodyLooksAfterTheMove))
}
/// Checks the run name and process number for `on-linux kill`: refuses names that could leave the cgroup
/// folder (empty, `/`, `.`, `..`) and process numbers below 2 (0 is the process group, 1 is init).
pub fn check_kill_args(name: &OsStr, pid: &OsStr) -> io::Result<i32> {
    let bad_name =
        name.is_empty() || name.as_bytes().contains(&b'/') || name == "." || name == "..";
    if bad_name && !wrong!(AllowBadGroupName) {
        return Err(io::Error::other(format!(
            "refusing cgroup name {}",
            name.to_string_lossy()
        )));
    }
    let pid: i32 = pid
        .to_str()
        .and_then(|text| text.parse().ok())
        .ok_or_else(|| io::Error::other("not a process number"))?;
    // 0 would be everybody in this process group, and 1 is the machine's init.
    if pid < 2 && !wrong!(AllowLowPid) {
        return Err(io::Error::other(format!("refusing to kill {pid}")));
    }
    Ok(pid)
}
/// Is `pid` listed in this run's `cgroup.procs`?
pub fn is_in_group(procs: &str, pid: i32) -> bool {
    let pid_text = pid.to_string();
    if wrong!(MatchPidSubstring) {
        return procs.lines().any(|line| line.contains(&pid_text));
    }
    wrong!(KillOutsideCgroup) || procs.lines().any(|line| line == pid_text)
}
fn as_root(args: &[&OsStr], holds: Option<&Path>) -> io::Result<Command> {
    if !is_possible() {
        return Err(io::Error::other(
            "this runs programs as root, without a container. So it does that only on a machine of GitHub's",
        ));
    }
    // `cargo test` puts the tests into a folder below our programs.
    let here = env::current_exe()?;
    let on_linux = (here.ancestors().skip(1).take(2))
        .map(|folder| folder.join("on-linux"))
        .find(|path| path.is_file())
        .ok_or_else(|| io::Error::other("there is no `on-linux` beside this program"))?;
    let mut command = Command::new("sudo");
    command
        .arg("--non-interactive")
        .args(GITHUBS.map(|(name, value)| format!("{name}={value}")))
        // `sudo` hands on nothing by itself. Only the build with the mistakes has this.
        .args(
            env::var("CARRICK_PLANTED")
                .ok()
                .filter(|_| cfg!(carrick_planted))
                .map(|name| format!("CARRICK_PLANTED={name}")),
        )
        .arg(on_linux)
        .args(
            holds
                .map(|folder| [OsStr::new("holds"), folder.as_os_str()])
                .into_iter()
                .flatten(),
        )
        .args(args);
    Ok(command)
}
fn does(args: &[&OsStr], holds: Option<&Path>) -> io::Result<()> {
    let done = as_root(args, holds)?.output()?;
    if !done.status.success() {
        let why = String::from_utf8_lossy(&done.stderr);
        return Err(io::Error::other(format!(
            "on-linux {args:?}: {}: {why}",
            done.status
        )));
    }
    Ok(())
}

/// The files of an image, where a program can run in them.
pub struct Unpacked {
    folder: PathBuf,
    holds: Option<PathBuf>,
}
/// Where a run and its end can be held, see [`Unpacked::holds`]: the starter's child, right before it moves into its cgroup.
pub const STARTER: &str = "starter";
/// And whoever ends the run, after the kill, and before waiting for the starter.
pub const ENDER: &str = "ender";
impl Unpacked {
    /// `export` puts the whole image into this file, as one archive.
    pub fn new(
        arch: TargetArch,
        export: impl FnOnce(&Path) -> io::Result<()>,
    ) -> io::Result<Unpacked> {
        let archive = Folder::new("exported")?;
        let archive = archive.join("tar");
        export(&archive)?;
        let name = archive
            .parent()
            .and_then(Path::file_name)
            .expect("its name");
        let name = name
            .to_str()
            .expect("text")
            .replace("carrick-ladder-exported", FOLDER);
        let unpacked = Unpacked {
            folder: env::temp_dir().join(name),
            holds: None,
        };
        let runs_it = programs::starters_file(arch);
        let args = [
            "unpack".as_ref(),
            archive.as_ref(),
            unpacked.folder.as_ref(),
            runs_it.as_ref(),
        ];
        does(&args, None)?;
        Ok(unpacked)
    }
    /// For a test: from now on every run and every end connects to a socket in this folder at [`STARTER`] and at [`ENDER`], and goes on
    /// when the test lets go of that connection.
    pub fn holds(&mut self, folder: &Path) {
        self.holds = Some(folder.to_owned());
    }
    /// What starts this program there. It ends as the program does, and nobody is left then.
    ///
    /// [`Unpacked::end`] ends it.
    pub fn starts(&self, name: &str, ear: Option<&Path>, words: &[String]) -> io::Result<Command> {
        let ear = ear.map_or(OsStr::new("-"), Path::as_os_str);
        let first = ["run", name].map(OsStr::new);
        let first = first
            .into_iter()
            .chain([self.folder.as_os_str(), ear, RUNS_IT.as_ref()]);
        as_root(
            &first
                .chain(words.iter().map(OsStr::new))
                .collect::<Vec<_>>(),
            self.holds.as_deref(),
        )
    }
}
impl Unpacked {
    /// Ends this run, with everybody in it, and comes back once nobody is left. If it hasn't begun yet, it never does. It's no mistake if
    /// it has ended by itself.
    pub fn end(&self, name: &str) -> io::Result<()> {
        does(
            &["end".as_ref(), name.as_ref(), self.folder.as_ref()],
            self.holds.as_deref(),
        )
    }
    /// Sends SIGKILL to one process of this run. Refuses any number below 2 or outside the run's cgroup.
    pub fn kill_one(&self, name: &str, whom: u32) -> io::Result<()> {
        let whom = whom.to_string();
        does(&["kill".as_ref(), name.as_ref(), whom.as_ref()], None)
    }
}
impl Drop for Unpacked {
    fn drop(&mut self) {
        let gone = does(&["remove".as_ref(), self.folder.as_ref()], None);
        if (gone.is_err() || self.folder.exists()) && !std::thread::panicking() {
            panic!("{} stays behind: {gone:?}", self.folder.display())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::facts::Mib;

    fn needs(name: &str, form: Form) -> Option<Container> {
        let its = facts::cases().find(|its| its.case.name == name);
        needs_a_container(&its.expect("one of ours").case.as_a(form))
    }
    /// A machine of one's own isn't there for one job, and whoever starts our programs there may be root. So nobody gets one to start.
    #[test]
    fn away_from_github_nobody_gets_a_program_to_start() {
        const NAME: &str = "directly::tests::away_from_github_nobody_gets_a_program_to_start";
        const WHERE: &str = "CARRICK_WHERE";
        const LEFT_OUT: &str = "what `hello` says";
        let linux = || programs::all().filter(|spec| spec.kind == programs::ProgramKind::Linux);
        let starts = |spec| programs::starts_here(spec, TargetArch::X86_64);
        match env::var(WHERE).as_deref() {
            // GitHub sets both, and one alone says nothing.
            Ok("elsewhere" | "on a runner of our own") => {
                for spec in linux() {
                    let name = spec.name;
                    assert!(starts(spec).is_err(), "somebody may start {name} here");
                }
                let why = starts(programs::named("hello")).expect_err("nobody starts it here");
                why.says_so(LEFT_OUT);
            }
            // Nobody starts what this gives out.
            Ok(_) => {
                let may = |name| starts(programs::named(name));
                assert_eq!(may("hello").is_ok(), cfg!(target_os = "linux"));
                // By the reason, because a Mac refuses each program of Linux.
                let never = |name, reason: &str| {
                    may(name).is_err_and(|why| why.to_string().contains(reason))
                };
                let (alone, at_all) =
                    ("never runs without a container", "never runs on real Linux");
                assert!(never("kills", alone), "it signals number 1");
                assert!(never("takes", at_all), "it takes all the memory there is");
                // Its case is called `clone3-rights`.
                assert!(never("clone3", alone), "a case's name hides its program");
                // One that only says something else here is no danger to anybody.
                assert_eq!(may("orphaned_group").is_ok(), cfg!(target_os = "linux"));
                assert!(never("any_calls", at_all), "it makes calls of any kind");
            }
            Err(_) => {
                for (place, its) in [
                    ("elsewhere", &GITHUBS[..0]),
                    ("on a runner of our own", &GITHUBS[..1]),
                    ("on GitHub", &GITHUBS[..]),
                ] {
                    let mut again = Command::new(env::current_exe().expect("this program"));
                    again
                        .args([NAME, "--exact", "--nocapture"])
                        .env(WHERE, place);
                    for (name, _) in GITHUBS {
                        again.env_remove(name);
                    }
                    let said = again.envs(its.iter().copied()).output().expect("it runs");
                    let (out, err) = (said.stdout, said.stderr);
                    let all = [out, err].concat();
                    // Set in, or whoever plants a mistake takes its lines for those of a second test.
                    let all = String::from_utf8_lossy(&all).replace('\n', "\n    ");
                    assert!(said.status.success(), "{place}: {all}");
                    assert!(all.contains("1 passed"), "nobody asked {place}: {all}");
                    let says_so = all.contains(&format!("NOT CHECKED: {LEFT_OUT}, because only"));
                    let is_left_out = place != "on GitHub";
                    assert_eq!(says_so, is_left_out, "nobody hears what is left out: {all}");
                }
            }
        }
    }
    /// One of each sort. Which ones say something else is for real Linux: `Linux::is_where_it_belongs` asks.
    #[test]
    fn a_case_has_a_container_if_its_answer_depends_on_one() {
        assert_eq!(needs("hello", Form::First), None);
        let kills_all = needs("kills", Form::First).expect("it signals number 1");
        assert!(matches!(kills_all, Container::Never(_)), "{kills_all:?}");
        let its = facts::cases()
            .find(|its| its.otherwise_in_a_child.is_some() && its.container.is_none());
        let its = its.expect("some say something else as process 1");
        let as_first = needs(its.case.name, Form::First);
        assert_eq!(
            as_first.map(Container::why),
            its.otherwise_in_a_child,
            "it asks about process 1"
        );
        assert_eq!(
            needs(its.case.name, Form::Child),
            None,
            "and here it's a child"
        );
        assert!(
            needs_a_container(&Case::plain("surroundings")).is_some(),
            "it has no facts"
        );
    }
    /// `descriptors` asks which files it has. Whether an `execve` came before is a question of its own there.
    #[test]
    fn who_asks_about_its_start_is_asked_without_an_execve_too() {
        assert_eq!(needs("descriptors", Form::First), None);
        assert_eq!(needs("descriptors", Form::Execed), None);
        let as_a_child = needs("descriptors", Form::Child);
        assert!(as_a_child.is_some(), "nobody asks about its start");
    }
    /// Only Docker has such a root, so a case that needs one is in a container in each form. And no other case may write.
    #[test]
    fn who_writes_its_root_has_a_container_in_each_form() {
        let writes = |form| {
            let can = facts::cases().filter(move |its| may_write_its_root(&its.case.as_a(form)));
            can.map(|its| its.case.name).collect::<Vec<_>>()
        };
        let as_first = writes(Form::First);
        assert!(as_first.contains(&"copyup"), "copyup may write");
        assert!(!as_first.contains(&"hello"), "hello may not write");
        for form in [Form::Child, Form::Execed] {
            assert_eq!(writes(form), as_first, "{form:?}")
        }
    }
    /// The same for mounts: a case that has some is in a container in each form, and each has its limit. No other case gets any.
    #[test]
    fn who_has_mounts_has_a_container_in_each_form() {
        for form in [Form::First, Form::Child, Form::Execed] {
            let options = |name| {
                let its = facts::cases()
                    .find(|its| its.case.name == name)
                    .expect("a case of ours");
                let mounts = its_mounts(&its.case.as_a(form)).iter();
                mounts.map(Mounted::option).collect::<Vec<_>>()
            };
            assert_eq!(
                options("mount_edges"),
                [
                    "--tmpfs=/a/in/b:size=1m,mode=1777",
                    "--tmpfs=/a:size=1m,mode=1777"
                ],
                "what Docker gets for mount_edges, {form:?}"
            );
            assert!(options("hello").is_empty(), "hello has no mounts");
            assert!(options("copyup").is_empty(), "copyup has no mounts");
        }
        let runs = Mounted::new("/a", Mib(2)).may_run();
        assert_eq!(runs.option(), "--tmpfs=/a:size=2m,mode=1777,exec");
    }
    /// Whoever has a signal for process 1 may never be root beside the machine's own programs, in whatever form.
    #[test]
    fn no_form_makes_a_case_harmless() {
        let never = |form| {
            let cases = facts::cases().filter(move |its| {
                matches!(
                    needs_a_container(&its.case.as_a(form)),
                    Some(Container::Never(_))
                )
            });
            cases.map(|its| its.case.name).collect::<Vec<_>>()
        };
        assert!(!never(Form::First).is_empty());
        assert_eq!(never(Form::First), never(Form::Child));
        assert_eq!(never(Form::First), never(Form::Execed));
    }
    /// `on-linux kill` refuses cgroup names that escape the folder and process numbers below 2 (#5432 P2).
    #[test]
    fn kill_one_refuses_bad_names_and_low_pids() {
        for bad in ["", ".", "..", "a/b", "/etc"] {
            let err = check_kill_args(OsStr::new(bad), OsStr::new("42"))
                .expect_err("bad cgroup name must be refused");
            assert!(err.to_string().contains("refusing cgroup name"), "{err}");
        }
        for low in ["-1", "0", "1"] {
            let err = check_kill_args(OsStr::new("run-1"), OsStr::new(low))
                .expect_err("pid below 2 must be refused");
            assert!(err.to_string().contains("refusing to kill"), "{err}");
        }
        assert!(check_kill_args(OsStr::new("run-1"), OsStr::new("abc")).is_err());
        assert_eq!(
            check_kill_args(OsStr::new("run-1"), OsStr::new("42")).expect("valid"),
            42
        );
    }
    /// A prefix or substring of a process number in `cgroup.procs` is not a match (#5432 P2).
    #[test]
    fn is_in_group_matches_whole_lines_only() {
        assert!(!is_in_group("4127\n", 412), "prefix must not match");
        assert!(!is_in_group("1412\n", 412), "suffix must not match");
        assert!(is_in_group("4127\n412\n", 412));
    }
}

//! Says whether what is here is ready for its review: `carrick_ladder::ready`. `scripts/ready.sh` builds it.
use std::process::ExitCode;

#[cfg(not(carrick_planted))]
fn main() -> ExitCode {
    eprintln!("There are no mistakes in this build. Run scripts/ready.sh");
    ExitCode::FAILURE
}

#[cfg(carrick_planted)]
fn main() -> ExitCode {
    match is_ready() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(why) => {
            eprintln!("ready.sh: {why}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(carrick_planted)]
fn is_ready() -> Result<bool, String> {
    use carrick_bare::HangLimit;
    use carrick_ladder::{
        named,
        plant::{Told, build_tests, every_mistake, run_built},
        programs::TargetArch,
        reach::{Change, Rule, Tree, Why, git},
        ready::{
            Busy, Commit, MANY, OneTest, Report, Since, again_and_again, elsewhere, left_out,
            minutes, records, since_then, tests_of, tree, unnamed,
        },
        sources::tests_in,
    };
    use std::{
        cell::RefCell,
        collections::BTreeSet,
        env,
        io::{BufRead, BufReader},
        path::Path,
        process::{Command, Stdio},
        time::Duration,
    };

    /// AGENTS.md: a new or changed test passes so often beside so many busy processes.
    const OFTEN: u32 = 10;
    const BUSY: usize = 16;
    /// Far longer than any test takes, also beside them.
    const LIMIT: HangLimit = HangLimit::secs(600);
    const LIST_LIMIT: Duration = Duration::from_secs(60);

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let base = env::args()
        .nth(1)
        .unwrap_or_else(|| "origin/main".to_owned());
    let ends = |mut command: Command| match command.status() {
        Ok(status) if status.success() => Vec::new(),
        Ok(status) => vec![format!("{status}. Its words are above")],
        Err(why) => vec![format!("it can't start: {why}")],
    };
    // What it says is what we say. The builds of others have their own flags.
    let starts = |program: &str, args: &[&str]| -> Command {
        let mut command = Command::new(program);
        command.args(args).current_dir(&root);
        for ours in ["RUSTFLAGS", "CARGO_TARGET_DIR", "CARGO_PROFILE_DEV_DEBUG"] {
            command.env_remove(ours);
        }
        command
    };
    let runs = |program: &str, args: &[&str]| ends(starts(program, args));
    // The same, and we keep all lines of it.
    let said = RefCell::new(Vec::new());
    let hears = |program: &str, args: &[&str]| -> Vec<String> {
        let mut command = starts(program, args);
        let mut child = match command.stdout(Stdio::piped()).spawn() {
            Ok(child) => child,
            Err(why) => return vec![format!("it can't start: {why}")],
        };
        for line in child
            .stdout
            .take()
            .into_iter()
            .flat_map(|its| BufReader::new(its).lines())
        {
            let line = line.unwrap_or_else(|why| format!("no words: {why}"));
            println!("{line}");
            said.borrow_mut().push(line)
        }
        match child.wait() {
            Ok(status) if status.success() => Vec::new(),
            other => vec![format!("{other:?}. Its words are above")],
        }
    };

    let has_docker = cfg!(target_os = "linux")
        && (Command::new("docker").arg("info").output()).is_ok_and(|ran| ran.status.success());
    let arch = TargetArch::host().ok_or("our programs don't run on this CPU")?;
    let mut not_checked = vec![
        format!(
            "any other machine than this one: {} with {}",
            env::consts::OS,
            env::consts::ARCH
        ),
        "a test whose own lines are as before, though a helper of it has changed".to_owned(),
        "a program with more than 4,096 places: chance says at which of them it stumbles"
            .to_owned(),
        "a new test that a macro makes: nobody asks for its mistake".to_owned(),
        "a test that is seldom red: one that fails 1 time in 20 passes ten runs 6 times in 10"
            .to_owned(),
        "what only GitHub runs: Miri, the tests on arm64, and those that ask real Linux about every case"
            .to_owned(),
        "a test with `#[ignore]`: it says there what it needs".to_owned(),
    ];
    if base.starts_with("origin/")
        && let Err(why) = git(&root, &["fetch", "--quiet", "origin"])
    {
        not_checked.push(format!("whether {base} is the newest one: {why}"))
    }
    let is = Commit::named(&root, &base)?;
    let head = Commit::named(&root, "HEAD")?;
    let mut report = Report::new(head.clone(), &base, is.clone());
    let or_why = |said: Result<Vec<String>, String>| said.unwrap_or_else(|why| vec![why]);
    report.asks("the head has its base in it, and all is committed", || {
        or_why(tree(&root, &base))
    });
    // From here on by its hash. The name can move on while this runs, and then the steps would ask about different changes.
    let base = is.to_string();
    report.asks("each case has its record for both CPUs", records);
    report.asks("cargo fmt --all --check", || {
        runs("cargo", &["fmt", "--all", "--check"])
    });
    report.asks_github(&root);

    let all = every_mistake();
    let here = tests_in(&root).map_err(|why| why.to_string())?;
    not_checked.extend(elsewhere(&here));
    let there = tests_of(&root, &is)?;
    let since = Since::of(&here, &there);
    report.asks("each new test has a planted mistake, or a reason", || {
        unnamed(&since.new, &all)
    });
    report.asks("scripts/mistakes.sh list", || {
        match starts("scripts/mistakes.sh", &["list"]).output() {
            Ok(out) if out.status.success() => Vec::new(),
            Ok(out) => {
                let mut words = Vec::new();
                for bytes in [&out.stderr, &out.stdout] {
                    let text = String::from_utf8_lossy(bytes);
                    let text = text.trim();
                    if !text.is_empty() {
                        words.push(text.to_owned());
                    }
                }
                if words.is_empty() {
                    words.push(format!("{}", out.status));
                }
                words
            }
            Err(why) => vec![format!("it can't start: {why}")],
        }
    });
    let change = Change::since(&base, &root, &all)?;
    let programs = change.programs();
    for case in named::waits(&programs, arch) {
        not_checked.push(format!("{case}: how it ends without memory"))
    }

    report.asks_slowly("the tests of the facts", || {
        let facts = ["-p", "carrick-ladder", "--test", "facts"];
        runs("cargo", &[&["test", "--locked"], &facts[..]].concat())
    });
    // In this build, so that nothing is built once more, and those run too that only a build with mistakes has.
    report.asks_slowly("all tests of the workspace, with nothing planted", || {
        let cargo = |args: &[&str]| {
            let mut command = Command::new("cargo");
            command.args(args).current_dir(&root);
            // As in GitHub's job. Those that ask real Linux about every case take long, and say nothing about this change.
            command.env("CARRICK_PART", "elsewhere");
            ends(command)
        };
        let Some(host) = TargetArch::host() else {
            return vec!["our programs don't run on this CPU".into()];
        };
        // Some tests start this one, and nobody builds it for them. `mistakes.sh` builds the same.
        let guest = ["--profile", "checked", "--target", host.triple()];
        let built = cargo(&[&["build", "--locked", "-p", "carrick-bare"], &guest[..]].concat());
        if !built.is_empty() {
            return built;
        }
        let all = ["test", "--locked", "--workspace", "--no-fail-fast"];
        let mut wrong = cargo(&[&all[..], &["--all-targets"]].concat());
        // Some examples say what the hooks are in a build without mistakes. So they have that one, as on GitHub.
        wrong.append(&mut runs("cargo", &[&all[..], &["--doc"]].concat()));
        wrong
    });
    let files = Tree::read(&root).map_err(|why| why.to_string())?;
    let reached = Rule::new(&here, &files).reach(&all, &change);
    let reached: Vec<_> = reached.into_iter().flatten().collect();
    let near = reached.iter().filter(|why| Why::is_near(why)).count();
    let (count, how) = if reached.len() > MANY {
        (near, &["--since", &base[..], "--near"][..])
    } else {
        (reached.len(), &["--since", &base[..]][..])
    };
    println!(
        "The change may reach {} planted mistakes, and is about {near} of them. It tries {count}, in about {} minutes on 8 CPUs.",
        reached.len(),
        minutes(count)
    );
    report.asks_slowly(
        "scripts/mistakes.sh --since, with each new case at all of its places",
        || hears("scripts/mistakes.sh", how),
    );
    not_checked.extend(left_out(&said.take()));
    report.asks_slowly(
        "new and changed tests, 10 times beside 16 busy processes",
        || {
            let ours = since.new.iter().chain(&since.changed);
            let ours = ours.filter(|test| test.runs_here());
            let mut tests: Vec<OneTest<'_>> = ours.map(|test| (&test.name[..], None)).collect();
            for (case, test) in named::have_to_pass(&programs, arch) {
                match test {
                    Some(test) => tests.push((test, Some(case))),
                    None => not_checked.push(format!("{case}: on carrick beside busy processes")),
                }
            }
            let packages: BTreeSet<_> = (tests.iter())
                .filter_map(|(test, _)| Some(test.split_once(' ')?.0))
                .collect();
            let cargo = env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
            let mut wrong = Vec::new();
            if !tests.is_empty() {
                let limit = LIMIT.time() * packages.len() as u32;
                let built = build_tests(&root, &packages, &cargo, limit, LIST_LIMIT, None);
                let (binaries, _) = match built {
                    Ok(built) => built,
                    Err(why) => return vec![why],
                };
                let _busy = match Busy::new(BUSY) {
                    Ok(busy) => busy,
                    Err(why) => return vec![format!("no busy processes: {why}")],
                };
                wrong = again_and_again(&tests, OFTEN, |(test, case)| {
                    let told = Told {
                        case,
                        ..Told::default()
                    };
                    run_built(&binaries, test, told, &cargo, &[], LIMIT.time())
                })
            }
            if programs.is_empty() {
                return wrong;
            }
            if !has_docker {
                let these = programs.join(", ");
                let lacks = "this machine has no Linux with Docker";
                not_checked.push(format!("{these}: on Linux beside busy processes. {lacks}"));
                return wrong;
            }
            // It runs each case 20 times, and wants its record each time. It is built before they are busy.
            let native = ["-p", "carrick-ladder", "--test", "native"];
            wrong.append(&mut runs(
                "cargo",
                &[&["test", "--locked", "--no-run"], &native[..]].concat(),
            ));
            let _busy = match Busy::new(BUSY) {
                Ok(busy) => busy,
                Err(why) => return vec![format!("no busy processes: {why}")],
            };
            let args: Vec<_> = ["--here"]
                .into_iter()
                .chain(programs.iter().copied())
                .collect();
            wrong.append(&mut runs("scripts/ask-linux.sh", &args));
            wrong
        },
    );
    report.asks("nothing has changed while this ran", || {
        or_why(since_then(&root, &head))
    });
    if report.github_not_checked() {
        report.asks_github_again(&root);
    }
    report.not_checked.append(&mut not_checked);
    println!("\n{report}");
    Ok(report.is_right())
}

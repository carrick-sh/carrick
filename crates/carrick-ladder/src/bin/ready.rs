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
        plant::{build_tests, every_mistake, run_built},
        programs::TargetArch,
        reach::{Change, git},
        ready::{
            Busy, Commit, OneTest, Report, Since, again_and_again, records, tests_of, tree, unnamed,
        },
        sources::tests_in,
    };
    use std::{collections::BTreeSet, env, path::Path, process::Command, time::Duration};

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
    // What it says is what we say. The builds of others have their own flags.
    let runs = |program: &str, args: &[&str]| -> Vec<String> {
        let mut command = Command::new(program);
        command.args(args).current_dir(&root);
        for ours in ["RUSTFLAGS", "CARGO_TARGET_DIR", "CARGO_PROFILE_DEV_DEBUG"] {
            command.env_remove(ours);
        }
        match command.status() {
            Ok(status) if status.success() => Vec::new(),
            Ok(status) => vec![format!("{status}. Its words are above")],
            Err(why) => vec![format!("it can't start: {why}")],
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
        "a place that a program didn't get to, because its threads came in another order this time"
            .to_owned(),
    ];
    if base.starts_with("origin/")
        && let Err(why) = git(&root, &["fetch", "--quiet", "origin"])
    {
        not_checked.push(format!("whether {base} is the newest one: {why}"))
    }
    let is = Commit::named(&root, &base)?;
    let mut report = Report::new(Commit::named(&root, "HEAD")?, &base, is.clone());
    let or_why = |said: Result<Vec<String>, String>| said.unwrap_or_else(|why| vec![why]);
    report.asks("the head has its base in it, and all is committed", || {
        or_why(tree(&root, &base))
    });
    report.asks("each case has its record for both CPUs", records);

    let all = every_mistake();
    let here = tests_in(&root).map_err(|why| why.to_string())?;
    let there = tests_of(&root, &is)?;
    let since = Since::of(&here, &there);
    report.asks("each new test has a planted mistake, or a reason", || {
        unnamed(&since.new, &all)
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
    report.asks_slowly("scripts/lint.sh", || runs("scripts/lint.sh", &[]));
    report.asks_slowly(
        "scripts/mistakes.sh --since, with each new case at all of its places",
        || runs("scripts/mistakes.sh", &["--since", &base]),
    );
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
                    run_built(&binaries, test, None, case, &cargo, &[], LIMIT.time())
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
    report.not_checked.append(&mut not_checked);
    println!("\n{report}");
    Ok(report.is_right())
}

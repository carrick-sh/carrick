//! Plants every mistake that our crates list, and wants their tests to notice. `scripts/mistakes.sh`
//! builds it, and the guests, as it needs them.
use std::process::ExitCode;

#[cfg(not(carrick_planted))]
fn main() -> ExitCode {
    eprintln!("There are no mistakes in this build. Run scripts/mistakes.sh");
    ExitCode::FAILURE
}

#[cfg(carrick_planted)]
fn main() -> ExitCode {
    use carrick_ladder::plant::{How, Ran, check, forgotten, watch};
    use carrick_wire::Planted;
    use std::{collections::BTreeSet, env, fs, path::Path, process::Command, time::Duration};

    /// Far longer than any test takes. Each has a limit of its own, and says what it waited for.
    const LIMIT: Duration = Duration::from_secs(300);
    /// The compiler that has Miri. `checks.yml` installs it.
    const NIGHTLY: &str = "+nightly-2026-12-22";

    let all = [
        carrick::mistakes::MISTAKES,
        carrick_bare::mistakes::MISTAKES,
        carrick_cpu_arm64::mistakes::MISTAKES,
        carrick_cpu_x86::mistakes::MISTAKES,
        carrick_guest_linux::mistakes::MISTAKES,
        carrick_kernel::mistakes::MISTAKES,
        carrick_kvm::mistakes::MISTAKES,
        carrick_ladder::mistakes::MISTAKES,
        carrick_linux_abi::mistakes::MISTAKES,
        carrick_machine::mistakes::MISTAKES,
        carrick_mem::mistakes::MISTAKES,
        carrick_sync::mistakes::MISTAKES,
        carrick_wire::mistakes::MISTAKES,
        loom::mistakes::MISTAKES,
    ]
    .concat();

    // Only what shows nowhere else, or it would take hours.
    let miri = env::args().nth(1).is_some_and(|only| only == "miri");
    let (on, all): (_, Vec<_>) = if miri {
        let only = |mistake: &Planted| mistake.only_on == Some("miri");
        ("miri", all.into_iter().filter(only).collect())
    } else {
        (env::consts::ARCH, all)
    };

    // As CI runs it, but for its name.
    let run = |test: &str, plant: Option<&str>| -> Ran {
        let (package, path) = test.split_once(' ').expect("`package test::path`");
        let mut cargo = if miri {
            let mut cargo = Command::new("cargo");
            let flags = "-Zmiri-ignore-leaks -Zmiri-env-forward=CARRICK_PLANTED";
            cargo.env("MIRIFLAGS", flags).args([NIGHTLY, "miri"]);
            cargo
        } else {
            Command::new(env!("CARGO"))
        };
        cargo.args(["test", "--locked", "--no-fail-fast", "--tests", "-p"]);
        cargo.args([package, "--", "--exact", path]);
        match plant {
            Some(name) => cargo.env("CARRICK_PLANTED", name),
            None => cargo.env_remove("CARRICK_PLANTED"),
        };
        let mut ran = watch(cargo, LIMIT);
        // It ends the whole process there.
        if miri && ran.how == How::NoVerdict && ran.said.contains("error: Undefined Behavior: ") {
            ran.how = How::Failed
        }
        ran
    };
    let mut report = check(&all, on, &run);

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let have_a_list: BTreeSet<String> = ["crates", "third_party"]
        .iter()
        .flat_map(|dir| fs::read_dir(root.join(dir)).expect("our crates"))
        .map(|krate| krate.expect("a crate"))
        .filter(|krate| krate.path().join("src/mistakes.rs").exists())
        .map(|krate| krate.file_name().into_string().expect("a crate's name"))
        .collect();
    if !miri {
        report.errors.append(&mut forgotten(&have_a_list, &all));
    }

    for error in &report.errors {
        eprintln!("\n{error}");
    }
    println!(
        "\n{} of {} mistakes noticed, {} left out, {} errors",
        report.noticed.len(),
        all.len(),
        report.left_out.len(),
        report.errors.len()
    );
    if report.errors.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

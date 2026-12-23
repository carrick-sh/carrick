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
    use carrick_ladder::plant::{Ran, check, forgotten, watch};
    use std::{collections::BTreeSet, env, fs, path::Path, process::Command, time::Duration};

    /// Far longer than any test takes. Each has a limit of its own, and says what it waited for.
    const LIMIT: Duration = Duration::from_secs(300);

    let all = [
        carrick::mistakes::MISTAKES,
        carrick_bare::mistakes::MISTAKES,
        carrick_cpu_arm64::mistakes::MISTAKES,
        carrick_cpu_x86::mistakes::MISTAKES,
        carrick_guest_linux::mistakes::MISTAKES,
        carrick_kernel::mistakes::MISTAKES,
        carrick_ladder::mistakes::MISTAKES,
        carrick_linux_abi::mistakes::MISTAKES,
        carrick_machine::mistakes::MISTAKES,
        carrick_mem::mistakes::MISTAKES,
        carrick_soft::mistakes::MISTAKES,
        carrick_soft_x86::mistakes::MISTAKES,
        carrick_sync::mistakes::MISTAKES,
        carrick_wire::mistakes::MISTAKES,
        loom::mistakes::MISTAKES,
    ]
    .concat();

    // As CI runs it, but for its name.
    let run = |test: &str, plant: Option<&str>| -> Ran {
        let (package, path) = test.split_once(' ').expect("`package test::path`");
        let mut cargo = Command::new(env!("CARGO"));
        cargo.args(["test", "--locked", "--no-fail-fast", "--tests", "-p"]);
        cargo.args([package, "--", "--exact", path]);
        match plant {
            Some(name) => cargo.env("CARRICK_PLANTED", name),
            None => cargo.env_remove("CARRICK_PLANTED"),
        };
        watch(cargo, LIMIT)
    };
    let mut report = check(&all, env::consts::ARCH, &run);

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let have_a_list: BTreeSet<String> = ["crates", "third_party"]
        .iter()
        .flat_map(|dir| fs::read_dir(root.join(dir)).expect("our crates"))
        .map(|krate| krate.expect("a crate"))
        .filter(|krate| krate.path().join("src/mistakes.rs").exists())
        .map(|krate| krate.file_name().into_string().expect("a crate's name"))
        .collect();
    report.errors.append(&mut forgotten(&have_a_list, &all));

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

//! A made-up Cargo. It says that it has built whatever program it is told to.
use carrick_ladder::plant::{PrepTiming, Signer, TestBinary, build_tests};
use std::{collections::BTreeSet, fs, path::Path, time::Duration};

/// What the runner makes of `exe`, if Cargo says that it has built it, and then does `ends`: nothing, `fails` or
/// `hangs`. `name` is the test's own. The build and the list have a limit each.
pub fn built(
    name: &str,
    exe: &Path,
    ends: Option<&str>,
    (build, list): (Duration, Duration),
    sign: Option<Signer<'_>>,
) -> Result<(Vec<TestBinary>, PrepTiming), String> {
    let ladder = Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    fs::create_dir_all(&dir).expect("a directory");
    let told = [("manifest", &*ladder.join("Cargo.toml")), ("exe", exe)];
    for (file, path) in told {
        fs::write(dir.join(file), path.to_str().expect("UTF-8")).expect("a file")
    }
    if let Some(ends) = ends {
        fs::write(dir.join(ends), "").expect("a file")
    }
    let cargo = ladder.join("tests/plant/cargo");
    let packages = BTreeSet::from(["carrick-ladder"]);
    let cargo = cargo.to_str().expect("UTF-8");
    build_tests(&dir, &packages, cargo, build, list, sign)
}

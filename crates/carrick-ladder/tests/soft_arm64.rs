//! Every file of tests with a machine runs on arm64 Linux too, or a list says why not. Otherwise a new one would be
//! missing there, and nobody would hear of it.
use carrick_ladder::{
    programs::{TargetArch, slice_2},
    soft_arm64::{NO_MACHINE, NOT_YET, Part, RUN, Said, TestFile, chosen, too_slow},
};
use std::{collections::BTreeSet, fs, path::Path};

/// The packages that have such files, those of one CPU's own aside.
const PACKAGES: [&str; 3] = ["carrick", "carrick-bare", "carrick-ladder"];

/// Each file that the program `soft-arm64` runs if it's asked for this part.
fn runs(part: Option<&str>) -> Vec<TestFile> {
    let parts = chosen(part).expect("a part");
    parts.iter().flat_map(|part| part.files).copied().collect()
}
/// Each file of tests, and its text with that of its modules, also of those that it shares with others.
fn files() -> Vec<(TestFile, String)> {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut all = Vec::new();
    for package in PACKAGES {
        for entry in fs::read_dir(crates.join(package).join("tests")).expect("its tests") {
            let path = entry.expect("a file").path();
            // Cargo takes `name.rs` for a file of tests, and `name/main.rs` too.
            let folder = path.join("main.rs").exists();
            if folder || path.extension().is_some_and(|it| it == "rs") {
                let name = path.file_stem().expect("a name").to_str().expect("UTF-8");
                let name = name.to_owned().leak();
                let mut text = String::new();
                if !folder {
                    text += &fs::read_to_string(&path).expect("text");
                }
                for module in fs::read_dir(path.with_extension("")).into_iter().flatten() {
                    text += &fs::read_to_string(module.expect("a file").path()).expect("text")
                }
                let shared = text
                    .split("\nmod ")
                    .skip(1)
                    .filter_map(|it| it.split_once(';'));
                let shared: Vec<_> = shared
                    .filter_map(|(module, _)| {
                        fs::read_to_string(path.with_file_name(module).join("mod.rs")).ok()
                    })
                    .collect();
                // This one names the CPU for all the others, so it has a line for ours.
                let ours = "#[cfg(all(target_os = \"linux\", target_arch = \"aarch64\"))]\nuse carrick_soft_arm64::Soft as Machine;";
                text += &shared.concat().replace(ours, "");
                all.push((TestFile { package, name }, text));
            }
        }
    }
    all
}

#[test]
fn each_file_is_on_one_list() {
    let not_yet = NOT_YET.map(|(file, _)| file);
    let listed = [&runs(None)[..], &not_yet, &NO_MACHINE].concat();
    let once: BTreeSet<TestFile> = listed.iter().copied().collect();
    assert_eq!(once.len(), listed.len(), "one is there twice: {listed:?}");
    let there: BTreeSet<TestFile> = files().into_iter().map(|(file, _)| file).collect();
    let missing: Vec<_> = there.difference(&once).collect();
    assert!(
        missing.is_empty(),
        "on no list of `src/soft_arm64.rs`: {missing:?}"
    );
    let gone: Vec<_> = once.difference(&there).collect();
    assert!(gone.is_empty(), "listed, and not there: {gone:?}");
}

/// Whoever starts a machine takes it from `carrick`, or from the file that all of them share. Such a file runs, or `NOT_YET`
/// says why not.
#[test]
fn no_machine_means_none() {
    // In pieces, or this file would have them too.
    let ways = [concat!("mod ", "machine;"), concat!("carrick", "::")];
    let starts = |text: &str| ways.iter().any(|way| text.contains(way));
    let ladder: Vec<_> = files()
        .into_iter()
        .filter(|(file, _)| file.package == "carrick-ladder")
        .collect();
    let hidden: Vec<_> = (ladder.iter())
        .filter(|(file, text)| NO_MACHINE.contains(file) && starts(text))
        .map(|(file, _)| file.name)
        .collect();
    assert!(
        hidden.is_empty(),
        "it starts a machine, so it isn't one for `NO_MACHINE`: {hidden:?}"
    );
    // Or a new way to start one would go unnoticed.
    let unknown: Vec<_> = (ladder.iter())
        .filter(|(file, text)| !NO_MACHINE.contains(file) && !starts(text))
        .map(|(file, _)| file.name)
        .collect();
    assert!(
        unknown.is_empty(),
        "how does it start its machine? {unknown:?}"
    );
}

/// Or the name would do nothing, and nobody would take it away.
#[test]
fn whoever_is_too_slow_is_a_case() {
    let cases: BTreeSet<_> = slice_2(TargetArch::Aarch64).map(|case| case.name).collect();
    let gone: Vec<_> = too_slow().filter(|name| !cases.contains(name)).collect();
    assert!(gone.is_empty(), "no case has these names: {gone:?}");
}

/// All parts together are all there is, and nothing is in two of them. A number that no part has is an error.
#[test]
fn the_parts_run_everything_once() {
    let numbers = (1..=RUN.len()).map(|n| n.to_string());
    let parts: Vec<_> = numbers
        .flat_map(|n| chosen(Some(&n)).expect("a part"))
        .collect();
    assert_eq!(parts.len(), RUN.len(), "one number, one part");
    let idle = |part: &&&_| {
        let Part { files, libraries } = part;
        files.is_empty() && libraries.is_empty()
    };
    assert_eq!(
        parts.iter().filter(idle).count(),
        0,
        "a part has nothing to do"
    );
    let mut files: Vec<_> = parts.iter().flat_map(|part| part.files).collect();
    let all = runs(None);
    files.sort();
    files.dedup();
    assert_eq!(files.len(), all.len(), "one is there twice, or missing");
    assert!(all.iter().all(|file| files.contains(&file)));
    let libraries: Vec<_> = parts.iter().flat_map(|part| part.libraries).collect();
    assert_eq!(
        libraries,
        [&"carrick", &"carrick-bare"],
        "one starts machines, and the other says how long they may hang"
    );
    let too_many = (RUN.len() + 1).to_string();
    for none in ["0", &too_many, "", "one"] {
        assert!(chosen(Some(none)).is_none(), "there is no part {none:?}")
    }
}

/// What `stumble` said on GitHub's Arm machine.
const STUMBLE: &str = "
running 4 tests
test every_wait_may_take_a_while ... ignored, only a build with planted mistakes has these places
test memory_may_run_out_anywhere ... ignored, only a build with planted mistakes has these places
test whatever_is_taken_has_a_place ... ignored, only a build with planted mistakes has these places
test whoever_runs_stumbles_too ... ok

test result: ok. 1 passed; 0 failed; 3 ignored; 0 measured; 0 filtered out; finished in 27.23s
";
#[test]
fn only_the_listed_ones_may_be_ignored() {
    let says = |name: &str, text: &str| {
        let mut said = Said::default();
        text.lines().for_each(|line| said.read(line));
        said.passed("carrick-ladder", name)
    };
    assert_eq!(says("stumble", STUMBLE), Ok(1));
    let one = "test one ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured";
    assert_eq!(says("line", one), Ok(1));
    let another = STUMBLE.replace("memory_may_run_out_anywhere", "another");
    let without_a_reason = one
        .replace("... ok", "... ignored")
        .replace("0 ignored", "1 ignored");
    for (name, text, why) in [
        (
            "stumble",
            &*another,
            "another takes the place of one that may",
        ),
        ("line", STUMBLE, "that file has none that may"),
        (
            "stumble",
            one,
            "all of them run now, so they go from the list",
        ),
        ("line", &without_a_reason, "it gives no reason"),
        (
            "line",
            &one.replace("0 ignored", "1 ignored"),
            "it has no name",
        ),
        (
            "line",
            "test result: ok. 0 passed; 0 failed; 0 ignored",
            "nothing has run",
        ),
    ] {
        assert!(says(name, text).is_err(), "{why}")
    }
}

/// Or a part would never run, and the job would be green.
#[test]
fn each_part_has_its_machine() {
    let checks = include_str!("../../../.github/workflows/checks.yml");
    let (_, job) = (checks.split_once("\n  soft-arm64:\n")).expect("the job `soft-arm64`");
    let job = job.split("\n\n").next().expect("its lines");
    let numbers: Vec<_> = (1..=RUN.len()).map(|n| n.to_string()).collect();
    let all = format!("\n        part: [{}]\n", numbers.join(", "));
    assert!(job.contains(&all), "it has no `{}`", all.trim());
    let runs = "--bin soft-arm64 -- ${{ matrix.part }}";
    assert!(job.contains(runs), "it doesn't say which part to run");
}

#[derive(Clone, Copy)]
struct Target {
    os: &'static str,
    arch: &'static str,
}
const OURS: Target = Target {
    os: "linux",
    arch: "aarch64",
};
const KVM: Target = Target {
    os: "linux",
    arch: "x86_64",
};
const MAC: Target = Target {
    os: "macos",
    arch: "aarch64",
};
/// What stands between this and the parenthesis that belongs to the one before it.
fn inside(text: &str) -> &str {
    let mut open = 1;
    let end = text.find(|c| {
        open += i32::from(c == '(') - i32::from(c == ')');
        open == 0
    });
    &text[..end.unwrap_or(text.len())]
}
/// Splits at the commas that are in no parenthesis.
fn parts(text: &str) -> Vec<&str> {
    let mut open = 0;
    let parts = text.split(|c| {
        open += i32::from(c == '(') - i32::from(c == ')');
        c == ',' && open == 0
    });
    parts.map(str::trim).filter(|it| !it.is_empty()).collect()
}
/// They say how something is built, and not for which machine.
const BUILDS: [&str; 3] = ["carrick_planted", "miri", "test"];
/// Does the condition of a `cfg` hold there? These builds have none of [`BUILDS`].
fn holds(what: &str, on: Target) -> bool {
    let within = |name: &str| {
        Some(inside(
            what.strip_prefix(name)?.trim_start().strip_prefix('(')?,
        ))
    };
    if let Some(all) = within("all") {
        return parts(all).into_iter().all(|it| holds(it, on));
    }
    if let Some(any) = within("any") {
        return parts(any).into_iter().any(|it| holds(it, on));
    }
    if let Some(not) = within("not") {
        return !holds(not.trim(), on);
    }
    match what
        .split_once('=')
        .map(|(key, value)| (key.trim(), value.trim()))
    {
        Some(("target_os", value)) => value.trim_matches('"') == on.os,
        Some(("target_arch", value)) => value.trim_matches('"') == on.arch,
        _ if BUILDS.contains(&what) => false,
        _ => {
            assert_eq!(what, "unix", "where does this hold? Add it to `holds`");
            true
        }
    }
}
/// The conditions that leave something out on our CPU which both others have, or the other way round: in how many ways one can
/// say so doesn't matter.
fn only_ours_differs(text: &str) -> Vec<&str> {
    let after = |start: &'static str| text.split(start).skip(1).map(inside);
    let all = after("cfg(").chain(after("cfg!("));
    let all = all.chain(after("cfg_attr(").filter_map(|it| parts(it).first().copied()));
    all.filter(|it| {
        let [ours, kvm, mac] = [OURS, KVM, MAC].map(|target| holds(it.trim(), target));
        kvm == mac && ours != kvm
    })
    .collect()
}

/// A test that starts a machine on every CPU but this one would be green here without having done so. Three in `linux.rs` were.
#[test]
fn no_test_leaves_it_out() {
    let runs = runs(None);
    for (file, text) in files().into_iter().filter(|(file, _)| runs.contains(file)) {
        // One test there asks which hypervisor a program links, and this CPU needs none.
        let known = usize::from(file.name == "kernel");
        let found = only_ours_differs(&text);
        assert_eq!(
            found.len(),
            known,
            "{file:?} doesn't run all of it: {found:?}"
        );
    }
}

#[test]
fn every_way_to_say_it_is_found() {
    for text in [
        r#"#[cfg(any(target_os = "macos", target_arch = "x86_64"))]"#,
        r#"#[cfg(any(target_arch="x86_64",target_os="macos"))]"#,
        r#"#[cfg(not(all(target_os = "linux", target_arch = "aarch64")))]"#,
        r#"#[cfg(any(not(target_os = "linux"), not(target_arch = "aarch64")))]"#,
        "#[cfg(any(\n    all(target_os = \"macos\", target_arch = \"aarch64\"),\n    all(target_os = \"linux\", target_arch = \"x86_64\"),\n))]",
        r#"#[cfg_attr(all(target_os = "linux", target_arch = "aarch64"), ignore)]"#,
        r#"if cfg!(all(target_arch = "aarch64", target_os = "linux")) { return }"#,
    ] {
        assert_eq!(only_ours_differs(text).len(), 1, "{text}");
    }
    for text in [
        r#"#[cfg(target_os = "linux")]"#,
        r#"#[cfg(target_arch = "x86_64")]"#,
        r#"#[cfg(all(target_os = "macos", target_arch = "aarch64"))]"#,
        "#[cfg(test)]",
    ] {
        assert!(only_ours_differs(text).is_empty(), "{text}");
    }
}

/// Or it would count as false on a Mac too, and nobody would hear that the test is missing here.
#[test]
#[should_panic(expected = "where does this hold?")]
fn a_key_that_it_doesnt_know_stops_it() {
    only_ours_differs(r#"#[cfg(any(target_arch = "x86_64", target_vendor = "apple"))]"#);
}

//! Every file of tests with a machine runs on arm64 Linux too, or a list says why not. Otherwise a new one would be
//! missing there, and nobody would hear of it.
#[cfg(carrick_planted)]
use carrick_ladder::mistakes;
use carrick_ladder::{
    folder::Folder,
    programs::{TargetArch, slice_2},
    soft_arm64::{
        NO_MACHINE, NOT_YET, Part, RUN, Said, TestFile, WANTS_ANSWERS, chosen, ignored, left_out,
        too_slow,
    },
    sources::{Build, Program, Test, files_of_tests, holds, inside, parts, tests_in},
};
use carrick_wire::wrong;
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
        for (name, text) in files_of_tests(&crates.join(package)).expect("its tests") {
            // The module `machine` names the CPU for all the others, so it has a line for ours.
            let ours = "#[cfg(all(target_os = \"linux\", target_arch = \"aarch64\"))]\nuse carrick_soft_arm64::Soft as Machine;";
            let name = name.leak();
            all.push((TestFile { package, name }, text.replace(ours, "")));
        }
    }
    all
}

#[test]
fn each_file_is_on_one_list() {
    let not_yet = NOT_YET.map(|(file, _)| file);
    let listed = [&runs(None)[..], &not_yet, NO_MACHINE].concat();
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
        .map(|(file, text)| {
            let one_more = file.name == "only_builds" && wrong!(ABuildStartsAMachine);
            (file, if one_more { text + ways[1] } else { text })
        })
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
        let Part {
            files,
            long,
            libraries,
        } = part;
        files.is_empty() && long.is_empty() && libraries.is_empty()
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

/// Four tests. One of them runs only where somebody has planted a mistake. Our own reader reads this file too, and shall take none
/// of these for a test of ours, so each line stands in its own quotes.
const FOUR: [&str; 14] = [
    "#[test]",
    "#[cfg_attr(not(carrick_planted), ignore = \"only a planted build has these places\")]",
    "fn memory_may_run_out() {}",
    "#[test]",
    "fn it_runs() {}",
    "mod within {",
    "    #[test]",
    "    #[ignore = \"it only measures\"]",
    "    fn how_long() {}",
    "}",
    "#[test]",
    "#[cfg_attr(target_arch = \"x86_64\", ignore = \"arm64 only\")]",
    "fn runs_there_too() {}",
    "",
];
/// What they said on GitHub's Arm machine.
const SAID: &str = "
running 4 tests
test it_runs ... ok
test memory_may_run_out ... ignored, only a planted build has these places
test runs_there_too ... ok
test within::how_long ... ignored, it only measures

test result: ok. 2 passed; 0 failed; 2 ignored; 0 measured; 0 filtered out; finished in 27.23s
";
/// The tests of a package `p`, whose `tests/four.rs` has this text.
fn tests_of(text: &str) -> Vec<Test> {
    let root = Folder::new("ignored").expect("a folder");
    let tests = root.join("crates/p/tests");
    fs::create_dir_all(&tests).expect("our own");
    fs::write(tests.join("four.rs"), text).expect("our own");
    tests_in(&root).expect("one file")
}
#[test]
fn only_those_that_say_why_may_be_ignored() {
    let four = Program::Tests("four".into());
    let four_tests = FOUR.join("\n");
    let tests = tests_of(&four_tests);
    let may = ignored(&tests, "p", &four).expect("each has its reason");
    assert_eq!(
        may.iter().collect::<Vec<_>>(),
        [&"memory_may_run_out", &"within::how_long"]
    );
    let nobodys = BTreeSet::new();
    assert_eq!(
        ignored(&tests, "q", &four),
        Ok(nobodys.clone()),
        "another package"
    );
    assert_eq!(
        ignored(&tests, "p", &Program::Library),
        Ok(nobodys.clone()),
        "another program"
    );
    for (reason, without) in [
        (
            ", ignore = \"only a planted build has these places\"",
            ", ignore",
        ),
        ("#[ignore = \"it only measures\"]", "#[ignore]"),
        ("#[ignore = \"it only measures\"]", "#[ignore = \"\"]"),
    ] {
        let text = four_tests.replace(reason, without);
        assert_ne!(text, four_tests, "{reason:?} isn't there");
        let tests = tests_of(&text);
        let why = ignored(&tests, "p", &four).expect_err("nobody says why");
        assert!(why.contains("nobody says why"), "{why}");
    }

    let says = |text: &str, may: &BTreeSet<&str>| {
        let mut said = Said::default();
        text.lines().for_each(|line| said.read(line));
        said.passed(may)
    };
    assert_eq!(says(SAID, &may), Ok(2));
    let one = "test one ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured";
    assert_eq!(says(one, &nobodys), Ok(1));
    let another = SAID.replace("memory_may_run_out", "a_macro_made_it");
    for (text, may, why) in [
        (&*another, &may, "another takes the place of one that may"),
        (SAID, &nobodys, "that file has none that may"),
        (one, &may, "its source says that two are ignored"),
        (
            &one.replace("0 ignored", "1 ignored"),
            &nobodys,
            "it has no name",
        ),
        (
            "test result: ok. 0 passed; 0 failed; 0 ignored",
            &nobodys,
            "nothing has run",
        ),
    ] {
        assert!(says(text, may).is_err(), "nobody says a word: {why}")
    }
}

/// The job says this too, but only after an hour, and only on arm64 Linux. This says it on any machine.
#[test]
fn whoever_is_ignored_there_says_why() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let tests = tests_in(&root).expect("our own tests");
    let mut all = 0;
    for TestFile { package, name } in runs(None) {
        match ignored(&tests, package, &Program::Tests(name.into())) {
            Ok(its) => all += its.len(),
            Err(why) => panic!("{why}"),
        }
    }
    assert_ne!(all, 0, "`stumble` has some, and nobody finds them");
}

/// A long test has a part, and the part with its file leaves it out. Whoever does only one of the two loses it, or runs it twice.
#[test]
fn every_long_test_runs_once() {
    let parts = chosen(None).expect("all of them");
    let long: Vec<_> = parts.iter().flat_map(|part| part.long).copied().collect();
    let once: BTreeSet<_> = long.iter().copied().collect();
    assert_eq!(once.len(), long.len(), "one is there twice: {long:?}");
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let tests = tests_in(&root).expect("our own tests");
    for (file, test) in long {
        assert!(
            runs(None).contains(&file),
            "no part has the rest of {file:?}"
        );
        assert!(
            left_out(file).contains(&test),
            "{test} has a part, and runs with its file too"
        );
        let exists = tests.iter().any(|it| {
            it.name.split(' ').next() == Some(file.package)
                && it.of == Program::Tests(file.name.into())
                && it.path() == test
        });
        assert!(exists, "{file:?} has no {test}");
    }
    for file in runs(None) {
        for test in left_out(file) {
            assert!(
                once.contains(&(file, test)),
                "{test} is left out, and in no part"
            )
        }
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

/// `soft-arm64` leaves `only_builds` out, since it has no machine. What our kernel files are like depends on the CPU, so another job there runs
/// it.
#[test]
fn whoever_only_builds_does_so_on_arm_too() {
    let checks = include_str!("../../../.github/workflows/checks.yml");
    let (_, job) =
        (checks.split_once("\n  only-builds-arm64:\n")).expect("the job `only-builds-arm64`");
    let job = job.split("\n\n").next().expect("its lines");
    let has = |line: &str| job.lines().any(|its| its.trim_start() == line);
    let step = [
        "if: needs.what.outputs.full == 'true'",
        "runs-on: ubuntu-24.04-arm",
        "- run: cargo test --locked -p carrick-ladder --test only_builds",
    ];
    let runs = step.into_iter().all(has) && !wrong!(NobodyBuildsOnArm);
    assert!(runs, "no job on arm64 Linux runs them: {step:?}");
}

/// The conditions that leave something out on our CPU which both others have, or the other way round: in how many ways one can
/// say so doesn't matter.
fn only_ours_differs(text: &str) -> Vec<&str> {
    let after = |start: &'static str| text.split(start).skip(1).map(inside);
    let all = after("cfg(").chain(after("cfg!("));
    let all = all.chain(after("cfg_attr(").filter_map(|it| parts(it).first().copied()));
    all.filter(|it| {
        let all = [Build::ARM_LINUX, Build::KVM, Build::MAC];
        let [ours, kvm, mac] = all.map(|on| holds(it.trim(), on));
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
        let links = usize::from(file.name == "kernel");
        let wants = WANTS_ANSWERS.iter().filter(|(of, _)| *of == file).count();
        let known = links + wants;
        let found = only_ours_differs(&text);
        assert_eq!(
            found.len(),
            known,
            "{file:?} doesn't run all of it: {found:?}"
        );
    }
}

/// They are ignored there for all to see, and don't end early and green. And whoever is on that list and runs all the same goes from it.
#[test]
fn whoever_wants_answers_is_ignored_there() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let tests = tests_in(&root).expect("our own tests");
    for (TestFile { package, name }, test) in WANTS_ANSWERS {
        let ignored = ignored(&tests, package, &Program::Tests((*name).into()));
        let ignored = ignored.expect("each has its reason");
        assert!(ignored.contains(test), "{name} runs {test} there");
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

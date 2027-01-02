//! Verifies the committed ladder programs against their source and real Linux output.

use carrick_ladder::native::{
    NativeRecord, RecordError, RecordStatus, compare_run, first_diff_line,
    parse_and_verify_program, sha256_hex,
};
use carrick_ladder::programs::{Input, recorded};
use carrick_linux_abi::Capabilities;
use std::collections::{BTreeMap, BTreeSet};

#[path = "native/c_library_clocks.rs"]
mod c_library_clocks;
#[path = "native/early.rs"]
mod early;
#[path = "native/first.rs"]
mod first;
#[path = "native/layers.rs"]
mod layers;

/// Calls `what` with each of them, on four threads. A panic ends only the thread that it is in.
#[cfg(target_os = "linux")]
fn side_by_side<T: Sync>(all: &[T], what: impl Fn(&T) + Sync) {
    use std::{
        sync::atomic::{AtomicUsize, Ordering::Relaxed},
        thread,
    };
    let next = AtomicUsize::new(0);
    thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                while let Some(one) = all.get(next.fetch_add(1, Relaxed)) {
                    what(one)
                }
            });
        }
    });
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs Linux")]
fn the_programs_are_built_from_their_source() {
    #[cfg(target_os = "linux")]
    {
        use carrick_ladder::{
            folder::Folder,
            programs::{self, ProgramKind, TargetArch},
        };
        use std::process::Command;

        let dir1 = Folder::new("repro-a").expect("a folder");
        let dir2 = Folder::new("repro-b").expect("a folder");
        let rustc = programs::rustc_version(&dir1);
        let specs: Vec<_> = programs::all().collect();
        side_by_side(&specs, |spec| {
            let src = programs::source_path(spec);
            let fmt = Command::new("rustfmt")
                .args(["--edition", "2024", "--check"])
                .arg(&src)
                .output()
                .expect("run rustfmt on program source");
            assert!(
                fmt.status.success(),
                "{} is not rustfmt-clean:\n{}{}",
                src.display(),
                String::from_utf8_lossy(&fmt.stdout),
                String::from_utf8_lossy(&fmt.stderr)
            );
            for arch in TargetArch::ALL
                .into_iter()
                .filter(|&arch| spec.is_for(arch))
            {
                let built1 = programs::build(spec, arch, &dir1).unwrap_or_else(|e| {
                    panic!(
                        "build {} for {} with {rustc} failed: {e:?}",
                        spec.name,
                        arch.name()
                    )
                });
                let built2 = programs::build(spec, arch, &dir2).unwrap_or_else(|e| {
                    panic!(
                        "rebuild {} for {} with {rustc} failed: {e:?}",
                        spec.name,
                        arch.name()
                    )
                });
                assert_eq!(
                    sha256_hex(&built1),
                    sha256_hex(&built2),
                    "{} for {} was not byte-reproducible across two directories using {rustc} ({} B vs {} B)",
                    spec.name,
                    arch.name(),
                    built1.len(),
                    built2.len()
                );
                let committed = programs::committed_bytes(spec, arch).unwrap_or_else(|e| {
                    panic!(
                        "read committed {} for {} failed: {e}",
                        spec.name,
                        arch.name()
                    )
                });
                if let ProgramKind::Std(archive) = spec.kind
                    && !archive.comes_out_alike_here()
                {
                    continue;
                }
                assert_eq!(
                    sha256_hex(&built1),
                    sha256_hex(&committed),
                    "committed {} for {} does not match source build using {rustc} (built {} B, committed {} B)",
                    spec.name,
                    arch.name(),
                    built1.len(),
                    committed.len()
                );
                if matches!(
                    spec.kind,
                    ProgramKind::Toy | ProgramKind::ToyWithAClock | ProgramKind::Front
                ) {
                    assert!(
                        committed.len() <= carrick_ladder::toy::MAX_CODE,
                        "{} for {} exceeds MAX_CODE",
                        spec.name,
                        arch.name()
                    );
                }
            }
        });
    }
}

#[test]
fn every_record_is_for_the_program_beside_it() {
    use carrick_ladder::{native::record_of, programs::TargetArch};
    let all = TargetArch::ALL;
    let all = all
        .into_iter()
        .flat_map(|arch| recorded(arch).map(move |case| (case, arch)));
    let mut wrong = Vec::new();
    for (case, arch) in all {
        if let Err(why) = record_of(&case, arch) {
            wrong.push(format!("{} on {}: {why:?}", case.name, arch.name()))
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
/// A program that drops out of the lists leaves its record behind, and nobody would run it any more.
#[test]
fn every_record_has_its_case() {
    use carrick_ladder::{
        facts,
        native::{older_record_path, record_path},
        programs::TargetArch,
    };
    use std::{collections::BTreeSet, fs};
    for arch in TargetArch::ALL {
        let mut ours: BTreeSet<_> = recorded(arch)
            .map(|case| record_path(case.name, arch))
            .collect();
        for case in recorded(arch) {
            for older in facts::otherwise_on_linux(case.name) {
                if older.archs.contains(&arch) {
                    ours.insert(older_record_path(case.name, older.version, arch));
                }
            }
        }
        let folder = record_path("any", arch);
        let files = fs::read_dir(folder.parent().expect("a folder")).expect("the records");
        let files: BTreeSet<_> = files.map(|file| file.expect("a file").path()).collect();
        let lonely: Vec<_> = files.difference(&ours).collect();
        assert!(lonely.is_empty(), "no list has a case for {lonely:?}");
    }
}
/// Checks older-Linux record invariants on a folder of files: each must be named by its case
/// for that arch, recorded on that release, and differ from the main record; and every named
/// `(case, version, arch)` must have a committed file.
fn older_record_problems(
    arch: carrick_ladder::programs::TargetArch,
    files: &std::collections::BTreeSet<String>,
    read: impl Fn(&str) -> String,
) -> Vec<String> {
    use carrick_ladder::{
        facts::{self, OlderLinuxVersion},
        native::record_in,
    };
    let mut problems = Vec::new();
    let cases: std::collections::BTreeMap<_, _> =
        recorded(arch).map(|case| (case.name, case)).collect();
    // Every named older-Linux entry for this arch must have a file.
    for case in cases.values() {
        for older in facts::otherwise_on_linux(case.name) {
            if older.archs.contains(&arch) {
                let expected = format!("{}-linux-{}.json", case.name, older.version);
                if !files.contains(&expected) {
                    problems.push(format!(
                        "{expected}: missing older-Linux record named by {} for {}",
                        case.name,
                        arch.name()
                    ));
                }
            }
        }
    }
    for file in files {
        let Some(stem) = file.strip_suffix(".json") else {
            continue;
        };
        let Some((case_name, version_text)) = stem.split_once("-linux-") else {
            continue;
        };
        let Some(version) = OlderLinuxVersion::parse(version_text) else {
            problems.push(format!(
                "{file}: invalid older Linux version {version_text:?} (must be MAJOR.MINOR before 7.0)"
            ));
            continue;
        };
        let Some(case) = cases.get(case_name) else {
            problems.push(format!("{file}: no case named {case_name:?}"));
            continue;
        };
        if !facts::otherwise_on_linux(case.name)
            .iter()
            .any(|older| older.version == version && older.archs.contains(&arch))
        {
            problems.push(format!(
                "{file}: {case_name} does not name Linux {version} for {} in otherwise_on_linux",
                arch.name()
            ));
            continue;
        }
        let older = match record_in(&read(file), case, arch) {
            Ok(record) => record,
            Err(why) => {
                problems.push(format!("{file}: {why:?}"));
                continue;
            }
        };
        if !version.matches(&older.kernel) {
            problems.push(format!(
                "{file}: kernel {:?} is not Linux {version}",
                older.kernel
            ));
        }
        let main_file = format!("{case_name}.json");
        let main = match record_in(&read(&main_file), case, arch) {
            Ok(record) => record,
            Err(why) => {
                problems.push(format!("{file}: main record {main_file}: {why:?}"));
                continue;
            }
        };
        fn digest(record: &NativeRecord) -> (RecordStatus, &str, &str) {
            (
                record.status,
                record.stdout_sha256.as_str(),
                record.stderr_sha256.as_str(),
            )
        }
        if digest(&older) == digest(&main) {
            problems.push(format!("{file}: identical to main record {main_file}"));
        }
    }
    problems
}
/// Older-Linux records are used only on the version named by the case, never on 7.0, and each
/// committed older record must differ from the main record and be named by its case.
#[test]
fn older_linux_records_are_used_only_where_named() {
    use carrick_ladder::{
        facts::OlderLinuxVersion,
        native::{
            RunDigest, ask_case, older_record_path, record_of, record_path, record_path_for_linux,
        },
        programs::{Case, TargetArch},
    };
    use std::{collections::BTreeSet, fs};

    assert!(
        OlderLinuxVersion::try_new(7, 0).is_none(),
        "7.0 must be refused"
    );
    assert!(
        OlderLinuxVersion::try_new(8, 1).is_none(),
        "8.1 must be refused"
    );
    let v612 = OlderLinuxVersion::new(6, 12);
    assert_eq!(OlderLinuxVersion::parse("6.12"), Some(v612));
    for bad in ["", "6", "7", "7.0", "6.12.1", "6.12-rc1", "abc"] {
        assert_eq!(OlderLinuxVersion::parse(bad), None, "{bad:?}");
    }

    let arch = TargetArch::X86_64;
    for name in ["pipe_efault", "play"] {
        let case = Case::plain(name);
        assert_eq!(
            record_path_for_linux(&case, arch, "7.0.0-1020-azure"),
            record_path(name, arch),
            "7.0 must use the main record for {name}"
        );
        assert_eq!(
            record_path_for_linux(&case, arch, "6.120.0"),
            record_path(name, arch),
            "6.120 must not match 6.12 for {name}"
        );
        assert_eq!(
            record_path_for_linux(&case, arch, "6.12.115+deb13.1-cloud-amd64"),
            older_record_path(name, v612, arch),
            "6.12 must use its own record for {name}"
        );
        let real_case = carrick_ladder::facts::cases()
            .find(|f| f.case.name == name)
            .expect("case in facts")
            .case;
        let main_rec = record_of(&real_case, arch).expect("main record");
        let main_run = RunDigest {
            status: main_rec.status,
            stdout_bytes: main_rec.stdout_bytes,
            stdout_sha256: main_rec.stdout_sha256,
            stdout: main_rec.stdout,
            stderr_bytes: main_rec.stderr_bytes,
            stderr_sha256: main_rec.stderr_sha256,
            stderr: main_rec.stderr,
        };
        let got = ask_case(
            &real_case,
            arch,
            "6.12.115+deb13.1-cloud-amd64",
            &main_run,
            |_, _, why| Err(why),
        );
        assert!(
            matches!(
                got,
                Err(carrick_ladder::native::RecordError::OutputMismatch { .. })
            ),
            "agrees must use the 6.12 record for {name} (7.0 run must mismatch), got {got:?}"
        );
        assert_eq!(
            record_path_for_linux(&case, TargetArch::Aarch64, "6.12.115"),
            record_path(name, TargetArch::Aarch64),
            "aarch64 has no 6.12 record listed for {name}"
        );
    }
    let hello = Case::plain("hello");
    assert_eq!(
        record_path_for_linux(&hello, arch, "6.12.115+deb13.1-cloud-amd64"),
        record_path("hello", arch),
        "a case that doesn't name 6.12 uses the main record"
    );

    // Every committed older-Linux record must be valid, named, and differ from its main record;
    // and every named entry must have a file on disk on every machine.
    for arch in TargetArch::ALL {
        let dir = record_path("any", arch);
        let dir = dir.parent().expect("a folder");
        let files: BTreeSet<String> = fs::read_dir(dir)
            .expect("the records")
            .map(|entry| {
                entry
                    .expect("a file")
                    .file_name()
                    .into_string()
                    .expect("utf-8")
            })
            .collect();
        let problems = older_record_problems(arch, &files, |file| {
            fs::read_to_string(dir.join(file)).expect("record file")
        });
        assert!(problems.is_empty(), "{arch:?}: {problems:#?}");
    }

    // Synthetic checks: identical, wrong kernel, unnamed, and missing named older records.
    let main_json =
        fs::read_to_string(record_path("pipe_efault", TargetArch::X86_64)).expect("pipe_efault");
    let main: NativeRecord = serde_json::from_str(&main_json).expect("json");
    let mut same_612 = main.clone();
    same_612.kernel = "6.12.115+deb13.1-cloud-amd64".to_owned();
    let same_612_json = serde_json::to_string(&same_612).expect("json");
    let files = BTreeSet::from([
        "pipe_efault.json".to_owned(),
        "pipe_efault-linux-6.12.json".to_owned(),
        "play-linux-6.12.json".to_owned(),
    ]);
    let play_612 =
        fs::read_to_string(older_record_path("play", v612, TargetArch::X86_64)).expect("play 6.12");
    let play_main = fs::read_to_string(record_path("play", TargetArch::X86_64)).expect("play main");
    let probs = older_record_problems(TargetArch::X86_64, &files, |file| match file {
        "pipe_efault.json" => main_json.clone(),
        "pipe_efault-linux-6.12.json" => same_612_json.clone(),
        "play-linux-6.12.json" => play_612.clone(),
        _ => play_main.clone(),
    });
    assert!(
        probs.iter().any(|p| p.contains("identical to main record")),
        "must reject identical older record: {probs:?}"
    );
    let probs = older_record_problems(TargetArch::X86_64, &files, |file| match file {
        "play-linux-6.12.json" => play_612.clone(),
        "play.json" => play_main.clone(),
        _ => main_json.clone(),
    });
    assert!(
        probs.iter().any(|p| p.contains("is not Linux 6.12")),
        "must reject wrong kernel version: {probs:?}"
    );
    let unnamed = BTreeSet::from([
        "hello.json".to_owned(),
        "hello-linux-6.12.json".to_owned(),
        "pipe_efault-linux-6.12.json".to_owned(),
        "play-linux-6.12.json".to_owned(),
    ]);
    let probs = older_record_problems(TargetArch::X86_64, &unnamed, |file| match file {
        "pipe_efault.json" => main_json.clone(),
        "pipe_efault-linux-6.12.json" => same_612_json.clone(),
        "play-linux-6.12.json" => play_612.clone(),
        "play.json" => play_main.clone(),
        _ => String::new(),
    });
    assert!(
        probs.iter().any(|p| p.contains("does not name Linux 6.12")),
        "must reject unnamed older record: {probs:?}"
    );
    let missing = BTreeSet::from(["pipe_efault.json".to_owned()]);
    let probs = older_record_problems(TargetArch::X86_64, &missing, |_| String::new());
    assert!(
        probs
            .iter()
            .any(|p| p.contains("pipe_efault-linux-6.12.json: missing")),
        "must reject missing named older record: {probs:?}"
    );
}
/// Linux says the same on both CPUs, but for these. `O_LARGEFILE` has another number on each, only arm64 looks away
/// from an address's top byte, and only x86-64 has `dup2`, `poll` and time(2). The lowest address that a program may map is 65536 on
/// x86-64 and 32768 on arm64: `mmap_min_addr` in proc_sys_vm(5), as Debian and Ubuntu build it.
#[test]
fn both_cpus_say_the_same() {
    use carrick_ladder::{native::record_of, programs::TargetArch};
    let mut differ = Vec::new();
    for case in recorded(TargetArch::X86_64) {
        let [x86, arm] = TargetArch::ALL.map(|arch| {
            let record = record_of(&case, arch).expect("its record");
            (record.status, record.stdout_sha256, record.stderr_sha256)
        });
        if x86 != arm {
            differ.push(case.name)
        }
    }
    assert_eq!(differ, carrick_ladder::programs::cpus_differ());
}

/// The old carrick's programs that `docs/design/linux-tests.md` gives a slice.
fn on_the_page(slice: u8) -> BTreeSet<&'static str> {
    const PAGE: &str = include_str!("../../../docs/design/linux-tests.md");
    let title = format!("\n## Programs that slice {slice} must pass");
    let list = PAGE.split_once(&title).expect("the page has its list").1;
    let list = list.split("\n## ").next().expect("a first part");
    list.split('`').skip(1).step_by(2).collect()
}
/// The old carrick's programs that have to pass are those that `docs/design/linux-tests.md` gives slices 2 and 3, and no others.
#[test]
fn the_list_is_the_query() {
    use carrick_ladder::programs::{ProgramKind, TargetArch, slice_2};
    let old =
        |case: &&carrick_ladder::programs::Case| matches!(case.spec().kind, ProgramKind::Std(_));
    let cases = slice_2(TargetArch::Aarch64).filter(old);
    let ours: BTreeSet<&str> = cases.map(|case| case.program).collect();
    let page: BTreeSet<&str> = [2, 3].into_iter().flat_map(on_the_page).collect();
    assert_eq!(ours, page, "ours, and the page's");
}

/// GitHub's job `records` and `scripts/ask-linux.sh` ask for these tests by name, and are green if they aren't there or are ignored.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs Linux")]
fn the_tests_that_ask_linux_are_here() {
    use carrick_ladder::{
        ask::TESTS,
        part::{ASK_LINUX, gone},
    };
    let list = |more: &[&str]| {
        let exe = std::env::current_exe().expect("this program");
        let mut listed = std::process::Command::new(exe);
        let listed = listed.arg("--list").args(more).output();
        String::from_utf8(listed.expect("it lists its tests").stdout).expect("names")
    };
    for tests in [&ASK_LINUX[..], &TESTS] {
        assert_eq!(gone(&list(&[]), tests), [""; 0], "no test has this name");
        let ignored = gone(&list(&["--ignored"]), tests);
        assert_eq!(ignored, tests, "one is ignored");
    }
    let script = include_str!("../../../scripts/ask-linux.sh");
    let names = script.split_once("--exact \\\n").expect("it runs them").1;
    let names: Vec<_> = names
        .lines()
        .map_while(|line| line.strip_prefix("        "))
        .collect();
    let names = names.iter().map(|name| name.trim_end_matches(" \\"));
    assert!(
        names.clone().eq(TESTS),
        "the script runs {:?}",
        names.collect::<Vec<_>>()
    );
}

/// Each program as process 1, and each case of slice 2 once more after an `execve`: that one says what a child says that was the
/// program from its start.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs Linux")]
fn native_linux_agrees_with_the_record() {
    #[cfg(target_os = "linux")]
    {
        use carrick_ladder::{
            ask::Questions,
            directly,
            native::Linux,
            programs::{TargetArch, asked_of_linux},
        };

        let questions = Questions::of_this_run();
        if questions.are_asked_elsewhere() {
            return eprintln!("another job asks Linux about these");
        }
        let arch = TargetArch::host().expect("supported Linux architecture");
        let linux = Linux::new(arch).expect("a container with our programs");
        let mut cases = questions.of(asked_of_linux(arch));
        cases.retain(|case| !directly::is_asked_already(case));
        agrees(&linux, &questions, &cases)
    }
}
/// The same for each case of slice 2 in a child of process 1. On GitHub's machines most run directly, and are such a child already after an
/// `execve`. There only those are asked without one that need a container, or ask what they find at their start. And whoever takes a new
/// record asks all: `Linux::is_where_it_belongs`. Most say what they say in process 1, and for those there is only
/// that record. If one that has its own says the same, it needs none.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs Linux")]
fn a_child_does_what_process_1_does() {
    #[cfg(target_os = "linux")]
    {
        use carrick_ladder::{
            ask::{Questions, in_a_child},
            directly,
            native::{Linux, record_of},
            part::Part,
            programs::{Case, TargetArch, otherwise_in_a_child, slice_2},
        };

        // Every job that runs this test asks about all of them, unless somebody has named some.
        let questions = match Questions::of_this_run() {
            Questions::Part(_) => Questions::Part(Part::All),
            about => about,
        };
        let arch = TargetArch::host().expect("supported Linux architecture");
        let linux = Linux::with_children(arch).expect("a container with our programs");
        let mut cases = questions.of(in_a_child(arch));
        cases.retain(|case| !directly::is_asked_already(case));
        agrees(&linux, &questions, &cases);
        if matches!(questions, Questions::About(_)) {
            // The rest is about records that are committed.
            return;
        }
        let mut own = 0;
        for plain in slice_2(arch) {
            let child = plain.in_a_child().recorded_as();
            if child == *plain {
                continue;
            }
            own += 1;
            let says = |case: &Case| {
                let record = record_of(case, arch).expect("its record");
                (record.status, record.stdout_sha256, record.stderr_sha256)
            };
            assert_ne!(
                says(plain),
                says(&child),
                "{} has a record for nothing",
                child.name
            );
        }
        assert_eq!(
            own,
            otherwise_in_a_child(arch).count(),
            "one of them isn't for a case of slice 2"
        );
    }
}
/// Runs them all, and compares each with its record. A program that runs as process 1 is refused each of its calls too, unless its
/// record says already what it does then.
///
/// In a child nobody is refused anything. It's the same program with the same calls. And what comes before it, `in_a_child`, needs
/// `fork` and `wait4` itself: without them it stops there, so its answer would be about that and not about the program. The same is
/// true for `runs_it`, which starts a program with an `execve`.
#[cfg(target_os = "linux")]
fn agrees(
    linux: &carrick_ladder::native::Linux,
    questions: &carrick_ladder::ask::Questions,
    cases: &[carrick_ladder::programs::Case],
) {
    use carrick_ladder::{
        ask::{Answer, Answers},
        native::{self, NewRecords, RecordError, RunDigest, ask_case, record_path_for_linux},
        programs::{Case, Form, TargetArch},
        take,
    };

    let arch = TargetArch::host().expect("supported Linux architecture");
    let kernel = native::linux_kernel_release().expect("read kernel release");
    eprintln!("native linux kernel={kernel} arch={}", arch.name());
    let time = NewRecords::begin();
    // Refuses it each of its calls too, and prints what the record has to be.
    let new_record = |case: &Case, run: &RunDigest, observed: NativeRecord, why: RecordError| {
        if native::says_cant_go_on(&observed) {
            return Err(RecordError::CantGoOn {
                case: case.name.to_owned(),
            });
        }
        linux.is_where_it_belongs(case, run, true)?;
        let path = record_path_for_linux(case, arch, &observed.kernel);
        let mut is_here = true;
        if case.form != Form::First {
            native::say_now(&take::line_at(&path, &observed))
        } else if time.time_is_up() {
            is_here = false
        } else {
            native::say_now(&format!("a new record of {} begins", case.name));
            let refused = Some(linux.refuse_each(case, arch, &observed)?);
            let record = NativeRecord {
                refused,
                ..observed
            };
            // One line, because other tests write to the same log.
            native::say_now(&take::line_at(&path, &record))
        }
        Ok(Answer::New { is_here, why })
    };
    let ask = |case: &Case| -> Result<Answer, RecordError> {
        let run = linux.run_three_times(case)?;
        eprintln!(
            "case={} form={:?} status={:?} stdout_bytes={} stdout_sha256={} stderr_bytes={} stderr_sha256={}",
            case.name,
            case.form,
            run.status,
            run.stdout_bytes,
            run.stdout_sha256,
            run.stderr_bytes,
            run.stderr_sha256
        );
        #[cfg(target_arch = "x86_64")]
        if case.name == "limits" {
            as_its_cpu_says(&run, &kernel);
            return Ok(Answer::Same);
        }
        linux.is_where_it_belongs(case, &run, false)?;
        ask_case(case, arch, &kernel, &run, |case, observed, why| {
            new_record(case, &run, observed, why)
        })
    };
    let answers = Answers::default();
    // Each has a container of its own.
    side_by_side(cases, |case| {
        answers.add(case, ask(case).unwrap_or_else(Answer::Wrong))
    });
    says(answers, questions, cases.len())
}
/// Prints what came of all the questions, and fails if that isn't well.
#[cfg(target_os = "linux")]
fn says(
    answers: carrick_ladder::ask::Answers,
    questions: &carrick_ladder::ask::Questions,
    asked: usize,
) {
    use carrick_ladder::{ask::WORDS, native::say_now};
    let run = std::env::var("GITHUB_RUN_ID").ok();
    let verdict = answers.verdict(questions, asked, run.as_deref());
    for words in &verdict.words {
        say_now(&format!("{WORDS}{}: {words}", std::env::consts::ARCH))
    }
    assert!(verdict.is_fine, "{}", verdict.words.join("\n"));
}

/// `limits` asks where a program's addresses end. On x86-64 that depends on the CPU, so there is no record of it.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn as_its_cpu_says(run: &carrick_ladder::native::RunDigest, kernel: &str) {
    assert_eq!(run.status, RecordStatus::Exited(0));
    assert_eq!(run.stderr_bytes, 0);
    let got = run.stdout.as_deref().expect("x86_64 limits utf-8 stdout");
    eprintln!("limits stdout:\n{got}");
    let five_level = probe_five_level_paging(kernel);
    let want = expected_x86_limits(five_level);
    if got != want {
        let kind = if five_level {
            "5-level (2^56, derived)"
        } else {
            "4-level (2^47)"
        };
        let cpu = cpu_model_name();
        let diff = first_diff_line(got, &want);
        panic!("limits differed ({kind}; cpu={cpu}; kernel={kernel}): {diff}");
    }
}

/// What every program finds when real Linux runs it for a record, and so what carrick has to give it. Not from a
/// record: this is what we mean to have, and it's the same on both CPUs.
const SURROUNDINGS: &str = "\
arguments 1
the first is its path 1
environment 0
pid 1
every pid is below 4194304
parent 0
group 1
session 1
user 0
group id 0
groups 1
in group 0
umask 18
input 0
output 1
errors 1
the next one -9
closing the next one -9
limit cpu -1
  at most -1
limit fsize -1
  at most -1
limit data -1
  at most -1
limit stack 8388608
  at most -1
limit core 0
  at most -1
limit rss -1
  at most -1
limit nproc -1
  at most -1
limit nofile 1024
  at most 524288
limit memlock 8388608
  at most 8388608
limit as -1
  at most -1
limit locks -1
  at most -1
limit sigpending 65536
  at most 65536
limit msgqueue 819200
  at most 819200
limit nice 0
  at most 0
limit rtprio 0
  at most 0
limit rttime -1
  at most -1
blocked signals 0
ignored signals 0
capabilities 2818844155
and above 31 0
no new ones 0
filtered calls 0
length of the folder's name 1
a new folder -30
";

/// carrick has the capabilities of a container in one place, and a program finds the same under real Linux.
#[test]
fn carrick_gives_a_program_dockers_capabilities() {
    let found = |line: &str| {
        let its = SURROUNDINGS.lines().find_map(|one| one.strip_prefix(line));
        let its = its.expect("a line about capabilities");
        its.parse::<u32>().expect("32 of them")
    };
    let (low, high) = (found("capabilities "), found("and above 31 "));
    let ours = Capabilities::OF_A_CONTAINER.to_string();
    let dockers = format!("{high:08x}{low:08x}");
    assert_eq!(ours, dockers, "carrick's, and Docker's")
}
/// The runner is checked with a program whose answers we know, before any record rests on it.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs Linux")]
fn a_program_finds_what_carrick_would_give_it() {
    #[cfg(target_os = "linux")]
    {
        use carrick_ladder::{
            native::Linux,
            programs::{Case, TargetArch},
        };
        let arch = TargetArch::host().expect("supported Linux architecture");
        let linux = Linux::new(arch).expect("a container with our programs");
        let plain = Case::plain("surroundings");
        let run = linux.run_three_times(&plain).expect("it runs");
        assert_eq!(run.status, RecordStatus::Exited(0));
        let found = run.stdout.expect("text");
        assert!(
            found == SURROUNDINGS,
            "{}",
            first_diff_line(&found, SURROUNDINGS)
        );
        // What a case asks for arrives, and nothing else changes.
        let more = Case {
            args: &["one", "two"],
            env: &["A=1"],
            ..plain
        };
        let run = linux.run_three_times(&more).expect("it runs");
        let want = SURROUNDINGS
            .replace("arguments 1\n", "arguments 3\n")
            .replace("environment 0\n", "environment 1\n");
        let found = run.stdout.expect("text");
        assert!(found == want, "{}", first_diff_line(&found, &want));
    }
}

/// All that need a container and why, for whoever reads the log or runs this with `--nocapture`. Each stands once, and says why.
#[test]
fn who_needs_a_container_and_why() {
    use carrick_ladder::{directly, facts::Container};
    let list: Vec<_> = directly::who_needs_a_container().collect();
    let mut words = String::new();
    for (title, is_so) in [
        (
            "never without a container, because it could touch its machine",
            (|why| matches!(why, Container::Never(_))) as fn(Container) -> bool,
        ),
        ("says something else without one", |why| {
            matches!(why, Container::Otherwise(_))
        }),
        ("writes into its root folder", |why| {
            matches!(why, Container::WithARootToWrite(_))
        }),
        ("finds trees in memory beside its root", |why| {
            matches!(why, Container::WithMounts(..))
        }),
        ("may have only so many threads and processes", |why| {
            matches!(why, Container::WithAtMost(..))
        }),
        ("somebody else's program, in an image of theirs", |why| {
            matches!(why, Container::Official)
        }),
    ] {
        let its: Vec<_> = list.iter().filter(|(_, why)| is_so(*why)).collect();
        assert!(!its.is_empty(), "nobody: {title}");
        words += &format!("{title}: {}\n", its.len());
        for (name, why) in its {
            assert!(!why.why().is_empty(), "{name} has no reason");
            words += &format!("  {name}: {}\n", why.why())
        }
    }
    println!("{words}");
    let names: BTreeSet<_> = list.iter().map(|(name, _)| name).collect();
    assert_eq!(names.len(), list.len(), "one of them is there twice");
    assert_eq!(
        words.lines().count(),
        list.len() + 6,
        "one of them is in no part:\n{words}"
    );
}
/// Whoever takes a new record asks the program as a child without an `execve` too, because carrick is held to the record in that form.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs Linux")]
fn a_new_record_is_for_a_child_too() {
    #[cfg(target_os = "linux")]
    {
        use carrick_ladder::{native::Linux, programs::TargetArch};
        let arch = TargetArch::host().expect("supported Linux architecture");
        let linux = Linux::new(arch).expect("our programs");
        let ask = |name| {
            let case = recorded(arch)
                .find(|case| case.name == name)
                .expect("one of ours");
            let run = linux.run_in_a_container(&case).expect("it runs");
            linux.says_the_same_as_a_child(&case, &run)
        };
        ask("hello").expect("it says the same");
        let why = ask("pidnsroot").expect_err("as a child it has a parent that is process 1");
        assert!(why.in_words().contains("`otherwise_in_a_child`"), "{why:?}");
    }
}
/// The way without a container is checked like the other one, before any record rests on it.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs Linux")]
fn without_a_container_a_program_finds_the_same() {
    #[cfg(target_os = "linux")]
    {
        use carrick_ladder::{
            directly,
            native::{Linux, RunDigest},
            programs::{Case, TargetArch},
        };
        if !directly::is_possible() {
            return carrick_ladder::native::say_now(
                "NOT CHECKED: only GitHub's machines run a program without a container",
            );
        }
        const MOST: std::time::Duration = std::time::Duration::from_secs(60);
        let arch = TargetArch::host().expect("supported Linux architecture");
        let linux = Linux::new(arch).expect("our programs");
        let surroundings = Case::plain("surroundings");
        let run = linux
            .run_without_a_container(&surroundings, MOST)
            .expect("it runs");
        assert_eq!(run.status, RecordStatus::Exited(0));
        let found = run.stdout.expect("text");
        // It isn't process 1, and it is in the session of whoever has started it. A filter refuses it some signals.
        let is_a_number = |line: &str| {
            let others = ["pid ", "parent ", "group ", "session "];
            others.iter().any(|name| {
                line.strip_prefix(name)
                    .is_some_and(|number| number.parse::<u32>().is_ok())
            })
        };
        let without = |text: &str| {
            let lines = text.lines().filter(|line| !is_a_number(line));
            lines.map(|line| format!("{line}\n")).collect::<String>()
        };
        let want = without(SURROUNDINGS).replace("filtered calls 0\n", "filtered calls 2\n");
        let its = without(&found);
        assert!(its == want, "{}", first_diff_line(&its, &want));
        let number = |name: &str| {
            found
                .lines()
                .find_map(|line| line.strip_prefix(name))
                .expect("a line of it")
                .to_owned()
        };
        assert_ne!(number("pid "), "1");
        // Whoever has started it leads the session, and does nothing else.
        assert_eq!(number("parent "), number("session "));
        assert_eq!(number("parent "), number("group "));

        // Whoever could end the machine is refused, and the check of the list notices a wrong place on it.
        let named = |name| {
            *carrick_ladder::facts::cases()
                .map(|its| &its.case)
                .find(|case| case.name == name)
                .expect("one of ours")
        };
        let never = linux
            .run_without_a_container(&named("kills"), MOST)
            .expect_err("it signals process 1");
        assert!(
            never.to_string().contains("never runs without a container"),
            "{never}"
        );
        let never = linux
            .run_without_a_container(&named("copyup"), MOST)
            .expect_err("its root would be a folder of the machine");
        assert!(
            never.to_string().contains("never runs without a container"),
            "{never}"
        );
        let never = linux
            .run_without_a_container(&named("mount_edges"), MOST)
            .expect_err("its trees would be mounted in the machine");
        assert!(
            never.to_string().contains("never runs without a container"),
            "{never}"
        );
        let hello = named("hello");
        let run = linux.run(&hello, MOST).expect("it runs");
        linux
            .is_where_it_belongs(&hello, &run, true)
            .expect("it says the same in both");
        let other = RunDigest {
            status: RecordStatus::Exited(9),
            ..run
        };
        let why = linux
            .is_where_it_belongs(&hello, &other, true)
            .expect_err("a container gives another answer");
        assert!(why.in_words().contains("`Container::Never`"), "{why:?}");
        // As if a container had said what it says without one. As a child it asks whether its parent is process 1.
        let asks = named("pidnsroot").in_a_child();
        let run = linux.run_without_a_container(&asks, MOST).expect("it ends");
        let why = linux
            .is_where_it_belongs(&asks, &run, false)
            .expect_err("it is on the list for nothing");
        assert!(why.in_words().contains("without a container"), "{why:?}");
    }
}

/// Whoever runs without a container can't end anybody else, and ends itself with all that it has begun.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs Linux")]
fn without_a_container_a_run_stays_by_itself() {
    #[cfg(target_os = "linux")]
    {
        use carrick_ladder::{
            directly,
            native::Linux,
            programs::{Case, TargetArch},
        };
        use std::{io::ErrorKind, time::Duration};
        if !directly::is_possible() {
            return carrick_ladder::native::say_now(
                "NOT CHECKED: only GitHub's machines run a program without a container",
            );
        }
        let arch = TargetArch::host().expect("supported Linux architecture");
        let linux = Linux::new(arch).expect("our programs");
        let asks = |name, args, most| {
            let case = Case {
                name,
                args,
                ..Case::plain("asks")
            };
            linux.run_without_a_container(&case, Duration::from_millis(most))
        };
        // kill(2) with the signal 0 sends nothing, also if nobody refuses it: to number 1, and to everybody.
        let run = asks(
            "signals nobody",
            match arch {
                TargetArch::X86_64 => &["call:3e,1,0", "call:3e,ffffffffffffffff,0"],
                TargetArch::Aarch64 => &["call:81,1,0", "call:81,ffffffffffffffff,0"],
            },
            60_000,
        );
        let refused = format!("-{}\n", directly::REFUSED);
        assert_eq!(run.expect("it runs").stderr, Some(refused.repeat(2)));

        // A child of it sleeps for ever: ppoll without descriptors and without a limit. Whoever ends the run waits for its starter, which
        // clears up. With no time at all it is ended before it has begun, and then it never begins. And more than once, because the two
        // cleared up at the same time before.
        for most in [0, 0, 30, 2000, 2000] {
            let hangs = asks(
                "hangs directly",
                match arch {
                    TargetArch::X86_64 => &["child:1", "call:10f"],
                    TargetArch::Aarch64 => &["child:1", "call:49"],
                },
                most,
            );
            let why = hangs.expect_err("it never ends");
            assert_eq!(why.kind(), ErrorKind::TimedOut, "{why}");
        }
        // Linux removes no cgroup that has somebody in it: cgroups(7).
        let groups = std::fs::read_dir("/sys/fs/cgroup/carrick-ladder").expect("of all runs");
        let left: Vec<_> = groups
            .map(|group| group.expect("one of them").file_name())
            .filter(|name| name.to_string_lossy().ends_with("hangs directly"))
            .collect();
        assert!(left.is_empty(), "{left:?}");

        // 2 GB, and all of its pages at once.
        let takes = asks(
            "takes much",
            match arch {
                TargetArch::X86_64 => &["call:9,0,80000000,3,8022,ffffffffffffffff,0"],
                TargetArch::Aarch64 => &["call:de,0,80000000,3,8022,ffffffffffffffff,0"],
            },
            60_000,
        );
        let why = takes.expect_err("it has 1 GB").to_string();
        assert!(why.starts_with("takes much was killed: "), "{why}");
    }
}

/// The end of a run comes after its starter has made the cgroup, and before the program is in it. The kill finds nobody then. A move by
/// `cgroup.procs` is no fork, so neither the kill nor `pids.max` keeps the program out: cgroups(7). It still may not run.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs Linux")]
fn without_a_container_a_run_that_was_ended_never_begins() {
    #[cfg(target_os = "linux")]
    {
        use carrick_ladder::{
            directly::{self, ENDER, STARTER, Unpacked},
            folder::Folder,
            native::Linux,
            programs::TargetArch,
        };
        use std::{
            os::unix::net::{UnixListener, UnixStream},
            process::Stdio,
            sync::mpsc,
            thread,
            time::Duration,
        };
        if !directly::is_possible() {
            return carrick_ladder::native::say_now(
                "NOT CHECKED: only GitHub's machines run a program without a container",
            );
        }
        let arch = TargetArch::host().expect("supported Linux architecture");
        let linux = Linux::new(arch).expect("our programs");
        let mut unpacked = Unpacked::new(arch, |to| linux.export(to)).expect("its files");
        let holds = Folder::new("holds").expect("a folder");
        unpacked.holds(&holds);
        // Somebody who never gets there makes this red, and doesn't make it wait for ever.
        let place = |name: &str| {
            let listener = UnixListener::bind(holds.join(name)).expect("a socket");
            let (says, there) = mpsc::channel::<UnixStream>();
            thread::spawn(move || says.send(listener.accept().expect("it connects").0));
            move || {
                let there = there.recv_timeout(Duration::from_secs(60));
                there.expect("it gets there")
            }
        };
        let (starter, ender) = (place(STARTER), place(ENDER));

        let name = format!("carrick-ladder-{}-ended", std::process::id());
        let words = ["/hello".to_owned()];
        let mut starts = unpacked.starts(&name, None, &words).expect("a command");
        starts.stdin(Stdio::null());
        starts.stdout(Stdio::piped()).stderr(Stdio::piped());
        let run = starts.spawn().expect("it starts");
        let starter = starter();
        let run = thread::scope(|both| {
            let end = both.spawn(|| unpacked.end(&name));
            // It has killed whoever was in the cgroup, and that was nobody.
            drop(ender());
            drop(starter);
            let run = run.wait_with_output().expect("it ends");
            end.join().expect("no panic").expect("nobody is left");
            run
        });
        let why = String::from_utf8_lossy(&run.stderr);
        assert!(run.stdout.is_empty(), "the program ran: {run:?}");
        assert_eq!(run.status.code(), Some(directly::FAILED.into()), "{why}");
        assert!(why.contains("ended it before it began"), "{why}");
        let group = std::path::Path::new("/sys/fs/cgroup/carrick-ladder").join(&name);
        assert!(!group.exists(), "its cgroup is still there");
    }
}

/// `on-linux kill` opens a pidfd first, checks membership in the run's cgroup, and signals through the pidfd.
/// A process that has gone, or one outside the run's cgroup, is an error and nobody else is hit.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs Linux")]
fn without_a_container_kill_one_refuses_outside_or_gone() {
    #[cfg(target_os = "linux")]
    {
        use carrick_ladder::{
            directly::{self, Unpacked},
            native::Linux,
            programs::TargetArch,
        };
        use std::{
            io::{BufRead, BufReader},
            process::{Command, Stdio},
        };
        if !directly::is_possible() {
            return carrick_ladder::native::say_now(
                "NOT CHECKED: only GitHub's machines run a program without a container",
            );
        }
        let arch = TargetArch::host().expect("supported Linux architecture");
        let linux = Linux::new(arch).expect("our programs");
        let unpacked = Unpacked::new(arch, |to| linux.export(to)).expect("its files");
        let name = format!("carrick-ladder-{}-kill-one", std::process::id());
        // Keep a run alive in its cgroup while we ask. `asks` prints getpid to stderr, then sleeps forever in ppoll.
        let words: Vec<String> = match arch {
            TargetArch::X86_64 => ["/asks", "call:27", "call:10f"],
            TargetArch::Aarch64 => ["/asks", "call:ac", "call:49"],
        }
        .into_iter()
        .map(str::to_owned)
        .collect();
        let mut live = unpacked
            .starts(&name, None, &words)
            .expect("a command")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start asks");
        let mut line = String::new();
        let mut stderr = BufReader::new(live.stderr.take().expect("piped stderr"));
        let read = stderr.read_line(&mut line).expect("read first line");
        if read == 0 {
            let status = live.wait().expect("wait for asks");
            panic!("asks ended before printing ({status}): {line}");
        }
        // A separate child so that a mistake skipping the cgroup check never kills the test itself.
        let mut outsider = Command::new("sleep")
            .arg("60")
            .spawn()
            .expect("start sleep");
        let mut gone_child = Command::new("true").spawn().expect("start true");
        let gone = gone_child.id();
        assert!(gone_child.wait().expect("wait for true").success());
        let gone_res = unpacked.kill_one(&name, gone);
        let outside_res = unpacked.kill_one(&name, outsider.id());
        let outsider_alive = outsider.try_wait().expect("check outsider").is_none();
        let init_res = unpacked.kill_one(&name, 1);
        let _ = outsider.kill();
        let _ = outsider.wait();
        let _ = unpacked.end(&name);
        let _ = live.wait();
        gone_res.expect_err("a process that has gone is an error");
        let outside = outside_res.expect_err("a live process outside the run's cgroup is refused");
        assert!(
            outside.to_string().contains("is not in cgroup"),
            "unexpected error for outsider: {outside}"
        );
        assert!(
            outsider_alive,
            "outsider was killed despite not being in the cgroup"
        );
        init_res.expect_err("number 1 is always refused");
    }
}

/// Waits for it, and says how long CPUs were busy for it and for all that it has waited for: getrusage(2).
#[cfg(target_os = "linux")]
fn busy(child: std::process::Child) -> std::time::Duration {
    // SAFETY: zeros are a `rusage`.
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    let mut status = 0;
    // SAFETY: it writes to these two, and the child is ours. Nobody else waits for it.
    let ended = unsafe { libc::wait4(child.id() as i32, &mut status, 0, &mut usage) };
    assert_eq!((ended, status), (child.id() as i32, 0));
    [usage.ru_utime, usage.ru_stime]
        .map(|t| std::time::Duration::new(t.tv_sec as u64, t.tv_usec as u32 * 1000))
        .iter()
        .sum()
}
/// What one of our programs says on real Linux with these arguments: on this very machine if it may run here, and in Docker otherwise.
#[cfg(target_os = "linux")]
fn on_real_linux(
    spec: &'static carrick_ladder::programs::Spec,
    args: Vec<String>,
) -> (RecordStatus, String) {
    use carrick_ladder::{
        native::{Linux, RunDigest},
        programs::{Case, TargetArch, starts_here},
    };
    use std::sync::LazyLock;
    static IN_DOCKER: LazyLock<Linux> = LazyLock::new(|| {
        let arch = TargetArch::host().expect("supported Linux architecture");
        // It has the programs of later slices too, and most of the timed ones are of those.
        Linux::that_kills(arch).expect("our programs in Docker")
    });
    let arch = TargetArch::host().expect("supported Linux architecture");
    let run = match starts_here(spec, arch) {
        Ok(mut command) => {
            let output = command.args(args).output().expect("Linux runs it");
            let status = match output.status.code() {
                Some(code) => RecordStatus::Exited(code as u8),
                None => panic!("{}: {}", spec.name, output.status),
            };
            RunDigest::of(status, &output.stdout, &output.stderr)
        }
        Err(_) => {
            let args = args.into_iter().map(|arg| &*arg.leak());
            let case = Case {
                args: args.collect::<Vec<_>>().leak(),
                ..Case::plain(spec.name)
            };
            IN_DOCKER.run_in_a_container(&case).expect("Docker runs it")
        }
    };
    (run.status, run.stdout.expect("text"))
}
/// `against-docker` believes it. So here it says how a program ended, how much it wrote, how long all of that took,
/// and how long CPUs were busy for it.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs Linux")]
fn times_says_what_a_program_did() {
    #[cfg(target_os = "linux")]
    {
        use carrick_ladder::{
            cpus::{CpuNumber, Known, SideCpus},
            programs::{self, TIMES, TargetArch, starts_here},
            times::InDocker,
        };
        use std::{
            io::{Read as _, Write as _},
            path::Path,
            process::{Output, Stdio},
            thread,
            time::{Duration, Instant},
        };

        let arch = TargetArch::host().expect("supported Linux architecture");
        // It asks how long its own children were busy, and Docker's are somebody else's.
        if let Err(why) = starts_here(&TIMES, arch) {
            return why.says_so("what `times` says of a program");
        }
        // Nobody is tied here. It only has to find two that Linux counts for.
        let two = SideCpus {
            numbers: [0, 1].map(CpuNumber).into(),
            known: Known::ShareNothing,
        };
        let time = |starts: u64, program: &Path| {
            let mut times = starts_here(&TIMES, arch).expect("it may run here");
            times.arg(starts.to_string()).arg(program);
            times
        };
        let read = |ran: Output| {
            assert!(ran.status.success(), "{ran:?}");
            let words = String::from_utf8(ran.stdout).expect("text");
            let run = InDocker::read(&words, &two);
            run.unwrap_or_else(|| panic!("it says {words:?}")).run
        };
        // `forks` wants a number, and says it. Without one it ends with 2, and with a word that it doesn't know.
        let said = "children that came and went: 3\n".len() as u64;
        for (starts, program, args, status, bytes) in [
            (1, "hello", &[][..], RecordStatus::Exited(7), 19),
            // The first one that doesn't end well is the last.
            (3, "hello", &[], RecordStatus::Exited(7), 19),
            (1, "fault", &[], RecordStatus::Signalled(11), 0),
            (1, "forks", &["3"], RecordStatus::Exited(0), said),
            (4, "forks", &["3"], RecordStatus::Exited(0), 4 * said),
            (1, "forks", &[], RecordStatus::Exited(2), 0),
            (1, "forks", &["3", "1", "often"], RecordStatus::Exited(2), 0),
        ] {
            let its = starts_here(programs::named(program), arch).expect("it may run here");
            let program = Path::new(its.get_program());
            let ran = time(starts, program).args(args).output();
            let run = read(ran.expect("Linux runs it"));
            assert_eq!((run.status, run.bytes), (status, bytes), "{program:?}");
        }
        let nothing = time(1, Path::new("/no/such/program")).output();
        let status = read(nothing.expect("Linux runs it")).status;
        assert_eq!(status, RecordStatus::Exited(127));

        // `cat` ends when we want it to. So here we know what the time can't be less than, nor more.
        let start = Instant::now();
        let mut cat = time(1, Path::new("/bin/cat"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("Linux runs it");
        let mut to_cat = cat.stdin.take().expect("its input");
        // So much that starting `times` takes no time beside it.
        let all = vec![b'x'; 256 << 20];
        // The first part is more than a pipe holds. Once it is written, `cat` runs, and has read some.
        let (first, rest) = all.split_at(1 << 20);
        to_cat.write_all(first).expect("it reads");
        let runs = Instant::now();
        to_cat.write_all(rest).expect("it reads");
        #[expect(
            clippy::disallowed_methods,
            reason = "nobody waits: it makes the time long"
        )]
        thread::sleep(Duration::from_millis(100));
        let least = runs.elapsed();
        drop(to_cat);
        let mut words = String::new();
        let output = cat.stdout.as_mut().expect("its output");
        output.read_to_string(&mut words).expect("text");
        let run = InDocker::read(&words, &two);
        let run = run.unwrap_or_else(|| panic!("it says {words:?}")).run;
        let busy = busy(cat);
        let most = start.elapsed();
        assert_eq!(run.status, RecordStatus::Exited(0));
        assert_eq!(run.bytes, all.len() as u64);
        assert!(
            (least..=most).contains(&run.took),
            "{run:?} isn't {least:?} to {most:?}"
        );
        assert!(
            (busy / 2..=busy).contains(&run.cpu),
            "{run:?}, and Linux says {busy:?} for all of `times`"
        );
    }
}

/// Each program that `against-docker` times with memory in use really writes to all of that, forks as often as it is told, and does
/// what it should with that memory in each round. It counts that itself. Here it does so on real Linux, with fewer rounds.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs Linux")]
fn each_timed_fork_has_its_memory() {
    #[cfg(target_os = "linux")]
    {
        use carrick_ladder::programs::{self, Rounds, TIMED, forks_says};

        let mut ran = 0;
        for timed in TIMED {
            let Some(memory) = timed.memory else {
                continue;
            };
            let name = timed.name;
            let few = programs::Timed {
                rounds: Some(Rounds(5)),
                ..*timed
            };
            let first = format!("the first touch of {name}");
            let touch = timed.first_touch().map(|touch| (first.as_str(), touch, 0));
            for (what, timed, rounds) in [(name, few, 5)].into_iter().chain(touch) {
                let ours = timed.ours().expect("only ours have memory");
                let (status, said) = on_real_linux(ours, timed.args());
                assert_eq!(status, RecordStatus::Exited(0), "{what}");
                assert_eq!(said, forks_says(rounds, memory), "not what {what} asks for");
            }
            ran += 1
        }
        assert_eq!(ran, 6, "the timed programs with memory in use");
    }
}

/// The same for what it only measures, with threads too. So whoever has the first thread on carrick can measure at once.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs Linux")]
fn each_measured_program_does_its_share() {
    #[cfg(target_os = "linux")]
    {
        use carrick_ladder::programs::{self, MEASURED, Rounds};

        for timed in MEASURED {
            let name = timed.name;
            let spec = timed.ours().expect("only ours are measured");
            let once = Rounds(1);
            let few = programs::Timed {
                rounds: Some(once),
                ..*timed
            };
            let (status, said) = on_real_linux(spec, few.args());
            assert_eq!(status, RecordStatus::Exited(0), "{name}: {said}");
            let want = match (timed.touches, timed.pairs) {
                (Some(touches), None) => touches.says(once),
                (None, Some(pairs)) => programs::pairs_says(once, pairs),
                _ => panic!("{name} is not a known measured program"),
            };
            assert_eq!(said, want, "not what {name} asks for");
        }
    }
}

/// The same for our own program in `TIMED_EIGHT` (`bytes-8-alone`). The Alpine shell lines need Alpine's `/etc/alpine-release` and run in `children::each_eight_cpu_program_runs`.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs Linux")]
fn each_eight_cpu_program_does_its_share() {
    #[cfg(target_os = "linux")]
    {
        use carrick_ladder::programs::{self, Rounds, TIMED_EIGHT};

        let mut ran = 0;
        for timed in TIMED_EIGHT {
            let Some(spec) = timed.ours() else {
                continue;
            };
            let once = Rounds(1);
            let few = programs::Timed {
                rounds: Some(once),
                ..*timed
            };
            let (status, said) = on_real_linux(spec, few.args());
            assert_eq!(status, RecordStatus::Exited(0), "{}: {said}", timed.name);
            let alone = timed.alone.expect("bytes_alone");
            assert_eq!(
                said,
                programs::bytes_alone_says(once, alone),
                "not what {} asks for",
                timed.name
            );
            ran += 1;
        }
        assert_eq!(ran, 1, "our own 8-CPU program");
    }
}

/// Those whose threads want the same thing write what we expect of them, on real Linux. `trees` lies in an archive, so what Linux says
/// of it comes from its record: `children.rs`.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs Linux")]
fn each_timed_thread_does_its_share() {
    #[cfg(target_os = "linux")]
    {
        use carrick_ladder::programs::{InTheWay, Rounds, TIMED, Timed};

        let once = Rounds(1);
        let mut ran = Vec::new();
        for timed in TIMED {
            let Some(threads @ InTheWay::AtOneLock { .. }) = timed.threads else {
                continue;
            };
            let few = Timed {
                rounds: Some(once),
                ..*timed
            };
            let ours = timed.ours().expect("it's one of ours");
            let (status, said) = on_real_linux(ours, few.args());
            assert_eq!(status, RecordStatus::Exited(0), "{}: {said}", timed.name);
            assert_eq!(said, threads.says(once), "not what {} asks for", timed.name);
            ran.push(timed.name)
        }
        assert_eq!(ran, ["contended", "contended-long"]);
    }
}
/// How `against-docker` runs this line, with three rounds: what it ends with, and what it writes. The shell and its programs are this
/// host's.
fn three_rounds(line: &'static str) -> (Option<i32>, String) {
    use carrick_ladder::{
        images::Official,
        programs::{Finds, Limit, Rounds, Runs, Starts, Timed},
    };
    let words = Timed {
        name: "three-rounds",
        runs: Runs::Line(Official::Debian, line),
        rounds: Some(Rounds(3)),
        memory: None,
        takes: 0,
        touches: None,
        pairs: None,
        alone: None,
        beside: None,
        threads: None,
        events: None,
        files: None,
        tree: None,
        starts: Starts(1),
        finds: Finds::OnlyItsOwn,
        limit: Limit::TWO,
    }
    .words();
    let (path, args) = words.split_first().expect("a program");
    let output = std::process::Command::new(path).args(args).output();
    let output = output.expect("this host has a shell");
    let said = String::from_utf8(output.stdout).expect("text");
    (output.status.code(), said)
}
/// A line that fails ends the shell with it. Else one that no side can run would be as fast on carrick as in Docker.
#[test]
fn a_timed_line_that_fails_ends_the_shell() {
    let said = three_rounds("echo once; false");
    assert_eq!(said, (Some(1), "once\n".to_owned()), "a line that fails");
}
/// The lines that `against-docker` times run as often as they are told.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs Linux")]
fn a_timed_line_does_all_its_rounds() {
    use carrick_ladder::programs::{Finds, Runs, TIMED, Timed};
    let mut lines = 0;
    // This host has no `/lines`. `closing::each_timed_line_runs` has that one.
    let here = |timed: &&Timed| timed.finds == Finds::OnlyItsOwn;
    for timed in TIMED.iter().filter(here) {
        let Runs::Line(_, line) = timed.runs else {
            continue;
        };
        let once = if timed.name.ends_with("-pipeline") {
            "1000\n999\n998\n"
        } else {
            ""
        };
        let right = format!("{}3 rounds\n", once.repeat(3));
        assert_eq!(three_rounds(line), (Some(0), right), "{}", timed.name);
        lines += 1;
    }
    assert_eq!(lines, 3, "the timed lines");
}

/// Debian's `sort` in Docker says the same digest as our own sort. So does carrick: `closing::four_million_lines_are_sorted`.
/// No mistake: it asks real Linux about a digest that `ALineIsForgotten` is about.
#[test]
#[ignore = "it may ask a registry on the internet"]
fn linux_puts_the_lines_in_this_order() {
    use carrick_ladder::{
        images::Official,
        lines,
        native::Linux,
        programs::{Finds, TargetArch},
    };
    let arch = TargetArch::host().expect("one of our two CPUs");
    let image = Linux::to_time(arch, Some(Official::Debian), Finds::TheLines, &[]);
    let image = image.unwrap_or_else(|why| panic!("{why}"));
    let line = format!("sort --parallel=4 -S 600M /{} | sha256sum", lines::PATH);
    let mut docker = std::process::Command::new("docker");
    let run = [
        "run",
        "--rm",
        "--network=none",
        image.image(),
        "sh",
        "-c",
        &line,
    ];
    let output = docker.args(run).output().expect("Docker");
    assert!(output.status.success(), "{output:?}");
    let said = String::from_utf8(output.stdout).expect("text");
    assert_eq!(said, lines::said_in_order(), "what Linux says")
}

#[test]
fn a_record_for_another_program_is_refused() {
    use carrick_ladder::native::RunDigest;

    let real = b"program-a-bytes";
    let other = b"program-b-bytes";
    let record = NativeRecord {
        program: "hello".to_owned(),
        arch: "aarch64".to_owned(),
        program_sha256: sha256_hex(real),
        args: Vec::new(),
        env: Vec::new(),
        brings: BTreeMap::new(),
        input: Input::Nothing,
        kernel: "6.8.0".to_owned(),
        taken: None,
        status: RecordStatus::Exited(7),
        stdout_bytes: 0,
        stdout_sha256: sha256_hex(b""),
        stdout: Some(String::new()),
        stderr_bytes: 0,
        stderr_sha256: sha256_hex(b""),
        stderr: Some(String::new()),
        refused: None,
    };
    let json = serde_json::to_string(&record).expect("serialize");

    // Matching program succeeds.
    assert_eq!(
        parse_and_verify_program(&json, "hello", "aarch64", real).expect("matching record"),
        record
    );

    // A different kernel version is noted but does not fail when answers match.
    let run = RunDigest {
        status: RecordStatus::Exited(7),
        stdout_bytes: 0,
        stdout_sha256: sha256_hex(b""),
        stdout: Some(String::new()),
        stderr_bytes: 0,
        stderr_sha256: sha256_hex(b""),
        stderr: Some(String::new()),
    };
    assert!(compare_run(&record, "7.0.0-1020-azure", &run).is_ok());

    // Another answer is refused, and the error names its line.
    let long = "one\ntwo\nthree\n";
    let more = RunDigest::of(RecordStatus::Exited(7), long.as_bytes(), b"");
    let less = NativeRecord {
        stdout_bytes: 12,
        stdout_sha256: sha256_hex(b"one\n2\nthree\n"),
        stdout: Some("one\n2\nthree\n".to_owned()),
        ..record.clone()
    };
    let why = compare_run(&less, "6.8.0", &more).expect_err("its second line is another");
    let why = format!("{why:?}");
    assert!(why.contains("stdout: line 2: want"), "{why}");
    // A program that can't go on ends with 1, and says why in its last lines (#5118).
    let stops = "one\nthis program can't go on. It has come to line 9\n  a call that it needs has answered -11\n";
    let stopped = RunDigest::of(RecordStatus::Exited(1), stops.as_bytes(), b"");
    let why = compare_run(&less, "6.8.0", &stopped).expect_err("it has stopped");
    let why = format!("{why:?}");
    assert!(why.contains("status expected Exited(7), got Exited(1)"));
    assert!(
        why.contains("line 9") && why.contains("has answered -11"),
        "nobody knows why it has stopped: {why}"
    );

    // Inline text that disagrees with its own digest is refused on load.
    let mut bad_text = record.clone();
    bad_text.stdout = Some("tampered".to_owned());
    let bad_text_json = serde_json::to_string(&bad_text).expect("serialize");
    assert!(matches!(
        parse_and_verify_program(&bad_text_json, "hello", "aarch64", real),
        Err(RecordError::OutputMismatch { .. })
    ));

    // Different program bytes are refused.
    assert!(matches!(
        parse_and_verify_program(&json, "hello", "aarch64", other),
        Err(RecordError::ProgramMismatch { expected, found })
            if expected == sha256_hex(real) && found == sha256_hex(other)
    ));

    // Different program name is refused.
    assert!(matches!(
        parse_and_verify_program(&json, "edges", "aarch64", real),
        Err(RecordError::ProgramNameMismatch { .. })
    ));

    // Different arch is refused.
    assert!(matches!(
        parse_and_verify_program(&json, "hello", "x86_64", real),
        Err(RecordError::ArchMismatch { .. })
    ));

    // Corrupted JSON is refused.
    assert!(matches!(
        parse_and_verify_program("{not json", "hello", "aarch64", real),
        Err(RecordError::Json(_))
    ));
}

/// Without a record, somebody has to ask Linux. A record that is wrong is a mistake, and asking again would only hide it.
#[test]
fn a_missing_record_isnt_a_wrong_one() {
    use carrick_ladder::{
        native::{record_in, record_of, record_path},
        programs::{Case, TargetArch},
    };
    let arch = TargetArch::Aarch64;
    let case = Case::plain("wait4");
    let json = std::fs::read_to_string(record_path(case.name, arch)).expect("its record");
    let nowhere = Case {
        name: "nowhere",
        ..case
    };
    let gap = record_of(&nowhere, arch).expect_err("there is none");
    assert!(gap.is_a_gap(), "{gap:?}");
    // Most tests only say this much.
    assert!(
        format!("{gap:?}").contains("scripts/ask-linux.sh wait4"),
        "{gap:?}"
    );
    let other = json.replacen("\"program_sha256\": \"", "\"program_sha256\": \"0", 1);
    let gap = record_in(&other, &case, arch).expect_err("it was another program");
    assert!(gap.is_a_gap(), "{gap:?}");
    for (what, instead) in [
        ("{", ""),
        ("\"stdout_bytes\": ", "\"stdout_bytes\": 1"),
        ("aarch64", "x86_64"),
    ] {
        let wrong = json.replacen(what, instead, 1);
        assert_ne!(wrong, json, "{what:?}");
        let why = record_in(&wrong, &case, arch).expect_err("it is damaged");
        assert!(
            !why.is_a_gap(),
            "this record is wrong, and not missing: {why:?}"
        );
    }
}

/// Every case has the arguments, the environment, the second program and the input that its record was taken with.
#[test]
fn a_record_of_another_case_is_refused() {
    use carrick_ladder::{
        native::record_of,
        programs::{Case, TargetArch, slice_2},
    };
    for arch in TargetArch::ALL {
        let case = |name| *slice_2(arch).find(|case| case.name == name).expect(name);
        let first = case("first_child-child");
        let second = case("first_program");
        for right in [first, second] {
            assert!(record_of(&right, arch).is_ok(), "{}", right.name);
        }
        for wrong in [
            Case { args: &[], ..first },
            Case {
                env: &["A=1"],
                ..first
            },
            Case {
                brings: &[],
                ..second
            },
            Case {
                brings: &["hello"],
                ..second
            },
            Case {
                input: Input::Counted(0),
                ..second
            },
        ] {
            let refused = record_of(&wrong, arch);
            assert!(
                matches!(refused, Err(RecordError::CaseMismatch { .. })),
                "{wrong:?}: {refused:?}"
            );
        }
    }
}

/// It asks for `ppoll` without descriptors and without a limit, which only a signal ends: poll(2).
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs Linux")]
fn a_program_that_hangs_is_stopped() {
    #[cfg(target_os = "linux")]
    {
        use carrick_ladder::{
            native::Linux,
            programs::{Case, TargetArch},
        };
        use std::{io::ErrorKind, process::Command, time::Duration};

        let arch = TargetArch::host().expect("supported Linux architecture");
        let linux = Linux::new(arch).expect("a container with our programs");
        // A name of its own, because a container is called after its case. Another test runs `asks` at the same time.
        let hangs = Case {
            name: "hangs",
            args: match arch {
                TargetArch::X86_64 => &["call:10f"],
                TargetArch::Aarch64 => &["call:49"],
            },
            ..Case::plain("asks")
        };
        let why = linux
            .run(&hangs, Duration::from_secs(2))
            .expect_err("it never ends");
        assert_eq!(why.kind(), ErrorKind::TimedOut, "{why}");
        assert!(why.to_string().contains("exit"), "{why}");
        let its = format!("name=^carrick-ladder-{}-[0-9]+-hangs$", std::process::id());
        let mut left = Command::new("docker");
        left.args(["ps", "--all", "--quiet", "--filter", &its]);
        let left = left.output().expect("docker ps");
        assert!(left.status.success() && left.stdout.is_empty(), "{left:?}");
    }
}

/// It asks for 2 GB, and for all of its pages at once. The machine has more, and goes on.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs Linux")]
fn no_program_takes_all_the_memory() {
    #[cfg(target_os = "linux")]
    {
        use carrick_ladder::{
            native::{Linux, RecordStatus},
            programs::{Case, TargetArch},
        };
        use std::time::Duration;

        let arch = TargetArch::host().expect("supported Linux architecture");
        let linux = Linux::new(arch).expect("a container with our programs");
        // mmap(2): it may read and write them, and MAP_PRIVATE, MAP_ANONYMOUS and MAP_POPULATE.
        let takes = Case {
            args: match arch {
                TargetArch::X86_64 => &["call:9,0,80000000,3,8022,ffffffffffffffff,0"],
                TargetArch::Aarch64 => &["call:de,0,80000000,3,8022,ffffffffffffffff,0"],
            },
            ..Case::plain("asks")
        };
        let why = match linux.run(&takes, Duration::from_secs(60)) {
            Ok(run) if run.status == RecordStatus::Exited(0) => panic!("it got them all: {run:?}"),
            Ok(run) => panic!("it ended in another way: {run:?}"),
            Err(why) => why.to_string(),
        };
        assert!(why.starts_with("asks was killed: "), "{why}");
    }
}

/// With the limit for core dumps that our containers have. Nobody can write to a container's files, so this is outside of one. The
/// kernel is the same, and `core_pattern` belongs to the kernel.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs Linux")]
fn a_crash_leaves_nothing() {
    #[cfg(target_os = "linux")]
    {
        use carrick_ladder::{crash, folder::Folder};
        use std::{fs, os::unix::process::ExitStatusExt, process::Command};

        let pattern = fs::read_to_string("/proc/sys/kernel/core_pattern").expect("core(5)");
        if pattern.starts_with('|') {
            let stops_it = crash::STOPS_IT;
            return eprintln!("each crash starts a program here. This ends it: {stops_it}");
        }
        let folder = Folder::new("crash").expect("a folder");
        let mut crashes = Command::new("sh");
        crashes.args(["-c", "ulimit -S -c 0; kill -s SEGV $$"]);
        let ended = crashes.current_dir(&*folder).status().expect("a shell");
        assert_eq!(ended.signal(), Some(11), "{ended}");
        assert!(!ended.core_dumped(), "{ended}");
        let left = fs::read_dir(&*folder).expect("the folder").count();
        assert_eq!(left, 0, "a crash has left a file");
    }
}

/// `(line, 4-level (2^47), 5-level (2^56, DERIVED))`.
///
/// DERIVED: the 5-level column is derived from run 51201729112 and `docs.kernel.org` and has not
/// yet been confirmed in full on a real 5-level host.
const X86_LIMITS: &[(&str, i64, i64)] = &[
    ("top47_zero", 0, 0),
    ("top47_one", -14, -14),
    ("top47_plus1_zero", -14, 0),
    ("last47_zero", -14, 0),
    ("last47_one", -14, -14),
    ("bit47_zero", -14, 0),
    ("bit47_one", -14, -14),
    ("bit48_zero", -14, 0),
    ("bit48_one", -14, -14),
    ("bit49_zero", -14, 0),
    ("bit49_one", -14, -14),
    ("top56_zero", -14, 0),
    ("top56_plus1_zero", -14, -14),
    ("len_cross47", -14, 8192),
    ("len_cross48", -14, 8192),
];

fn expected_x86_limits(five_level: bool) -> String {
    let mut out = String::new();
    for &(name, four, five) in X86_LIMITS {
        let want = if five_level { five } else { four };
        out.push_str(&format!("{name} {want}\n"));
    }
    out
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn cpu_model_name() -> String {
    std::fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|s| {
            s.lines().find_map(|line| {
                let (k, v) = line.split_once(':')?;
                (k.trim() == "model name").then(|| v.trim().to_owned())
            })
        })
        .unwrap_or_else(|| "unknown".to_owned())
}

/// Asks the kernel directly whether user space extends past `2^47` by attempting a non-replacing
/// `PROT_NONE` mapping at `1 << 48`.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn probe_five_level_paging(kernel: &str) -> bool {
    const SYS_MMAP: u64 = 9;
    const SYS_MUNMAP: u64 = 11;
    const PROBE_ADDR: u64 = 1 << 48;
    const PAGE_SIZE: u64 = 4096;
    const PROT_NONE: u64 = 0;
    const MAP_PRIVATE: u64 = 0x02;
    const MAP_ANONYMOUS: u64 = 0x20;
    const MAP_FIXED_NOREPLACE: u64 = 0x10_0000;
    const ENOMEM: i32 = 12;
    const EEXIST: i32 = 17;

    let ret: isize;
    // SAFETY: `MAP_FIXED_NOREPLACE` cannot replace any existing mapping and `PROT_NONE` touches no memory.
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") SYS_MMAP => ret,
            in("rdi") PROBE_ADDR,
            in("rsi") PAGE_SIZE,
            in("rdx") PROT_NONE,
            in("r10") MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
            in("r8") u64::MAX,
            in("r9") 0u64,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    if (-4095..=-1).contains(&ret) {
        return match (-ret) as i32 {
            ENOMEM => false,
            EEXIST => true,
            other => panic!(
                "unexpected errno {other} from mmap(1<<48, MAP_FIXED_NOREPLACE); cpu={}; kernel={kernel}",
                cpu_model_name()
            ),
        };
    }
    assert_eq!(
        ret as u64, PROBE_ADDR,
        "MAP_FIXED_NOREPLACE returned unexpected address {ret:#x}"
    );
    let unmap_ret: isize;
    // SAFETY: unmaps the single PROT_NONE page created immediately above.
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") SYS_MUNMAP => unmap_ret,
            in("rdi") PROBE_ADDR,
            in("rsi") PAGE_SIZE,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    assert_eq!(unmap_ret, 0, "munmap(1<<48, 4096) failed: {unmap_ret}");
    true
}

#[test]
fn x86_limits_table_distinguishes_both_paging_kinds() {
    let four = expected_x86_limits(false);
    let five = expected_x86_limits(true);
    assert!(four.contains("last47_zero -14\n"), "{four}");
    assert!(four.contains("top56_zero -14\n"), "{four}");
    assert!(four.contains("len_cross47 -14\n"), "{four}");
    assert!(five.contains("last47_zero 0\n"), "{five}");
    assert!(five.contains("top56_zero 0\n"), "{five}");
    assert!(five.contains("len_cross47 8192\n"), "{five}");
    let diff = first_diff_line(&four, &five);
    assert!(diff.contains("top47_plus1_zero"), "{diff}");
}

/// `refuses` leaves nothing behind that a program could see: no child, no open file, no process number used, no other group, and no
/// signal that waits. These ask for all of that, and say the same whether each of their calls is heard or `refuses` isn't there.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs Linux")]
fn who_is_heard_says_the_same() {
    #[cfg(target_os = "linux")]
    {
        use carrick_ladder::{
            native::Linux,
            programs::{Case, SURROUNDINGS, TargetArch},
        };
        let arch = TargetArch::host().expect("supported Linux architecture");
        let linux = Linux::new(arch).expect("a container with our programs");
        let names = [
            SURROUNDINGS.name,
            "descriptors",
            "groups",
            "wait4",
            "regroup",
        ];
        // This one has an input, and whoever listens has to bring it.
        let with_an_input = recorded(arch).find(|case| case.name == "reads_input");
        let with_an_input = with_an_input.expect("it is recorded");
        for case in names.map(Case::plain).into_iter().chain([with_an_input]) {
            let name = case.name;
            let plain = linux
                .run(&case, std::time::Duration::from_secs(60))
                .expect("it runs");
            let (run, heard) = linux.run_heard(&case).expect("somebody hears it");
            assert_eq!(run.status, plain.status, "{name}");
            // `/proc` says what a filter is: there is one, of the kind 2, and nobody gets new rights with it: proc(5). Nothing else may
            // differ.
            let plain = plain.stdout.expect("it's short");
            let filtered = plain
                .replace("\nno new ones 0\n", "\nno new ones 1\n")
                .replace("\nfiltered calls 0\n", "\nfiltered calls 2\n");
            assert_eq!(filtered != plain, name == SURROUNDINGS.name, "{name}");
            assert_eq!(run.stdout, Some(filtered), "{name}");
            assert!(!heard.late && !heard.calls.is_empty(), "{name}: {heard:?}");
        }
    }
}

/// `refuses` calls `sendmsg` itself, and its filter lets that through. It mustn't do so for the program.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs Linux")]
fn a_programs_own_sendmsg_is_refused() {
    #[cfg(target_os = "linux")]
    {
        use carrick_ladder::{
            native::{Linux, linux_kernel_release, record_from_run},
            programs::{Case, SENDS, TargetArch},
        };
        let arch = TargetArch::host().expect("supported Linux architecture");
        let kernel = linux_kernel_release().expect("read kernel release");
        let linux = Linux::new(arch).expect("a container with our programs");
        let case = Case::plain(SENDS.name);
        let run = linux
            .run(&case, std::time::Duration::from_secs(60))
            .expect("it runs");
        assert_eq!(run.stdout.as_deref(), Some("sendmsg answers -88\n"));
        let record = record_from_run(&case, arch, kernel, &run).expect("it is committed");
        let refused = linux
            .refuse_each(&case, arch, &record)
            .expect("each run ends");
        let sendmsg = match arch {
            TargetArch::X86_64 => 46,
            TargetArch::Aarch64 => 211,
        };
        assert!(refused.noticed.contains(&sendmsg), "{refused:?}");
    }
}

/// Whoever listens can refuse one call, and knows whether anybody made it. `sends` calls `sendmsg` and never `wait4`.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs Linux")]
fn who_listens_can_refuse_a_call() {
    #[cfg(target_os = "linux")]
    {
        use carrick_ladder::{
            listen::Does,
            native::Linux,
            programs::{Case, SENDS, TargetArch},
        };
        let arch = TargetArch::host().expect("supported Linux architecture");
        let linux = Linux::new(arch).expect("a container with our programs");
        let [sendmsg, wait4] = match arch {
            TargetArch::X86_64 => [46, 61],
            TargetArch::Aarch64 => [211, 260],
        };
        let without = |call| {
            let most = std::time::Duration::from_secs(60);
            let case = Case::plain(SENDS.name);
            let (run, heard) = linux
                .run_but(&case, Does::Without(call), most)
                .expect("it ends");
            (run.stdout.expect("it's short"), heard.hit.is_some())
        };
        let refused = ("sendmsg answers -38\n".to_owned(), true);
        assert_eq!(without(sendmsg), refused, "it was refused");
        let never_came = ("sendmsg answers -88\n".to_owned(), false);
        assert_eq!(without(wait4), never_came);
    }
}

/// Whoever listens can say to one call that there is no memory, or kill a child before one of its calls. `kill` clones more than once
/// and ends with 1 if it can't make a child; `users` waits for its child without signalling it, and says how that child has ended.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs Linux")]
fn who_listens_can_take_something_away() {
    #[cfg(target_os = "linux")]
    {
        use carrick_ladder::{
            listen::Does,
            native::{Linux, RecordStatus::Exited},
            programs::{Case, TargetArch},
        };
        let arch = TargetArch::host().expect("supported Linux architecture");
        let linux = Linux::that_kills(arch).expect("a container with our programs");
        let runs_of = |name, does| {
            let most = std::time::Duration::from_secs(60);
            let ran = linux.run_but(&Case::plain(name), does, most);
            ran.expect("it ends")
        };
        // `users` waits for its child without signalling it, so the child cannot die before `/kills_one` reaches it (#5205).
        let runs = |does| runs_of("users", does);
        let clone = match arch {
            TargetArch::X86_64 => 56,
            TargetArch::Aarch64 => 220,
        };
        let (plain, whole) = runs(Does::Kills { time: 0 });
        assert_eq!((plain.status, whole.hit), (Exited(0), None));
        assert!(whole.of_others > 0, "{whole:?}");
        let (_, forks) = runs_of("kill", Does::Kills { time: 0 });
        let often = forks.calls[&clone];
        assert!(often > 1, "the last time isn't the first");
        for time in [1, often] {
            let (run, heard) = runs_of("kill", Does::NoMemory { call: clone, time });
            assert_eq!(heard.hit, Some(clone), "it had no memory");
            assert_eq!(run.status, Exited(1));
            assert!(heard.calls[&clone] <= often, "{heard:?}");
        }
        let (run, heard) = runs(Does::Kills { time: 1 });
        assert!(heard.hit.is_some(), "it was killed: {heard:?}");
        assert_ne!(run, plain, "it says how that child has ended");
        // Nobody makes so many calls, so nothing happens.
        let time = whole.of_others + 1000;
        let (run, heard) = runs(Does::Kills { time });
        assert_eq!((run, heard.hit), (plain, None));
        // Also try one case that stays in a container on GitHub, so `docker exec /kills_one` stays exercised.
        let container_case = Case::plain("subshell");
        assert!(
            carrick_ladder::directly::needs_a_container(&container_case).is_some(),
            "subshell must stay in a container to exercise docker exec /kills_one"
        );
        let (_, heard) = linux
            .run_but(
                &container_case,
                Does::Kills { time: 1 },
                std::time::Duration::from_secs(60),
            )
            .expect("it ends");
        assert!(
            heard.hit.is_some(),
            "child in container was killed: {heard:?}"
        );
    }
}

/// A child of `subshell` is killed, and `subshell` ends when it hears of it. So its container ends too, and with it `/kills_one`, if that
/// is still there. On a busy machine it was, and then nobody seemed to be killed (#5205). Here it always is too late.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs Linux")]
fn a_container_may_end_before_whoever_kills_says_so() {
    #[cfg(target_os = "linux")]
    {
        use carrick_ladder::{
            directly,
            listen::Does,
            native::{Linux, RecordStatus::Exited},
            programs::{Case, TargetArch},
        };
        let arch = TargetArch::host().expect("supported Linux architecture");
        let linux = Linux::that_kills(arch).expect("a container with our programs");
        let linux = linux.says_it_late();
        let case = Case::plain("subshell");
        assert!(directly::needs_a_container(&case).is_some());
        let most = std::time::Duration::from_secs(60);
        // It has no other call to make after this one but `exit_group`, and nobody listens to that.
        let heard = match arch {
            TargetArch::X86_64 => 61,
            TargetArch::Aarch64 => 260,
        };
        let ran = linux.run_but(&case, Does::KillsOnce { time: 1, heard }, most);
        let (run, heard) = ran.expect("it ends");
        assert_eq!(run.status, Exited(1), "it ends without its child");
        assert!(heard.hit.is_some(), "it was killed: {heard:?}");
    }
}

/// `edges` tries four numbers that no call has, and `write`. Linux refuses the four itself, so they say nothing about the program.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs Linux")]
fn numbers_without_a_call_arent_heard() {
    #[cfg(target_os = "linux")]
    {
        use carrick_ladder::{
            native::Linux,
            programs::{Case, TargetArch},
        };
        let arch = TargetArch::host().expect("supported Linux architecture");
        let linux = Linux::new(arch).expect("a container with our programs");
        let (_, heard) = linux
            .run_heard(&Case::plain("edges"))
            .expect("somebody hears it");
        let write = match arch {
            TargetArch::X86_64 => 1,
            TargetArch::Aarch64 => 64,
        };
        assert!(heard.calls.keys().eq([&write]), "{heard:?}");
    }
}

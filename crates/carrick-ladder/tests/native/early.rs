//! The programs of slices that haven't begun. **Nothing here says that carrick runs them.** These tests only keep what
//! real Linux says to each: `src/early.rs`.

use carrick_ladder::{
    early::{self, SLICES},
    native::{Linux, RecordError, Taken, early_record_of, early_record_path},
    programs::{MANUALS, ProgramKind, Spec, TargetArch, slice_2},
};
use std::{collections::BTreeSet, fs};

/// Slices of which we only have programs from the manual pages so far. The old carrick's come when somebody has looked through them.
const ONLY_OURS: [u8; 2] = [4, 5];

/// We have every program of the old carrick that the page gives a slice, or say why not.
#[test]
fn the_lists_are_the_page() {
    for early in SLICES {
        let query = super::on_the_page(early.slice);
        let cases = early.cases(TargetArch::Aarch64);
        let old = cases.filter(|case| matches!(case.spec().kind, ProgramKind::Std(_)));
        let cases = old.map(|case| case.program);
        let not_ready = early.not_ready.iter().map(|&(name, _)| name);
        let ours: BTreeSet<&str> = cases.chain(not_ready).collect();
        if ONLY_OURS.contains(&early.slice) {
            assert!(
                ours.is_empty(),
                "slice {}: {ours:?}, so it isn't in ONLY_OURS any more",
                early.slice
            );
            continue;
        }
        assert_eq!(ours, query, "slice {}: ours, and the page's", early.slice);
        let built: BTreeSet<&str> = early.programs.iter().map(|spec| spec.name).collect();
        for (name, why) in early.not_ready {
            assert!(!built.contains(name), "{name} is recorded, and {why}")
        }
    }
}

/// A case must pass, or it is only recorded. Never both. One program can have cases of both kinds.
#[test]
fn what_must_pass_isnt_only_recorded() {
    for arch in TargetArch::ALL {
        let must: BTreeSet<&str> = slice_2(arch).map(|case| case.name).collect();
        let early = SLICES.iter().flat_map(|early| early.cases(arch));
        let both: Vec<_> = early.filter(|case| must.contains(case.name)).collect();
        assert!(
            both.is_empty(),
            "these must pass, and are only recorded: {both:?}"
        );
    }
}

/// A program is on a list of programs, and what it is asked is on a list of cases. Without the second, it's only built.
#[test]
fn every_program_of_ours_has_a_case() {
    let mut without = Vec::new();
    let mut look = |slice: u8, programs: &[Spec], run: BTreeSet<&str>| {
        let all = programs.iter().map(|spec| spec.name);
        without.extend(
            all.filter(|name| !run.contains(name))
                .map(|name| (slice, name)),
        )
    };
    for arch in TargetArch::ALL {
        look(2, MANUALS, slice_2(arch).map(|case| case.program).collect());
        for early in SLICES {
            let run = early.cases(arch).map(|case| case.program).collect();
            look(early.slice, early.programs, run)
        }
    }
    assert!(without.is_empty(), "nobody runs these: {without:?}");
}

/// Also, no file is left behind by a case that has gone.
#[test]
fn every_early_case_has_its_record() {
    let mut wrong = Vec::new();
    for arch in TargetArch::ALL {
        let now = Linux::taken(arch).expect("the runner's files are committed");
        let mut ours = BTreeSet::new();
        for case in SLICES.iter().flat_map(|early| early.cases(arch)) {
            ours.insert(early_record_path(case.name, arch));
            if let Err(why) = early_record_of(case, arch, &now) {
                wrong.push(format!("{} on {}: {why:?}", case.name, arch.name()))
            }
        }
        let any = early_record_path("any", arch);
        let folder = any.parent().expect("a folder");
        for file in fs::read_dir(folder).into_iter().flatten() {
            let file = file.expect("a file").path();
            if !ours.contains(&file) {
                wrong.push(format!("no list has a case for {}", file.display()))
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn a_record_of_another_runner_is_refused() {
    let arch = TargetArch::Aarch64;
    let now = Linux::taken(arch).expect("the runner's files are committed");
    let case = SLICES[0].cases(arch).next().expect("a first case");
    for other in [
        Taken {
            runner_sha256: "another".to_owned(),
            ..now.clone()
        },
        Taken {
            runs: now.runs - 1,
            ..now
        },
    ] {
        let refused = early_record_of(case, arch, &other);
        assert!(
            matches!(refused, Err(RecordError::TakenOtherwise { .. })),
            "nobody asks Linux again: {refused:?}"
        );
    }
}

/// Which ones differ, and why, is in `src/early.rs`, beside the lists.
#[test]
fn both_cpus_say_the_same_early() {
    let mut differ = Vec::new();
    for case in SLICES
        .iter()
        .flat_map(|early| early.cases(TargetArch::X86_64))
    {
        let [x86, arm] = TargetArch::ALL.map(|arch| {
            let now = Linux::taken(arch).expect("the runner's files are committed");
            let record = early_record_of(case, arch, &now).expect("its record");
            (record.status, record.stdout_sha256, record.stderr_sha256)
        });
        if x86 != arm {
            differ.push(case.name)
        }
    }
    assert_eq!(differ, early::CPUS_DIFFER);
}

/// For both CPUs, but only on x86-64. Cargo's hashes depend on the kind of machine that builds, and with other hashes
/// some programs come out with other bytes: two of slice 3's, and nearly all that have threads.
#[test]
#[cfg_attr(
    not(all(target_os = "linux", target_arch = "x86_64")),
    ignore = "the committed ones are what Linux on x86-64 builds"
)]
fn the_early_programs_are_built_from_their_source() {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        use carrick_ladder::programs::{self, committed_bytes, source_path};
        use std::process::Command;

        let dir = super::unique_temp_dir("early");
        let ours: Vec<_> = early::all().collect();
        super::side_by_side(&ours, |spec| {
            let source = source_path(spec);
            let mut fmt = Command::new("rustfmt");
            fmt.args(["--edition", "2024", "--check"]).arg(&source);
            let fmt = fmt.output().expect("run rustfmt");
            assert!(fmt.status.success(), "{} isn't formatted", source.display());
            for arch in TargetArch::ALL
                .into_iter()
                .filter(|&arch| spec.is_for(arch))
            {
                let built = programs::build(spec, arch, &dir)
                    .unwrap_or_else(|why| panic!("build {}: {why:?}", spec.name));
                let committed = committed_bytes(spec, arch).expect("it is committed");
                let (name, arch) = (spec.name, arch.name());
                assert!(
                    built == committed,
                    "the committed {name} for {arch} isn't what its source gives"
                );
            }
        });
        fs::remove_dir_all(&dir).expect("it is ours");
    }
}

/// The records say it. Linux was asked when they were made: [`the_records_are_what_linux_says`].
#[test]
fn a_program_without_its_calls_says_so() {
    let mut wrong = Vec::new();
    for arch in TargetArch::ALL {
        let now = Linux::taken(arch).expect("the runner's files are committed");
        for case in SLICES.iter().flat_map(|early| early.cases(arch)) {
            let record = early_record_of(case, arch, &now).expect("its record");
            let refused = record.refused.expect("nobody has refused it anything");
            assert!(!refused.noticed.is_empty(), "{} needs nothing", case.name);
            for call in refused.unnoticed {
                if !early::needs_no_notice(case.name, call, arch) {
                    let (name, arch) = (case.name, arch.name());
                    wrong.push(format!(
                        "{name} prints its record without call {call} of {arch}"
                    ))
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    // It did just that once: `fork` failed, and it said that the recursion had fitted.
    for (arch, fork) in [(TargetArch::X86_64, 57), (TargetArch::Aarch64, 220)] {
        let fine = early::needs_no_notice("recursionguard", fork, arch);
        assert!(!fine, "recursionguard didn't notice a missing fork");
    }
}

/// Once carrick knows every call that a slice's programs make, nothing keeps them from running, and they have to pass.
#[test]
fn a_slice_whose_calls_are_here_isnt_early() {
    use carrick_linux_abi::{aarch64, x86_64};
    for arch in TargetArch::ALL {
        let ours = match arch {
            TargetArch::X86_64 => x86_64::CALLS,
            TargetArch::Aarch64 => aarch64::CALLS,
        };
        let ours: BTreeSet<u32> = ours.iter().map(|&(number, _)| number).collect();
        let now = Linux::taken(arch).expect("the runner's files are committed");
        for early in SLICES {
            let mut missing = BTreeSet::new();
            for case in early.cases(arch) {
                let record = early_record_of(case, arch, &now).expect("its record");
                let refused = record.refused.expect("nobody has refused it anything");
                let its = refused.noticed.into_iter().chain(refused.unnoticed);
                missing.extend(its.filter(|call| !ours.contains(call)));
            }
            assert!(
                !missing.is_empty(),
                "carrick has every call of slice {}'s programs. They have to pass now: move them to `programs::SLICE_{}`",
                early.slice,
                early.slice
            );
        }
    }
}

/// A program that is on no list is never run.
#[test]
fn every_source_is_on_a_list() {
    use carrick_ladder::programs::programs_dir;
    let ours = carrick_ladder::programs::all().chain(early::all());
    let ours: BTreeSet<String> = ours
        .filter(|spec| matches!(spec.kind, ProgramKind::Std(_)))
        .map(|spec| format!("{}.rs", spec.name))
        .collect();
    let sources = fs::read_dir(programs_dir().join("std/src/bin")).expect("the sources");
    let sources: BTreeSet<String> = sources
        .map(|file| file.expect("a file").file_name().into_string())
        .map(|name| name.expect("text"))
        .collect();
    assert_eq!(sources, ours, "the sources, and our lists");
}

/// Asks real Linux about every case, and compares what it says with the record. If that is missing or old, it asks 20
/// times, and then once without each call that the program makes. Then it prints the new record and fails.
/// With `CARRICK_RECORD=all` it does so for all of them.
///
/// GitHub stops a job at its limit, and then nobody sees the records that it had printed. So after five minutes it takes no more
/// new ones, and names those that it left. They are still missing, so the test fails, and the next run takes them.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs Linux")]
fn the_records_are_what_linux_says() {
    #[cfg(target_os = "linux")]
    {
        use carrick_ladder::native::{self, NativeRecord, compare_run, record_from_run};
        use std::{
            sync::{
                Mutex,
                atomic::{AtomicUsize, Ordering::Relaxed},
            },
            time::{Duration, Instant},
        };

        /// The job on arm64 has ten minutes, and it builds first.
        const ASKS_FOR: Duration = Duration::from_secs(5 * 60);

        let begun = Instant::now();
        let arch = TargetArch::host().expect("supported Linux architecture");
        let kernel = native::linux_kernel_release().expect("read kernel release");
        let now = Linux::taken(arch).expect("the runner's files are committed");
        let again = std::env::var_os("CARRICK_RECORD").is_some_and(|which| which == "all");
        let wrong = Mutex::new(Vec::new());
        let say = |what: String| wrong.lock().expect("nobody panics with it").push(what);
        let compared = AtomicUsize::new(0);
        let mut cases = 0;
        for early in SLICES {
            let all: Vec<_> = early.cases(arch).collect();
            cases += all.len();
            let linux = Linux::early(arch, early).expect("a container with its programs");
            super::side_by_side(&all, |case| {
                let old = early_record_of(case, arch, &now).ok();
                if let Some(record) = old.filter(|_| !again) {
                    let run = linux.run(case, Duration::from_secs(120));
                    let same = run
                        .map_err(Into::into)
                        .and_then(|run| compare_run(&record, &kernel, &run));
                    match same {
                        Ok(()) => _ = compared.fetch_add(1, Relaxed),
                        Err(why) => say(format!("{}: {why:?}", case.name)),
                    }
                    return;
                }
                if !again && begun.elapsed() > ASKS_FOR {
                    return say(format!("{}: no time was left to ask", case.name));
                }
                let record = linux.run_often(case).and_then(|run| {
                    let record = NativeRecord {
                        taken: Some(now.clone()),
                        ..record_from_run(case, arch, kernel.clone(), &run)?
                    };
                    let refused = Some(linux.refuse_each(case, arch, &record)?);
                    Ok(NativeRecord { refused, ..record })
                });
                match record {
                    Ok(record) => {
                        let json = serde_json::to_string(&record).expect("a record");
                        // One line, because other tests write to the same log.
                        eprintln!("EARLY RECORD {} {} {json}", arch.name(), case.name);
                        say(format!("{}: its new record is above", case.name))
                    }
                    Err(why) => say(format!("{}: {why:?}", case.name)),
                }
            });
        }
        let compared = compared.into_inner();
        eprintln!(
            "real Linux {kernel} said what the record says in {compared} of {cases} early cases"
        );
        let wrong = wrong.into_inner().expect("nobody panics with it");
        assert!(wrong.is_empty(), "{wrong:#?}");
        assert!(cases > 0 && compared == cases, "nobody asked Linux");
    }
}

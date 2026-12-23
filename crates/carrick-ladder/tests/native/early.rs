//! The programs of slices that haven't begun. **Nothing here says that carrick runs them.** These tests only keep what
//! real Linux says to each: `src/early.rs`.

use carrick_ladder::{
    early::{self, SLICES},
    native::{Linux, RecordError, Taken, early_record_of, early_record_path},
    programs::{TargetArch, slice_2},
};
use std::{collections::BTreeSet, fs};

/// We have every program that the page gives a slice, or say why not.
#[test]
fn the_lists_are_the_page() {
    for early in SLICES {
        let query = super::on_the_page(early.slice);
        let cases = early.cases(TargetArch::Aarch64).map(|case| case.program);
        let not_ready = early.not_ready.iter().map(|&(name, _)| name);
        let ours: BTreeSet<&str> = cases.chain(not_ready).collect();
        assert_eq!(ours, query, "slice {}: ours, and the page's", early.slice);
        let built: BTreeSet<&str> = early.programs.iter().map(|spec| spec.name).collect();
        for (name, why) in early.not_ready {
            assert!(!built.contains(name), "{name} is recorded, and {why}")
        }
    }
}

/// A program must pass, or it is only recorded. Never both.
#[test]
fn what_must_pass_isnt_only_recorded() {
    let must: BTreeSet<&str> = slice_2(TargetArch::Aarch64)
        .map(|case| case.program)
        .collect();
    let both: Vec<_> = early::all()
        .filter(|spec| must.contains(spec.name))
        .collect();
    assert!(both.is_empty(), "{both:?}");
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
        use carrick_ladder::programs::{self, ProgramKind, committed_bytes, source_path};
        use std::process::Command;

        let dir = super::unique_temp_dir("early");
        let ours: Vec<_> = early::all().collect();
        super::side_by_side(&ours, |spec| {
            assert!(matches!(spec.kind, ProgramKind::Std(_)), "{spec:?}");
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

/// Asks real Linux, but only for a case whose record is missing or old. Then it prints the new one and fails.
/// With `CARRICK_RECORD=all` it asks for all of them.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs Linux")]
fn native_linux_is_asked_for_every_new_record() {
    #[cfg(target_os = "linux")]
    {
        use carrick_ladder::native::{self, NativeRecord, compare_run, record_from_run};
        use std::sync::Mutex;

        let arch = TargetArch::host().expect("supported Linux architecture");
        let kernel = native::linux_kernel_release().expect("read kernel release");
        let now = Linux::taken(arch).expect("the runner's files are committed");
        let again = std::env::var_os("CARRICK_RECORD").is_some_and(|which| which == "all");
        let wrong = Mutex::new(Vec::new());
        let say = |what: String| wrong.lock().expect("nobody panics with it").push(what);
        let mut asked = 0;
        for early in SLICES {
            let old = |case: &&_| again || early_record_of(case, arch, &now).is_err();
            let cases: Vec<_> = early.cases(arch).filter(old).collect();
            if cases.is_empty() {
                continue;
            }
            asked += cases.len();
            let linux = Linux::early(arch, early).expect("a container with its programs");
            super::side_by_side(&cases, |case| {
                let run = match linux.run_often(case) {
                    Ok(run) => run,
                    Err(why) => return say(format!("{}: {why:?}", case.name)),
                };
                if let Ok(record) = early_record_of(case, arch, &now) {
                    if let Err(why) = compare_run(&record, &kernel, &run) {
                        say(format!("{}: {why:?}", case.name))
                    }
                    return;
                }
                let record = record_from_run(case, arch, kernel.clone(), &run);
                let record = NativeRecord {
                    taken: Some(now.clone()),
                    ..record.expect("its programs are committed")
                };
                let json = serde_json::to_string(&record).expect("a record");
                // One line, because other tests write to the same log.
                eprintln!("EARLY RECORD {} {} {json}", arch.name(), case.name);
                say(format!("{}: its new record is above", case.name))
            });
        }
        eprintln!("asked real Linux {kernel} about {asked} early cases");
        let wrong = wrong.into_inner().expect("nobody panics with it");
        assert!(wrong.is_empty(), "{wrong:#?}");
    }
}

//! The programs of slices that haven't begun. **Nothing here says that carrick runs them.** These tests only keep what
//! real Linux says to each: `src/early.rs`.

use carrick_ladder::{
    early::{self, Early, Image, SLICES},
    native::{
        Linux, RecordError, Taken, compare_run, early_record_of, early_record_path, record_of,
        refuses_sha256,
    },
    programs::{Case, ProgramKind, Spec, TargetArch, slice_2},
    refused::{NEED_NOTHING, NOT_ASKED_YET, lost_the_last, needs_no_notice, not_asked_yet},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    time::Duration,
};

/// Every case on this CPU, and how its record is taken now.
fn all_cases(arch: TargetArch) -> Vec<(&'static Case, Taken)> {
    let cases = SLICES.iter().flat_map(|early| {
        let now = Linux::taken(arch, early.image).expect("the runner's files are committed");
        early.cases(arch).map(move |case| (case, now.clone()))
    });
    cases.collect()
}

/// We have every program of the old carrick that the page gives a slice, or say why not.
#[test]
#[ignore = "trial"]
fn the_lists_are_the_page() {
    let slices: BTreeSet<u8> = SLICES.iter().map(|early| early.slice).collect();
    for slice in slices {
        let query = super::on_the_page(slice);
        let its = || SLICES.iter().filter(|early| early.slice == slice);
        let cases = its().flat_map(|early| early.cases(TargetArch::Aarch64));
        let is_old = |spec: &Spec| matches!(spec.kind, ProgramKind::Std(_));
        let old = cases.filter(|case| case.ours().is_some_and(is_old));
        let cases = old.map(|case| case.program);
        let not_ready = its().flat_map(|early| early.not_ready);
        let ours: BTreeSet<&str> = cases
            .chain(not_ready.clone().map(|&(name, _)| name))
            .collect();
        assert_eq!(ours, query, "slice {slice}: ours, and the page's");
        let built: BTreeSet<&str> = its()
            .flat_map(|early| early.programs)
            .map(|spec| spec.name)
            .collect();
        for (name, why) in not_ready {
            assert!(!built.contains(name), "{name} is recorded, and {why}")
        }
    }
}

/// A program must pass, or it is only recorded. Never both.
#[test]
#[ignore = "trial"]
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
#[ignore = "trial"]
fn every_early_case_has_its_record() {
    let mut wrong = Vec::new();
    for arch in TargetArch::ALL {
        let mut ours = BTreeSet::new();
        for (case, now) in all_cases(arch) {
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
#[ignore = "trial"]
fn a_record_of_another_runner_is_refused() {
    let arch = TargetArch::Aarch64;
    let mut all = all_cases(arch).into_iter();
    let (case, now) = all.next().expect("a first case");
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
#[ignore = "trial"]
fn both_cpus_say_the_same_early() {
    let mut differ = Vec::new();
    let says = |arch| {
        let all = all_cases(arch).into_iter();
        let all = all.map(move |(case, now)| {
            let record = early_record_of(case, arch, &now).expect("its record");
            let its = (record.status, record.stdout_sha256, record.stderr_sha256);
            (case.name, its)
        });
        all.collect::<BTreeMap<_, _>>()
    };
    let arm = says(TargetArch::Aarch64);
    let x86 = says(TargetArch::X86_64);
    for (case, _) in all_cases(TargetArch::X86_64) {
        if x86[case.name] != arm[case.name] {
            differ.push(case.name)
        }
    }
    assert_eq!(differ, early::CPUS_DIFFER);
}

/// For both CPUs, but only on x86-64. Cargo's hashes depend on the kind of machine that builds, and with other hashes
/// some programs come out with other bytes: two of slice 3's, and nearly all that have threads.
#[test]
#[ignore = "trial"]
#[cfg_attr(
    not(all(target_os = "linux", target_arch = "x86_64")),
    ignore = "the committed ones are what Linux on x86-64 builds"
)]
fn the_early_programs_are_built_from_their_source() {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        use carrick_ladder::programs::{self, committed_bytes, source_path};
        use std::process::Command;

        let dir = carrick_ladder::folder::Folder::new("early").expect("a folder");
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
    }
}

/// The records say it, of the early programs and of those that must pass. Linux was asked when they were made.
#[test]
#[ignore = "trial"]
fn a_program_without_its_calls_says_so() {
    let mut wrong = Vec::new();
    // The CPUs where nobody has refused a case of slice 2 its calls.
    let mut lacking = BTreeMap::new();
    for arch in TargetArch::ALL {
        for case in slice_2(arch) {
            let cpus: &mut Vec<_> = lacking.entry(case.name).or_default();
            if record_of(case, arch).expect("its record").refused.is_none() {
                cpus.push(arch.name())
            }
        }
        let refuses = refuses_sha256(arch).expect("it is committed");
        let must = slice_2(arch).map(|case| (case, record_of(case, arch)));
        let early = all_cases(arch).into_iter();
        let early = early.map(|(case, now)| (case, early_record_of(case, arch, &now)));
        for (case, record) in must.chain(early) {
            let (name, on) = (case.name, arch.name());
            let record = record.expect("its record");
            let Some(refused) = record.refused else {
                if lacking.contains_key(name) {
                    continue;
                }
                wrong.push(format!("nobody has refused {name} anything on {on}"));
                continue;
            };
            assert_eq!(refused.by_sha256, refuses, "{name}: `refuses` is another");
            let nothing = refused.noticed.is_empty();
            if nothing != NEED_NOTHING.contains(&name) {
                wrong.push(format!("{name} on {on} notices {:?}", refused.noticed))
            }
            let calls = [&refused.noticed[..], &refused.unnoticed].concat();
            if record.stdout_bytes > 0 && lost_the_last(&calls, arch) {
                wrong.push(format!(
                    "{name} on {on} prints, and nobody heard it: {calls:?}"
                ))
            }
            for call in refused.unnoticed {
                if !needs_no_notice(case, call, arch).expect("its source") {
                    wrong.push(format!(
                        "{name} prints its record without call {call} of {on}"
                    ))
                }
            }
        }
    }
    wrong.extend(not_asked_yet(NOT_ASKED_YET, &lacking));
    assert!(wrong.is_empty(), "{wrong:#?}");
    // They did just that once: `fork` failed, and one said that the recursion had fitted. Nobody listened to `close`.
    let fork = [(TargetArch::X86_64, 57), (TargetArch::Aarch64, 220)];
    let close = [(TargetArch::X86_64, 3), (TargetArch::Aarch64, 57)];
    for (name, calls) in [("recursionguard", fork), ("pidnsroot", close)] {
        for (arch, call) in calls {
            let mut all = slice_2(arch).chain(SLICES.iter().flat_map(|early| early.cases(arch)));
            let case = all.find(|case| case.name == name).expect("it is ours");
            let fine = needs_no_notice(case, call, arch).expect("its source");
            assert!(!fine, "{name} didn't notice a missing call {call}");
        }
    }
}

/// `refuses` listens in a process of its own, and that one goes when the program ends. It once let each call go first, and
/// wrote its number afterwards. So a program that ended at once sometimes took its last call with it.
#[test]
#[ignore = "trial"]
fn a_lost_call_is_seen() {
    // `threadbarrier` prints once, at its very end. These are its calls on each CPU, without the last.
    for (arch, calls) in [
        (TargetArch::X86_64, [9, 10, 56, 202]),
        (TargetArch::Aarch64, [222, 226, 220, 98]),
    ] {
        assert!(lost_the_last(&calls, arch), "nobody misses `write`");
    }
}

/// Once carrick knows every call that a slice's programs make, nothing keeps them from running, and they have to pass.
#[test]
#[ignore = "trial"]
fn a_slice_whose_calls_are_here_isnt_early() {
    use carrick_linux_abi::{aarch64, x86_64};
    for arch in TargetArch::ALL {
        let ours = match arch {
            TargetArch::X86_64 => x86_64::CALLS,
            TargetArch::Aarch64 => aarch64::CALLS,
        };
        let ours: BTreeSet<u32> = ours.iter().map(|&(number, _)| number).collect();
        for early in SLICES {
            let now = Linux::taken(arch, early.image).expect("the runner's files are committed");
            let missing = early.missing(arch, &ours, |case| {
                let record = early_record_of(case, arch, &now).expect("its record");
                let refused = record.refused.expect("nobody has refused it anything");
                match case.is_ours {
                    true => [refused.noticed, refused.unnoticed].concat(),
                    // It makes others too, and gets along without them.
                    false => refused.noticed,
                }
            });
            assert!(
                !missing.is_empty(),
                "carrick has every call of slice {}'s programs. They have to pass now: move them to `programs::SLICE_{}`",
                early.slice,
                early.slice
            );
        }
    }
}

/// The check above looks at the calls of a slice's own cases, and never at those of a case that waits for a later one.
#[test]
#[ignore = "trial"]
fn a_case_for_later_keeps_no_slice_early() {
    const CASES: &[Case] = &[Case::plain("accessx"), Case::plain("openempty")];
    let slice = Early {
        slice: 3,
        image: Image::Small,
        programs: &[],
        cases: CASES,
        not_ready: &[],
        later: &[("openempty", "its second call is a later slice's")],
    };
    let calls_of = |case: &Case| match case.name {
        "accessx" => vec![1],
        _ => vec![1, 2],
    };
    let arch = TargetArch::X86_64;
    let missing = slice.missing(arch, &BTreeSet::from([1]), calls_of);
    assert_eq!(missing, BTreeSet::new(), "`openempty` is for later");
    let missing = slice.missing(arch, &BTreeSet::new(), calls_of);
    assert_eq!(missing, BTreeSet::from([1]), "`accessx` can't pass yet");

    for early in SLICES {
        for (name, why) in early.later {
            let its = |arch| early.cases(arch).any(|case| case.name == *name);
            let its = TargetArch::ALL.into_iter().any(its);
            assert!(its, "slice {} has no case {name}, which {why}", early.slice)
        }
    }
}

/// A program that is on no list is never run.
#[test]
#[ignore = "trial"]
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

#[test]
#[ignore = "trial"]
fn the_records_are_what_linux_says() {
    #[cfg(target_os = "linux")]
    ask_linux(|image| !matches!(image, Image::Official(_)))
}

/// The same for the official images. No check may depend on somebody else's server, so this one has to be asked for. It asks the server
/// only if this machine doesn't have the images yet: `src/images.rs`.
#[test]
fn the_official_images_say_what_their_records_say() {
    #[cfg(target_os = "linux")]
    ask_linux(|image| matches!(image, Image::Official(_)))
}

/// Until carrick can put layers together, it gets each official image as one archive. All that `lists` says about the image has to be true
/// of the archive too.
#[test]
fn an_archive_of_an_official_image_is_the_whole_image() {
    let arch = TargetArch::host().expect("supported Linux architecture");
    for early in SLICES {
        let Image::Official(which) = early.image else {
            continue;
        };
        let mut lists = early.cases(arch).filter(|case| case.program == "lists");
        let case = lists.next().expect("a case that lists the image");
        let archive = which.archive(arch).expect("the image, and Docker");
        let linux = Linux::of_archive(arch, early, &archive).expect("an image");
        let now = Linux::taken(arch, early.image).expect("the runner's files are committed");
        let record = early_record_of(case, arch, &now).expect("its record");
        let run = linux.run(case, Duration::from_secs(60)).expect("it ends");
        let same = compare_run(&record, &record.kernel, &run);
        assert!(same.is_ok(), "{which:?}: {same:?}")
    }
}

/// Asks real Linux about every case in these images, and compares what it says with the record. If that is missing or old, it asks 20
/// times, and then once without each call that the program makes. Then it prints the new record and fails.
/// With `CARRICK_RECORD=all` it does so for all of them.
#[cfg(target_os = "linux")]
fn ask_linux(which: impl Fn(Image) -> bool) {
    {
        use carrick_ladder::native::{
            self, NativeRecord, NewRecords, compare_run, record_from_run,
        };
        use std::{
            sync::{
                Mutex,
                atomic::{AtomicUsize, Ordering::Relaxed},
            },
            time::Duration,
        };

        let arch = TargetArch::host().expect("supported Linux architecture");
        let kernel = native::linux_kernel_release().expect("read kernel release");
        let again = std::env::var_os("CARRICK_RECORD").is_some_and(|which| which == "all");
        let wrong = Mutex::new(Vec::new());
        let say = |what: String| wrong.lock().expect("nobody panics with it").push(what);
        let compared = AtomicUsize::new(0);
        let time = NewRecords::begin();
        let mut cases = 0;
        for early in SLICES.iter().filter(|early| which(early.image)) {
            let all: Vec<_> = early.cases(arch).collect();
            let now = Linux::taken(arch, early.image).expect("the runner's files are committed");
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
                if time.time_is_up() {
                    let later = "only in the next run, once those above are committed";
                    return say(format!("{}: {later}", case.name));
                }
                native::say_now(&format!("a new record of {} begins", case.name));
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
                        let on = arch.name();
                        native::say_now(&format!("EARLY RECORD {on} {} {json}", case.name));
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

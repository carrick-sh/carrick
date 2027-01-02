//! The programs of slices that haven't begun. **Nothing here says that carrick runs them.** These tests only keep what
//! real Linux says to each: `src/early.rs`.

use carrick_ladder::{
    early::{self, Early, Image, Later, SLICES, TRIED, Until},
    facts::{self, Origin},
    native::{Linux, RecordError, Taken, early_record_of, early_record_path, is_asked, record_of},
    programs::{
        Case, Files, Form, MANUALS, ProgramKind, Spec, TargetArch, WRITTEN, recorded, slice_2,
    },
    refused::{
        UNHEARD, is_unheard, lost_the_last, needs_no_notice, needs_nothing, say_who_is_unheard,
        unheard,
    },
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
};

/// Every case on this CPU, and how its record is taken now.
fn all_cases(arch: TargetArch) -> Vec<(&'static Case, Taken)> {
    let cases = SLICES.iter().flat_map(|early| {
        let now = Linux::taken(arch, early.image).expect("the runner's files are committed");
        early.cases(arch).map(move |case| (case, now.clone()))
    });
    cases.collect()
}

/// Slices whose early programs all come from the manual pages or from an official image. The old carrick's that the page gives slice 3 have
/// to pass by now, and `the_list_is_the_query` has those.
const ONLY_OURS: [u8; 1] = [3];
/// Slices that have only some of the page's programs so far. The rest of slice 5's come when somebody has looked through them. Slice
/// 6 gets its own in groups, and each group says which. Of slice 7 there is only what `splice` does at a terminal (#5819), and of slice 8
/// there are only those that the network inside the machine needs first (#5840).
const ONLY_SOME: [u8; 4] = [5, 6, 7, 8];

/// We have every program of the old carrick that the page gives a slice, or say why not.
#[test]
fn the_lists_are_the_page() {
    let slices: BTreeSet<u8> = SLICES.iter().map(|early| early.slice).collect();
    for slice in slices {
        let query = super::on_the_page(slice);
        let its = || SLICES.iter().filter(|early| early.slice == slice);
        let cases = its().flat_map(|early| early.cases(TargetArch::Aarch64));
        // Two of ours need a C library too, and the page doesn't know them.
        let is_old = |spec: &Spec| {
            let mut its = facts::programs().filter(|program| program.origin == Origin::Old);
            its.any(|program| program.spec.name == spec.name)
        };
        let old = cases.filter(|case| case.ours().is_some_and(is_old));
        let cases = old.map(|case| case.program);
        let not_ready = its().flat_map(|early| early.not_ready);
        let ours: BTreeSet<&str> = cases
            .chain(not_ready.clone().map(|&(name, _)| name))
            .collect();
        if ONLY_OURS.contains(&slice) {
            assert!(
                ours.is_empty(),
                "slice {slice}: {ours:?}, so it isn't in ONLY_OURS any more"
            );
            continue;
        }
        if ONLY_SOME.contains(&slice) {
            let elsewhere: Vec<_> = ours.difference(&query).collect();
            assert!(
                elsewhere.is_empty(),
                "slice {slice}: {elsewhere:?}, and the page gives them another one"
            );
        } else {
            assert_eq!(ours, query, "slice {slice}: ours, and the page's");
        }
        let built: BTreeSet<&str> = its()
            .flat_map(|early| early.programs)
            .map(|spec| spec.name)
            .collect();
        for (name, why) in not_ready {
            assert!(!built.contains(name), "{name} is recorded, and {why}")
        }
    }
}

/// The container of a slice has only the programs on its list. A case of another one would end there with 127. An official image has its
/// own programs, and gets ours from the list of cases.
#[test]
fn every_early_case_has_its_program() {
    let has_a_list = |early: &&Early| !matches!(early.image, Image::Official(_));
    for early in SLICES.iter().filter(has_a_list) {
        let its = |case: &&Case| early.programs.iter().any(|spec| spec.name == case.program);
        let without: Vec<_> = early.cases.iter().filter(|case| !its(case)).collect();
        assert!(without.is_empty(), "slice {}: {without:?}", early.slice);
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
    let mut look = |slice: u8, arch: TargetArch, programs: &[Spec], run: BTreeSet<&str>| {
        let all = programs
            .iter()
            .filter(|spec| spec.is_for(arch))
            .map(|spec| spec.name);
        without.extend(
            all.filter(|name| !run.contains(name))
                .map(|name| (slice, name)),
        )
    };
    for arch in TargetArch::ALL {
        look(
            2,
            arch,
            &MANUALS,
            slice_2(arch).map(|case| case.program).collect(),
        );
        for early in SLICES.iter() {
            let run = early.cases(arch).map(|case| case.program).collect();
            look(early.slice, arch, early.programs, run)
        }
    }
    assert!(without.is_empty(), "nobody runs these: {without:?}");
}

/// A case of ours that has to run gets the files that its program asks for. Only some of the tests run it without its image if its facts
/// forget that, and those need minutes and a machine.
#[test]
fn whoever_wants_a_file_has_an_image() {
    let runs = |its: &&facts::Facts| matches!(its.due, facts::Due::Now | facts::Due::AlreadyIn(_));
    let without = |arch: TargetArch| {
        let names = |case: &Case| {
            let named = early::names_without_an_image(case, arch);
            named.expect("its program is committed")
        };
        // This one reads a file, and the small image is all that it has.
        let reads = facts::cases().find(|its| its.case.name == "fsescapeguard");
        let reads = Case {
            files: Files::NotAsked,
            ..reads.expect("it's a case").case
        };
        assert_eq!(
            names(&reads),
            ["etc/passwd"],
            "its facts could take the image away"
        );
        let here = |its: &&facts::Facts| its.case.ours().is_some_and(|one| one.is_for(arch));
        let all = facts::cases().filter(runs).filter(here);
        let all = all.flat_map(|its| {
            names(&its.case)
                .into_iter()
                .map(|path| (its.case.name, path))
        });
        all.collect::<Vec<_>>()
    };
    // Each program comes out of its archive for this, so both CPUs' are looked at at once.
    std::thread::scope(|threads| {
        for one in TargetArch::ALL.map(|arch| threads.spawn(move || without(arch))) {
            let without = one
                .join()
                .unwrap_or_else(|why| std::panic::resume_unwind(why));
            assert!(
                without.is_empty(),
                "these name a file, and their facts say `Files::NotAsked`: {without:?}"
            );
        }
    });
}

/// Also, no file is left behind by a case that has gone.
#[test]
fn every_early_case_has_its_record() {
    let mut wrong = Vec::new();
    for arch in TargetArch::ALL {
        let mut ours = BTreeSet::new();
        for (case, now) in all_cases(arch) {
            ours.insert(early_record_path(case.name, arch));
            if let Err(why) = early_record_of(case, arch, &now) {
                wrong.push(format!("{} on {}: {why:?}", case.name, arch.name()))
            }
            for older in carrick_ladder::facts::otherwise_on_linux(case.name) {
                if !older.archs.contains(&arch) {
                    continue;
                }
                ours.insert(carrick_ladder::native::early_older_record_path(
                    case.name,
                    older.version,
                    arch,
                ));
                match carrick_ladder::native::early_older_record_of(case, older.version, arch, &now)
                {
                    Ok(record) if !older.version.matches(&record.kernel) => wrong.push(format!(
                        "{}-linux-{} on {}: kernel {:?} is not Linux {}",
                        case.name,
                        older.version,
                        arch.name(),
                        record.kernel,
                        older.version
                    )),
                    Ok(_) => {}
                    Err(why) => wrong.push(format!(
                        "{}-linux-{} on {}: {why:?}",
                        case.name,
                        older.version,
                        arch.name()
                    )),
                }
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
    assert_eq!(differ, early::CPUS_DIFFER[..]);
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
fn a_program_without_its_calls_says_so() {
    let mut wrong = Vec::new();
    // The slice of each early case, and whether a record of it has a list of its calls.
    let mut heard = BTreeMap::new();
    for arch in TargetArch::ALL {
        let taken: BTreeMap<_, _> = all_cases(arch)
            .into_iter()
            .map(|(case, now)| (case.name, now))
            .collect();
        for early in SLICES.iter() {
            for case in early.cases(arch) {
                let record = early_record_of(case, arch, &taken[case.name]).expect("its record");
                let one: &mut (u8, bool) = heard.entry(case.name).or_insert((early.slice, false));
                one.1 |= record.refused.is_some()
            }
        }
        // Slice 1's too. In a child nobody is refused anything.
        let must: Vec<_> = recorded(arch)
            .filter(|case| case.form == Form::First)
            .collect();
        let must = must.iter().map(|case| (case, record_of(case, arch)));
        let early = all_cases(arch).into_iter();
        let early = early.map(|(case, now)| (case, early_record_of(case, arch, &now)));
        for (case, record) in must.chain(early) {
            let (name, on) = (case.name, arch.name());
            let record = record.expect("its record");
            if record.refused.is_some() && !is_asked(&record, arch).expect("`refuses` is committed")
            {
                wrong.push(format!(
                    "{name} on {on}: its refused calls are another program's"
                ));
                continue;
            }
            let Some(refused) = record.refused else {
                // `unheard` below has something against a name there that isn't an early one.
                if is_unheard(name) {
                    continue;
                }
                wrong.push(format!("nobody has refused {name} anything on {on}"));
                continue;
            };
            let nothing = refused.noticed.is_empty();
            if nothing != needs_nothing(name, arch) {
                wrong.push(format!("{name} on {on} notices {:?}", refused.noticed))
            }
            let calls = [&refused.noticed[..], &refused.unnoticed].concat();
            if record.stdout_bytes > 0 && lost_the_last(&calls, arch) {
                wrong.push(format!(
                    "{name} on {on} prints, and nobody heard it: {calls:?}"
                ))
            }
            for call in [refused.unnoticed, refused.sometimes].concat() {
                if !needs_no_notice(case, call, arch).expect("its source") {
                    wrong.push(format!(
                        "{name} may print its record without call {call} of {on}"
                    ))
                }
            }
        }
    }
    wrong.extend(unheard(&UNHEARD, &heard));
    eprintln!("{}", say_who_is_unheard());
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

/// Who listens for `refuses` once let each call go first, and wrote its number afterwards. So a program that ended at once sometimes took its last call with it.
#[test]
fn a_lost_call_is_seen() {
    // `threadbarrier` prints once, at its very end. These are its calls on each CPU, without the last.
    for (arch, calls) in [
        (TargetArch::X86_64, [9, 10, 56, 202]),
        (TargetArch::Aarch64, [222, 226, 220, 98]),
    ] {
        assert!(lost_the_last(&calls, arch), "nobody misses `write`");
    }
}

/// Once carrick has written every call that a slice's programs make, nothing keeps them from running, and they have to pass. So has a case
/// that has waited for this slice, or only for its calls. This says which ones: `ours` are carrick's calls, and `calls_of` a case's.
/// A slice in `tried` has a test that runs its cases, and that knows better. `needs_more` is a case that calls alone don't help. It's left
/// out, and the others of its slice have to pass all the same.
fn have_to_pass_now(
    all: &[Early],
    tried: &[u8],
    arch: TargetArch,
    ours: &BTreeSet<u32>,
    calls_of: impl Fn(&Case) -> Vec<u32>,
    needs_more: impl Fn(&Case) -> bool,
) -> Vec<String> {
    let all_are_here = |cases: &[&Case]| {
        let mut calls = cases.iter().flat_map(|case| calls_of(case));
        calls.all(|call| ours.contains(&call))
    };
    let mut now = Vec::new();
    for early in all {
        let mut cases = early.has_to_pass(all, arch);
        cases.retain(|case| !needs_more(case));
        if !tried.contains(&early.slice) && !cases.is_empty() && all_are_here(&cases) {
            let names: Vec<_> = cases.iter().map(|case| case.name).collect();
            now.push(format!("slice {}: {}", early.slice, names.join(" ")))
        }
        let waiting = early.waits_for_calls(arch);
        let here = waiting.filter(|case| !needs_more(case) && all_are_here(&[*case]));
        now.extend(here.map(|case| case.name.to_owned()))
    }
    now
}
/// It writes into its container's root, and carrick has an image there that nobody can change: #5916. **Whoever brings a root that can be written takes this
/// away,** and then these cases have to pass.
fn writes_into_its_root(case: &Case) -> bool {
    let its = facts::cases().find(|its| its.case.name == case.name);
    its.is_some_and(|its| matches!(its.container, Some(facts::Container::WithARootToWrite(_))))
}
/// These need more than calls too, and why. A case goes from here once it runs.
const NEED_MORE: [(&str, &str); 2] = [
    (
        "readonly-running",
        "who runs a program of an image isn't written down. `docs/linux.md` has it under \"Writing to a program that runs\"",
    ),
    (
        "futex_pages-files",
        "two mappings of a file through which one may write to it",
    ),
];
/// Nobody stays on that list who runs, or whom nobody knows.
#[test]
fn whoever_needs_more_waits_for_it() {
    for (name, why) in NEED_MORE {
        let its = facts::cases().find(|its| its.case.name == name);
        let its = its.unwrap_or_else(|| panic!("{name} is no case"));
        assert!(
            matches!(its.due, facts::Due::Later { .. }),
            "{name} has to run: {why}"
        );
    }
}
#[test]
fn a_slice_whose_calls_are_here_isnt_early() {
    use carrick_linux_abi::{aarch64, x86_64};
    for arch in TargetArch::ALL {
        let ours = match arch {
            TargetArch::X86_64 => x86_64::CALLS,
            TargetArch::Aarch64 => aarch64::CALLS,
        };
        // Some have only their names yet, and answer ENOSYS.
        let written = ours.iter().filter(|(_, call)| WRITTEN.contains(call));
        let ours: BTreeSet<u32> = written.map(|&(number, _)| number).collect();
        let taken: BTreeMap<_, _> = all_cases(arch)
            .into_iter()
            .map(|(case, now)| (case.name, now))
            .collect();
        let calls_of = |case: &Case| {
            let record = early_record_of(case, arch, &taken[case.name]).expect("its record");
            // Of a case that nobody hears no one knows the calls. The others of its slice decide then.
            let refused = record.refused;
            assert!(
                refused.is_some() || is_unheard(case.name),
                "nobody has refused {} anything",
                case.name
            );
            refused.map_or(Vec::new(), |refused| match case.is_ours {
                true => refused.calls(),
                // It makes others too, and gets along without them.
                false => refused.noticed,
            })
        };
        let have_to = have_to_pass_now(&SLICES[..], TRIED, arch, &ours, calls_of, |case| {
            writes_into_its_root(case) || NEED_MORE.iter().any(|(name, _)| *name == case.name)
        });
        assert!(
            have_to.is_empty(),
            "carrick has every call of these on {}. They have to pass now: move them to `programs::SLICE_N`: {have_to:#?}",
            arch.name()
        );
    }
}

const NOTHING: Early = Early {
    slice: 3,
    image: Image::Small,
    programs: &[],
    cases: &[],
    not_ready: &[],
    later: &[],
};
/// Two slices for the tests of the check above.
const TWO: &[Early] = &[
    Early {
        cases: &[
            Case::plain("accessx"),
            Case::plain("openempty"),
            Case::plain("mapfixed"),
        ],
        later: &[
            Later {
                case: "openempty",
                until: Until::Slice(4),
                why: "its second call is slice 4's",
            },
            Later {
                case: "mapfixed",
                until: Until::ItsCalls,
                why: "no slice has its call",
            },
        ],
        ..NOTHING
    },
    Early {
        slice: 4,
        cases: &[Case::plain("hugepage")],
        ..NOTHING
    },
];
#[test]
fn whoever_has_all_its_calls_has_to_pass() {
    let calls_of = |case: &Case| match case.name {
        "openempty" => vec![1, 2],
        "mapfixed" => vec![3],
        _ => vec![1],
    };
    const THREE: &str = "slice 3: accessx";
    const FOUR: &str = "slice 4: hugepage openempty";
    const HAVE_TO: &[(&[u32], &[&str])] = &[
        (&[], &[]),
        (&[1], &[THREE]),
        (&[2], &[]),
        (&[3], &["mapfixed"]),
        (&[1, 2], &[THREE, FOUR]),
        (&[1, 2, 3], &[THREE, "mapfixed", FOUR]),
    ];
    for &(ours, want) in HAVE_TO {
        let has: BTreeSet<u32> = ours.iter().copied().collect();
        let now = have_to_pass_now(TWO, &[], TargetArch::X86_64, &has, calls_of, |_| false);
        assert_eq!(now, want, "carrick has {ours:?}");
        // A test runs all of slice 3, but for the cases that wait.
        let now = have_to_pass_now(TWO, &[3], TargetArch::X86_64, &has, calls_of, |_| false);
        let rest: Vec<_> = want.iter().filter(|name| **name != THREE).collect();
        assert_eq!(now.iter().collect::<Vec<_>>(), rest, "carrick has {ours:?}");
    }
    // Calls alone don't help these. The others of their slice have to pass all the same, if there are any.
    let has = BTreeSet::from([1, 2, 3]);
    let now = |needs_more: &[&str]| {
        let more = |case: &Case| needs_more.contains(&case.name);
        have_to_pass_now(TWO, &[], TargetArch::X86_64, &has, calls_of, more)
    };
    let others = [THREE, "mapfixed", "slice 4: openempty"];
    assert_eq!(now(&["hugepage"]), others, "one needs more than calls");
    let both = now(&["hugepage", "openempty"]);
    assert_eq!(both, [THREE, "mapfixed"], "all of a slice need more");
    let waits = now(&["mapfixed"]);
    assert_eq!(
        waits,
        [THREE, FOUR],
        "one that waits for its calls needs more"
    );
}

/// The check above looks at the calls of a slice's own cases, and at those of a case that waits only in the slice that it waits for.
#[test]
fn a_case_for_later_keeps_no_slice_early() {
    let names = |early: &Early| -> Vec<_> {
        let cases = early.has_to_pass(TWO, TargetArch::X86_64);
        cases.iter().map(|case| case.name).collect()
    };
    assert_eq!(names(&TWO[0]), ["accessx"], "`openempty` is for later");
    let four = names(&TWO[1]);
    let want = ["hugepage", "openempty"];
    assert_eq!(four, want, "`openempty` waited for slice 4");

    for early in SLICES.iter() {
        for Later { case, until, why } in early.later {
            let its = |arch| early.cases(arch).any(|one| one.name == *case);
            let its = TargetArch::ALL.into_iter().any(its);
            assert!(its, "slice {} has no case {case}: {why}", early.slice);
            if let Until::Slice(slice) = until {
                // A slice behind all of these has no list yet. Whoever makes that finds the case here.
                let comes = SLICES.iter().any(|other| other.slice == *slice)
                    || SLICES.iter().all(|other| other.slice < *slice);
                assert!(
                    comes && *slice > early.slice,
                    "{case} has waited for slice {slice}, and that isn't early any more: {why}"
                )
            }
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

/// What real Linux says to this case once it has lost something, by these facts.
#[cfg(target_os = "linux")]
fn loses(facts: &carrick_ladder::facts::Facts) -> carrick_ladder::loses::Losses {
    let arch = TargetArch::host().expect("supported Linux architecture");
    let linux = Linux::that_kills(arch).expect("a container with our programs");
    let losses = linux.takes_from(facts, arch);
    let losses = losses.unwrap_or_else(|why| panic!("{}: {why}", facts.case.name));
    eprintln!("{}: {losses:#?}", facts.case.name);
    losses
}
/// The facts of a case say how it may end once a call had no memory or a child has gone. Real Linux takes both away from it, and it ends
/// like that. **It tries the case in `CARRICK_CASE`:** `scripts/mistakes.sh --since` names each one that a change brings. Without a name
/// it tries one, or it would take hours.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs Linux")]
fn a_case_ends_as_its_facts_say() {
    #[cfg(target_os = "linux")]
    {
        use carrick_ladder::{facts, named::CASE};
        let name = std::env::var(CASE).unwrap_or("behind_the_end".to_owned());
        let facts = facts::cases().find(|facts| facts.case.name == name);
        let facts = facts.unwrap_or_else(|| panic!("{CASE} is {name:?}, and nobody has that case"));
        let losses = loses(facts);
        assert!(losses.lost > 0, "it loses nothing");
        assert!(
            losses.wrong.is_empty(),
            "its facts don't have these ends: {:#?}",
            losses.wrong
        );
    }
}
/// #5055 was red in its batch, because the facts of its programs didn't say that they also end with 0.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs Linux")]
fn facts_that_say_too_little_are_named() {
    #[cfg(target_os = "linux")]
    {
        use carrick_ladder::facts::{self, Facts};
        let its = facts::cases().find(|facts| facts.case.name == "behind_the_end");
        let its = *its.expect("it is ours");
        assert!(its.after.is_some());
        let losses = loses(&Facts { after: None, ..its });
        assert!(!losses.wrong.is_empty(), "nobody misses `after`");
    }
}
/// The container that can kill has only the files of the small image.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs Linux")]
fn a_case_of_another_image_is_refused() {
    #[cfg(target_os = "linux")]
    {
        use carrick_ladder::facts;
        let arch = TargetArch::host().expect("supported Linux architecture");
        let linux = Linux::that_kills(arch).expect("a container with our programs");
        let its = facts::cases().find(|facts| facts.case.files.image() == Image::Yardstick);
        let its = its.expect("slice 3 has some");
        let losses = linux.takes_from(its, arch);
        let why = losses
            .expect_err("nobody has put its files there")
            .to_string();
        assert!(
            why.contains("it is for the image"),
            "nobody has put its files there: {why}"
        )
    }
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs Linux")]
fn the_records_are_what_linux_says() {
    #[cfg(target_os = "linux")]
    ask_linux(|image| !matches!(image, Image::Official(_)))
}

/// The same for the official images. No check may depend on somebody else's server, so this one has to be asked for. It asks the server
/// only if this machine doesn't have the images yet: `src/images.rs`.
#[test]
#[ignore = "it may ask a registry on the internet"]
fn the_official_images_say_what_their_records_say() {
    #[cfg(target_os = "linux")]
    ask_linux(|image| matches!(image, Image::Official(_)))
}

/// Asks real Linux about every case in these images, and compares what it says with the record. If that is missing or old, it asks 20
/// times, and then once without each call that the program makes. Then it prints the new record and fails, unless somebody came
/// for it. With `CARRICK_RECORD=all` it does so for all of them. `src/ask.rs` says which cases are for this run. Whoever names a
/// program wants to hear of it in any image.
#[cfg(target_os = "linux")]
fn ask_linux(which: impl Fn(Image) -> bool) {
    {
        use carrick_ladder::{
            ask::{Answer, Answers, Questions},
            native::{self, NativeRecord, NewRecords, compare_run, record_from_run},
            take,
        };
        use std::time::Duration;

        let questions = Questions::of_this_run();
        if questions.are_asked_elsewhere() {
            return eprintln!("another job asks Linux about these");
        }
        let arch = TargetArch::host().expect("supported Linux architecture");
        let kernel = native::linux_kernel_release().expect("read kernel release");
        let again = std::env::var_os("CARRICK_RECORD").is_some_and(|which| which == "all");
        let is_asked = |case: &Case, record: &NativeRecord| {
            if is_unheard(case.name) {
                return Ok(record.refused.is_none());
            }
            is_asked(record, arch)
        };
        let time = NewRecords::begin();
        let ask = |linux: &Linux, now: &Taken, case: &Case| -> Result<Answer, RecordError> {
            let older = native::older_linux_for(case, arch, &kernel);
            let existing = match older {
                Some(version) => native::early_older_record_of(case, version, arch, now),
                None => early_record_of(case, arch, now),
            };
            let (old, why) = match existing {
                Ok(record) if again || !is_asked(case, &record)? => {
                    (Some(record), RecordError::NothingRefused)
                }
                Err(why) if why.is_a_gap() => (None, why),
                record => {
                    let run = linux.run(case, Duration::from_secs(120))?;
                    compare_run(&record?, &kernel, &run)?;
                    linux.is_where_it_belongs(case, &run, false)?;
                    return Ok(Answer::Same);
                }
            };
            let is_here = !time.time_is_up();
            if is_here {
                native::say_now(&format!("a new record of {} begins", case.name));
                let run = linux.run_often(case)?;
                linux.is_where_it_belongs(case, &run, true)?;
                if let Some(old) = old {
                    compare_run(&old, &kernel, &run)?
                }
                let record = NativeRecord {
                    taken: Some(now.clone()),
                    ..record_from_run(case, arch, kernel.clone(), &run)?
                };
                if native::says_cant_go_on(&record) {
                    return Err(RecordError::CantGoOn {
                        case: case.name.to_owned(),
                    });
                }
                let refused = if is_unheard(case.name) {
                    None
                } else {
                    Some(linux.refuse_each(case, arch, &record)?)
                };
                let record = NativeRecord { refused, ..record };
                let record_name = match older {
                    Some(version) => format!("{}-linux-{version}", case.name),
                    None => case.name.to_owned(),
                };
                // One line, because other tests write to the same log.
                native::say_now(&take::early_line(&record_name, &record))
            }
            Ok(Answer::New { is_here, why })
        };
        let answers = Answers::default();
        let mut cases = 0;
        let is_ours = |early: &&Early| which(early.image) || questions.are_by_name();
        for early in SLICES.iter().filter(is_ours) {
            let all = questions.of(early.cases(arch).copied());
            if all.is_empty() {
                continue;
            }
            let now = &Linux::taken(arch, early.image).expect("the runner's files are committed");
            cases += all.len();
            let linux = Linux::early(arch, early).expect("a container with its programs");
            super::side_by_side(&all, |case| {
                answers.add(case, ask(&linux, now, case).unwrap_or_else(Answer::Wrong))
            });
        }
        native::say_now(&say_who_is_unheard());
        super::says(answers, &questions, cases)
    }
}

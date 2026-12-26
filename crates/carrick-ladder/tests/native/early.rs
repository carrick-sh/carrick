//! The programs of slices that haven't begun. **Nothing here says that carrick runs them.** These tests only keep what
//! real Linux says to each: `src/early.rs`.

use carrick_ladder::{
    early::{self, Early, Later, SLICES, Until},
    native::{Linux, RecordError, Taken, early_record_of, early_record_path, is_asked, record_of},
    programs::{Case, Form, MANUALS, ProgramKind, Spec, TargetArch, WRITTEN, recorded, slice_2},
    refused::{
        NEED_NOTHING, UNHEARD, is_unheard, lost_the_last, needs_no_notice, say_who_is_unheard,
        unheard,
    },
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
};

/// Slices of which we only have programs from the manual pages so far. The old carrick's come when somebody has looked through them.
const ONLY_OURS: [u8; 1] = [5];

/// We have every program of the old carrick that the page gives a slice, or say why not.
#[test]
fn the_lists_are_the_page() {
    for early in SLICES.iter() {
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

/// The container of a slice has only the programs on its list. A case of another one would end there with 127.
#[test]
fn every_early_case_has_its_program() {
    for early in SLICES.iter() {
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
    let mut look = |slice: u8, programs: &[Spec], run: BTreeSet<&str>| {
        let all = programs.iter().map(|spec| spec.name);
        without.extend(
            all.filter(|name| !run.contains(name))
                .map(|name| (slice, name)),
        )
    };
    for arch in TargetArch::ALL {
        look(
            2,
            &MANUALS,
            slice_2(arch).map(|case| case.program).collect(),
        );
        for early in SLICES.iter() {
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
        let now = Linux::taken(arch).expect("the runner's files are committed");
        for early in SLICES.iter() {
            for case in early.cases(arch) {
                let record = early_record_of(case, arch, &now).expect("its record");
                let one: &mut (u8, bool) = heard.entry(case.name).or_insert((early.slice, false));
                one.1 |= record.refused.is_some()
            }
        }
        // Slice 1's too. In a child nobody is refused anything.
        let must: Vec<_> = recorded(arch)
            .filter(|case| case.form == Form::First)
            .collect();
        let must = must.iter().map(|case| (case, record_of(case, arch)));
        let early = SLICES.iter().flat_map(|early| early.cases(arch));
        let early = early.map(|case| (case, early_record_of(case, arch, &now)));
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
            if nothing != NEED_NOTHING.contains(&name) {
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
fn have_to_pass_now(
    all: &[Early],
    arch: TargetArch,
    ours: &BTreeSet<u32>,
    calls_of: impl Fn(&Case) -> Vec<u32>,
) -> Vec<String> {
    let all_are_here = |cases: &[&Case]| {
        let mut calls = cases.iter().flat_map(|case| calls_of(case));
        calls.all(|call| ours.contains(&call))
    };
    let mut now = Vec::new();
    for early in all {
        let cases = early.has_to_pass(all, arch);
        if all_are_here(&cases) {
            let names: Vec<_> = cases.iter().map(|case| case.name).collect();
            now.push(format!("slice {}: {}", early.slice, names.join(" ")))
        }
        let waiting = early.waits_for_calls(arch);
        let here = waiting.filter(|case| all_are_here(&[*case]));
        now.extend(here.map(|case| case.name.to_owned()))
    }
    now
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
        let now = Linux::taken(arch).expect("the runner's files are committed");
        let have_to = have_to_pass_now(&SLICES[..], arch, &ours, |case| {
            let record = early_record_of(case, arch, &now).expect("its record");
            // Of a case that nobody hears no one knows the calls. The others of its slice decide then.
            let refused = record.refused;
            assert!(
                refused.is_some() || is_unheard(case.name),
                "nobody has refused {} anything",
                case.name
            );
            refused.map_or(Vec::new(), |refused| refused.calls())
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
        let now = have_to_pass_now(TWO, TargetArch::X86_64, &has, calls_of);
        assert_eq!(now, want, "carrick has {ours:?}");
    }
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
                let comes = SLICES.iter().any(|other| other.slice == *slice);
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

/// Asks real Linux about every case, and compares what it says with the record. If that is missing or old, it asks 20
/// times, and then once without each call that the program makes. Then it prints the new record and fails, unless somebody came
/// for it. With `CARRICK_RECORD=all` it does so for all of them. `src/ask.rs` says which cases are for this run.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs Linux")]
fn the_records_are_what_linux_says() {
    #[cfg(target_os = "linux")]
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
        let now = Linux::taken(arch).expect("the runner's files are committed");
        let again = std::env::var_os("CARRICK_RECORD").is_some_and(|which| which == "all");
        let is_asked = |case: &Case, record: &NativeRecord| {
            if is_unheard(case.name) {
                return Ok(record.refused.is_none());
            }
            is_asked(record, arch)
        };
        let time = NewRecords::begin();
        let ask = |linux: &Linux, case: &Case| -> Result<Answer, RecordError> {
            let (old, why) = match early_record_of(case, arch, &now) {
                Ok(record) if again || !is_asked(case, &record)? => {
                    (Some(record), RecordError::NothingRefused)
                }
                Err(why) if why.is_a_gap() => (None, why),
                record => {
                    let run = linux.run(case, Duration::from_secs(120))?;
                    compare_run(&record?, &kernel, &run)?;
                    return Ok(Answer::Same);
                }
            };
            let is_here = !time.time_is_up();
            if is_here {
                native::say_now(&format!("a new record of {} begins", case.name));
                let run = linux.run_often(case)?;
                if let Some(old) = old {
                    compare_run(&old, &kernel, &run)?
                }
                let record = NativeRecord {
                    taken: Some(now.clone()),
                    ..record_from_run(case, arch, kernel.clone(), &run)?
                };
                let refused = if is_unheard(case.name) {
                    None
                } else {
                    Some(linux.refuse_each(case, arch, &record)?)
                };
                let record = NativeRecord { refused, ..record };
                // One line, because other tests write to the same log.
                native::say_now(&take::early_line(case.name, &record))
            }
            Ok(Answer::New { is_here, why })
        };
        let answers = Answers::default();
        let mut cases = 0;
        for early in SLICES.iter() {
            let all = questions.of(early.cases(arch).copied());
            if all.is_empty() {
                continue;
            }
            cases += all.len();
            let linux = Linux::early(arch, early).expect("a container with its programs");
            super::side_by_side(&all, |case| {
                answers.add(case, ask(&linux, case).unwrap_or_else(Answer::Wrong))
            });
        }
        native::say_now(&say_who_is_unheard());
        super::says(answers, &questions, cases)
    }
}

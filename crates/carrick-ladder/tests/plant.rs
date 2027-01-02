//! The runner that plants mistakes must notice what is wrong with a mistake, or with its test.
#[path = "plant/stub.rs"]
mod stub;

use carrick_ladder::folder::Folder;
use carrick_ladder::lanes::{LANES, Lane, misplaced};
use carrick_ladder::named;
use carrick_ladder::part::Part;
use carrick_ladder::plant::{
    How, LONGER, Machines, Ran, Report, Schedule, Slow, TestBinary, Told, Took, UNDISTURBED, WAITS,
    build_jobs, by_first_test, check, check_scheduled, errors_of, forgotten, left_to_nobody,
    limit_of, list_tests, listed, long_no_more, parse_artifacts, parse_package_ids,
    parse_test_list, parts_missing, run_built, share, slow_no_more, symbol_links_vm, test_uses_vm,
    undisturbed_no_more, uses_vm, watch,
};
use carrick_ladder::programs::TargetArch;
use carrick_ladder::reach::refused_calls;
use carrick_ladder::sources::{Build, missing_somewhere, only_with, run_by_nobody, tests_in};
use carrick_wire::{Beside, Planted, Witness, mistake_number};
use std::{
    collections::BTreeSet,
    env, fs,
    io::{self, Write},
    panic::{AssertUnwindSafe, catch_unwind},
    path::{Path, PathBuf},
    process::Command,
    slice,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
        mpsc::channel,
    },
    thread,
    time::Duration,
};

/// What a stand-in says when it notices.
const SAYS: &str = "there is a mistake";

/// Tests for the runner to run. This file is their test program, and `cargo test` leaves them out.
mod stand_in {
    use super::*;

    #[test]
    #[ignore = "a stand-in, for the tests below"]
    fn wants_the_case_of_heirs() {
        assert_eq!(std::env::var("CARRICK_CASE").as_deref(), Ok("heirs"))
    }
    #[test]
    #[ignore = "a stand-in, for the tests below"]
    fn wants_three_jobs() {
        assert_eq!(env::var("CARGO_BUILD_JOBS").as_deref(), Ok("3"))
    }
    /// As `programs_from_the_manuals` does, but it runs none of them.
    #[test]
    #[ignore = "a stand-in, for the tests below"]
    fn goes_through_cases() {
        let host = TargetArch::host().expect("one of our two CPUs");
        let all = named::from_the_manuals(host).len();
        let its = named::asked(named::from_the_manuals(host)).len();
        let has = if its == all { "all" } else { "only some" };
        // Past what keeps the words of a test that passes.
        writeln!(io::stderr(), "it has {has} of its cases").expect("our own stderr");
    }
    #[test]
    #[ignore = "a stand-in, for the tests below"]
    fn fails_if_planted() {
        assert!(env::var_os("CARRICK_PLANTED").is_none(), "{SAYS}");
    }
    #[test]
    #[ignore = "a stand-in, for the tests below"]
    fn always_passes() {}
    #[test]
    #[ignore = "a stand-in, for the tests below"]
    fn always_fails() {
        panic!("broken anyway");
    }
    #[test]
    #[ignore = "a stand-in, for the tests below"]
    fn hangs_if_planted() {
        while env::var_os("CARRICK_PLANTED").is_some() {
            thread::park();
        }
    }
    /// As a test in a process of its own does.
    #[test]
    #[ignore = "a stand-in, for the tests below"]
    fn says_that_it_is_close() {
        writeln!(io::stderr(), "{CLOSE}its own").expect("our own stderr");
    }
    /// The runner, so that somebody can read what it prints.
    #[test]
    #[ignore = "a stand-in, for the tests below"]
    fn runs_three() {
        let binaries = [ours()];
        let run = |test, plant| run_ours(&binaries, &format!("carrick-ladder {test}"), plant).how;
        assert_eq!(run("stand_in::always_passes", None), How::Passed);
        assert_eq!(run("stand_in::says_that_it_is_close", None), How::Passed);
        let hangs = run("stand_in::hangs_if_planted", Some("m::Hangs"));
        assert!(matches!(hangs, How::NeverEnded(_)), "{hangs}");
    }
    #[test]
    #[ignore = "a stand-in, for the tests below"]
    fn dies_if_planted() {
        if env::var_os("CARRICK_PLANTED").is_some() {
            std::process::abort();
        }
    }
    #[test]
    #[ignore = "a stand-in, for the tests below"]
    fn checks_cargo_env() {
        let dir = env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR");
        let path = env::var("CARGO_MANIFEST_PATH").expect("CARGO_MANIFEST_PATH");
        let cargo = env::var("CARGO").expect("CARGO");
        let cwd = env::current_dir().expect("cwd");
        let wanted = Path::new(&dir).canonicalize().expect("dir");
        assert_eq!(cwd.canonicalize().expect("cwd"), wanted);
        assert_eq!(Path::new(&path), Path::new(&dir).join("Cargo.toml"));
        assert!(!cargo.is_empty());
        assert!(env::var_os("CARRICK_PLANTED").is_none(), "{SAYS}");
    }
    #[test]
    #[ignore = "a stand-in, for the tests below"]
    fn starts_a_healthy_run() {
        let test = "carrick-ladder stand_in::fails_if_planted";
        let ran = run_ours(&[ours()], test, None);
        assert_eq!(ran.how, How::Passed, "{}", ran.said);
    }
    #[test]
    #[ignore = "a stand-in, for the tests below"]
    fn is_stopped_by_miri_if_planted() {
        if env::var_os("CARRICK_PLANTED").is_some() {
            // As Miri does, past what keeps the words of a test that passes.
            writeln!(io::stderr(), "error: Undefined Behavior: {SAYS}").expect("our own stderr");
            std::process::abort();
        }
    }
    #[test]
    #[ignore = "a stand-in, for the tests below"]
    fn panics_and_exits_if_planted() {
        if env::var_os("CARRICK_PLANTED").is_some() {
            // As a fake CPU under Miri does: panics with the law and exits before libtest prints a verdict.
            writeln!(
                io::stderr(),
                "thread 'cpu 1' panicked at fake.rs:1:1:\n{SAYS}"
            )
            .expect("our own stderr");
            std::process::exit(101);
        }
    }
}

const fn planted(name: &'static str, tests: &'static [Witness]) -> Planted {
    Planted {
        name,
        list: "",
        tests,
        only_on: None,
        beside: None,
    }
}
/// It only waits, with so many cores busy.
const fn waiting(cores: usize, mistake: Planted) -> Planted {
    Planted {
        beside: Some(Beside::Waits { cores }),
        ..mistake
    }
}
/// It only builds, with so many cores busy.
const fn building(cores: usize, mistake: Planted) -> Planted {
    Planted {
        beside: Some(Beside::Builds { cores }),
        ..mistake
    }
}
/// Two runs meet here. If the runner never has both going at once, the first says so.
#[derive(Default)]
struct Meeting {
    came: Mutex<usize>,
    news: Condvar,
}
impl Meeting {
    fn two(&self) {
        self.all(2)
    }
    /// Returns once so many have come.
    fn all(&self, many: usize) {
        let mut came = self.came.lock().expect("nobody panics here");
        *came += 1;
        self.news.notify_all();
        let waits = |came: &mut usize| *came < many;
        let (came, _) = (self.news.wait_timeout_while(came, LONG, waits)).expect("as above");
        let came = *came;
        assert!(
            came >= many,
            "the runner doesn't run {many} of them side by side"
        );
    }
}
fn run_with(limit: Duration) -> impl Fn(&str, Option<&str>) -> Ran {
    move |test, plant| {
        let path = test.strip_prefix("carrick-ladder ").expect("one of ours");
        let mut program = Command::new(env::current_exe().expect("this program"));
        program.args(["--include-ignored", "--exact", path]);
        match plant {
            Some(name) => program.env("CARRICK_PLANTED", name),
            None => program.env_remove("CARRICK_PLANTED"),
        };
        watch(program, limit)
    }
}
/// Far longer than a stand-in takes.
const LONG: Duration = Duration::from_secs(60);
fn one(tests: &'static [Witness]) -> Report {
    check(&[planted("a::B", tests)], "x86_64", &run_with(LONG))
}
/// The first line of the only error. What the test printed is below it.
fn only_error(report: &Report) -> &str {
    assert_eq!(report.noticed, [""; 0]);
    assert_eq!(report.errors.len(), 1, "{:?}", report.errors);
    report.errors[0].lines().next().expect("a line")
}

#[test]
fn a_mistake_that_is_noticed_is_no_error() {
    let report = one(&[Witness {
        test: "carrick-ladder stand_in::fails_if_planted",
        says: SAYS,
        only_on: None,
    }]);
    assert_eq!(report.errors, [""; 0]);
    assert_eq!(report.noticed, ["a::B"]);
}

#[test]
fn a_mistake_that_nobody_catches_is_reported() {
    // One test that notices doesn't make up for the other.
    let report = one(&[
        Witness {
            test: "carrick-ladder stand_in::fails_if_planted",
            says: SAYS,
            only_on: None,
        },
        Witness {
            test: "carrick-ladder stand_in::always_passes",
            says: SAYS,
            only_on: None,
        },
    ]);
    assert_eq!(
        only_error(&report),
        "a::B: with it planted, `carrick-ladder stand_in::always_passes` passes"
    );
}

#[test]
fn a_test_that_isnt_there_is_reported() {
    let report = one(&[Witness {
        test: "carrick-ladder stand_in::was_renamed",
        says: SAYS,
        only_on: None,
    }]);
    assert_eq!(
        only_error(&report),
        "a::B: with nothing planted, `carrick-ladder stand_in::was_renamed` isn't there, or is ignored"
    );
}

#[test]
fn a_test_that_is_broken_anyway_is_reported() {
    let report = one(&[Witness {
        test: "carrick-ladder stand_in::always_fails",
        says: SAYS,
        only_on: None,
    }]);
    assert_eq!(
        only_error(&report),
        "a::B: with nothing planted, `carrick-ladder stand_in::always_fails` fails"
    );
    assert!(report.errors[0].contains("broken anyway"), "{report:?}");
}

/// Such as KVM, which may refuse to run a guest on some machines (#4436).
#[test]
fn a_test_that_fails_for_another_reason_is_reported() {
    let report = one(&[Witness {
        test: "carrick-ladder stand_in::fails_if_planted",
        says: "a page is stale",
        only_on: None,
    }]);
    assert_eq!(
        only_error(&report),
        "a::B: with it planted, `carrick-ladder stand_in::fails_if_planted` fails, but doesn't say \"a page is stale\""
    );
    assert!(report.errors[0].contains(SAYS), "{report:?}");
}

#[test]
fn words_that_a_healthy_test_says_too_are_reported() {
    // None at all, what every test says, and its own name.
    for says in ["", "test result", "if_planted"] {
        let test = "carrick-ladder stand_in::fails_if_planted";
        let report = one(Box::leak(Box::new([Witness {
            test,
            says,
            only_on: None,
        }])));
        assert_eq!(
            only_error(&report),
            format!("a::B: with nothing planted, `{test}` says {says:?} too")
        );
    }
}

#[test]
fn a_process_that_dies_has_noticed_nothing() {
    let report = one(&[Witness {
        test: "carrick-ladder stand_in::dies_if_planted",
        says: SAYS,
        only_on: None,
    }]);
    assert_eq!(
        only_error(&report),
        "a::B: with it planted, `carrick-ladder stand_in::dies_if_planted` ends without a verdict"
    );
}

/// Miri ends the process too. But it says why, and that counts.
#[test]
fn what_miri_stops_has_been_noticed() {
    let run = |test: &str, plant: Option<&str>| run_with(LONG)(test, plant).under_miri();
    let tries = |tests| check(&[planted("a::B", tests)], "miri", &run);
    let report = tries(&[Witness {
        test: "carrick-ladder stand_in::is_stopped_by_miri_if_planted",
        says: SAYS,
        only_on: None,
    }]);
    assert_eq!((report.noticed, report.errors), (vec!["a::B"], vec![]));
    // A fake CPU under Miri panics and calls `process::exit(101)`; noticed only if it says the right words.
    let report = tries(&[Witness {
        test: "carrick-ladder stand_in::panics_and_exits_if_planted",
        says: SAYS,
        only_on: None,
    }]);
    assert_eq!((report.noticed, report.errors), (vec!["a::B"], vec![]));
    let report = tries(&[Witness {
        test: "carrick-ladder stand_in::panics_and_exits_if_planted",
        says: "something else",
        only_on: None,
    }]);
    assert_eq!(
        only_error(&report),
        "a::B: with it planted, `carrick-ladder stand_in::panics_and_exits_if_planted` fails, but doesn't say \"something else\""
    );
    // Whatever else ends it is no verdict there either.
    let report = tries(&[Witness {
        test: "carrick-ladder stand_in::dies_if_planted",
        says: SAYS,
        only_on: None,
    }]);
    assert_eq!(
        only_error(&report),
        "a::B: with it planted, `carrick-ladder stand_in::dies_if_planted` ends without a verdict"
    );
}

#[test]
fn a_test_that_hangs_is_killed_and_has_noticed_nothing() {
    let run = |test: &str, plant: Option<&str>| {
        // However slow this machine is, it's still there after a moment.
        let limit = plant.map_or(LONG, |_| Duration::from_millis(200));
        run_with(limit)(test, plant)
    };
    let mistake = planted(
        "a::B",
        &[Witness {
            test: "carrick-ladder stand_in::hangs_if_planted",
            says: SAYS,
            only_on: None,
        }],
    );
    assert_eq!(
        only_error(&check(&[mistake], "x86_64", &run)),
        "a::B: with it planted, `carrick-ladder stand_in::hangs_if_planted` is still running after 200ms"
    );
}

#[test]
fn no_two_mistakes_share_a_number() {
    // Found by trying. FNV-1a gives both the same 31 bits.
    let (first, second) = ("a::B52082", "a::B358921");
    assert_eq!(mistake_number(first), mistake_number(second));
    let test: &[Witness] = &[Witness {
        test: "carrick-ladder stand_in::fails_if_planted",
        says: SAYS,
        only_on: None,
    }];
    let report = check(
        &[planted(first, test), planted(second, test)],
        "x86_64",
        &run_with(LONG),
    );
    assert_eq!(
        report.errors,
        [format!("{second} and {first} have the same number")]
    );
    assert_ne!(mistake_number(""), 0);
}

#[test]
fn a_mistake_for_another_cpu_is_left_out() {
    let mistake = Planted {
        only_on: Some("aarch64"),
        ..planted(
            "a::B",
            &[Witness {
                test: "carrick-ladder stand_in::fails_if_planted",
                says: SAYS,
                only_on: None,
            }],
        )
    };
    let on_x86 = check(&[mistake], "x86_64", &|test, _| panic!("ran {test}"));
    assert_eq!(on_x86.left_out, [("a::B", "aarch64")]);
    let sum = "0 mistakes noticed, 1 left out, 1 of them only for aarch64, 0 errors";
    assert_eq!(on_x86.to_string(), sum);
    let on_arm64 = check(&[mistake], "aarch64", &run_with(LONG));
    assert_eq!((on_arm64.noticed, on_arm64.errors), (vec!["a::B"], vec![]));
}

#[test]
fn a_mistake_whose_tests_are_all_skipped_is_left_out() {
    let report = check(
        &[planted(
            "a::B",
            &[Witness {
                test: "carrick-ladder stand_in::fails_if_planted",
                says: SAYS,
                only_on: Some("aarch64"),
            }],
        )],
        "x86_64",
        &|test, _| panic!("ran {test}"),
    );
    assert_eq!(
        report.noticed, [""; 0],
        "all-skipped mistake must not count as noticed"
    );
    assert_eq!(report.left_out, [("a::B", "aarch64")]);
}

/// Its test does something only on GitHub's machines. Elsewhere it passes, and that isn't "nobody noticed".
#[test]
fn a_mistake_for_githubs_machines_is_left_out_elsewhere() {
    const ON_GITHUB: &[Witness] = &[Witness {
        test: "carrick-ladder stand_in::fails_if_planted",
        says: SAYS,
        only_on: Some("github"),
    }];
    let all = [planted("a::B", ON_GITHUB)];
    let report = |on_github| {
        let schedule = Schedule {
            cpu: "x86_64",
            workers: 1,
            machines: Machines::ONE,
            on_github,
            is_vm: &|_| false,
        };
        check_scheduled(&all, &schedule, &run_with(LONG))
    };
    let elsewhere = report(false);
    assert_eq!(elsewhere.left_out, [("a::B", "github")], "who tried it?");
    assert_eq!(elsewhere.noticed, [""; 0]);
    let there = report(true);
    assert_eq!((there.noticed, there.errors), (vec!["a::B"], vec![]));
}

#[test]
fn a_list_that_nobody_reads_is_reported() {
    let crates = ["carrick-one", "carrick-one-more"].map(str::to_owned);
    let all = [planted("carrick_one::B", &[])];
    assert_eq!(
        forgotten(&BTreeSet::from(crates), &all),
        ["nobody tries the mistakes of carrick-one-more"]
    );
}

const ONE_LANE_EACH: &[Lane] = &[
    Lane {
        name: "kernel",
        owns: &["the_kernel", "shared::door"],
    },
    Lane {
        name: "files",
        owns: &["shared::write", "the_files"],
    },
];

/// Nobody would plant it but a landing, and nobody would know that.
#[test]
fn a_list_in_no_lane_is_reported() {
    let at = |list| Planted {
        list,
        ..planted("a::B", &[])
    };
    let good = [
        at("the_kernel::mistakes"),
        at("the_kernel::mistakes::sched"),
        at("shared::mistakes::door"),
        at("shared::mistakes::write"),
    ];
    assert_eq!(misplaced(ONE_LANE_EACH, &good), [""; 0]);
    let new = [at("shared::mistakes::poll"), at("the_kernels::mistakes")];
    assert_eq!(
        misplaced(ONE_LANE_EACH, &new),
        [
            "no lane has the mistakes of shared::poll",
            "no lane has the mistakes of the_kernels"
        ]
    );
    let twice = [
        ONE_LANE_EACH[0],
        Lane {
            name: "all",
            owns: &["shared"],
        },
    ];
    assert_eq!(
        misplaced(&twice, &good[2..3]),
        ["kernel and all have the mistakes of shared::door"]
    );
}

/// What its code can do wrong, and what its tests have to notice, wherever that is.
#[test]
fn a_lane_plants_what_it_can_lose() {
    const OF_THE_KERNEL: &[Witness] = &[Witness {
        test: "the-kernel a::test",
        says: SAYS,
        only_on: None,
    }];
    const OF_BOTH: &[Witness] = &[
        OF_THE_KERNEL[0],
        Witness {
            test: "the-files a::test",
            says: SAYS,
            only_on: None,
        },
    ];
    let plants = |list, tests| {
        let mistake = Planted {
            list,
            ..planted("a::B", tests)
        };
        let lanes = ONE_LANE_EACH.iter().filter(|lane| lane.plants(&mistake));
        lanes.map(|lane| lane.name).collect::<Vec<_>>()
    };
    assert_eq!(plants("the_kernel::mistakes", OF_THE_KERNEL), ["kernel"]);
    assert_eq!(plants("the_kernel::mistakes", OF_BOTH), ["kernel", "files"]);
    assert_eq!(
        plants("shared::mistakes::write", OF_THE_KERNEL),
        ["kernel", "files"]
    );
    assert_eq!(plants("shared::mistakes::write", &[]), ["files"]);
}

/// Whoever asks for a lane by its name gets that, and not what the runner knows by the same one.
#[test]
fn no_two_lanes_share_a_name() {
    let mut names: Vec<_> = LANES.iter().map(|lane| lane.name).collect();
    names.extend(["list", "miri"]);
    assert_eq!(BTreeSet::from_iter(&names).len(), names.len());
}

#[test]
fn an_empty_list_is_reported() {
    let report = check(&[], "miri", &|test, _| panic!("ran {test}"));
    assert_eq!(only_error(&report), "there is nothing to plant");
}

#[test]
fn what_no_step_of_ci_tries_is_reported() {
    let miri = [Planted {
        only_on: Some("miri"),
        ..planted("a::B", &[])
    }];
    // They are a part of `scripts/miri.list`.
    let there = "steps:\n      - run: scripts/mistakes.sh\n      - run: scripts/miri.sh ${{ matrix.part }}\n";
    assert!(left_to_nobody(&miri, there).is_empty());
    let gone = there.replace("- run: scripts/miri.sh", "# - run: scripts/miri.sh");
    let error = left_to_nobody(&miri, &gone).concat();
    assert!(error.contains("no step"), "{error}");
    assert!(left_to_nobody(&[planted("a::B", &[])], &gone).is_empty());

    let arm = [Planted {
        only_on: Some("aarch64-linux"),
        ..planted("a::B", &[])
    }];
    let error = left_to_nobody(&arm, there).concat();
    assert!(error.contains("mistakes.sh aarch64-linux"), "{error}");
    let there = format!("{there}      - run: scripts/mistakes.sh aarch64-linux\n");
    assert!(left_to_nobody(&arm, &there).is_empty());
}

/// A repository with one package, whose only file of tests is this.
fn with_tests(text: &str) -> Folder {
    let root = Folder::new("sources").expect("a folder");
    let tests = root.join("crates/p/tests");
    fs::create_dir_all(&tests).expect("a folder in it");
    fs::write(tests.join("t.rs"), text).expect("a file in that");
    root
}

/// `a_signal_may_come_before_the_end` was one (#4912). An ordinary build ignores it, and the runner runs only what a mistake names.
#[test]
fn a_test_that_nobody_runs_is_named() {
    // Our own reader reads this file too, and shall take none of these for a test of ours.
    let text = [
        "#[test]",
        "fn everybody_runs_it() {}",
        "#[test]",
        "#[ignore = \"it only measures\"]",
        "fn a_person_runs_it() {}",
        "mod within {",
        "    #[test]",
        "    #[cfg_attr(",
        "        any(debug_assertions, not(carrick_planted)),",
        "        ignore = \"only a planted build can do that\"",
        "    )]",
        "    pub fn needs_a_mistake() {}",
        "}",
        "#[cfg(all(carrick_planted, target_os = \"macos\"))]",
        "#[test]",
        "fn is_there_only_then() {}",
        "#[cfg(all(carrick_planted, debug_assertions))]",
        "#[test]",
        "fn a_release_lacks_it() {}",
    ];
    let root = with_tests(&text.join("\n"));
    let tests = tests_in(&root).expect("one file");
    let lost = |all: &[Planted], steps: &str| run_by_nobody(&tests, all, steps);
    let errors = lost(&[], "# - run: cargo test within::needs_a_mistake");
    assert_eq!(errors.len(), 3, "nobody misses it: {errors:?}");
    let first = "crates/p/tests/t.rs:12: only a planted build runs `p within::needs_a_mistake`";
    assert!(errors[0].starts_with(first), "{errors:?}");
    assert!(errors[1].contains("`p is_there_only_then`"), "{errors:?}");
    assert!(errors[2].contains("`p a_release_lacks_it`"), "{errors:?}");

    // A mistake or a step of CI for each.
    let named = [planted(
        "a::B",
        &[
            Witness {
                test: "p is_there_only_then",
                says: SAYS,
                only_on: None,
            },
            Witness {
                test: "p a_release_lacks_it",
                says: SAYS,
                only_on: None,
            },
        ],
    )];
    let run = "- run: cargo test --release -p p --test t within::needs_a_mistake";
    let planted = "  env:\n    RUSTFLAGS: --cfg carrick_planted";
    assert_eq!(lost(&named, &format!("{run}\n{planted}")), [""; 0]);
    let of_another = run.replace("-p p", "-p q");
    for step in [
        run.into(),
        format!("{run}\n- run: another\n{planted}"),
        format!("{of_another}\n{planted}"),
        // The test is ignored unless it's a release.
        format!("{}\n{planted}", run.replace(" --release", "")),
    ] {
        let errors = lost(&named, &step);
        assert_eq!(errors.len(), 1, "that step doesn't run it:\n{step}");
    }
}

/// `TwoIsAYes` named one that only Linux has, and a Mac said so after 18 minutes (#4917). Any machine can say it at once.
#[test]
fn a_test_that_a_mac_lacks_is_named() {
    const TEST: &[Witness] = &[Witness {
        test: "p asks_linux",
        says: SAYS,
        only_on: None,
    }];
    let errors = |text: &str, only_on| {
        let mistake = Planted {
            only_on,
            ..planted("a::B", TEST)
        };
        let tests = tests_in(&with_tests(text)).expect("one file");
        assert_eq!(tests.len(), 1, "{tests:?}");
        missing_somewhere(&tests, &[mistake])
    };
    let of_linux = "#![cfg(target_os = \"linux\")]\n#[test]\nfn asks_linux() {}\n";
    assert_eq!(
        errors(of_linux, None),
        [
            "crates/p/tests/t.rs:3: `p asks_linux` doesn't run on macos with aarch64, and a::B needs it there"
        ],
        "nobody misses it"
    );
    // The runner on a Mac tries these too, and never those for x86-64.
    assert_eq!(errors(of_linux, Some("aarch64")).len(), 1);
    assert_eq!(errors(of_linux, Some("x86_64")), [""; 0]);
    assert_eq!(errors(of_linux, Some("aarch64-linux")), [""; 0]);
    for (its_own, missing) in [
        ("#[cfg(target_os = \"linux\")]", 1),
        (
            "#[cfg_attr(not(target_os = \"linux\"), ignore = \"needs Linux\")]",
            1,
        ),
        ("#[cfg(unix)]", 0),
        // The runner's build has them.
        ("#[cfg(debug_assertions)]", 0),
        ("#[cfg(not(debug_assertions))]", 2),
        // The runner has a planted build.
        ("#[cfg_attr(not(carrick_planted), ignore = \"\")]", 0),
        ("#[ignore = \"it only measures\"]", 2),
    ] {
        let text = format!("#[test]\n{its_own}\nfn asks_linux() {{}}\n");
        assert_eq!(errors(&text, None).len(), missing, "{its_own}");
    }
    // A mistake whose witnesses are all restricted to Linux has no test left on macOS.
    const LINUX_WITNESS: &[Witness] = &[Witness {
        test: "p asks_linux",
        says: SAYS,
        only_on: Some("linux"),
    }];
    let tests = tests_in(&with_tests(of_linux)).expect("one file");
    assert_eq!(
        missing_somewhere(&tests, &[planted("a::B", LINUX_WITNESS)]),
        ["a::B has no test that runs on macos with aarch64"]
    );
}

/// A test of a reader has sources in its strings. Those aren't ours, and none of their braces ends a module of ours.
#[test]
fn what_a_string_says_is_no_test() {
    let string = |begin: &str, end: &str| {
        let words = "mod theirs {\n#[test]\nfn theirs() {}\n}\n}\n    }\n// \\\"";
        [
            "mod ours {",
            "    #[test]",
            "    fn first<'a>() {",
            &format!("        let _ = ('\"', '\\'', b'\\\\', {begin}\\"),
            &format!("{words}{end}); // it's \"done"),
            "    }",
            "    #[test]",
            "    fn second() {}",
            "}",
            "#[test]",
            "fn third() {}",
        ]
        .join("\n")
    };
    for (begin, end) in [("\"", "\""), ("r##\"\"#", "\"##"), ("br#\"", "\"#")] {
        let tests = tests_in(&with_tests(&string(begin, end))).expect("one file");
        let names: Vec<_> = tests.iter().map(|test| test.path()).collect();
        let ours = ["ours::first", "ours::second", "third"];
        assert_eq!(names, ours, "a string is code: {begin}");
        // All of it belongs to the first one, so whoever changes a word there has changed that test.
        assert!(tests[0].code.contains("fn theirs"), "{:?}", tests[0].code);
        assert!(tests[0].code.ends_with("\n}\n"), "{:?}", tests[0].code);
    }
}

/// `OneMistakeIsntEnough` had a unit test too, and only a whole run said that this one has no machine (#5070).
#[test]
fn whoever_only_waits_has_a_machine() {
    let root = Folder::new("sources").expect("a folder");
    let test = |file: &str, name: &str| {
        let file = root.join("crates").join(file);
        fs::create_dir_all(file.parent().expect("a folder")).expect("a folder in it");
        fs::write(file, format!("#[test]\nfn {name}() {{}}\n")).expect("a file in that");
    };
    test("carrick-ladder/src/lib.rs", "a_unit");
    test("carrick-ladder/tests/plant.rs", "of_the_runner");
    test("carrick-ladder/tests/stumble.rs", "with_a_machine");
    test("carrick-sync/tests/storm.rs", "in_a_storm");
    test("carrick/src/lib.rs", "a_unit");
    test("carrick-bare/tests/kvm.rs", "a_row");
    let tests = tests_in(&root).expect("our own files");
    let errors = |beside, test| {
        let mistake = Planted {
            beside,
            ..planted(
                "a::B",
                vec![Witness {
                    test,
                    says: SAYS,
                    only_on: None,
                }]
                .leak(),
            )
        };
        carrick_ladder::sources::in_the_wrong_company(&tests, &[mistake])
    };
    let without = [
        "carrick-ladder a_unit",
        "carrick-ladder of_the_runner",
        "carrick-sync in_a_storm",
    ];
    for test in without {
        let said = errors(Some(Beside::Waits { cores: 1 }), test);
        assert_eq!(said.len(), 1, "nobody hears of it: {test}");
        let what = format!("`{test}` has no machine to wait beside, and a::B says `only_waits`");
        assert!(said[0].contains(&what), "{said:?}");
        assert_eq!(errors(None, test), [""; 0], "it doesn't say so");
    }
    for test in [
        "carrick-ladder with_a_machine",
        "carrick a_unit",
        "carrick-bare a_row",
        // Nobody finds this one. The runner does.
        "carrick-ladder made_by_a_macro",
    ] {
        assert_eq!(
            errors(Some(Beside::Waits { cores: 1 }), test),
            [""; 0],
            "{test}"
        );
    }
}
/// And the other way round: whoever only builds runs beside others, and a machine there would disturb their counts.
#[test]
fn whoever_only_builds_has_no_machine() {
    let root = Folder::new("sources").expect("a folder");
    let test = |file: &str, name: &str| {
        let file = root.join("crates").join(file);
        fs::create_dir_all(file.parent().expect("a folder")).expect("a folder in it");
        fs::write(file, format!("#[test]\nfn {name}() {{}}\n")).expect("a file in that");
    };
    test("carrick-ladder/tests/only_builds.rs", "builds");
    test("carrick-ladder/tests/embedder.rs", "runs_it_too");
    let tests = tests_in(&root).expect("our own files");
    let errors = |test| {
        let witness = Witness {
            test,
            says: SAYS,
            only_on: None,
        };
        let mistake = building(1, planted("a::B", vec![witness].leak()));
        carrick_ladder::sources::in_the_wrong_company(&tests, &[mistake])
    };
    assert_eq!(errors("carrick-ladder builds"), [""; 0]);
    let said = errors("carrick-ladder runs_it_too");
    assert_eq!(said.len(), 1, "nobody hears of it");
    let what = "`carrick-ladder runs_it_too` may start a machine, and a::B says `only_builds`";
    assert!(said[0].contains(what), "{said:?}");
}
/// A list says that a mistake only builds, and the runner looks at the program of its test. If that could start a machine, it runs alone, and
/// the run is red. One that really only builds meets one that waits, and nobody asks why it ends sooner.
#[test]
fn a_build_with_a_machine_is_refused() {
    const TESTS: [&[Witness]; 3] = [
        &[Witness {
            test: "p builds",
            says: SAYS,
            only_on: None,
        }],
        &[Witness {
            test: "p waits",
            says: SAYS,
            only_on: None,
        }],
        &[Witness {
            test: "p starts_a_machine",
            says: SAYS,
            only_on: None,
        }],
    ];
    let [builds, waits, starts] = TESTS;
    let all = [
        building(1, planted("b::Builds", builds)),
        waiting(1, planted("w::Waits", waits)),
        building(1, planted("b::Starts", starts)),
    ];
    let (healthy, with_mistakes) = (Meeting::default(), Meeting::default());
    let run = |test: &str, plant: Option<&str>| {
        match (test, plant) {
            ("p starts_a_machine", _) => {}
            (_, None) => healthy.two(),
            (_, Some(_)) => with_mistakes.two(),
        }
        let waits = test == "p waits";
        Ran {
            how: plant.map_or(How::Passed, |_| How::Failed),
            said: plant.map_or(String::new(), |_| SAYS.to_owned()),
            took: if waits { WAITS } else { Duration::ZERO },
        }
    };
    let schedule = Schedule {
        cpu: "x86_64",
        workers: 3,
        machines: Machines::ONE,
        on_github: false,
        is_vm: &|test| test != "p builds",
    };
    let report = check_scheduled(&all, &schedule, &run);
    let why =
        "b::Starts: `p starts_a_machine` should only build, and its program can start a machine";
    assert_eq!(report.errors, [why], "a machine goes unnoticed");
    assert_eq!(report.phases.vm_serial_runs, 1, "it runs alone");
    assert_eq!(report.phases.vm_waits_runs, 2);
    assert_eq!(report.hardly_waited, [], "it doesn't have to wait");
}
/// Three tests with a machine that meet, and `who` comes between them in the list. Says whether `who` had somebody beside it, and how many of
/// the three ran at once.
///
/// If there were room for `who`, it would start beside the first one, which stays until the other two have come. So this needs no luck.
fn beside_three_machines(who: Planted) -> (bool, usize) {
    const fn named(test: &'static str) -> Witness {
        Witness {
            test,
            says: SAYS,
            only_on: None,
        }
    }
    let all = [
        planted("v::A", &[const { named("p a") }]),
        who,
        planted("v::B", &[const { named("p b") }]),
        planted("v::C", &[const { named("p c") }]),
    ];
    let (healthy, with_mistakes) = (Meeting::default(), Meeting::default());
    let (now, most) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let done = AtomicUsize::new(0);
    // Noted, and not a panic: the first one would wait a minute for the others then.
    let has_company = AtomicBool::new(false);
    let run = |test: &str, plant: Option<&str>| {
        if test == who.tests[0].test {
            // The healthy ones come first. Then the same again, with the mistakes.
            let before = if plant.is_some() { 6 } else { 3 };
            if done.load(SeqCst) != before {
                has_company.store(true, SeqCst)
            }
        } else {
            most.fetch_max(now.fetch_add(1, SeqCst) + 1, SeqCst);
            plant.map_or(&healthy, |_| &with_mistakes).all(3);
            now.fetch_sub(1, SeqCst);
            done.fetch_add(1, SeqCst);
        }
        Ran {
            how: plant.map_or(How::Passed, |_| How::Failed),
            said: plant.map_or("", |_| SAYS).to_owned(),
            took: Duration::from_millis(5),
        }
    };
    let schedule = Schedule {
        cpu: "x86_64",
        workers: 8,
        machines: Machines(3),
        on_github: false,
        is_vm: &|_| true,
    };
    let report = check_scheduled(&all, &schedule, &run);
    assert_eq!(report.noticed.len(), all.len());
    assert_eq!(report.phases.vm_serial_runs, 4);
    (has_company.load(SeqCst), most.load(SeqCst))
}
/// There are never more than three. A build that has a machine has nobody beside it, so it waits until all three are done.
#[test]
fn only_so_many_machines_run_at_once() {
    const BUILDS: &[Witness] = &[Witness {
        test: "p builds",
        says: SAYS,
        only_on: None,
    }];
    let (has_company, most) = beside_three_machines(building(1, planted("b::Starts", BUILDS)));
    assert!(!has_company, "a machine too many");
    assert_eq!(most, 3, "how many machines ran at once");
}
/// And so does a test that needs CPUs which run at the same moment, or whose own short limit says the same as its mistake.
#[test]
fn some_have_the_host_to_themselves() {
    const FIRST: &[Witness] = &[Witness {
        test: UNDISTURBED[0].test,
        says: SAYS,
        only_on: None,
    }];
    let its = planted("u::First", FIRST);
    let (has_company, most) = beside_three_machines(its);
    assert!(!has_company, "somebody runs beside it");
    assert_eq!(most, 3, "how many of the others ran at once");

    // The runner says so of our own list.
    assert_eq!(undisturbed_no_more(&[its], &UNDISTURBED[..1]), [""; 0]);
    let renamed = undisturbed_no_more(&[its], &UNDISTURBED[..2]);
    assert_eq!(renamed.len(), 1, "{renamed:?}");
    assert!(renamed[0].contains(UNDISTURBED[1].test), "{renamed:?}");
}
#[test]
fn only_a_mac_runs_several_machines() {
    for (os, at_once) in [("macos", Machines(3)), ("linux", Machines::ONE)] {
        assert_eq!(Machines::on(os), at_once, "how many run at once on {os}");
    }
}
/// Cargo lets one of them at a time into a folder, and the others would wait for that inside their own limit. Here the first stays until
/// another run has begun, so two of them would meet if the runner let them.
#[test]
fn builds_never_meet() {
    const fn named(test: &'static str) -> Witness {
        Witness {
            test,
            says: SAYS,
            only_on: None,
        }
    }
    let all = [
        waiting(1, planted("w::A", &[const { named("p waits_a") }])),
        waiting(1, planted("w::B", &[const { named("p waits_b") }])),
        building(1, planted("b::A", &[const { named("p builds_a") }])),
        building(1, planted("b::B", &[const { named("p builds_b") }])),
    ];
    // How many build now, how many ever did at once, and in which order those with a mistake began.
    let (now, most) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let (healthy, with_mistakes) = (Meeting::default(), Meeting::default());
    let order = Mutex::new(Vec::new());
    let run = |test: &str, plant: Option<&str>| {
        let builds = test.starts_with("p builds_");
        if builds {
            most.fetch_max(now.fetch_add(1, SeqCst) + 1, SeqCst);
        }
        // There is room for two. So a build meets the other one if that may start, and one that waits if not.
        if plant.is_some() {
            order.lock().expect("nobody panics").push(builds);
            with_mistakes.two()
        } else {
            healthy.two()
        }
        if builds {
            now.fetch_sub(1, SeqCst);
        }
        Ran {
            how: plant.map_or(How::Passed, |_| How::Failed),
            said: plant.map_or(String::new(), |_| SAYS.to_owned()),
            took: WAITS,
        }
    };
    let schedule = Schedule {
        cpu: "x86_64",
        workers: 3,
        machines: Machines::ONE,
        on_github: false,
        is_vm: &|test| test.starts_with("p waits_"),
    };
    let report = check_scheduled(&all, &schedule, &run);
    assert_eq!(report.errors, [""; 0]);
    assert_eq!(report.noticed.len(), all.len());
    assert_eq!(most.load(SeqCst), 1, "two builds at once");
    let mut first = order.into_inner().expect("nobody panics");
    first.truncate(2);
    first.sort();
    assert_eq!(first, [false, true], "a build is among the first");
}
/// GitHub's machines have fewer cores than such a list says. Those that need none don't wait for the end of a build there.
///
/// No mistake: the two would wait a minute for each other before this is red.
#[test]
fn whoever_needs_no_core_runs_beside_a_big_build() {
    let named = |test| -> &'static [Witness] {
        vec![Witness {
            test,
            says: SAYS,
            only_on: None,
        }]
        .leak()
    };
    let all = [
        building(9, planted("b::Big", named("p builds"))),
        waiting(0, planted("w::Waits", named("p waits"))),
    ];
    let (healthy, with_mistakes) = (Meeting::default(), Meeting::default());
    let run = |_: &str, plant: Option<&str>| {
        plant.map_or(&healthy, |_| &with_mistakes).two();
        Ran {
            how: plant.map_or(How::Passed, |_| How::Failed),
            said: plant.map_or(String::new(), |_| SAYS.to_owned()),
            took: WAITS,
        }
    };
    let schedule = Schedule {
        cpu: "x86_64",
        workers: 4,
        machines: Machines::ONE,
        on_github: false,
        is_vm: &|test| test == "p waits",
    };
    let report = check_scheduled(&all, &schedule, &run);
    assert_eq!(report.errors, [""; 0]);
    assert_eq!(report.noticed.len(), all.len());
}

/// Under Miri each program of carrick-ladder takes most of a second to say that it doesn't have the test, and there are dozens.
#[test]
fn only_the_program_with_the_test_starts() {
    let root = with_tests(&["#[test]", "fn is_there() {}"].join("\n"));
    let package = root.join("crates/p");
    fs::create_dir_all(package.join("src")).expect("another folder");
    let within = ["mod within {", "    #[test]", "    fn is_there() {}", "}"];
    fs::write(package.join("src/lib.rs"), within.join("\n")).expect("a crate");
    fs::copy(package.join("tests/t.rs"), package.join("tests/u.rs")).expect("another file");
    let tests = tests_in(&root).expect("three files");
    for (name, programs) in [
        ("p within::is_there", &["--lib"][..]),
        ("p is_there", &["--test=t", "--test=u"]),
        ("p isnt_there", &[]),
    ] {
        assert_eq!(only_with(&tests, name), programs, "they all start");
    }
}

/// The compiler and we read the same tests in this very program, wherever its modules are.
#[test]
fn whoever_reads_finds_what_the_compiler_finds() {
    let here = env::current_exe().expect("this program");
    let compiled = list_tests(&here, LONG).expect("its tests");
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let all = tests_in(&root).expect("our own tests");
    let on = if cfg!(target_os = "macos") {
        Build::MAC
    } else if cfg!(target_arch = "x86_64") {
        Build::KVM
    } else {
        Build::ARM_LINUX
    };
    let ours = |at: &str| at.contains("tests/plant.rs:") || at.contains("tests/plant/");
    let read = all
        .iter()
        .filter(|test| ours(&test.at) && test.is_there(on));
    let read: BTreeSet<_> = read
        .filter_map(|test| test.name.strip_prefix("carrick-ladder "))
        .collect();
    let compiled: BTreeSet<_> = compiled.iter().map(|name| &name[..]).collect();
    assert_eq!(read, compiled, "the compiler has other tests");
}

/// Whoever moves the lists compares this before and after. So nothing may be missing from it.
#[test]
fn a_list_says_all_about_each_mistake() {
    const TWO: &[Witness] = &[
        Witness {
            test: "p b::one",
            says: "a \"word\"",
            only_on: None,
        },
        Witness {
            test: "p a::two",
            says: "another",
            only_on: None,
        },
    ];
    let [first, second] = [planted("b::B", TWO), planted("a::A", &TWO[..1])];
    let before = listed(&[first, second]);
    assert_eq!(
        before,
        "a::A: p b::one says \"a \\\"word\\\"\"\n\
         b::B: p a::two says \"another\"\n\
         b::B: p b::one says \"a \\\"word\\\"\"\n"
    );
    assert_eq!(listed(&[second, first]), before, "in another order");
    const OTHER_WORDS: &[Witness] = &[Witness {
        test: "p b::one",
        says: "a",
        only_on: None,
    }];
    let changes = [
        ("a mistake is gone", vec![first]),
        ("it's there twice", vec![first, second, second]),
        (
            "it has another name",
            vec![first, planted("a::C", second.tests)],
        ),
        ("a test is gone", vec![planted("b::B", &TWO[..1]), second]),
        ("no test is left", vec![first, planted("a::A", &[])]),
        (
            "it has other words",
            vec![first, planted("a::A", OTHER_WORDS)],
        ),
        (
            "it's for another CPU",
            vec![
                first,
                Planted {
                    only_on: Some("miri"),
                    ..second
                },
            ],
        ),
        ("it waits", vec![first, waiting(0, second)]),
        (
            "a single test is for another OS",
            vec![
                first,
                planted(
                    "a::A",
                    &[Witness {
                        test: "p b::one",
                        says: "a \"word\"",
                        only_on: Some("linux"),
                    }],
                ),
            ],
        ),
    ];
    for (what, after) in changes {
        assert_ne!(
            listed(&after),
            before,
            "{what}, and the list doesn't say so"
        )
    }
    assert!(listed(&[planted("a::A", &[])]).contains("no test"));
    assert!(
        listed(&[planted(
            "a::A",
            &[Witness {
                test: "p b::one",
                says: "a \"word\"",
                only_on: Some("linux"),
            }],
        )])
        .contains("(only on linux)")
    );
}

#[test]
fn a_name_that_two_tests_have_is_reported() {
    // Without `--exact`, this finds two.
    let run = |test: &str, _: Option<&str>| {
        let mut program = Command::new(env::current_exe().expect("this program"));
        program.args(["--include-ignored", "--skip", "hangs", test]);
        watch(program, LONG)
    };
    let ran = run("stand_in::always_", None);
    assert_eq!(ran.how, How::NotOne(2), "{}", ran.said);
}

/// This program, as if the runner had built it.
fn ours() -> TestBinary {
    let exe = env::current_exe().expect("this program");
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    TestBinary {
        package: "carrick-ladder".to_owned(),
        target: "plant".to_owned(),
        tests: list_tests(&exe, LONG).expect("the stand-ins"),
        exe,
        manifest_dir: manifest_dir.to_path_buf(),
        manifest_path: manifest_dir.join("Cargo.toml"),
        uses_vm: false,
    }
}
fn run_ours(binaries: &[TestBinary], test: &str, plant: Option<&str>) -> Ran {
    let hangs = test.ends_with("hangs_if_planted") && plant.is_some();
    let limit = if hangs {
        Duration::from_millis(200)
    } else {
        LONG
    };
    let cargo = env!("CARGO");
    run_built(
        binaries,
        test,
        Told {
            plant,
            ..Told::default()
        },
        cargo,
        &["--include-ignored"],
        limit,
    )
}

/// How a warning begins that makes no run red.
const CLOSE: &str = "::warning title=Close to its limit::";
/// On a slower machine it would be over its limit. One that hangs has used all of it, whatever machine this is.
#[test]
fn whoever_comes_close_to_a_limit_says_so() {
    let mut runner = Command::new(env::current_exe().expect("this program"));
    let test = "stand_in::runs_three";
    runner.args(["--include-ignored", "--nocapture", "--exact", test]);
    let ran = watch(runner, LONG);
    assert_eq!(ran.how, How::Passed, "{}", ran.said);
    let all: Vec<_> = ran
        .said
        .lines()
        .filter_map(|line| line.strip_prefix(CLOSE))
        .collect();
    assert!(all.contains(&"its own"), "what a test says itself: {all:?}");
    let hangs = "carrick-ladder stand_in::hangs_if_planted with m::Hangs planted took ";
    let is_it =
        |line: &&str| line.starts_with(hangs) && line.ends_with(" s, and its limit is 0.2 s");
    assert!(all.iter().any(is_it), "a run close to its limit: {all:?}");
    assert_eq!(all.len(), 2, "and nobody else: {all:?}");
}

/// The test itself hears which case the list names, and hears of none when nothing is planted.
#[test]
fn a_test_hears_which_case_is_meant() {
    let binaries = [ours()];
    let its = "carrick-ladder stand_in::wants_the_case_of_heirs";
    let run = |case| {
        let args = &["--include-ignored"];
        run_built(
            &binaries,
            its,
            Told {
                plant: Some("m::Any"),
                case,
                jobs: None,
            },
            env!("CARGO"),
            args,
            LONG,
        )
        .how
    };
    assert_eq!(run(Some("heirs")), How::Passed);
    assert_eq!(run(Some("nested")), How::Failed);
    assert_eq!(run(None), How::Failed);
}
/// The number in the list is a promise to whoever runs beside it, and Cargo keeps it only if somebody tells it.
#[test]
fn a_build_hears_how_many_cores_it_has() {
    const ITS: &str = "carrick-ladder stand_in::wants_three_jobs";
    const TESTS: &[Witness] = &[Witness {
        test: ITS,
        says: SAYS,
        only_on: None,
    }];
    let all = [
        building(3, planted("b::A", TESTS)),
        building(2, planted("b::B", TESTS)),
        waiting(7, planted("w::C", TESTS)),
    ];
    let jobs = build_jobs(&all, ITS);
    assert_eq!(jobs, Some(3), "the most that a list says");
    assert_eq!(build_jobs(&all[2..], ITS), None, "it doesn't build");
    assert_eq!(build_jobs(&all, "p another"), None);
    // With nothing planted as well as with a mistake.
    for plant in [None, Some("b::A")] {
        let told = Told {
            plant,
            case: None,
            jobs,
        };
        let args = &["--include-ignored"];
        let ran = run_built(&[ours()], ITS, told, env!("CARGO"), args, LONG);
        // In one line, because the runner of the mistakes reads this and counts results.
        let why = "how many jobs Cargo may start";
        assert_eq!(ran.how, How::Passed, "{why}: {:?}", ran.said);
    }
}
/// Somebody has tried a mistake by hand, and `CARRICK_CASE` is still set. An ordinary run would go through one case and pass.
#[test]
fn a_case_that_somebody_left_behind_is_an_error() {
    let binaries = [ours()];
    let run = |plant, case| {
        let its = "carrick-ladder stand_in::goes_through_cases";
        let args = &["--include-ignored"];
        let told = Told {
            plant,
            case,
            jobs: None,
        };
        run_built(&binaries, its, told, env!("CARGO"), args, LONG)
    };
    let all = run(None, None);
    assert_eq!(all.how, How::Passed, "{}", all.said);
    assert!(all.said.contains("it has all of its cases"), "{}", all.said);
    let mut by_hand = Command::new(&binaries[0].exe);
    by_hand.args([
        "--include-ignored",
        "--exact",
        "stand_in::goes_through_cases",
    ]);
    by_hand
        .env("CARRICK_CASE", "heirs")
        .env_remove("CARRICK_ALONE")
        .env_remove("CARRICK_PLANTED");
    let left_behind = watch(by_hand, LONG);
    assert_eq!(left_behind.how, How::Failed, "{}", left_behind.said);
    let why = "CARRICK_CASE is \"heirs\", and this run plants no mistake";
    assert!(left_behind.said.contains(why), "{}", left_behind.said);
    // `scripts/ready.sh` runs a new program like this, and knows that the others don't run.
    let alone = run(None, Some("heirs"));
    // In one line, because the runner of the mistakes reads this and counts results.
    assert_eq!(alone.how, How::Passed, "a case alone: {:?}", alone.said);
    assert!(
        alone.said.contains("it has only some of its cases"),
        "{}",
        alone.said
    );
    // Only a build with mistakes can plant one.
    let planted = run(Some("m::Any"), Some("heirs"));
    let (how, says) = match cfg!(carrick_planted) {
        true => (How::Passed, "it has only some of its cases"),
        false => (How::Failed, why),
    };
    assert_eq!(planted.how, how, "{}", planted.said);
    assert!(planted.said.contains(says), "{}", planted.said);
}

#[test]
fn run_built_reports_every_failure_mode() {
    let binaries = [ours()];
    let run_one = |test: &str, plant: Option<&str>| run_ours(&binaries, test, plant);
    let all = [
        planted(
            "m::Noticed",
            &[Witness {
                test: "carrick-ladder stand_in::fails_if_planted",
                says: SAYS,
                only_on: None,
            }],
        ),
        planted(
            "m::Unnoticed",
            &[Witness {
                test: "carrick-ladder stand_in::always_passes",
                says: SAYS,
                only_on: None,
            }],
        ),
        planted(
            "m::OtherWords",
            &[Witness {
                test: "carrick-ladder stand_in::fails_if_planted",
                says: "something else",
                only_on: None,
            }],
        ),
        planted(
            "m::Hangs",
            &[Witness {
                test: "carrick-ladder stand_in::hangs_if_planted",
                says: SAYS,
                only_on: None,
            }],
        ),
        planted(
            "m::Crashes",
            &[Witness {
                test: "carrick-ladder stand_in::dies_if_planted",
                says: SAYS,
                only_on: None,
            }],
        ),
        planted(
            "m::EnvOk",
            &[Witness {
                test: "carrick-ladder stand_in::checks_cargo_env",
                says: SAYS,
                only_on: None,
            }],
        ),
    ];
    // Side by side with others, alone, and among those that wait.
    for (machine, waits) in [
        (false, None),
        (true, None),
        (true, Some(Beside::Waits { cores: 1 })),
    ] {
        let all = all.map(|mistake| Planted {
            beside: waits,
            ..mistake
        });
        let schedule = Schedule {
            cpu: "x86_64",
            workers: 4,
            machines: Machines::ONE,
            on_github: false,
            is_vm: &|_| machine,
        };
        let report = check_scheduled(&all, &schedule, &run_one);
        assert_eq!(report.noticed, ["m::Noticed", "m::EnvOk"]);
        let first_lines: Vec<&str> = report
            .errors
            .iter()
            .map(|err| err.lines().next().expect("a line"))
            .collect();
        assert_eq!(
            first_lines,
            [
                "m::Unnoticed: with it planted, `carrick-ladder stand_in::always_passes` passes",
                "m::OtherWords: with it planted, `carrick-ladder stand_in::fails_if_planted` fails, but doesn't say \"something else\"",
                "m::Hangs: with it planted, `carrick-ladder stand_in::hangs_if_planted` is still running after 200ms",
                "m::Crashes: with it planted, `carrick-ladder stand_in::dies_if_planted` ends without a verdict",
            ],
            "with a machine: {machine}, waits: {waits:?}"
        );
    }
}

/// Whatever is wrong with a test, it says so by itself, and nobody plants anything.
#[test]
fn run_built_reports_every_test_that_is_broken_anyway() {
    let binaries = [ours()];
    let never = |test: &str, plant: Option<&str>| {
        assert_eq!(plant, None, "{test} doesn't pass, and is planted");
        run_ours(&binaries, test, plant)
    };
    let all: [(&[Witness], &str); 3] = [
        (
            &[Witness {
                test: "carrick-ladder stand_in::was_renamed",
                says: SAYS,
                only_on: None,
            }],
            "`carrick-ladder stand_in::was_renamed` isn't there, or is ignored",
        ),
        (
            &[Witness {
                test: "carrick-ladder stand_in::always_fails",
                says: SAYS,
                only_on: None,
            }],
            "`carrick-ladder stand_in::always_fails` fails",
        ),
        (
            &[Witness {
                test: "carrick-ladder stand_in::fails_if_planted",
                says: "if_planted",
                only_on: None,
            }],
            "`carrick-ladder stand_in::fails_if_planted` says \"if_planted\" too",
        ),
    ];
    for (tests, says) in all {
        for (machine, waits) in [
            (false, None),
            (true, None),
            (true, Some(Beside::Waits { cores: 1 })),
        ] {
            let one = Planted {
                beside: waits,
                ..planted("m::Broken", tests)
            };
            let schedule = Schedule {
                cpu: "x86_64",
                workers: 4,
                machines: Machines::ONE,
                on_github: false,
                is_vm: &|_| machine,
            };
            let report = check_scheduled(&[one], &schedule, &never);
            let lines: Vec<_> = report.errors.iter().map(|e| e.lines().next()).collect();
            let want = format!("m::Broken: with nothing planted, {says}");
            assert_eq!(lines, [Some(&*want)], "{machine}, waits: {waits:?}");
            assert_eq!((report.noticed.len(), report.not_tried), (0, 1));
        }
    }
}

/// Such as one that the runner has lost. Nothing else would find that.
#[test]
fn a_test_that_nobody_ran_has_noticed_nothing() {
    let noticed = || Some(Ok(SAYS.to_owned()));
    assert_eq!(errors_of("a::B", &[noticed(), noticed()]), [""; 0]);
    assert_eq!(
        errors_of("a::B", &[noticed(), None]),
        ["a::B: internal error: witness did not run"]
    );
    let failed = Some(Err("it passes".to_owned()));
    assert_eq!(errors_of("a::B", &[failed, noticed()]), ["a::B: it passes"]);
}

/// Whoever names a test wants it to run. libtest says "ok" even if the build ignores it, and cargo passes that on.
#[test]
fn a_named_test_that_is_ignored_is_an_error() {
    let us = env::current_exe().expect("this program");
    let runner = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/run-test.sh");
    let end = |mut command: Command, args: &[&str]| {
        command.args(args).env_remove("CARRICK_PLANTED");
        let out = command.output().expect("it's there");
        let said = [out.stdout, out.stderr].concat();
        (
            out.status.code(),
            String::from_utf8_lossy(&said).into_owned(),
        )
    };
    let by_it = |args: &[&str]| {
        let mut runner = Command::new(&runner);
        runner.arg(&us);
        end(runner, args)
    };
    let ignored = "stand_in::always_passes";
    let runs = "a_test_that_nobody_ran_has_noticed_nothing";
    let didnt = format!("error: {ignored} didn't run, because this build ignores it");

    let (code, said) = end(Command::new(&us), &["--exact", ignored]);
    assert_eq!(code, Some(0), "libtest says so itself now: {said}");
    for args in [
        &["--exact", ignored][..],
        &[ignored, "--exact"],
        &["--exact", runs, ignored],
    ] {
        let (code, said) = by_it(args);
        assert_eq!(code, Some(1), "{args:?} passes: {said}");
        assert!(said.contains(&didnt), "{args:?}: {said}");
        assert!(
            said.contains("ignored, a stand-in"),
            "it doesn't say why: {said}"
        );
    }
    // Somebody who knows that it's ignored, or who doesn't want it.
    for args in [
        &["--exact", "--include-ignored", ignored][..],
        &["--exact", runs],
        &["--exact", runs, "--skip", ignored],
        &["--exact", ignored, "--list"],
    ] {
        let (code, said) = by_it(args);
        assert_eq!(code, Some(0), "{args:?} fails: {said}");
    }
    // And whatever fails, still fails.
    let (code, _) = by_it(&["--exact", "--include-ignored", "stand_in::always_fails"]);
    assert_eq!(code, Some(101));

    let config = include_str!("../../../.cargo/config.toml");
    for arch in ["x86_64", "aarch64"] {
        let has_it = format!("[target.{arch}-unknown-linux-gnu]\nrunner = \"scripts/run-test.sh\"");
        assert!(config.contains(&has_it), "cargo doesn't ask it for {arch}");
    }
}

/// A name that no test has. Cargo gives each test program all names, so only one that is alone knows that a name is wrong.
#[test]
fn a_mistyped_name_is_an_error() {
    use std::os::unix::process::CommandExt;
    let runner = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/run-test.sh");
    // Somebody who is called cargo, was asked for `asked`, and runs us as cargo does.
    let by_cargo = |asked: &str, args: &str| {
        let mut cargo = Command::new("sh");
        cargo.arg0("cargo").env_remove("CARRICK_PLANTED");
        cargo.args(["-c", "eval $START"]).args(asked.split(' '));
        cargo.env("START", r#""$RUNNER" "$US" $ARGS; exit $?"#);
        cargo.env("RUNNER", &runner);
        cargo.env("US", env::current_exe().expect("this program"));
        let out = cargo.env("ARGS", args).output().expect("it's there");
        let said = [out.stdout, out.stderr].concat();
        (
            out.status.code(),
            String::from_utf8_lossy(&said).into_owned(),
        )
    };
    let wrong = "--exact a_test_that_nobody_has";
    for alone in [
        "test -p carrick-ladder --test plant",
        "test --package=carrick-ladder --test=plant -q",
        "test -pcarrick-ladder --lib",
        // Only this crate has a `plant`.
        "test --test plant -- --exact a_test_that_nobody_has",
    ] {
        let (code, said) = by_cargo(alone, wrong);
        assert_eq!(code, Some(1), "{alone}: {said}");
        let why = "has no test with the whole name a_test_that_nobody_has, so that didn't run";
        assert!(said.contains(why), "{alone}: {said}");
        let right = "a_test_that_nobody_ran_has_noticed_nothing";
        for args in [
            format!("--exact {right}"),
            format!("--exact {right} --skip nobody --test-threads 1"),
            "--exact --include-ignored stand_in::always_passes".to_owned(),
            // Substring filter without `--exact` that matches a test still passes.
            right.to_owned(),
        ] {
            let (code, said) = by_cargo(alone, &args);
            assert_eq!(code, Some(0), "{alone}, {args}: {said}");
        }
        // Substring filter without `--exact` that matches no test is red at once.
        let (code, said) = by_cargo(alone, "a_filter_that_matches_nothing");
        assert_eq!(code, Some(1), "{alone} empty filter: {said}");
        assert!(
            said.contains("has no test matching a_filter_that_matches_nothing, so nothing ran"),
            "{alone}: {said}"
        );
    }
    for several in [
        "test",
        "test -p carrick-ladder",
        "test -p carrick-ladder --test plant --test limits",
        "test -p carrick-ladder --test pl*",
        "test -p carrick-ladder -p carrick-kernel --lib",
        "test --lib",
        "test --tests --test plant",
        // More than one crate has a `linux`.
        "test --test linux",
        "test -- --test plant",
    ] {
        let (code, said) = by_cargo(several, wrong);
        assert_eq!(code, Some(0), "{several}: {said}");
    }
}

/// Somebody may have set the variable by hand, to try one.
#[test]
fn a_healthy_run_has_nothing_planted_from_outside() {
    let test = "carrick-ladder stand_in::starts_a_healthy_run";
    let ran = run_with(LONG)(test, Some("from::Outside"));
    assert_eq!(ran.how, How::Passed, "{}", ran.said);
}

/// Two packages may have a test of the same name.
#[test]
fn only_the_named_package_is_run() {
    let other = TestBinary {
        package: "carrick-other".to_owned(),
        ..ours()
    };
    let both = [other, ours()];
    let ran = |test| run_ours(&both, test, None);
    let one = ran("carrick-ladder stand_in::always_passes");
    assert_eq!(one.how, How::Passed, "{}", one.said);
    let none = ran("carrick-third stand_in::always_passes");
    assert_eq!(none.how, How::NotOne(0), "{}", none.said);
}

#[test]
fn a_test_has_a_machine_if_its_program_has_one() {
    let made_up = |package: &str, test: &str, uses_vm| TestBinary {
        package: package.to_owned(),
        tests: BTreeSet::from([test.to_owned()]),
        uses_vm,
        ..ours()
    };
    let both = [made_up("one", "a::b", true), made_up("two", "c", false)];
    let ask = |test| test_uses_vm(&both, test);
    let asked = ["one a::b", "two c", "two a::b", "one c", "three a::b"].map(ask);
    assert_eq!(asked, [true, false, false, false, false]);
}

/// Then `nm` or whoever reads it is wrong, and all machines would run side by side with everything else.
#[test]
fn a_waiter_without_a_machine_is_reported() {
    let test: &[Witness] = &[Witness {
        test: "carrick-ladder stand_in::fails_if_planted",
        says: SAYS,
        only_on: None,
    }];
    let schedule = Schedule {
        cpu: "x86_64",
        workers: 2,
        machines: Machines::ONE,
        on_github: false,
        is_vm: &|_| false,
    };
    let report = check_scheduled(
        &[waiting(0, planted("a::B", test))],
        &schedule,
        &run_with(LONG),
    );
    let machine = "should wait beside other machines, and has none";
    let error = format!("a::B: `{}` {machine}", test[0].test);
    assert_eq!(report.errors, [error]);
}

/// If the runner itself breaks, it ends, wherever that happens. Whoever had to start the program is gone then, and
/// nobody may wait for them.
#[test]
fn a_program_that_cant_be_started_ends_the_runner() {
    let all = [
        planted(
            "a::First",
            &[Witness {
                test: "carrick-ladder stand_in::fails_if_planted",
                says: SAYS,
                only_on: None,
            }],
        ),
        planted(
            "a::Second",
            &[Witness {
                test: "carrick-ladder stand_in::checks_cargo_env",
                says: SAYS,
                only_on: None,
            }],
        ),
    ];
    let there = ours();
    let gone = TestBinary {
        exe: PathBuf::from("/nobody/has/this"),
        ..ours()
    };
    // With one worker, one comes after the other. So these are the runs until the first that can't be started.
    for (machine, waits, plant, runs) in [
        (false, None, false, 1),
        (false, None, true, 3),
        (true, None, false, 1),
        (true, None, true, 3),
        (true, Some(Beside::Waits { cores: 1 }), false, 1),
        (true, Some(Beside::Waits { cores: 1 }), true, 3),
    ] {
        let all = all.map(|mistake| Planted {
            beside: waits,
            ..mistake
        });
        let started = Arc::new(AtomicUsize::new(0));
        let (there, gone, counts) = (there.clone(), gone.clone(), started.clone());
        let (tell, news) = channel();
        thread::spawn(move || {
            let run = |test: &str, planted: Option<&str>| {
                counts.fetch_add(1, SeqCst);
                let wrong = planted.is_some() == plant;
                run_ours(
                    slice::from_ref(if wrong { &gone } else { &there }),
                    test,
                    planted,
                )
            };
            let schedule = Schedule {
                cpu: "x86_64",
                workers: 1,
                machines: Machines::ONE,
                on_github: false,
                is_vm: &|_| machine,
            };
            let ends = catch_unwind(AssertUnwindSafe(|| check_scheduled(&all, &schedule, &run)));
            tell.send(ends.map(|report| report.errors))
        });
        let what = format!("with a machine: {machine}, waits: {waits:?}, planted: {plant}");
        let ends = news.recv_timeout(LONG);
        let ends = ends.unwrap_or_else(|_| panic!("the runner waits for nobody, {what}"));
        assert!(ends.is_err(), "it goes on, {what}: {ends:?}");
        assert_eq!(started.load(SeqCst), runs, "{what}");
    }
}

#[test]
fn run_built_reports_duplicate_binaries() {
    let test = "carrick-ladder stand_in::always_passes";
    let ran = run_ours(&[ours(), ours()], test, None);
    assert_eq!(ran.how, How::NotOne(2), "{}", ran.said);
}

#[test]
fn parse_helpers_keep_only_test_executables() {
    let meta = r#"{"packages":[
        {"id":"pkg-a","name":"alpha"},
        {"id":"pkg-b","name":"beta"}
    ]}"#;
    let ids = parse_package_ids(meta).expect("metadata");
    assert_eq!(ids.get("pkg-a").map(String::as_str), Some("alpha"));
    let msgs = [
        r#"{"reason":"build-script-executed","package_id":"pkg-a"}"#,
        r#"{"reason":"compiler-artifact","package_id":"pkg-a","manifest_path":"/w/crates/alpha/Cargo.toml","target":{"name":"alpha"},"profile":{"test":false},"executable":"/w/target/alpha"}"#,
        r#"{"reason":"compiler-artifact","package_id":"pkg-a","manifest_path":"/w/crates/alpha/Cargo.toml","target":{"name":"alpha"},"profile":{"test":true},"executable":null}"#,
        r#"{"reason":"compiler-artifact","package_id":"pkg-b","manifest_path":"/w/crates/beta/Cargo.toml","target":{"name":"unit"},"profile":{"test":true},"executable":"/w/target/deps/unit-123"}"#,
    ]
    .join("\n");
    let bins = parse_artifacts(&msgs, &ids).expect("artifacts");
    assert_eq!(bins.len(), 1);
    assert_eq!(bins[0].package, "beta");
    assert_eq!(bins[0].target, "unit");
    assert_eq!(bins[0].exe, PathBuf::from("/w/target/deps/unit-123"));
    assert_eq!(bins[0].manifest_dir, PathBuf::from("/w/crates/beta"));
    assert_eq!(
        bins[0].manifest_path,
        PathBuf::from("/w/crates/beta/Cargo.toml")
    );
    let listed = parse_test_list("a::one: test\nb::two: benchmark\nc::three: test\n");
    assert_eq!(
        listed,
        BTreeSet::from(["a::one".to_owned(), "c::three".to_owned()])
    );
}

#[test]
fn build_tests_signs_each_executable_once() {
    let exe = env::current_exe().expect("this program");
    let signed = Mutex::new(Vec::<PathBuf>::new());
    let sign = |path: &Path| {
        signed.lock().expect("lock").push(path.to_path_buf());
        Ok(())
    };
    let (bins, timing) = stub::built("plant-signs", &exe, None, (LONG, LONG), Some(&sign))
        .expect("build_tests succeeds");
    assert_eq!(bins.len(), 2);
    assert_eq!(signed.lock().expect("lock").as_slice(), &[exe]);
    assert_eq!(timing.vm_binaries, 0);
    assert!(bins[0].tests.contains("stand_in::fails_if_planted"));
}

/// Cargo names the programs that it has built before it comes to the one that it can't build.
#[test]
fn a_build_or_a_list_that_fails_is_an_error() {
    let exe = env::current_exe().expect("this program");
    let stubs = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/plant");
    // Only what never ends has the short limit. `cargo metadata` shares the build's, so on a slow machine it may be
    // the one that runs into it.
    let soon = Duration::from_millis(200);
    let (lists, says_so) = (stubs.join("lists_and_fails"), "failed:\na_test: test");
    for (name, exe, ends, limits, says) in [
        (
            "build-fails",
            &exe,
            Some("fails"),
            (LONG, LONG),
            "cargo test --no-run failed",
        ),
        (
            "build-hangs",
            &exe,
            Some("hangs"),
            (soon, LONG),
            "is still running after 200ms",
        ),
        ("list-fails", &lists, None, (LONG, LONG), says_so),
        (
            "list-hangs",
            &stubs.join("lists_and_hangs"),
            None,
            (LONG, soon),
            "timed out after 200ms",
        ),
    ] {
        let built = stub::built(&format!("plant-{name}"), exe, ends, limits, None);
        let error = built.expect_err(name);
        assert!(error.contains(says), "{name}: {error}");
    }
}

#[test]
fn run_signed_sign_only_signs_without_running() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("plant-run-signed");
    fs::create_dir_all(&dir).expect("tmp dir");
    let log = dir.join("codesign.log");
    let ran_marker = dir.join("ran");
    let stubs = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/plant");
    let target = stubs.join("target");
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let script = root.join("scripts/run-signed.sh");
    let path = format!("{}:{}", stubs.display(), env::var("PATH").expect("PATH"));

    let _ = fs::remove_file(&log);
    let _ = fs::remove_file(&ran_marker);
    let status = Command::new("sh")
        .arg(&script)
        .arg("--sign-only")
        .arg(&target)
        .env("PATH", &path)
        .env("FAKE_CODESIGN_LOG", &log)
        .env("FAKE_TARGET_MARKER", &ran_marker)
        .status()
        .expect("run --sign-only");
    assert!(status.success());
    assert!(!ran_marker.exists(), "--sign-only must not execute target");
    let signed = fs::read_to_string(&log).expect("codesign log");
    assert!(
        signed.contains("--sign - --force --entitlements"),
        "{signed}"
    );
    assert!(
        signed.contains("crates/carrick-hvf/hv.entitlements"),
        "{signed}"
    );
    assert!(signed.contains(&*target.to_string_lossy()), "{signed}");

    let status = Command::new("sh")
        .arg(&script)
        .arg(&target)
        .env("PATH", &path)
        .env("FAKE_CODESIGN_LOG", &log)
        .env("FAKE_TARGET_MARKER", &ran_marker)
        .status()
        .expect("run without --sign-only");
    assert!(status.success());
    assert!(ran_marker.exists(), "normal mode must execute target");
}

#[test]
fn symbol_links_vm_distinguishes_hypervisor_binaries() {
    for (nm, machine) in [
        (
            "0000000000198730 t _ZN10kvm_ioctls10kvm_ioctls12KVM_GET_REGS17h92872b19cbcd5612E\n",
            Some(true),
        ),
        (
            "0000000000123456 T _RNvMs_11carrick_kvm3Kvm6create\n",
            Some(true),
        ),
        ("                 U _hv_vm_create\n", Some(true)),
        (
            "0000000100001234 T _ZN11carrick_hvf3Hvf6createE\n",
            Some(true),
        ),
        (
            "0000000000001000 t _ZN5plant15checks_kvm_name17h1234E\n",
            Some(false),
        ),
        ("", None),
        ("\n", None),
    ] {
        let found = symbol_links_vm(nm);
        assert_eq!(found, machine, "whether it has a machine: {nm:?}");
    }
    let exe = env::current_exe().expect("this program");
    assert_eq!(uses_vm(&exe), Ok(false), "{}", exe.display());
}

/// Only here, because a Mac's `strip` leaves the names of what comes from a library.
#[cfg(target_os = "linux")]
#[test]
fn a_program_without_symbols_is_an_error() {
    let exe = env::current_exe().expect("this program");
    let bare = Path::new(env!("CARGO_TARGET_TMPDIR")).join("plant-without-symbols");
    let strip = Command::new("strip").arg("-o").args([&bare, &exe]).status();
    assert!(strip.expect("start strip").success());
    let error = uses_vm(&bare).expect_err("nobody can tell");
    assert!(error.contains("nm finds no symbols in"), "{error}");
}

#[test]
fn check_scheduled_runs_non_vm_in_parallel_vm_serially_and_waits_within_budget() {
    let all = [
        planted(
            "p::One",
            &[Witness {
                test: "p non_vm_a",
                says: SAYS,
                only_on: None,
            }],
        ),
        planted(
            "p::Two",
            &[Witness {
                test: "p non_vm_b",
                says: SAYS,
                only_on: None,
            }],
        ),
        planted(
            "v::One",
            &[Witness {
                test: "p vm_a",
                says: SAYS,
                only_on: None,
            }],
        ),
        planted(
            "v::Two",
            &[Witness {
                test: "p vm_b",
                says: SAYS,
                only_on: None,
            }],
        ),
        waiting(
            0,
            planted(
                "w::SleepA",
                &[Witness {
                    test: "p wait_0a",
                    says: SAYS,
                    only_on: None,
                }],
            ),
        ),
        waiting(
            0,
            planted(
                "w::SleepB",
                &[Witness {
                    test: "p wait_0b",
                    says: SAYS,
                    only_on: None,
                }],
            ),
        ),
        waiting(
            1,
            planted(
                "w::Spin1",
                &[Witness {
                    test: "p wait_1",
                    says: SAYS,
                    only_on: None,
                }],
            ),
        ),
        waiting(
            2,
            planted(
                "w::Spin2",
                &[Witness {
                    test: "p wait_2",
                    says: SAYS,
                    only_on: None,
                }],
            ),
        ),
    ];
    let non_vm = Meeting::default();
    let (healthy, waiters) = (Meeting::default(), Meeting::default());
    let healthy_waiters = AtomicUsize::new(0);
    let vm_in_flight = AtomicUsize::new(0);
    let vm_max = AtomicUsize::new(0);
    let wait_cores_used = AtomicUsize::new(0);
    let wait_cores_max = AtomicUsize::new(0);
    let ok = |plant: Option<&str>| Ran {
        how: if plant.is_some() {
            How::Failed
        } else {
            How::Passed
        },
        said: if plant.is_some() {
            SAYS.to_owned()
        } else {
            String::new()
        },
        took: Duration::from_millis(5),
    };
    let run = |test: &str, plant: Option<&str>| -> Ran {
        if test.starts_with("p wait_") {
            if plant.is_none() {
                healthy_waiters.fetch_add(1, SeqCst);
            } else {
                let before = healthy_waiters.load(SeqCst);
                assert_eq!(before, 4, "{test} is planted before all have run healthy");
            }
        }
        if let ("p wait_0a" | "p wait_0b", None) = (test, plant) {
            healthy.two()
        } else if plant.is_some() || test.starts_with("p wait_") {
            if matches!(test, "p non_vm_a" | "p non_vm_b") {
                non_vm.two()
            } else if matches!(test, "p vm_a" | "p vm_b") {
                let now = vm_in_flight.fetch_add(1, SeqCst) + 1;
                vm_max.fetch_max(now, SeqCst);
                for _ in 0..10_000 {
                    thread::yield_now();
                }
                vm_in_flight.fetch_sub(1, SeqCst);
            } else if matches!(test, "p wait_0a" | "p wait_0b") {
                waiters.two()
            } else if matches!(test, "p wait_1" | "p wait_2") {
                let w = if test == "p wait_1" { 1 } else { 2 };
                let now = wait_cores_used.fetch_add(w, SeqCst) + w;
                wait_cores_max.fetch_max(now, SeqCst);
                for _ in 0..10_000 {
                    thread::yield_now();
                }
                wait_cores_used.fetch_sub(w, SeqCst);
            }
        }
        ok(plant)
    };
    let report = check_scheduled(
        &all,
        &Schedule {
            cpu: "x86_64",
            workers: 3, // wait core budget = 2
            machines: Machines::ONE,
            on_github: false,
            is_vm: &|test| !test.starts_with("p non_vm_"),
        },
        &run,
    );
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    assert_eq!(report.noticed.len(), all.len());
    assert_eq!(vm_max.load(SeqCst), 1, "VM serial runs overlapped");
    assert!(
        wait_cores_max.load(SeqCst) <= 2,
        "wait batch exceeded core budget: {}",
        wait_cores_max.load(SeqCst)
    );
}

/// Its neighbours slow it down until it misses its limit. With the mistake planted, that would look as if the test
/// had noticed.
#[test]
fn a_test_that_is_too_slow_in_company_is_reported() {
    let all = [
        waiting(
            0,
            planted(
                "w::A",
                &[Witness {
                    test: "p a",
                    says: SAYS,
                    only_on: None,
                }],
            ),
        ),
        waiting(
            0,
            planted(
                "w::B",
                &[Witness {
                    test: "p b",
                    says: SAYS,
                    only_on: None,
                }],
            ),
        ),
    ];
    let company = Meeting::default();
    let run = |test: &str, plant: Option<&str>| {
        assert_eq!(plant, None, "{test} doesn't pass, and is planted");
        company.two();
        Ran {
            how: How::Failed,
            said: SAYS.to_owned(),
            took: WAITS,
        }
    };
    let schedule = Schedule {
        cpu: "x86_64",
        workers: 2,
        machines: Machines::ONE,
        on_github: false,
        is_vm: &|_| true,
    };
    let report = check_scheduled(&all, &schedule, &run);
    assert_eq!(report.noticed, [""; 0]);
    assert_eq!(report.not_tried, 2);
    let errors = [("w::A", "p a"), ("w::B", "p b")]
        .map(|(name, test)| format!("{name}: with nothing planted, `{test}` fails\n    {SAYS}\n"));
    assert_eq!(report.errors, errors);
}

/// Somebody waits for that answer. Whatever would run after it would only make them wait longer.
#[test]
fn a_test_that_is_broken_anyway_ends_the_run() {
    const fn named(test: &'static str) -> Witness {
        Witness {
            test,
            says: SAYS,
            only_on: None,
        }
    }
    let all = [
        planted("p::Healthy", &[const { named("p passes") }]),
        planted("p::Broken", &[const { named("p broken") }]),
        planted("p::Too", &[const { named("p broken") }]),
        planted("p::After", &[const { named("p after") }]),
        planted("v::Alone", &[const { named("p vm_after") }]),
        waiting(1, planted("w::Waits", &[const { named("p vm_waits") }])),
    ];
    let ran = Mutex::new(Vec::new());
    let run = |test: &str, plant: Option<&str>| {
        ran.lock()
            .expect("lock")
            .push((test.to_owned(), plant.map(str::to_owned)));
        let broken = test == "p broken";
        Ran {
            how: if broken { How::Failed } else { How::Passed },
            said: if broken { "its own words" } else { "" }.to_owned(),
            took: Duration::from_millis(5),
        }
    };
    let schedule = Schedule {
        cpu: "x86_64",
        workers: 1,
        machines: Machines::ONE,
        on_github: false,
        is_vm: &|test| test.starts_with("p vm_"),
    };
    let report = check_scheduled(&all, &schedule, &run);
    let healthy = |test: &str| (test.to_owned(), None);
    assert_eq!(
        ran.into_inner().expect("lock"),
        [healthy("p passes"), healthy("p broken")],
        "nobody runs after it"
    );
    assert_eq!(report.not_tried, all.len());
    assert_eq!(report.noticed, [""; 0]);
    // Once, though two mistakes name it.
    let broken =
        "p::Broken, and 1 more: with nothing planted, `p broken` fails\n    its own words\n";
    assert_eq!(report.errors, [broken]);
}

/// Alone for the mistake that is planted alone, and with the others that wait for the one that waits.
#[test]
fn a_test_runs_healthy_in_each_company() {
    let test: &[Witness] = &[Witness {
        test: "p a",
        says: SAYS,
        only_on: None,
    }];
    let all = [
        waiting(0, planted("w::Waits", test)),
        planted("v::Doesnt", test),
    ];
    let seen = Mutex::new(Vec::new());
    let run = |_: &str, plant: Option<&str>| {
        let mut seen = seen.lock().expect("lock");
        seen.push(plant.unwrap_or("healthy").to_owned());
        Ran {
            how: plant.map_or(How::Passed, |_| How::Failed),
            said: plant.map_or("", |_| SAYS).to_owned(),
            took: WAITS,
        }
    };
    let schedule = Schedule {
        cpu: "x86_64",
        workers: 8,
        machines: Machines::ONE,
        on_github: false,
        is_vm: &|_| true,
    };
    let report = check_scheduled(&all, &schedule, &run);
    assert_eq!(report.errors, [""; 0]);
    let seen = seen.into_inner().expect("lock");
    assert_eq!(seen, ["healthy", "healthy", "v::Doesnt", "w::Waits"]);
}

/// Who waits is what the lists say. So one that waits and doesn't say so is named, and so is one that says it and doesn't.
#[test]
fn a_mistake_in_the_wrong_lane_is_named() {
    let test: &[Witness] = &[Witness {
        test: "p a",
        says: SAYS,
        only_on: None,
    }];
    let names = ["v::Quick", "v::Slow", "w::Quick", "w::Slow"];
    let all = names.map(|name| Planted {
        beside: name
            .starts_with("w::")
            .then_some(Beside::Waits { cores: 1 }),
        ..planted(name, test)
    });
    let (quick, slow) = (WAITS - Duration::from_millis(1), WAITS * 2);
    let run = |_: &str, plant: Option<&str>| Ran {
        how: plant.map_or(How::Passed, |_| How::Failed),
        said: plant.map_or("", |_| SAYS).to_owned(),
        took: plant.map_or(
            quick,
            |name| if name.ends_with("Slow") { slow } else { quick },
        ),
    };
    let schedule = Schedule {
        cpu: "x86_64",
        workers: 2,
        machines: Machines::ONE,
        on_github: false,
        is_vm: &|_| true,
    };
    let report = check_scheduled(&all, &schedule, &run);
    assert_eq!(report.noticed, names);
    assert_eq!(report.slow_alone, [("v::Slow", slow)]);
    assert_eq!(report.hardly_waited, [("w::Quick", quick)]);
}

/// Two tests notice it, and only one of them has to wait for that.
#[test]
fn a_mistake_waits_if_one_of_its_tests_does() {
    let all = [waiting(
        1,
        planted(
            "w::Both",
            &[
                Witness {
                    test: "p waits",
                    says: SAYS,
                    only_on: None,
                },
                Witness {
                    test: "p sees_it_at_once",
                    says: SAYS,
                    only_on: None,
                },
            ],
        ),
    )];
    let run = |test: &str, plant: Option<&str>| Ran {
        how: plant.map_or(How::Passed, |_| How::Failed),
        said: plant.map_or("", |_| SAYS).to_owned(),
        took: if test == "p waits" {
            WAITS
        } else {
            Duration::ZERO
        },
    };
    let schedule = Schedule {
        cpu: "x86_64",
        workers: 2,
        machines: Machines::ONE,
        on_github: false,
        is_vm: &|_| true,
    };
    let report = check_scheduled(&all, &schedule, &run);
    assert_eq!(report.noticed, ["w::Both"]);
    assert_eq!(report.hardly_waited, []);
}

/// CI runs the parts side by side. A mistake that is in none of them would never be tried.
#[test]
fn every_mistake_is_in_one_part() {
    const fn of(test: &'static str) -> Witness {
        Witness {
            test,
            says: SAYS,
            only_on: None,
        }
    }
    const ONE: &[Witness] = &[of("p one")];
    const TWO: &[Witness] = &[of("p two")];
    const THREE: &[Witness] = &[of("p three"), of("p one")];
    const FOUR: &[Witness] = &[of("p four")];
    let all = [
        planted("a::A", ONE),
        planted("a::B", ONE),
        planted("a::C", TWO),
        planted("a::D", THREE),
        planted("a::E", ONE),
        planted("a::F", FOUR),
        planted("a::G", TWO),
    ];
    const SLOW: &[Slow] = &[
        Slow {
            first: "p two",
            takes: Duration::from_secs(20),
        },
        Slow {
            first: "p three",
            takes: Duration::from_secs(30),
        },
        Slow {
            first: "p four",
            takes: Duration::from_secs(40),
        },
    ];
    let names_in = |part| -> Vec<_> {
        let its = share(all.to_vec(), part, SLOW);
        its.iter().map(|mistake| mistake.name).collect()
    };
    // More parts than there are tests too. Then some are empty.
    for of in 1..=12 {
        let parts: Vec<_> = (1..=of)
            .map(|this| names_in(Part::OneOf { this, of }))
            .collect();
        for Planted { name, .. } in all {
            let times = parts.iter().flatten().filter(|it| **it == name).count();
            assert_eq!(
                times, 1,
                "mistake {name} is tried {times} times instead of once, in {of} parts"
            );
        }
        // Every part runs a test with nothing planted before it plants a mistake for it. So one test is in one part.
        for same in [&["a::A", "a::B", "a::E"][..], &["a::C", "a::G"]] {
            let has = |part: &&Vec<_>| same.iter().any(|name| part.contains(name));
            let parts = parts.iter().filter(has).count();
            assert_eq!(parts, 1, "{same:?} have one test, and {parts} parts");
        }
        let empty = parts.iter().filter(|part| part.is_empty()).count();
        assert_eq!(empty, of.saturating_sub(4), "{parts:?}");
    }
    // 40 and 1, 30 and 20.
    let halves = [1, 2].map(|this| names_in(Part::OneOf { this, of: 2 }));
    assert_eq!(
        halves,
        [
            vec!["a::A", "a::B", "a::E", "a::F"],
            vec!["a::C", "a::D", "a::G"]
        ],
        "the slow ones meet"
    );
    assert_eq!(names_in(Part::All).len(), all.len(), "a run without parts");
    assert_eq!(names_in(Part::Elsewhere), [""; 0]);

    // The runner says so of our own list.
    assert_eq!(slow_no_more(&all, SLOW), [""; 0]);
    let renamed = slow_no_more(&all[..5], SLOW);
    assert_eq!(renamed.len(), 1, "{renamed:?}");
    assert!(renamed[0].contains("\"p four\""), "{renamed:?}");
}

/// A test that takes nearly as long as all may take has a longer limit of its own, for as long as a mistake names it. A renamed one would
/// have the usual one again, and nobody would notice.
#[test]
fn a_long_test_has_a_longer_limit() {
    const USUAL: Duration = Duration::from_secs(300);
    for (test, times) in LONGER {
        assert!(*times > 1, "{test} needs no line");
        assert_eq!(
            limit_of(test, USUAL),
            USUAL * *times,
            "how long {test} may take"
        );
    }
    assert_eq!(limit_of("carrick-ladder another", USUAL), USUAL);
    let (first, _) = LONGER[0];
    let names = [Witness {
        test: first,
        says: SAYS,
        only_on: None,
    }];
    let all = [planted("a::A", Box::leak(Box::new(names)))];
    assert_eq!(long_no_more(&all, &LONGER[..1]), [""; 0]);
    assert_eq!(long_no_more(&[], &LONGER[..1]).len(), 1, "nobody names it")
}

/// The slowest first tests are what `SLOW` is made from. A mistake's time counts for its first test alone.
#[test]
fn the_slowest_tests_are_named() {
    const fn of(test: &'static str) -> Witness {
        Witness {
            test,
            says: SAYS,
            only_on: None,
        }
    }
    const ONE: &[Witness] = &[of("p one"), of("p two")];
    const TWO: &[Witness] = &[of("p two")];
    let all = [
        planted("a::A", ONE),
        planted("a::B", TWO),
        planted("a::C", ONE),
        planted("a::D", TWO),
    ];
    let took = |name, secs| Took {
        name,
        wall: Duration::from_secs(secs),
        ..Took::default()
    };
    // `a::D` is for another CPU.
    let took = [took("a::A", 2), took("a::B", 4), took("a::C", 3)];
    assert_eq!(
        by_first_test(&all, &took),
        [
            ("p one", Duration::from_secs(5)),
            ("p two", Duration::from_secs(4))
        ]
    );
}

/// Whoever reads only the end of a part's log learns what it has tried.
#[test]
fn the_last_line_of_a_part_counts_all_that_it_tried() {
    let line = |new_cases| {
        let report = Report {
            new_cases,
            ..Report::default()
        };
        report.of_a_part("part 1/6", 2, 9)
    };
    let mistakes = "NOT A WHOLE RUN, only the part 1/6: 2 of 9 mistakes. 0 noticed, 0 left out for another CPU, 0 wrong. The other 7 belong to others, \
                    and a landing tries them.";
    assert_eq!(line((0, 0)), mistakes, "there is no new one");
    let new = " It has also tried 3 of 18 cases of new programs alone, and the other parts have the rest.";
    assert_eq!(
        line((3, 18)),
        format!("{mistakes}{new}"),
        "how many new cases"
    );
    let all = " It has also tried all 18 cases of new programs alone.";
    assert_eq!(
        line((18, 18)),
        format!("{mistakes}{all}"),
        "how many new cases"
    );
}
/// Each call of `mistakes.sh` in each workflow has to be one that this very tree understands. Once a workflow asked for a word that came to `main` only
/// later, and nobody noticed, because somebody has to start that workflow by hand (#5074, #5092).
///
/// A workflow that runs the script of another commit could be right although this script refuses its call. That is wrong here all the same: it
/// comes together with what it calls.
#[test]
fn every_call_of_a_workflow_is_understood() {
    let good = "\
jobs:
  whole:
    steps:
      - run: scripts/mistakes.sh
  mistakes:
    strategy:
      matrix:
        part: [1/2, 2/2]
    steps:
      # - run: scripts/mistakes.sh nonsense
      - run: scripts/mistakes.sh ${{ matrix.part }} --since HEAD^1 ${{ github.ref == 'a' && '--all' || needs.b.outputs.c == 'false' && '--near' || '' }}
      - run: scripts/mistakes.sh aarch64-linux
";
    assert_eq!(refused_calls(good), [""; 0]);
    for (part, instead, why) in [
        (
            "sh ${{ matrix.part }} --",
            "sh soft-arm64 ${{ matrix.part }} --",
            "soft-arm64",
        ),
        ("sh aarch64-linux", "sh soft-arm64", "soft-arm64"),
        ("[1/2, 2/2]", "[1/2, 3/2]", "3/2"),
        ("'--near'", "'--close'", "--close"),
        ("${{ matrix.part }}", "${{ matrix.piece }}", "matrix.piece"),
        ("sh aarch64-linux", "sh ${{ matrix.part", "matrix.part"),
    ] {
        let bad = good.replace(part, instead);
        assert_ne!(bad, good, "{part:?} isn't there");
        let errors = refused_calls(&bad).concat();
        assert!(
            errors.contains(why),
            "it knows no such part, and nobody says so: {instead:?}: {errors:?}"
        );
    }
    let here = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.github/workflows");
    let mut calls = 0;
    for file in fs::read_dir(here).expect("our workflows") {
        let file = file.expect("a workflow").path();
        let text = fs::read_to_string(&file).expect("text");
        calls += text.matches("scripts/mistakes.sh").count();
        assert_eq!(refused_calls(&text), [""; 0], "{file:?}")
    }
    assert!(
        calls > 0,
        "no workflow calls it, so this looks in the wrong place"
    )
}

/// GitHub starts what the workflow lists. A part that isn't there is tried by nobody, and all the others are green.
#[test]
fn every_part_is_started() {
    let ours = [
        include_str!("../../../.github/workflows/checks.yml"),
        include_str!("../../../.github/workflows/night.yml"),
    ];
    assert_eq!(parts_missing(ours[0], ours[1]), [""; 0]);
    let good = "\
jobs:
  sync:
    steps:
      - run: true

  mistakes:
    strategy:
      matrix:
        part: [1/3, 2/3, 3/3]
    steps:
      - run: scripts/mistakes.sh ${{ matrix.part }}
      - if: matrix.part == '3/3'
        run: true

  others:
    strategy:
      matrix:
        part: [1/2, 2/2]
";
    assert_eq!(parts_missing(good, ""), [""; 0]);
    let without = good.replace("      - if: matrix.part == '3/3'\n        run: true\n", "");
    assert_eq!(parts_missing(&without, ""), [""; 0]);
    for (part, instead) in [
        ("part: [1/3, 2/3, 3/3]", "part: [1/3, 3/3]"),
        ("part: [1/3, 2/3, 3/3]", "part: [1/2, 2/2]"),
        ("        part: [1/3, 2/3, 3/3]\n", ""),
        ("== '3/3'", "== '4/3'"),
        ("== '3/3'", "== '2/2'"),
        ("== '3/3'", "== 'core'"),
        ("== '3/3'", "== matrix.last"),
        ("mistakes.sh ${{ matrix.part }}", "mistakes.sh 1/3"),
        ("  mistakes:", "  slips:"),
    ] {
        let bad = good.replace(part, instead);
        assert_ne!(bad, good, "{part:?} isn't there");
        assert_ne!(
            parts_missing(&bad, ""),
            [""; 0],
            "{instead:?} instead of {part:?}"
        );
    }

    // A pull request leaves some out. So a batch tries them all, and the night does.
    let runs = "scripts/mistakes.sh ${{ matrix.part }}";
    let since = " --since HEAD^1 ${{ startsWith(github.head_ref, 'batch/') && '--all' || needs.what.outputs.full == 'false' && '--near' || '' }}";
    let some = good.replace(runs, &format!("{runs}{since}"));
    let some = some.replace(
        "    steps:\n      - run: scripts",
        "    steps:\n          fetch-depth: 2\n      - run: scripts",
    );
    assert_eq!(parts_missing(&some, good), [""; 0]);
    assert!(
        !parts_missing(&some, "").is_empty(),
        "nobody tries what they leave out"
    );
    for (part, instead) in [
        ("fetch-depth: 2", "fetch-depth: 1"),
        ("&& '--all' ", "&& '' "),
        ("'batch/'", "'main'"),
        ("HEAD^1", "HEAD"),
        // A full run would leave out what it can reach.
        ("full == 'false' && '--near'", "code == 'true' && '--near'"),
        ("part: [1/3, 2/3, 3/3]", "part: [1/3, 3/3]"),
    ] {
        let bad = some.replace(part, instead);
        assert_ne!(bad, some, "{part:?} isn't there");
        assert_ne!(
            parts_missing(&bad, good),
            [""; 0],
            "{instead:?} instead of {part:?}"
        );
    }
    let bad = good.replace("part: [1/3, 2/3, 3/3]", "part: [1/3, 3/3]");
    assert_ne!(
        parts_missing(&some, &bad),
        [""; 0],
        "the night lacks a part"
    )
}

/// Every part starts, and the job is green all the same: a part is left out, or it's red and that doesn't count.
#[test]
fn whoever_tries_the_mistakes_has_no_excuse() {
    let good = "\
jobs:
  mistakes:
    # In parts.
    needs: what
    if: needs.what.outputs.code == 'true'
    runs-on: ubuntu-24.04
    timeout-minutes: 30
    strategy:
      fail-fast: false
      matrix:
        part: [1/2, 2/2]
    steps:
      - if: failure()
        run: lscpu
      - run: scripts/mistakes.sh ${{ matrix.part }}
        env:
          MORE: words
      # What machine this was.
      - if: failure()
        run: lscpu
  others:
    if: false
";
    let runs = "      - run: scripts/mistakes.sh ${{ matrix.part }}";
    let some = " --since HEAD^1 ${{ startsWith(github.head_ref, 'batch/') && '--all' || needs.what.outputs.full == 'false' && '--near' || '' }}";
    let some = good.replace(runs, &format!("          fetch-depth: 2\n{runs}{some}"));
    let night = good.replace(
        "    needs: what\n    if: needs.what.outputs.code == 'true'\n",
        "",
    );
    assert_eq!(parts_missing(good, ""), [""; 0]);
    assert_eq!(parts_missing(&some, &night), [""; 0]);

    // Each of these is one more line, before or after one that is there.
    let (needs, steps) = ("    runs-on:", "    steps:\n");
    let (step, env) = ("        env:\n", "          MORE: words\n");
    for (at, more, before) in [
        (needs, "    continue-on-error: true\n", true),
        (needs, "    \"continue-on-error\": true\n", true),
        (needs, "    defaults: {run: {shell: \"true {0}\"}}\n", true),
        (steps, "        exclude: [{part: 1/2}]\n", true),
        (steps, "        exclude:\n", true),
        (step, "        if: matrix.part != '1/2'\n", true),
        (step, "        continue-on-error: true\n", true),
        (step, "        shell: \"true {0}\"\n", true),
        // It still belongs to the command.
        (step, "          || true\n", true),
        (env, "        if: false\n", false),
        (env, "        continue-on-error: true\n", false),
    ] {
        let is_wrong = |workflow: &str, other: &dyn Fn(&str) -> Vec<String>, of: &str| {
            let line = if before {
                format!("{more}{at}")
            } else {
                format!("{at}{more}")
            };
            let bad = workflow.replacen(at, &line, 1);
            assert_ne!(bad, workflow, "{at:?} isn't there");
            let error = format!("{of}`mistakes` has `{}`", more.trim());
            assert_eq!(other(&bad), [error], "nobody notices")
        };
        is_wrong(good, &|bad| parts_missing(bad, ""), "");
        is_wrong(&some, &|bad| parts_missing(bad, &night), "");
        is_wrong(&night, &|bad| parts_missing(&some, bad), "night.yml: ")
    }
    // A pull request without code needs none, and `limits` asks how each job ended. The night has nobody who asks.
    for more in ["if: false", "needs: others"] {
        let bad = night.replacen(needs, &format!("    {more}\n{needs}"), 1);
        let error = format!("night.yml: `mistakes` has `{more}`");
        assert_eq!(parts_missing(&some, &bad), [error], "nobody notices")
    }
}

#[test]
fn needed_ladder_kernels_selects_only_kernels_for_chosen_tests() {
    use carrick_ladder::plant::{TestBinary, needed_ladder_kernels};
    use std::path::PathBuf;

    let mk = |package: &str, target: &str, uses_vm: bool, tests: &[&str]| TestBinary {
        package: package.to_owned(),
        target: target.to_owned(),
        exe: PathBuf::from(target),
        manifest_dir: PathBuf::from("."),
        manifest_path: PathBuf::from("Cargo.toml"),
        tests: tests.iter().map(|s| (*s).to_owned()).collect(),
        uses_vm,
    };
    let binaries = vec![
        mk("carrick-guest-linux", "door", false, &["t_door"]),
        mk("carrick-ladder", "plant", false, &["t_plant"]),
        mk(
            "carrick-ladder",
            "stumble",
            true,
            &["a_clone_may_end_its_caller"],
        ),
        mk("carrick-ladder", "kernel_family", true, &["t_rows"]),
        mk("carrick-ladder", "space", true, &["t_memory"]),
        mk("carrick-ladder", "frames", false, &["t_frames"]),
    ];

    // Non-ladder and non-VM ladder tests need no kernel build.
    assert!(
        needed_ladder_kernels(
            &binaries,
            ["carrick-guest-linux t_door", "carrick-ladder t_plant"]
        )
        .is_empty()
    );
    // VM ladder test requests `kernel-test` only (not `rows` or `memory`).
    assert_eq!(
        needed_ladder_kernels(&binaries, ["carrick-ladder a_clone_may_end_its_caller"])
            .into_iter()
            .collect::<Vec<_>>(),
        vec!["kernel-test"]
    );
    // `kernel_family` -> `rows`, `space` -> `memory`, `frames` -> `kernel-test`.
    assert_eq!(
        needed_ladder_kernels(&binaries, ["carrick-ladder t_rows"])
            .into_iter()
            .collect::<Vec<_>>(),
        vec!["rows"]
    );
    assert_eq!(
        needed_ladder_kernels(&binaries, ["carrick-ladder t_memory"])
            .into_iter()
            .collect::<Vec<_>>(),
        vec!["memory"]
    );
    assert_eq!(
        needed_ladder_kernels(&binaries, ["carrick-ladder t_frames"])
            .into_iter()
            .collect::<Vec<_>>(),
        vec!["kernel-test"]
    );
    // Multiple chosen tests combine into the deduplicated set.
    assert_eq!(
        needed_ladder_kernels(
            &binaries,
            [
                "carrick-ladder a_clone_may_end_its_caller",
                "carrick-ladder t_rows",
                "carrick-ladder t_memory",
            ]
        )
        .into_iter()
        .collect::<Vec<_>>(),
        vec!["kernel-test", "memory", "rows"]
    );
}

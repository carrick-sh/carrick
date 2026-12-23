//! The runner that plants mistakes must notice what is wrong with a mistake, or with its test.
use carrick_ladder::plant::{How, Ran, Report, check, forgotten, left_to_nobody, watch};
use carrick_wire::{Planted, Witness, mistake_number};
use std::{
    collections::BTreeSet,
    env,
    io::{self, Write},
    process::Command,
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
    #[test]
    #[ignore = "a stand-in, for the tests below"]
    fn dies_if_planted() {
        if env::var_os("CARRICK_PLANTED").is_some() {
            std::process::abort();
        }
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
}

const fn planted(name: &'static str, tests: &'static [Witness]) -> Planted {
    Planted {
        name,
        tests,
        only_on: None,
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
        },
        Witness {
            test: "carrick-ladder stand_in::always_passes",
            says: SAYS,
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
        let report = one(Box::leak(Box::new([Witness { test, says }])));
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
    }]);
    assert_eq!((report.noticed, report.errors), (vec!["a::B"], vec![]));
    // Whatever else ends it is no verdict there either.
    let report = tries(&[Witness {
        test: "carrick-ladder stand_in::dies_if_planted",
        says: SAYS,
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
fn a_list_that_nobody_reads_is_reported() {
    let crates = ["carrick-one", "carrick-one-more"].map(str::to_owned);
    let all = [planted("carrick_one::B", &[])];
    assert_eq!(
        forgotten(&BTreeSet::from(crates), &all),
        ["nobody tries the mistakes of carrick-one-more"]
    );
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
    let there = "steps:\n      - run: scripts/mistakes.sh\n      - run: scripts/mistakes.sh miri\n";
    assert_eq!(left_to_nobody(&miri, there), None);
    let gone = there.replace(
        "- run: scripts/mistakes.sh miri",
        "# - run: scripts/mistakes.sh miri",
    );
    let error = left_to_nobody(&miri, &gone).expect("nobody runs it");
    assert!(error.contains("no step"), "{error}");
    assert_eq!(left_to_nobody(&[planted("a::B", &[])], &gone), None);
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

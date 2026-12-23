//! The runner that plants mistakes must notice what is wrong with a mistake, or with its test.
use carrick_ladder::plant::{
    How, Ran, Report, Schedule, TestBinary, build_tests, check, check_scheduled, forgotten,
    left_to_nobody, list_tests, parse_artifacts, parse_package_ids, parse_test_list, run_built,
    symbol_links_vm, uses_vm, watch,
};
use carrick_wire::{Planted, Witness, mistake_number};
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    io::{self, Write},
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Barrier, Mutex,
        atomic::{AtomicUsize, Ordering::SeqCst},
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

fn self_binary(package: &str, manifest_dir: &Path) -> TestBinary {
    let exe = env::current_exe().expect("this program");
    let tests = list_tests(&exe, LONG).expect("list stand-ins");
    TestBinary {
        package: package.to_owned(),
        target: "plant".to_owned(),
        exe,
        manifest_dir: manifest_dir.to_path_buf(),
        manifest_path: manifest_dir.join("Cargo.toml"),
        tests,
        uses_vm: false,
    }
}

#[test]
fn run_built_reports_every_failure_mode() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let binaries = [self_binary("carrick-ladder", manifest_dir)];
    let cargo = env!("CARGO");
    let run_one = |test: &str, plant: Option<&str>| {
        let limit = if test.ends_with("hangs_if_planted") && plant.is_some() {
            Duration::from_millis(200)
        } else {
            LONG
        };
        run_built(&binaries, test, plant, cargo, &["--include-ignored"], limit)
    };
    let all = [
        planted(
            "m::Noticed",
            &[Witness {
                test: "carrick-ladder stand_in::fails_if_planted",
                says: SAYS,
            }],
        ),
        planted(
            "m::Unnoticed",
            &[Witness {
                test: "carrick-ladder stand_in::always_passes",
                says: SAYS,
            }],
        ),
        planted(
            "m::OtherWords",
            &[Witness {
                test: "carrick-ladder stand_in::fails_if_planted",
                says: "something else",
            }],
        ),
        planted(
            "m::Missing",
            &[Witness {
                test: "carrick-ladder stand_in::was_renamed",
                says: SAYS,
            }],
        ),
        planted(
            "m::Hangs",
            &[Witness {
                test: "carrick-ladder stand_in::hangs_if_planted",
                says: SAYS,
            }],
        ),
        planted(
            "m::Crashes",
            &[Witness {
                test: "carrick-ladder stand_in::dies_if_planted",
                says: SAYS,
            }],
        ),
        planted(
            "m::BrokenHealthy",
            &[Witness {
                test: "carrick-ladder stand_in::always_fails",
                says: SAYS,
            }],
        ),
        planted(
            "m::HealthySaysToo",
            &[Witness {
                test: "carrick-ladder stand_in::fails_if_planted",
                says: "if_planted",
            }],
        ),
        planted(
            "m::EnvOk",
            &[Witness {
                test: "carrick-ladder stand_in::checks_cargo_env",
                says: SAYS,
            }],
        ),
    ];
    let report = check_scheduled(
        &all,
        &Schedule {
            cpu: "x86_64",
            workers: 4,
            is_vm: &|test| test.ends_with("hangs_if_planted"),
            wait_cores: &|_| None,
        },
        &run_one,
    );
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
            "m::Missing: with nothing planted, `carrick-ladder stand_in::was_renamed` isn't there, or is ignored",
            "m::Hangs: with it planted, `carrick-ladder stand_in::hangs_if_planted` is still running after 200ms",
            "m::Crashes: with it planted, `carrick-ladder stand_in::dies_if_planted` ends without a verdict",
            "m::BrokenHealthy: with nothing planted, `carrick-ladder stand_in::always_fails` fails",
            "m::HealthySaysToo: with nothing planted, `carrick-ladder stand_in::fails_if_planted` says \"if_planted\" too",
        ]
    );
}

#[test]
fn run_built_reports_duplicate_binaries() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let one = self_binary("carrick-ladder", manifest_dir);
    let ran = run_built(
        &[one.clone(), one],
        "carrick-ladder stand_in::always_passes",
        None,
        env!("CARGO"),
        &["--include-ignored"],
        LONG,
    );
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
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("plant-build-tests");
    fs::create_dir_all(&dir).expect("tmp dir");
    let exe = env::current_exe().expect("this program");
    let manifest_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    fs::write(dir.join("manifest"), manifest_path.to_str().expect("utf8")).expect("manifest");
    fs::write(dir.join("exe"), exe.to_str().expect("utf8")).expect("exe");
    let stub = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/plant/cargo");

    let signed = Mutex::new(Vec::<PathBuf>::new());
    let sign = |path: &Path| {
        signed.lock().expect("lock").push(path.to_path_buf());
        Ok(())
    };
    let packages = BTreeSet::from(["carrick-ladder"]);
    let (bins, timing) = build_tests(
        &dir,
        &packages,
        stub.to_str().expect("utf8 path"),
        LONG,
        Some(&sign),
    )
    .expect("build_tests succeeds");
    assert_eq!(bins.len(), 2);
    assert_eq!(signed.lock().expect("lock").as_slice(), &[exe]);
    assert_eq!(timing.vm_binaries, 0);
    assert!(bins[0].tests.contains("stand_in::fails_if_planted"));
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
    assert!(symbol_links_vm(
        "0000000000198730 t _ZN10kvm_ioctls10kvm_ioctls12KVM_GET_REGS17h92872b19cbcd5612E\n"
    ));
    assert!(symbol_links_vm(
        "0000000000123456 T _RNvMs_11carrick_kvm3Kvm6create\n"
    ));
    assert!(symbol_links_vm("                 U _hv_vm_create\n"));
    assert!(symbol_links_vm(
        "0000000100001234 T _ZN11carrick_hvf3Hvf6createE\n"
    ));
    assert!(!symbol_links_vm(
        "0000000000001000 t _ZN5plant15checks_kvm_name17h1234E\n"
    ));
    let exe = env::current_exe().expect("this program");
    assert!(
        !uses_vm(&exe).expect("nm succeeds"),
        "{} must not be classified as linking a hypervisor",
        exe.display()
    );
}

#[test]
fn check_scheduled_runs_non_vm_in_parallel_vm_serially_and_waits_within_budget() {
    let all = [
        planted(
            "p::One",
            &[Witness {
                test: "p non_vm_a",
                says: SAYS,
            }],
        ),
        planted(
            "p::Two",
            &[Witness {
                test: "p non_vm_b",
                says: SAYS,
            }],
        ),
        planted(
            "v::One",
            &[Witness {
                test: "p vm_a",
                says: SAYS,
            }],
        ),
        planted(
            "v::Two",
            &[Witness {
                test: "p vm_b",
                says: SAYS,
            }],
        ),
        planted(
            "w::SleepA",
            &[Witness {
                test: "p wait_0a",
                says: SAYS,
            }],
        ),
        planted(
            "w::SleepB",
            &[Witness {
                test: "p wait_0b",
                says: SAYS,
            }],
        ),
        planted(
            "w::Spin1",
            &[Witness {
                test: "p wait_1",
                says: SAYS,
            }],
        ),
        planted(
            "w::Spin2",
            &[Witness {
                test: "p wait_2",
                says: SAYS,
            }],
        ),
    ];
    let non_vm_barrier = Barrier::new(2);
    let wait_barrier = Barrier::new(2);
    let vm_in_flight = AtomicUsize::new(0);
    let vm_max = AtomicUsize::new(0);
    let wait_cores_used = AtomicUsize::new(0);
    let wait_cores_max = AtomicUsize::new(0);
    let weights = BTreeMap::from([
        ("w::SleepA", 0usize),
        ("w::SleepB", 0usize),
        ("w::Spin1", 1usize),
        ("w::Spin2", 2usize),
    ]);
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
        if plant.is_some() {
            if matches!(test, "p non_vm_a" | "p non_vm_b") {
                non_vm_barrier.wait();
            } else if matches!(test, "p vm_a" | "p vm_b") {
                let now = vm_in_flight.fetch_add(1, SeqCst) + 1;
                vm_max.fetch_max(now, SeqCst);
                for _ in 0..10_000 {
                    thread::yield_now();
                }
                vm_in_flight.fetch_sub(1, SeqCst);
            } else if matches!(test, "p wait_0a" | "p wait_0b") {
                wait_barrier.wait();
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
            is_vm: &|test| !test.starts_with("p non_vm_"),
            wait_cores: &|name| weights.get(name).copied(),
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

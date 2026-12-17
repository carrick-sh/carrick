#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "support/cargo_env.rs"]
mod cargo_env;

use std::process::Command;

fn xtask_command() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"));
    cargo_env::clean_cargo_env(&mut command);
    command
}

#[test]
fn batch_builds_once_and_preserves_filters_serial_environment_and_failures() {
    batch_fixture(false);
}

#[test]
fn el1_batch_releases_fixture_memory_without_changing_population() {
    batch_fixture(true);
}

fn batch_fixture(isolated: bool) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("src")).unwrap();
    std::fs::write(
        dir.path().join("Cargo.toml"),
        format!("[package]\nname = '{}'\nversion = '0.1.0'\nedition = '2021'\n[features]\nleft = []\nright = []\n", if isolated { "carrick-el1-linux" } else { "batch-fixture" }),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("src/lib.rs"),
        r#"
        /// ```
        /// assert_eq!(2 + 2, 4);
        /// ```
        pub fn documented() {}
        #[test] fn parallel() {
            assert!(std::path::Path::new("Cargo.toml").exists());
            assert_eq!(std::env::var("RUST_MIN_STACK").unwrap(), "8388608");
            assert!(cfg!(feature = "left") && cfg!(feature = "right"));
        }
        #[test] fn serial_host() {
            assert_eq!(std::env::var("RUST_TEST_THREADS").unwrap(), "1");
        }
        #[test] fn excluded() { panic!("filter lost"); }
    "#,
    )
    .unwrap();
    if isolated {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(dir.path().join("src/lib.rs"))
            .unwrap();
        file.write_all(r#"
        static RETAINED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        #[test] fn retained_one() { assert_eq!(RETAINED.fetch_add(1, std::sync::atomic::Ordering::SeqCst), 0); }
        #[test] fn retained_two() { assert_eq!(RETAINED.fetch_add(1, std::sync::atomic::Ordering::SeqCst), 0); }
        #[test] #[ignore] fn intentionally_ignored() { panic!("ignore lost"); }
        "#.as_bytes()).unwrap();
    }
    std::fs::write(dir.path().join("justfile"), "lanes:\n    env RUST_MIN_STACK=8388608 cargo --locked --offline test --lib --features left -- --skip serial_host --skip excluded\n    env RUST_TEST_THREADS=1 cargo --locked --offline test --lib --features right serial_host\ndocs:\n    cargo --locked --offline test documented\nexplicit-docs:\n    cargo --locked --offline test --doc documented\nred:\n    cargo --locked --offline test --lib excluded\nsingle:\n    env RUST_MIN_STACK=8388608 cargo --locked --offline test --lib --features left,right -- --skip excluded --skip serial_host --test-threads=1\n").unwrap();
    std::fs::write(
        dir.path().join("Cargo.lock"),
        format!(
            "version = 4\n[[package]]\nname = \"{}\"\nversion = \"0.1.0\"\n",
            if isolated {
                "carrick-el1-linux"
            } else {
                "batch-fixture"
            }
        ),
    )
    .unwrap();
    let run = |recipe| {
        xtask_command()
            .args(["--root", dir.path().to_str().unwrap(), "test-batch", recipe])
            .env("CARGO_TARGET_DIR", dir.path().join("target"))
            .env_remove("CARGO_LOG")
            .output()
            .unwrap()
    };
    let green = run("lanes");
    assert!(
        green.status.success(),
        "{}",
        String::from_utf8_lossy(&green.stderr)
    );
    assert!(String::from_utf8_lossy(&green.stderr).contains("test-batch: one compile"));
    if isolated {
        let text = String::from_utf8_lossy(&green.stdout);
        assert!(text.contains("3 passed; 0 failed; 1 ignored;"), "{text}");
        assert!(text.contains("1 passed; 0 failed; 0 ignored;"), "{text}");
        assert!(String::from_utf8_lossy(&green.stderr).contains("test-isolated:"));
        let single = run("single");
        assert!(
            single.status.success(),
            "{}",
            String::from_utf8_lossy(&single.stderr)
        );
        assert!(String::from_utf8_lossy(&single.stderr).contains("jobs=1 selected=4"));
    }
    let docs = run("docs");
    assert!(
        docs.status.success(),
        "{}",
        String::from_utf8_lossy(&docs.stderr)
    );
    assert!(
        String::from_utf8_lossy(&docs.stdout).contains("src/lib.rs"),
        "implicit doctests were lost"
    );
    let explicit_docs = run("explicit-docs");
    assert!(
        explicit_docs.status.success(),
        "{}",
        String::from_utf8_lossy(&explicit_docs.stderr)
    );
    assert!(
        !String::from_utf8_lossy(&explicit_docs.stderr).contains("test-batch: one compile"),
        "doctest-only batches must not compile workspace defaults"
    );
    let red = run("red");
    assert!(
        !red.status.success(),
        "a failing binary must fail the batch"
    );
    let compile_only = xtask_command()
        .args([
            "--root",
            dir.path().to_str().unwrap(),
            "test-batch",
            "--no-run",
            "red",
        ])
        .env("CARGO_TARGET_DIR", dir.path().join("target"))
        .env_remove("CARGO_LOG")
        .output()
        .unwrap();
    assert!(
        compile_only.status.success(),
        "--no-run executed a failing test"
    );
}

#[test]
fn exported_batch_runs_without_compiling_and_rejects_missing_or_changed_inputs() {
    exported_batch_fixture(false);
}

#[cfg(unix)]
#[test]
fn exported_batch_accepts_symlinked_checkout_without_allowing_relocation() {
    exported_batch_fixture(true);
}

fn exported_batch_fixture(symlinked: bool) {
    let dir = tempfile::tempdir().unwrap();
    let alias = tempfile::tempdir().unwrap();
    let linked = alias.path().join("checkout");
    #[cfg(unix)]
    if symlinked {
        std::os::unix::fs::symlink(dir.path(), &linked).unwrap();
    }
    let root = if symlinked {
        linked.as_path()
    } else {
        dir.path()
    };
    std::fs::create_dir(root.join("src")).unwrap();
    std::fs::write(root.join("Cargo.toml"), "[package]\nname='archived-batch'\nversion='0.1.0'\nedition='2021'\n[features]\nwitness=[]\n").unwrap();
    std::fs::write(root.join("src/lib.rs"), "#[test] fn green() { assert!(cfg!(feature=\"witness\")); }\n#[test] fn red() { panic!(\"filter lost\"); }\n").unwrap();
    std::fs::write(
        root.join("src/main.rs"),
        "fn main() { println!(\"fixture CLI\"); }",
    )
    .unwrap();
    std::fs::create_dir(root.join("tests")).unwrap();
    std::fs::write(root.join("tests/smoke.rs"), r#"#[test] fn cli_fixture() {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_archived-batch")).output().unwrap();
        assert!(out.status.success());
        assert_eq!(out.stdout, b"fixture CLI\n");
    }"#).unwrap();
    std::fs::write(root.join("justfile"), "lanes:\n    cargo --locked --offline test --all-features --lib --test smoke -- --skip red\nred:\n    cargo --locked --offline test --all-features --lib -- red\nchanged:\n    cargo --locked --offline test --lib\n").unwrap();
    std::fs::write(
        root.join("Cargo.lock"),
        "version = 4\n[[package]]\nname = \"archived-batch\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    let run = |extra: &[&str]| {
        xtask_command()
            .args(["--root", root.to_str().unwrap(), "test-batch"])
            .args(extra)
            .env("CARGO_TARGET_DIR", root.join("target"))
            .output()
            .unwrap()
    };
    let export = run(&["--export", "target/tests.tar.gz", "lanes"]);
    assert!(
        export.status.success(),
        "{}",
        String::from_utf8_lossy(&export.stderr)
    );
    std::fs::rename(root.join("target"), root.join("saved-target")).unwrap();
    let tar = std::fs::File::open(root.join("saved-target/tests.tar.gz")).unwrap();
    tar::Archive::new(flate2::read::GzDecoder::new(tar))
        .unpack(root)
        .unwrap();
    let import = |recipe| run(&["--artifacts", "target/test-batch.json", recipe]);
    let green = import("lanes");
    assert!(
        green.status.success(),
        "{}",
        String::from_utf8_lossy(&green.stderr)
    );
    assert!(!String::from_utf8_lossy(&green.stderr).contains("one compile"));
    assert!(
        !import("red").status.success(),
        "test failure must propagate"
    );
    assert!(
        !import("changed").status.success(),
        "feature drift must fail closed"
    );
    let saved_manifest = std::fs::read(root.join("target/test-batch.json")).unwrap();
    if symlinked {
        let mut aliased_root: serde_json::Value = serde_json::from_slice(&saved_manifest).unwrap();
        aliased_root["root"] = root.to_str().unwrap().into();
        std::fs::write(
            root.join("target/test-batch.json"),
            serde_json::to_vec(&aliased_root).unwrap(),
        )
        .unwrap();
        assert!(
            import("lanes").status.success(),
            "equivalent checkout aliases must import"
        );
    }

    let mut wrong_root: serde_json::Value = serde_json::from_slice(&saved_manifest).unwrap();
    wrong_root["root"] = alias.path().to_str().unwrap().into();
    std::fs::write(
        root.join("target/test-batch.json"),
        serde_json::to_vec(&wrong_root).unwrap(),
    )
    .unwrap();
    assert!(
        !import("lanes").status.success(),
        "checkout relocation must fail closed"
    );
    std::fs::write(root.join("target/test-batch.json"), &saved_manifest).unwrap();
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(root.join("target/test-batch.json")).unwrap())
            .unwrap();
    std::fs::remove_file(root.join(manifest["binaries"][0]["path"].as_str().unwrap())).unwrap();
    assert!(
        !import("lanes").status.success(),
        "missing binary must fail closed"
    );
}

#[test]
fn recipe_authority_preserves_features_partitions_and_reverse_dependencies() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let write = |path: &str, data: &str| {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, data).unwrap();
    };
    write(
        "Cargo.toml",
        "[workspace]\nmembers=['sched','kernel','unrelated']\nresolver='2'\n",
    );
    write(
        "sched/Cargo.toml",
        "[package]\nname='carrick-sched-core'\nversion='0.1.0'\nedition='2021'\n[features]\nunion-required=[]\n",
    );
    write(
        "sched/src/lib.rs",
        "#[test] fn regular() {}\n#[test] fn serial_host() { assert_eq!(std::env::var(\"RUST_TEST_THREADS\").unwrap(), \"1\"); }\n",
    );
    write(
        "kernel/Cargo.toml",
        "[package]\nname='carrick-kernel'\nversion='0.1.0'\nedition='2021'\n[features]\ntest-support=[]\n[dependencies]\ncarrick-sched-core={path='../sched'}\n",
    );
    write(
        "kernel/src/lib.rs",
        "#[test] fn needs_support() { assert!(cfg!(feature=\"test-support\")); }\n",
    );
    write(
        "unrelated/Cargo.toml",
        "[package]\nname='carrick-xtask'\nversion='0.1.0'\nedition='2021'\n",
    );
    write(
        "unrelated/src/lib.rs",
        "#[test] fn must_not_run() { panic!(\"unrelated test executed\"); }\n",
    );
    write(
        "scripts/migrate/check-serial-host-tests.py",
        "# fixture authority\n",
    );
    let recipe = "test:\n    cargo --locked --offline run -p carrick-xtask -- test-batch lanes\nlanes:\n    cargo --locked --offline test --workspace --lib -- --skip serial_host\n    env RUST_TEST_THREADS=1 cargo --locked --offline test --workspace --lib --features carrick-kernel/test-support,carrick-sched-core/union-required serial_host\n";
    write("justfile", recipe);
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(root)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    let lock = Command::new("cargo")
        .args(["generate-lockfile", "--offline"])
        .current_dir(root)
        .output()
        .unwrap();
    assert!(lock.status.success());
    git(&["init", "-q"]);
    git(&["add", "."]);
    git(&[
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@example.com",
        "commit",
        "-qm",
        "base",
    ]);
    let base = git(&["rev-parse", "HEAD"]);
    write(
        "sched/src/lib.rs",
        "#[test] fn regular_feature_union() { assert!(cfg!(feature=\"union-required\")); }\n#[test] fn cancelled_metadata_wait_releases_record_without_resume() { panic!(\"known regression\"); }\n#[test] fn serial_host_cancelled_deferred_metadata_wait_releases_record_without_resume() { assert_eq!(std::env::var(\"RUST_TEST_THREADS\").unwrap(), \"1\"); panic!(\"known regression\"); }\n",
    );
    git(&["add", "sched/src/lib.rs"]);
    git(&[
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@example.com",
        "commit",
        "-qm",
        "regression",
    ]);
    let run = |plan: bool| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"));
        cmd.args(["--root", root.to_str().unwrap(), "test-touched", &base]);
        if plan {
            cmd.arg("--plan");
        }
        cmd.env("CARGO_TARGET_DIR", root.join("target"))
            .env("JOBS", "1")
            .output()
            .unwrap()
    };
    let plan = run(true);
    assert!(
        plan.status.success(),
        "{}",
        String::from_utf8_lossy(&plan.stderr)
    );
    let output = String::from_utf8_lossy(&plan.stdout);
    assert!(output.contains("test-touched: carrick-sched-core"));
    assert!(output.contains("test-touched: carrick-kernel"));
    assert!(!output.contains("test-touched: carrick-xtask"));
    assert!(output.contains("carrick-kernel/test-support"));
    let replay = run(false);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&replay.stdout),
        String::from_utf8_lossy(&replay.stderr)
    );
    assert!(!replay.status.success(), "{text}");
    assert!(
        text.contains("cancelled_metadata_wait_releases_record_without_resume ... FAILED"),
        "{text}"
    );
    assert!(
        text.contains(
            "serial_host_cancelled_deferred_metadata_wait_releases_record_without_resume ... FAILED"
        ),
        "{text}"
    );
    assert!(!text.contains("must_not_run ... FAILED"), "{text}");
    assert!(text.contains("regular_feature_union ... ok"), "{text}");
    assert!(
        text.contains("test-touched: carrick-kernel: PASS"),
        "{text}"
    );
    // Editing the authority changes the touched plan immediately; no second table.
    write(
        "justfile",
        &recipe.replace("test-support", "changed-feature"),
    );
    let plan = run(true);
    assert!(String::from_utf8_lossy(&plan.stdout).contains("changed-feature"));
    // Reuse the fixture policy's real environment authority before running the
    // xtask suite, rather than reporting dozens of ordinary fixture failures.
    write("justfile", recipe);
    let config_base = git(&["rev-parse", "HEAD"]);
    write(
        "unrelated/src/lib.rs",
        "#[test] fn must_not_run() { panic!(\"configuration preflight lost\"); }\n",
    );
    git(&["add", "unrelated/src/lib.rs"]);
    git(&[
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@example.com",
        "commit",
        "-qm",
        "configuration witness",
    ]);
    let invalid = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
        .args([
            "--root",
            root.to_str().unwrap(),
            "test-touched",
            &config_base,
        ])
        .env("CARGO_BUILD_JOBS", "2")
        .env("CARGO_TARGET_DIR", root.join("target"))
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&invalid.stdout),
        String::from_utf8_lossy(&invalid.stderr)
    );
    assert!(!invalid.status.success(), "{text}");
    assert!(
        text.contains("host configuration unavailable:")
            && text.contains("fixture build policy forbids ambient CARGO_BUILD_JOBS"),
        "{text}"
    );
    assert!(!text.contains("must_not_run ... FAILED"), "{text}");
    // Keep the real capture prerequisites on PATH, but omit lsof. The suite
    // must name that missing facility before executing its panic witness.
    let tools = root.join("tools-without-lsof");
    std::fs::create_dir(&tools).unwrap();
    let paths = std::env::var_os("PATH").unwrap();
    for name in [
        "cargo", "rustc", "git", "just", "python3", "sh", "bash", "env",
    ] {
        let binary = std::env::split_paths(&paths)
            .map(|dir| dir.join(name))
            .find(|path| path.is_file())
            .unwrap();
        std::os::unix::fs::symlink(binary, tools.join(name)).unwrap();
    }
    let mut missing_command = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"));
    missing_command
        .args([
            "--root",
            root.to_str().unwrap(),
            "test-touched",
            &config_base,
        ])
        .env_clear()
        .env("PATH", &tools)
        .env("CARGO_TARGET_DIR", root.join("target"));
    for name in [
        "HOME",
        "RUSTUP_HOME",
        "CARGO_HOME",
        "RUSTUP_TOOLCHAIN",
        "TMPDIR",
    ] {
        if let Some(value) = std::env::var_os(name) {
            missing_command.env(name, value);
        }
    }
    let missing = missing_command.output().unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&missing.stdout),
        String::from_utf8_lossy(&missing.stderr)
    );
    assert!(!missing.status.success(), "{text}");
    assert!(
        text.contains("host facility unavailable: lsof is required"),
        "{text}"
    );
    assert!(!text.contains("must_not_run ... FAILED"), "{text}");
    let lsof = std::env::split_paths(&paths)
        .map(|dir| dir.join("lsof"))
        .find(|path| path.is_file())
        .unwrap();
    std::os::unix::fs::symlink(lsof, tools.join("lsof")).unwrap();
    let missing_rsync = missing_command.output().unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&missing_rsync.stdout),
        String::from_utf8_lossy(&missing_rsync.stderr)
    );
    assert!(!missing_rsync.status.success(), "{text}");
    assert!(
        text.contains("host facility unavailable: rsync is required"),
        "{text}"
    );
    assert!(!text.contains("must_not_run ... FAILED"), "{text}");
}

fn init_touched_lane_fixture() -> (tempfile::TempDir, String) {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let write = |path: &str, data: &str| {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, data).unwrap();
    };
    write(
        "Cargo.toml",
        "[workspace]\nmembers=['available','unavailable']\nresolver='2'\n",
    );
    write(
        "available/Cargo.toml",
        "[package]\nname='available-lane'\nversion='0.1.0'\nedition='2021'\n",
    );
    write("available/src/lib.rs", "#[test] fn green() {}\n");
    write(
        "unavailable/Cargo.toml",
        "[package]\nname='unavailable-lane'\nversion='0.1.0'\nedition='2021'\n",
    );
    write(
        "unavailable/src/lib.rs",
        "#[test] fn unscheduled_host_test() { panic!(\"lane must not run\"); }\n",
    );
    write(
        "scripts/migrate/check-serial-host-tests.py",
        "# fixture authority\n",
    );
    write(
        "justfile",
        "test:\n    cargo --locked --offline test -p available-lane --lib\n",
    );
    let lock = Command::new("cargo")
        .args(["generate-lockfile", "--offline"])
        .current_dir(root)
        .output()
        .unwrap();
    assert!(lock.status.success());
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(root)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    git(&["init", "-q"]);
    git(&["add", "."]);
    git(&[
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@example.com",
        "commit",
        "-qm",
        "base",
    ]);
    let base = git(&["rev-parse", "HEAD"]);
    (temp, base)
}

#[test]
fn touched_crate_without_lane_reports_unavailable_and_exits_zero() {
    let (temp, base) = init_touched_lane_fixture();
    let root = temp.path();
    std::fs::write(
        root.join("unavailable/src/lib.rs"),
        "#[test] fn unscheduled_host_test() { panic!(\"still unscheduled\"); }\n",
    )
    .unwrap();
    for args in [
        &["add", "unavailable/src/lib.rs"][..],
        &[
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.com",
            "commit",
            "-qm",
            "touch unavailable crate",
        ][..],
    ] {
        assert!(
            Command::new("git")
                .args(args)
                .current_dir(root)
                .status()
                .unwrap()
                .success()
        );
    }
    let plan = xtask_command()
        .args([
            "--root",
            root.to_str().unwrap(),
            "test-touched",
            &base,
            "--plan",
        ])
        .env("CARGO_TARGET_DIR", root.join("target"))
        .env("JOBS", "1")
        .output()
        .unwrap();
    let plan_stdout = String::from_utf8_lossy(&plan.stdout);
    assert!(
        plan.status.success(),
        "{}",
        String::from_utf8_lossy(&plan.stderr)
    );
    assert!(
        plan_stdout.contains(&format!(
            "test-touched: unavailable-lane: no just test selection on {}",
            std::env::consts::OS
        )),
        "{plan_stdout}"
    );
    assert!(!plan_stdout.contains("UNAVAILABLE"), "{plan_stdout}");

    let out = xtask_command()
        .args(["--root", root.to_str().unwrap(), "test-touched", &base])
        .env("CARGO_TARGET_DIR", root.join("target"))
        .env("JOBS", "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(
        stdout.contains(&format!(
            "test-touched: UNAVAILABLE: unavailable-lane: no just test selection on {}",
            std::env::consts::OS
        )),
        "{stdout}"
    );
    assert!(
        stdout.contains("test-touched: UNAVAILABLE lanes (not failures): unavailable-lane"),
        "{stdout}"
    );
}

#[test]
fn touched_crate_with_failing_test_in_available_lane_exits_nonzero_and_names_crate() {
    let (temp, base) = init_touched_lane_fixture();
    let root = temp.path();
    std::fs::write(
        root.join("available/src/lib.rs"),
        "#[test] fn red() { panic!(); }\n",
    )
    .unwrap();
    for args in [
        &["add", "available/src/lib.rs"][..],
        &[
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.com",
            "commit",
            "-qm",
            "introduce regression in available lane",
        ][..],
    ] {
        assert!(
            Command::new("git")
                .args(args)
                .current_dir(root)
                .status()
                .unwrap()
                .success()
        );
    }
    let out = xtask_command()
        .args(["--root", root.to_str().unwrap(), "test-touched", &base])
        .env("CARGO_TARGET_DIR", root.join("target"))
        .env("JOBS", "1")
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!out.status.success(), "{text}");
    assert!(text.contains("available-lane"), "{text}");
    assert!(
        text.contains("test-touched: available-lane: FAIL"),
        "{text}"
    );
}

/// #3716: CI exports `RUSTC_WRAPPER=sccache` into `$GITHUB_ENV` for bare
/// `cargo` steps, which also reaches every `just test-shard-*` and `just test`
/// job (`linux-unit-{arm,x86} (b)` and `macos-unit-b`). `test-batch` must keep
/// `RUSTC_WRAPPER` active during compilation, clear it when executing
/// `carrick-xtask` test binaries (whose fixture-policy unit tests in
/// signed-fixture input `fixtures/environment.rs` read ambient process env),
/// and leave non-xtask test binaries untouched — on both live and `--artifacts`
/// paths.
#[test]
fn test_batch_clears_ambient_rustc_wrapper_only_for_xtask_execution_not_compile() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let write = |path: &str, data: &str| {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, data).unwrap();
    };
    write(
        "Cargo.toml",
        "[workspace]\nmembers=['xtask','sibling']\nresolver='2'\n",
    );
    write(
        "xtask/Cargo.toml",
        "[package]\nname='carrick-xtask'\nversion='0.1.0'\nedition='2021'\n",
    );
    write(
        "xtask/src/lib.rs",
        "#[test] fn rejects_ambient_wrapper() {\n    assert_eq!(std::env::var_os(\"RUSTC_WRAPPER\"), None, \"carrick-xtask test inherited RUSTC_WRAPPER\");\n}\n",
    );
    write(
        "sibling/Cargo.toml",
        "[package]\nname='sibling-crate'\nversion='0.1.0'\nedition='2021'\n",
    );
    write(
        "sibling/src/lib.rs",
        "#[test] fn preserves_ambient_wrapper() {\n    assert!(std::env::var_os(\"RUSTC_WRAPPER\").is_some(), \"non-xtask test lost RUSTC_WRAPPER\");\n}\n",
    );
    write(
        "justfile",
        "lanes:\n    cargo --locked --offline test --workspace --lib\n",
    );
    let lock = Command::new("cargo")
        .args(["generate-lockfile", "--offline"])
        .current_dir(root)
        .output()
        .unwrap();
    assert!(lock.status.success());

    let stub = root.join("bin/stub-wrapper");
    std::fs::create_dir_all(stub.parent().unwrap()).unwrap();
    let wrapper_log = root.join("wrapper.log");
    carrick_test_support::executable::write_executable(
        &stub,
        "#!/bin/sh\nprintf 'wrapped %s\\n' \"$*\" >> \"$WRAPPER_LOG\"\nexec \"$@\"\n",
    );

    // Live compile + execute path (`just test-shard-b`, `just test`, `macos-unit-b`).
    let live = xtask_command()
        .args(["--root", root.to_str().unwrap(), "test-batch", "lanes"])
        .env("CARGO_TARGET_DIR", root.join("target"))
        .env("RUSTC_WRAPPER", &stub)
        .env("WRAPPER_LOG", &wrapper_log)
        .output()
        .unwrap();
    let live_stdout = String::from_utf8_lossy(&live.stdout);
    let live_stderr = String::from_utf8_lossy(&live.stderr);
    assert!(
        live.status.success(),
        "live test-batch failed under ambient RUSTC_WRAPPER:\nstdout:\n{live_stdout}\nstderr:\n{live_stderr}"
    );
    assert!(
        live_stdout.contains("rejects_ambient_wrapper ... ok"),
        "{live_stdout}"
    );
    assert!(
        live_stdout.contains("preserves_ambient_wrapper ... ok"),
        "{live_stdout}"
    );
    let log = std::fs::read_to_string(&wrapper_log).unwrap_or_default();
    assert!(
        !log.is_empty(),
        "test-batch compile must keep RUSTC_WRAPPER active"
    );

    // Prebuilt `--artifacts` path (`lint-gates` / `just test-xtask`).
    let export = xtask_command()
        .args([
            "--root",
            root.to_str().unwrap(),
            "test-batch",
            "--export",
            "target/tests.tar.gz",
            "lanes",
        ])
        .env("CARGO_TARGET_DIR", root.join("target"))
        .env("RUSTC_WRAPPER", &stub)
        .env("WRAPPER_LOG", &wrapper_log)
        .output()
        .unwrap();
    assert!(
        export.status.success(),
        "export failed: {}",
        String::from_utf8_lossy(&export.stderr)
    );
    std::fs::rename(root.join("target"), root.join("saved-target")).unwrap();
    let tar = std::fs::File::open(root.join("saved-target/tests.tar.gz")).unwrap();
    tar::Archive::new(flate2::read::GzDecoder::new(tar))
        .unpack(root)
        .unwrap();

    let imported = xtask_command()
        .args([
            "--root",
            root.to_str().unwrap(),
            "test-batch",
            "--artifacts",
            "target/test-batch.json",
            "lanes",
        ])
        .env("RUSTC_WRAPPER", &stub)
        .env("WRAPPER_LOG", &wrapper_log)
        .output()
        .unwrap();
    let imp_stdout = String::from_utf8_lossy(&imported.stdout);
    let imp_stderr = String::from_utf8_lossy(&imported.stderr);
    assert!(
        imported.status.success(),
        "imported --artifacts test-batch failed under ambient RUSTC_WRAPPER:\nstdout:\n{imp_stdout}\nstderr:\n{imp_stderr}"
    );
    assert!(
        imp_stdout.contains("rejects_ambient_wrapper ... ok"),
        "{imp_stdout}"
    );
    assert!(
        imp_stdout.contains("preserves_ambient_wrapper ... ok"),
        "{imp_stdout}"
    );
}

/// #3769: `_test-xtask` executes `carrick-xtask` targets containing `serial_host`
/// tests (including `fixtures::environment::serial_host::isolation_root_ignores_tmpdir`,
/// which mutates process-wide `TMPDIR` to a short-lived `TempDir`). Without
/// partitioning `-- --skip serial_host` and `env RUST_TEST_THREADS=1 ... serial_host`,
/// `test-batch` strips `RUST_TEST_THREADS` and runs `serial_host` concurrently with
/// sibling tests like `build_environment_contains_only_declared_variables`.
#[test]
fn test_xtask_partitions_serial_host_with_single_test_thread() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for extra in [Vec::<String>::new(), vec!["--no-run".to_owned()]] {
        let lanes = carrick_xtask::test_shards::records(&root, "_test-xtask", &extra).unwrap();
        assert_eq!(
            lanes.len(),
            2,
            "_test-xtask ({extra:?}) must partition parallel and serial_host lanes: {lanes:#?}"
        );
        let parallel = &lanes[0];
        let serial = &lanes[1];

        assert_eq!(
            parallel[0], "",
            "parallel _test-xtask lane must not pin RUST_TEST_THREADS: {parallel:?}"
        );
        assert_eq!(
            serial[0], "1",
            "serial _test-xtask lane must run with RUST_TEST_THREADS=1: {serial:?}"
        );
        assert_eq!(
            parallel[1], "",
            "parallel _test-xtask lane must not inherit or pin RUST_MIN_STACK: {parallel:?}"
        );
        assert_eq!(
            serial[1], "",
            "serial _test-xtask lane must not inherit or pin RUST_MIN_STACK: {serial:?}"
        );

        let parallel_tail: Vec<&str> = parallel
            .iter()
            .skip(3)
            .rev()
            .take(3)
            .rev()
            .map(String::as_str)
            .collect();
        assert_eq!(
            parallel_tail,
            vec!["--", "--skip", "serial_host"],
            "parallel _test-xtask lane must exclude serial_host: {parallel:?}"
        );
        assert_eq!(
            serial.last().map(String::as_str),
            Some("serial_host"),
            "serial _test-xtask lane must select serial_host: {serial:?}"
        );

        let parallel_selection = &parallel[3..parallel.len() - 3];
        let serial_selection = &serial[3..serial.len() - 1];
        assert_eq!(
            parallel_selection, serial_selection,
            "parallel and serial _test-xtask lanes must cover the exact same targets and features"
        );
        assert!(
            parallel_selection.iter().any(|arg| arg == "--all-features"),
            "missing --all-features in _test-xtask selection: {parallel_selection:?}"
        );
        if extra.iter().any(|arg| arg == "--no-run") {
            assert!(
                parallel_selection.iter().any(|arg| arg == "--no-run"),
                "_test-xtask --no-run must forward --no-run to both lanes: {parallel_selection:?}"
            );
        }
    }
}

/// #3769: negative witness proving `test_shards::capture_records` scrubs a
/// non-empty ambient `RUST_MIN_STACK` (and `RUST_TEST_THREADS`) so both
/// captured stack fields for `_test-xtask` remain empty, while a recipe that
/// explicitly sets `env RUST_MIN_STACK=8388608` preserves its declared value.
#[test]
fn capture_records_scrubs_ambient_rust_min_stack_and_preserves_explicit_recipe_stack() {
    const CHILD_ROOT_ENV: &str = "CARRICK_XTASK_STACK_CAPTURE_CHILD_ROOT";
    if let Ok(child_root) = std::env::var(CHILD_ROOT_ENV) {
        let lanes = carrick_xtask::test_shards::records(
            std::path::Path::new(&child_root),
            "stack_mix",
            &[],
        )
        .unwrap();
        assert_eq!(
            lanes.len(),
            2,
            "expected two captured lanes in stack_mix: {lanes:#?}"
        );
        assert_eq!(
            lanes[0][0], "",
            "ambient RUST_TEST_THREADS leaked into unpinned lane: {:?}",
            lanes[0]
        );
        assert_eq!(
            lanes[0][1], "",
            "ambient RUST_MIN_STACK leaked into unpinned lane: {:?}",
            lanes[0]
        );
        assert_eq!(
            lanes[1][0], "",
            "ambient RUST_TEST_THREADS leaked into explicit-stack lane: {:?}",
            lanes[1]
        );
        assert_eq!(
            lanes[1][1], "8388608",
            "explicit recipe RUST_MIN_STACK must be preserved over ambient value: {:?}",
            lanes[1]
        );
        return;
    }

    // 1. Real `_test-xtask` recipe under non-empty ambient RUST_MIN_STACK and
    //    RUST_TEST_THREADS: both parallel[1] and serial[1] must be empty.
    let xtask_out = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "test_xtask_partitions_serial_host_with_single_test_thread",
            "--nocapture",
        ])
        .env("RUST_TEST_THREADS", "1")
        .env("RUST_MIN_STACK", "16777216")
        .output()
        .unwrap();
    let xtask_stdout = String::from_utf8_lossy(&xtask_out.stdout);
    let xtask_stderr = String::from_utf8_lossy(&xtask_out.stderr);
    assert!(
        xtask_out.status.success() && xtask_stdout.contains("test result: ok. 1 passed;"),
        "ambient RUST_MIN_STACK/RUST_TEST_THREADS leaked into _test-xtask capture:\nstdout:\n{xtask_stdout}\nstderr:\n{xtask_stderr}"
    );

    // 2. Explicit recipe `env RUST_MIN_STACK=8388608` still captures `"8388608"`
    //    while a sibling lane without an explicit stack captures `""` even when
    //    ambient `RUST_MIN_STACK=16777216` is set.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("justfile"),
        "stack_mix:\n    cargo --locked --offline test --lib -- --skip explicit_stack\n    env RUST_MIN_STACK=8388608 cargo --locked --offline test --lib explicit_stack\n",
    )
    .unwrap();
    let mix_out = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "capture_records_scrubs_ambient_rust_min_stack_and_preserves_explicit_recipe_stack",
            "--nocapture",
        ])
        .env(CHILD_ROOT_ENV, dir.path())
        .env("RUST_TEST_THREADS", "1")
        .env("RUST_MIN_STACK", "16777216")
        .output()
        .unwrap();
    let mix_stdout = String::from_utf8_lossy(&mix_out.stdout);
    let mix_stderr = String::from_utf8_lossy(&mix_out.stderr);
    assert!(
        mix_out.status.success() && mix_stdout.contains("test result: ok. 1 passed;"),
        "explicit/scrubbed RUST_MIN_STACK witness failed:\nstdout:\n{mix_stdout}\nstderr:\n{mix_stderr}"
    );
}

/// #3769: production-entry witness through `carrick-xtask test-batch` (both live
/// and `--export`/`--artifacts` prebuilt paths) proving the exact mechanism:
/// - Unpartitioned single-lane execution lets a `serial_host` test mutating `TMPDIR`
///   to a short-lived `TempDir` race with a sibling clean-child spawn, so the child
///   inherits the transient `TMPDIR` right before drop and fails with `NotFound`.
/// - Partitioning `-- --skip serial_host` + `env RUST_TEST_THREADS=1 ... serial_host`
///   runs the sibling and `serial_host` passes in separate processes, with `serial_host`
///   observing `RUST_TEST_THREADS=1` after the parallel pass has completed.
#[test]
fn test_batch_serial_host_partition_isolates_tmpdir_mutation_from_sibling_child_spawn() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let write = |rel: &str, text: &str| {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    };
    write(
        "Cargo.toml",
        "[package]\nname = 'tmpdir-race-fixture'\nversion = '0.1.0'\nedition = '2021'\n",
    );
    write(
        "Cargo.lock",
        "version = 4\n[[package]]\nname = \"tmpdir-race-fixture\"\nversion = \"0.1.0\"\n",
    );
    write(
        "src/lib.rs",
        r#"
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Barrier, OnceLock};

fn sync_barrier() -> &'static Barrier {
    static BARRIER: OnceLock<Barrier> = OnceLock::new();
    BARRIER.get_or_init(|| Barrier::new(2))
}

fn record_event(event: &str) {
    if let Ok(path) = std::env::var("EVENT_LOG") {
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .unwrap();
        writeln!(f, "{event}:{}", std::process::id()).unwrap();
    }
}

#[test]
fn sibling_clean_child_creates_scratch_dir() {
    const CHILD: &str = "FIXTURE_CLEAN_CHILD";
    if std::env::var_os(CHILD).is_some() {
        if std::env::var_os("FORCE_RACE_SYNC").is_some() {
            // Wait for parent to finish dropping the transient TMPDIR.
            let mut buf = [0u8; 1];
            let _ = std::io::Read::read(&mut std::io::stdin(), &mut buf);
        }
        let nested = std::env::temp_dir().join(format!("nested-{}", std::process::id()));
        fs::create_dir(&nested).unwrap();
        fs::remove_dir(&nested).unwrap();
        return;
    }
    record_event("sibling_start");
    let race = std::env::var_os("FORCE_RACE_SYNC").is_some();
    if race {
        // Wait until serial_host has pointed process TMPDIR at its transient dir.
        sync_barrier().wait();
    }
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args([
        "--exact",
        "sibling_clean_child_creates_scratch_dir",
        "--nocapture",
    ])
    .env(CHILD, "1")
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    if race {
        cmd.stdin(Stdio::piped());
    }
    let mut child = cmd.spawn().unwrap();
    if race {
        // Child has inherited TMPDIR; release serial_host to restore and remove it.
        sync_barrier().wait();
        // Wait until serial_host has removed the transient dir, then let child proceed.
        sync_barrier().wait();
        drop(child.stdin.take());
    }
    let out = child.wait_with_output().unwrap();
    record_event("sibling_end");
    assert!(
        out.status.success(),
        "clean child failed: {}\n{}\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

mod serial_host {
    use super::*;

    #[test]
    fn mutates_tmpdir_and_drops_it() {
        record_event("serial_start");
        let race = std::env::var_os("FORCE_RACE_SYNC").is_some();
        if !race {
            assert_eq!(
                std::env::var("RUST_TEST_THREADS").as_deref(),
                Ok("1"),
                "serial_host must run under RUST_TEST_THREADS=1"
            );
        }
        let transient = PathBuf::from(std::env::var("TRANSIENT_TMPDIR").unwrap());
        fs::create_dir_all(&transient).unwrap();
        let saved = std::env::var_os("TMPDIR");
        // SAFETY: deterministic negative control intentionally triggers the
        // unpartitioned parallel race; partitioned lane runs with RUST_TEST_THREADS=1.
        unsafe { std::env::set_var("TMPDIR", &transient) };
        if race {
            sync_barrier().wait();
            sync_barrier().wait();
        }
        match saved {
            Some(v) => unsafe { std::env::set_var("TMPDIR", v) },
            None => unsafe { std::env::remove_var("TMPDIR") },
        }
        fs::remove_dir_all(&transient).unwrap();
        if race {
            sync_barrier().wait();
        }
        record_event("serial_end");
    }
}
"#,
    );
    write(
        "justfile",
        "unpartitioned:\n    cargo --locked --offline test --lib -- --test-threads=2\npartitioned:\n    cargo --locked --offline test --lib -- --skip serial_host\n    env RUST_TEST_THREADS=1 cargo --locked --offline test --lib serial_host\n",
    );

    // Negative control: unpartitioned single-lane batch reproduces the exact ENOENT.
    let transient = root.join("transient-tmpdir");
    let unpart_log = root.join("unpartitioned.events");
    let red = xtask_command()
        .args([
            "--root",
            root.to_str().unwrap(),
            "test-batch",
            "unpartitioned",
        ])
        .env("CARGO_TARGET_DIR", root.join("target"))
        .env("TRANSIENT_TMPDIR", &transient)
        .env("EVENT_LOG", &unpart_log)
        .env("FORCE_RACE_SYNC", "1")
        .output()
        .unwrap();
    let red_stdout = String::from_utf8_lossy(&red.stdout);
    let red_stderr = String::from_utf8_lossy(&red.stderr);
    assert!(
        !red.status.success(),
        "unpartitioned lane must reproduce the TMPDIR race:\nstdout:\n{red_stdout}\nstderr:\n{red_stderr}"
    );
    assert!(
        red_stdout.contains("kind: NotFound") || red_stdout.contains("No such file or directory"),
        "expected NotFound in clean child:\nstdout:\n{red_stdout}\nstderr:\n{red_stderr}"
    );

    // Positive witness (live test-batch): partitioned lanes isolate sibling and serial_host.
    let live_log = root.join("live.events");
    let live = xtask_command()
        .args([
            "--root",
            root.to_str().unwrap(),
            "test-batch",
            "partitioned",
        ])
        .env("CARGO_TARGET_DIR", root.join("target"))
        .env("TRANSIENT_TMPDIR", &transient)
        .env("EVENT_LOG", &live_log)
        .output()
        .unwrap();
    let live_stdout = String::from_utf8_lossy(&live.stdout);
    let live_stderr = String::from_utf8_lossy(&live.stderr);
    assert!(
        live.status.success(),
        "partitioned live test-batch failed:\nstdout:\n{live_stdout}\nstderr:\n{live_stderr}"
    );
    assert!(
        live_stdout.contains("sibling_clean_child_creates_scratch_dir ... ok"),
        "{live_stdout}"
    );
    assert!(
        live_stdout.contains("serial_host::mutates_tmpdir_and_drops_it ... ok"),
        "{live_stdout}"
    );
    let live_text = std::fs::read_to_string(&live_log).unwrap();
    let live_events: Vec<(&str, &str)> = live_text
        .lines()
        .map(|line| line.split_once(':').unwrap())
        .collect();
    assert_eq!(
        live_events.iter().map(|(k, _)| *k).collect::<Vec<_>>(),
        vec!["sibling_start", "sibling_end", "serial_start", "serial_end"],
        "parallel pass must finish before serial_host starts: {live_events:?}"
    );
    assert_ne!(
        live_events[0].1, live_events[2].1,
        "parallel and serial_host must run in separate processes: {live_events:?}"
    );

    // Positive witness (prebuilt `--export`/`--artifacts` path used by CI `lint-gates`).
    let export = xtask_command()
        .args([
            "--root",
            root.to_str().unwrap(),
            "test-batch",
            "--export",
            "target/tests.tar.gz",
            "partitioned",
        ])
        .env("CARGO_TARGET_DIR", root.join("target"))
        .output()
        .unwrap();
    assert!(
        export.status.success(),
        "export failed: {}",
        String::from_utf8_lossy(&export.stderr)
    );
    std::fs::rename(root.join("target"), root.join("saved-target")).unwrap();
    let tar = std::fs::File::open(root.join("saved-target/tests.tar.gz")).unwrap();
    tar::Archive::new(flate2::read::GzDecoder::new(tar))
        .unpack(root)
        .unwrap();
    let art_log = root.join("artifacts.events");
    let imported = xtask_command()
        .args([
            "--root",
            root.to_str().unwrap(),
            "test-batch",
            "--artifacts",
            "target/test-batch.json",
            "partitioned",
        ])
        .env("TRANSIENT_TMPDIR", &transient)
        .env("EVENT_LOG", &art_log)
        .output()
        .unwrap();
    let imp_stdout = String::from_utf8_lossy(&imported.stdout);
    let imp_stderr = String::from_utf8_lossy(&imported.stderr);
    assert!(
        imported.status.success(),
        "partitioned --artifacts test-batch failed:\nstdout:\n{imp_stdout}\nstderr:\n{imp_stderr}"
    );
    let art_text = std::fs::read_to_string(&art_log).unwrap();
    let art_events: Vec<(&str, &str)> = art_text
        .lines()
        .map(|line| line.split_once(':').unwrap())
        .collect();
    assert_eq!(
        art_events.iter().map(|(k, _)| *k).collect::<Vec<_>>(),
        vec!["sibling_start", "sibling_end", "serial_start", "serial_end"],
        "prebuilt --artifacts parallel pass must finish before serial_host starts: {art_events:?}"
    );
    assert_ne!(
        art_events[0].1, art_events[2].1,
        "prebuilt --artifacts parallel and serial_host must run in separate processes: {art_events:?}"
    );
}
